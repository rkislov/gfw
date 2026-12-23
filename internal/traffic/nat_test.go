package traffic

import (
	"net/url"
	"os"
	"testing"
	"time"
)

func natPair() (Event, Event) {
	hit := Event{At: 1000, Kind: "rule", Action: "masquerade", Direction: "nat", Rule: "@nat-out", FlowID: "flow", Source: "192.0.2.4", SourcePort: 30001, Destination: "203.0.113.1", DestinationPort: 443, Protocol: 6}
	ct := hit
	ct.At, ct.Kind, ct.Action, ct.Direction, ct.Rule, ct.NAT = 1010, "new", "", "", "", true
	ct.ReplyDestination, ct.ReplyDestinationPort = "198.51.100.2", 56001
	ct.ReplySource, ct.ReplySourcePort = ct.Destination, ct.DestinationPort
	return hit, ct
}

func TestNATJournalOrder(t *testing.T) {
	for _, first := range []bool{false, true} {
		var j natJournal
		hit, ct := natPair()
		if first {
			j.current.observe(&ct)
		} else {
			j.current.observe(&hit)
		}
		j.flush(nil, false)
		if first {
			j.current.observe(&hit)
		} else {
			j.current.observe(&ct)
		}
		batch := j.flush(nil, false)
		batch = j.flush(batch, false)
		if len(batch) != 1 || !batch[0].NAT || batch[0].ReplyDestinationPort != 56001 || batch[0].Rule != "@nat-out" || batch[0].ReplyDestination != "198.51.100.2" {
			t.Fatal(batch)
		}
	}
}

func TestNATUncertainMapping(t *testing.T) {
	for _, problem := range []string{"zone", "time", "flow", "port", "unconfirmed", "ambiguous", "missing", "not-nat"} {
		var j natJournal
		hit, ct := natPair()
		switch problem {
		case "zone":
			ct.Zone++
		case "time":
			ct.At += 1000
		case "flow":
			ct.FlowID = "other"
		case "port":
			ct.DestinationPort++
		case "unconfirmed":
			ct.Kind = "snapshot"
		case "missing":
			ct.ReplySource = ""
		case "not-nat":
			ct.NAT = false
		case "ambiguous":
			hit.FlowID = ""
			other := ct
			other.FlowID = "other"
			j.current.observe(&other)
		}
		j.current.observe(&ct)
		j.current.observe(&hit)
		out := j.flush(nil, true)
		if len(out) != 1 || out[0] != hit || out[0].NAT || out[0].ReplyDestination != "" {
			t.Fatal(problem, out)
		}
	}
}

func TestNATHairpinSpool(t *testing.T) {
	c, _ := testSpool(t)
	src, ct := natPair()
	ct.ReplySource, ct.ReplySourcePort = "192.0.2.10", 8443
	dst := src
	dst.Action = "dnat"
	// Packet-only postrouting capture has the internal destination already.
	src.FlowID, src.Destination, src.DestinationPort = "", ct.ReplySource, ct.ReplySourcePort
	c.enqueue(dst)
	c.enqueue(ct)
	c.enqueue(src)
	waitFlush(t, c)
	batch, err := c.Peek(t.Context())
	if err != nil || len(batch.Events) != 3 {
		t.Fatal(batch, err)
	}
	for _, e := range batch.Events {
		if !e.NAT || e.FlowID != "flow" {
			t.Fatal(e)
		}
		switch e.Action {
		case "dnat":
			if e.ReplySourcePort != 8443 || e.DestinationPort != 443 || e.ReplyDestination != e.Source {
				t.Fatal(e)
			}
		case "masquerade":
			if e.ReplySourcePort != 8443 || e.DestinationPort != 8443 || e.ReplyDestinationPort != 56001 {
				t.Fatal(e)
			}
		}
	}
}

func TestNATIsolatedClickHouse(t *testing.T) {
	if os.Getenv("GFW_ISOLATED_NAT_TEST") != "1" {
		t.Skip("requires disposable ClickHouse")
	}
	ctx := t.Context()
	c := Connect(Destination{URL: "http://127.0.0.1:8123", Database: "default"})
	if err := c.Init(ctx); err != nil {
		t.Fatal(err)
	}
	var events []Event
	for _, action := range []string{"dnat", "snat", "masquerade", "unconfirmed", "accept"} {
		h, ct := natPair()
		h.Action, h.EventID, h.Device, h.Rule = action, action, "journal-test", "@nat-"+action
		switch action {
		case "unconfirmed":
			h.Action = "dnat"
		case "accept":
			h.Direction = "forward"
			h.Rule = "@nat-dnat"
		default:
			if action == "dnat" {
				ct.ReplySource, ct.ReplySourcePort = "192.0.2.10", 8443
			}
			var j natJournal
			j.current.observe(&ct)
			j.resolve(&h)
		}
		h.At = time.Now().UnixMilli()
		events = append(events, h)
	}
	if err := c.Insert(ctx, Batch{Events: events}); err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string]int{
		"q=Masquerade": 1, "q=NAT": 4, "q=snat": 2, "q=DNAT": 2, "filter=action:eq:snat": 1,
		"q=office&q_rule=@nat-masquerade": 1, "filter=direction:eq:nat&rule=@nat-dnat": 1,
		"q=56001": 2, "q=8443": 1, "q=198.51.100.2": 2, "filter=nat:ne:nat": 1,
	} {
		q, _ := url.ParseQuery("hours=1&device=journal-test&" + query)
		out, err := c.Search(ctx, q)
		if err != nil || len(out) != want {
			t.Errorf("%v got %v want %v err %v", query, len(out), want, err)
		}
	}
}
