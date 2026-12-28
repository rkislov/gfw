package l7

import (
	"testing"
	"time"
)

func TestDecisions(t *testing.T) {
	p := Policy{Unknown: "drop", Except: []string{"192.0.2.0/24"}, Groups: []Group{{Name: "video", Apps: []string{"youtube"}, Action: "limit", Mbps: 1}, {Name: "encrypted", Apps: []string{"TLS"}, Action: "drop"}, {Name: "messenger", Categories: []string{"Chat"}, Action: "allow"}}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	d := prepare(Binding{Policy: &p})
	if !d.exempt("::1", "192.0.2.1") || d.exempt("::1", "192.0.3.1") {
		t.Fatal("exempt")
	}
	video := Class{"TLS", "YouTube", "Media"}
	if d.decide(video).action != "limit" || d.decide(Class{App: "Unknown"}).action != "drop" || d.decide(Class{Category: "chat"}).action != "allow" || d.decide(Class{Master: "TLS"}).action != "drop" {
		t.Fatal("precedence")
	}
	now := time.Now()
	if !d.decide(video).bucket.take(65000, now) || d.decide(video).bucket.take(1000, now) || !d.decide(video).bucket.take(1000, now.Add(time.Second)) {
		t.Fatal("shared rate")
	}
	p.Groups[0].Mbps = 0
	if p.Validate() == nil {
		t.Fatal("empty limit")
	}
}

func TestLearnMark(t *testing.T) {
	p := Policy{Unknown: "log", Groups: []Group{{Name: "video", Apps: []string{"YouTube"}, Action: "allow", QoS: 42, SDWAN: true}}}
	d := prepare(Binding{Policy: &p})
	if got := d.decide(Class{App: "YouTube"}).packetMark(); got != 0x4c38002a {
		t.Fatal(got)
	}
	if got := d.decide(Class{App: "Unknown"}).packetMark(); got != 0 {
		t.Fatal(got)
	}
	p.Groups[0].SDWAN = false
	if got := d.decide(Class{App: "YouTube"}).packetMark(); got != 0x4c37002a {
		t.Fatal(got)
	}
}
