package ids

import (
	"strings"
	"testing"
)

func TestPassiveRulesRejectInlineAndFileOptions(t *testing.T) {
	c := Config{Enabled: true, Interfaces: []string{"lan0"}, HomeNet: []string{"192.0.2.0/24"}}
	for _, rule := range []string{
		"drop udp any any -> any any (sid:1000001;)",
		"alert tcp any any -> any any (dataset:isset,name,load /etc/shadow; sid:1000001;)",
		"alert tcp any any -> any any (luajit:rules.lua; sid:1000001;)",
		"alert tcp any any -> any any (filestore; sid:1000001;)",
		"alert tcp any any -> any any (sid:1000001;)\\",
	} {
		c.Rules = rule
		if err := Validate(c); err == nil {
			t.Fatalf("unexpectedly allowed %q", rule)
		}
	}
	c.Rules = "# test\nalert udp any any -> $HOME_NET 53 (msg:\"Test\"; sid:1000001;)"
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
}

func TestStoreKeepsOnlyAlertMetadata(t *testing.T) {
	raw := []byte(`{"event_type":"alert","in_iface":"lan0","timestamp":"2026-11-11T07:30:00.000001+0000","src_ip":"192.0.2.2","dest_ip":"192.0.2.1","src_port":42555,"dest_port":53,"proto":"UDP","payload":"private-payload","alert":{"signature_id":1000001,"severity":2,"signature":"Test"}}`)
	e, ok := parseEVE(raw, strings.Repeat("a", 64), nil)
	if !ok || e.IFace != "lan0" || e.DstPort != 53 || e.At != "2026-11-11T07:30:00.000001Z" {
		t.Fatalf("bad event: %+v", e)
	}
	root := t.TempDir()
	db, err := openEvents(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeEvents(db, []Alert{e, e}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = openEvents(root)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	alerts, err := readEvents(db, 100, 2)
	if err != nil || len(alerts) != 1 || alerts[0].ID != 1 || alerts[0].Message != "Test" {
		t.Fatalf("bad cursor read: %+v, %v", alerts, err)
	}
	if _, ok := parseEVE([]byte(`{"event_type":"flow","payload":"private-payload"}`), "", nil); ok {
		t.Fatal("non-alert event accepted")
	}
}

func TestFullFileIOCSize(t *testing.T) {
	line := strings.Repeat("a", 64) + "\n"
	f := &FileIOC{Snapshot: strings.Repeat("b", 64), Lists: map[string]string{"sha256": strings.Repeat(line, 71000)}}
	if err := f.Validate(); err != nil || f.Count() != 71000 {
		t.Fatal(err, f.Count())
	}
	f.Lists["sha256"] = strings.Repeat(line, MaxFileIOCBytes/len(line)+1)
	if f.Validate() == nil {
		t.Fatal("oversized indicator list accepted")
	}
}

func TestSuricataBatchBoundaries(t *testing.T) {
	db, e := openEvents(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	rows := make([]Alert, 131)
	for i := range rows {
		rows[i] = Alert{SID: int64(i + 1), Message: "test", Action: "blocked"}
	}
	if e = writeEvents(db, rows); e != nil {
		t.Fatal(e)
	}
	out, e := readEvents(db, len(rows), 0)
	if e != nil || len(out) != len(rows) {
		t.Fatal(e, len(out))
	}
	for i, r := range out {
		if r.SID != int64(len(rows)-i) || r.Action != "blocked" {
			t.Fatal(i, r)
		}
	}
}

func TestFileActivityAndIOCJournal(t *testing.T) {
	f := &fileCounters{config: &FileIOC{Lists: map[string]string{"sha256": "active"}}}
	digest := strings.Repeat("a", 64)
	raw := `{"event_type":"fileinfo","app_proto":"http","fileinfo":{"filename":"private-name","state":"CLOSED","gaps":false,"sha256":"` + digest + `"}}`
	for _, value := range []string{raw, strings.Replace(raw, "http", "smtp", 1), strings.Replace(raw, "false", "true", 1), strings.Replace(raw, "CLOSED", "TRUNCATED", 1), strings.Replace(raw, digest, "", 1)} {
		e, ok := parseEVE([]byte(value), "", f)
		if !ok || e != (Alert{}) {
			t.Fatal(e, ok)
		}
	}
	valid := Alert{SID: 3980003, Message: "Security Feed: файловый IOC sha256, снимок " + digest}
	batch := []Alert{valid, {SID: 3980001, Message: "Unrelated"}, valid, {SID: 100, Message: valid.Message}}
	for _, e := range batch {
		f.alert(e)
	}
	var stats FileActivity
	f.addTo(&stats)
	if stats.Hashed != 1 || stats.Incomplete != 3 || stats.Alerts != 2 || stats.LastAlert == 0 || stats.LastFile == 0 {
		t.Fatal(stats)
	}
	db, err := openEvents(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = writeEvents(db, batch); err != nil {
		t.Fatal(err)
	}
	latest, err := readIOCEvents(db, 1, 0)
	if err != nil || len(latest) != 1 || latest[0].ID != 3 {
		t.Fatal(latest, err)
	}
	older, err := readIOCEvents(db, 100, latest[0].ID)
	if err != nil || len(older) != 1 || older[0].ID != 1 {
		t.Fatal(older, err)
	}
}
