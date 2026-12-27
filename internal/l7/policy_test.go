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
