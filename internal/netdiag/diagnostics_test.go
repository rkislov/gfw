package netdiag

import (
	"github.com/miekg/dns"
	"net"
	"testing"
)

func TestRequest(t *testing.T) {
	for _, r := range []Request{
		{Tool: "ping", Count: 1, Target: "router.example", Interface: "eth0.10"},
		{Tool: "traceroute", Count: 30, Target: "2001:db8::1", Family: "6"},
		{Tool: "dns", Target: "192.0.2.1", Record: "PTR"},
		{Tool: "report"},
	} {
		if err := r.Validate(); err != nil {
			t.Error(r, err)
		}
	}
	for _, r := range []Request{
		{Tool: "ping", Count: 1, Target: "-help"},
		{Tool: "ping", Count: 1, Target: "127.0.0.1; echo"},
		{Tool: "ping", Count: 6, Target: "gateway"},
		{Tool: "traceroute", Count: 31, Target: "gateway"},
		{Tool: "traceroute", Count: 3, Target: "10.0.0.0/8"},
		{Tool: "dns", Target: "example.org", Record: "PTR"},
		{Tool: "dns", Target: "example.org", Record: "AXFR"},
		{Tool: "report", Target: "127.0.0.1"},
		{Tool: "unknown"},
	} {
		if r.Validate() == nil {
			t.Error(r)
		}
	}
}
func TestLocalDNS(t *testing.T) {
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := dns.Server{PacketConn: l, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		rr, _ := dns.NewRR("example.test. 10 IN A 192.0.2.1")
		m.Answer = []dns.RR{rr}
		w.WriteMsg(m)
	})}
	go server.ActivateAndServe()
	defer server.Shutdown()
	r := Result{Request: Request{Target: "example.test", Record: "A"}}
	if err = lookup(t.Context(), &r, l.LocalAddr().String()); err != nil || r.DNSCode != "NOERROR" || len(r.Answers) != 1 || r.Answers[0].Value != "192.0.2.1" {
		t.Fatal(err, r)
	}
}
