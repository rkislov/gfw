package services

import (
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
	dnsengine "github.com/rkislov/gfw/internal/engines/gdns/core"
)

func TestConditionalDNS(t *testing.T) {
	c := Default()
	d := &c.DNS
	d.Address = "192.0.2.1"
	d.ForwardZones = []ForwardZone{{"corp.example", []string{"192.0.2.53:53", "[2001:db8::1]:53"}}}
	if e := Validate(c); e != nil {
		t.Fatal(e)
	}
	d.ForwardZones = append(d.ForwardZones, ForwardZone{"CORP.example.", []string{"192.0.2.54:53"}})
	if Validate(c) == nil {
		t.Fatal("duplicate suffix")
	}
	upstream := func(v byte) string {
		conn, e := net.ListenPacket("udp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		srv := dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			m := new(dns.Msg).SetReply(q)
			m.RecursionAvailable = true
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, v)}}
			_ = w.WriteMsg(m)
		})}
		go srv.ActivateAndServe()
		t.Cleanup(func() { _ = srv.Shutdown() })
		return conn.LocalAddr().String()
	}
	d.Upstreams = []string{upstream(1)}
	d.ForwardZones = []ForwardZone{{"corp.example", []string{upstream(2)}}, {"eu.corp.example", []string{upstream(3)}}}
	eng, e := dnsengine.New(DNSConfig(*d))
	if e != nil {
		t.Fatal(e)
	}
	for name, v := range map[string]byte{"corp.example.": 2, "host.CORP.example.": 2, "x.eu.corp.example.": 3, "notcorp.example.": 1} {
		q := new(dns.Msg).SetQuestion(name, dns.TypeA)
		m := eng.Answer(t.Context(), q, netip.MustParseAddr("10.2.0.2"))
		if len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.To4()[3] != v {
			t.Fatalf("%s %v", name, m)
		}
	}
}
