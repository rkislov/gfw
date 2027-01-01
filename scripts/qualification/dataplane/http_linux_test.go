package bench

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"os"
	"testing"

	"github.com/rkislov/gfw/internal/traffic"
)

func httpBody(port int) []byte {
	if port == 8060 {
		return bytes.Repeat([]byte("gfw-test"), 512)
	}
	b := make([]byte, 65536)
	for i := range b {
		b[i] = byte(i)
	}
	if port == 8062 {
		b[len(b)-1] = 0
	}
	return b
}

type webStream struct {
	started          bool
	first            uint32
	payload, seen    [70 << 10]byte
	high, contiguous int
	final, lineEnd   string
}

// Parse only the private LAN Ethernet capture written by direct.py. Rebuild
// each response independently, including bytes received ahead of a hole.
// Preserve multiplicity: an identical retransmission needs its own row.
func tcpReceipts(pcap []byte, tls bool) (map[string]int, int, error) {
	le, be := binary.LittleEndian, binary.BigEndian
	if len(pcap) < 24 || le.Uint32(pcap) != 0xa1b2c3d4 || le.Uint32(pcap[20:]) != 1 {
		return nil, 0, fmt.Errorf("invalid TCP pcap header")
	}
	frames := 0
	ledger := map[string]int{}
	streams := make([]webStream, 4)
	profile := os.Getenv("GFW_LAB_HOST")
	hostTest := !tls && (profile == "7" || profile == "8")
	if hostTest {
		streams = make([]webStream, 8) // responses followed by requests
	}
	client, server := 8060, 8080
	request, reply := uint64(0xc0000202c6336402), uint64(0xc6336402c0000202)
	if os.Getenv("GFW_LAB_LCP") == "1" {
		request, reply = 0x0a3200020a02000f, 0x0a02000f0a320002
	}
	if tls {
		client, server = 8070, 443
		streams = make([]webStream, 6)
	}
	for p := pcap[24:]; len(p) > 0; {
		if len(p) < 16 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		n := int(le.Uint32(p[8:]))
		if n < 54 || n > 1514 || le.Uint32(p[12:]) != uint32(n) || n > len(p)-16 || frames >= 2048 {
			return nil, 0, fmt.Errorf("invalid TCP frame")
		}
		eth := p[16 : 16+n]
		p = p[16+n:]
		ip := eth[14:]
		if be.Uint16(eth[12:]) != 0x800 || ip[0] != 0x45 || ip[9] != 6 || int(be.Uint16(ip[2:])) != len(ip) {
			return nil, 0, fmt.Errorf("unexpected IPv4 packet")
		}
		tcp := ip[20:]
		hdr := int(tcp[12]>>4) * 4
		trace := traffic.HeaderTrace(ip)
		if hdr < 20 || hdr > len(tcp) || trace == "" {
			return nil, 0, fmt.Errorf("invalid TCP header")
		}
		src, dst := int(be.Uint16(tcp)), int(be.Uint16(tcp[2:]))
		addr := be.Uint64(ip[12:])
		limit := 4
		if tls {
			limit = 6
		}
		inbound := src == server && dst >= client && dst < client+limit && addr == reply
		outbound := dst == server && src >= client && src < client+limit && addr == request
		if !inbound && !outbound {
			return nil, 0, fmt.Errorf("unexpected TCP tuple")
		}
		key := fmt.Sprintf("%d\t%d\t%s", src, dst, trace)
		ledger[key+"\t0"]++
		frames++
		if inbound == tls && !hostTest {
			continue
		}
		port := dst
		if outbound {
			port = src
		}
		index := port - client
		if hostTest && outbound {
			index += 4
		}
		s := &streams[index]
		seq := be.Uint32(tcp[4:])
		data := tcp[hdr:]
		if tcp[13]&2 != 0 {
			if (tcp[13]&16 == 0) != outbound || len(data) != 0 || s.started && s.first != seq+1 {
				return nil, 0, fmt.Errorf("invalid initial SYN")
			}
			s.first, s.started = seq+1, true
		}
		if !s.started || tcp[13]&4 != 0 {
			return nil, 0, fmt.Errorf("untracked or reset connection")
		}
		if len(data) == 0 {
			continue
		}
		offset := uint64(seq - s.first)
		if offset+uint64(len(data)) > uint64(len(s.payload)) {
			return nil, 0, fmt.Errorf("TCP capture outside range")
		}
		for i, b := range data {
			k := int(offset) + i
			if s.seen[k] != 0 && s.payload[k] != b {
				return nil, 0, fmt.Errorf("conflicting TCP data")
			}
			s.seen[k], s.payload[k] = 1, b
		}
		s.high = max(s.high, int(offset)+len(data))
		old := s.contiguous
		for s.contiguous < s.high && s.seen[s.contiguous] != 0 {
			s.contiguous++
		}
		if s.contiguous > old {
			s.final = key
			if hostTest && outbound && s.lineEnd == "" && bytes.Contains(s.payload[:s.contiguous], []byte("\r\n")) {
				s.lineEnd = key
			}
		}
	}
	for i := range streams {
		s := &streams[i]
		if s.final == "" || s.high != s.contiguous {
			return nil, 0, fmt.Errorf("missing TCP data")
		}
		if tls {
			if !bytes.Equal(s.payload[:s.high], testHello(i)) {
				return nil, 0, fmt.Errorf("unexpected ClientHello for port %d", client+i)
			}
			if i < 2 {
				markFinal(ledger, s.final, "1")
			}
			continue
		}
		if hostTest && i >= 4 {
			input := bufio.NewReader(bytes.NewReader(s.payload[:s.high]))
			req, err := http.ReadRequest(input)
			expected := []string{"WEB.audit.EXAMPLE", "api.web.audit.example:8080",
				"notweb.audit.example", "WEB.audit.EXAMPLE:8080"}
			method, target := http.MethodGet, "/audit"
			uri := os.Getenv("GFW_LAB_URI") == "1"
			if uri {
				target = "/GFW-portal?mode=" + []string{"left%20riGht", "left~left%20%20RIGHT", "left%20riGht", "leftright"}[i-4]
				if i == 6 {
					method = http.MethodPost
				}
			}
			if err != nil || req.Method != method || req.RequestURI != target ||
				(method == http.MethodPost && req.Header.Get("Content-Length") != "0") || len(req.TransferEncoding) != 0 ||
				req.Host != expected[i-4] || req.ContentLength != 0 || input.Buffered() > 0 ||
				!bytes.HasSuffix(s.payload[:s.high], []byte("\r\n\r\n")) {
				return nil, 0, fmt.Errorf("unexpected HTTP request for port %d", client+i-4)
			}
			if uri {
				if req.Header.Get("Accept-Language") != []string{"", "en", "", ""}[i-4] ||
					req.Header.Get("User-Agent") != []string{"", "", "lab", ""}[i-4] ||
					req.Header.Get("X-Test") != []string{"", "", "", "User-Agent: lab"}[i-4] {
					return nil, 0, fmt.Errorf("unexpected HTTP headers for port %d", client+i-4)
				}
			}
			if uri && (s.lineEnd == "" || (s.lineEnd == s.final) != (i == 4)) {
				return nil, 0, fmt.Errorf("wrong URI segment at port %d", client+i-4)
			}
			if uri && i == 6 {
				// This split ends exactly after CRLF with the method already
				// recognized. The next payload releases the URI event.
				markFinal(ledger, s.final, "3")
			} else if uri && i < 6 {
				markFinal(ledger, s.lineEnd, "3")
			}
			if (i == 4 && !uri) || i == 5 || (i == 7 && profile == "8") {
				markFinal(ledger, s.final, "2")
			}
			continue
		}
		input := bufio.NewReader(bytes.NewReader(s.payload[:s.high]))
		resp, err := http.ReadResponse(input, nil)
		if err != nil {
			return nil, 0, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
		resp.Body.Close()
		_, trailing := input.ReadByte()
		chunked := len(resp.TransferEncoding) == 1 && resp.TransferEncoding[0] == "chunked"
		if err != nil || trailing != io.EOF || resp.StatusCode != 200 || chunked != (i == 1 || i == 2) || !bytes.Equal(body, httpBody(8060+i)) {
			return nil, 0, fmt.Errorf("unexpected HTTP body on port %d", 8060+i)
		}
		// The last gap-filling segment must own the single indicator. Port
		// 8062 has the same length and prefix but a different final byte.
		if i != 2 {
			markFinal(ledger, s.final, "1")
		}
	}
	return ledger, frames, nil
}

func markFinal(ledger map[string]int, final, marker string) {
	normal := final + "\t0"
	if ledger[normal]--; ledger[normal] == 0 {
		delete(ledger, normal)
	}
	ledger[final+"\t"+marker]++
}

// Independent expected bytes for the six isolated TCP controls in direct.py.
func testHello(i int) []byte {
	name := []byte([]string{"TLS.audit.example", "api.tls.audit.example", "nottls.audit.example",
		"tls.audit.example.invalid", "", "tls.audit.example"}[i])
	n := byte(len(name))
	var ext []byte
	if n > 0 {
		ext = append([]byte{0, 0, 0, n + 5, 0, n + 3, 0, 0, n}, name...)
	}
	if i == 5 {
		ext = append(ext, 254, 13, 0, 1, 0)
	}
	first := []byte{22, 3, 1, 0, 38, 1, 0, 0, byte(43 + len(ext)), 3, 3}
	for b := byte(0); b < 32; b++ {
		first = append(first, b)
	}
	second := []byte{22, 3, 1, 0, byte(9 + len(ext)), 0, 0, 2, 192, 47, 1, 0, 0, byte(len(ext))}
	return append(append(first, second...), ext...)
}

func verifyTCP(t *testing.T, ctx context.Context, d traffic.Destination, run string, tls bool) {
	t.Helper()
	file, server, label := "/tmp/gfw-http.pcap", 8080, "GFW-IOC"
	if tls {
		file, server, label = "/tmp/gfw-tls.pcap", 443, "GFW-TLS"
	}
	pcap, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	expected, count, err := tcpReceipts(pcap, tls)
	if err != nil {
		t.Fatal(err)
	}
	rows := directQuery(t, ctx, d, fmt.Sprintf(`WITH splitByChar('|',flow_id) AS f
 SELECT sport,dport,f[7],multiIf(f[3]='%s',1,f[3]='GFW-HTTP' AND startsWith(f[5],'SID 4000000131'),3,f[3]='GFW-HTTP',2,0)
 FROM gfw_traffic_v1 WHERE kind='vpp' AND startsWith(event_id,'%s-v-') AND proto=6 AND (sport=%d OR dport=%d) FORMAT TabSeparated`, label, run, server, server))
	defer rows.Close()
	lines := bufio.NewScanner(rows)
	for lines.Scan() {
		key := lines.Text()
		if expected[key] == 0 {
			t.Fatalf("unmatched TCP packet or IOC marker: %.120q", key)
		}
		if expected[key]--; expected[key] == 0 {
			delete(expected, key)
		}
	}
	if lines.Err() != nil || len(expected) != 0 {
		t.Fatalf("TCP readback err=%v remaining=%d", lines.Err(), len(expected))
	}
	if tls {
		t.Logf("TLS receipts pcap=%x frames=%d flows=6 matches=2 missing=0 unexpected=0", sha256.Sum256(pcap), count)
		return
	}
	t.Logf("HTTP receipts pcap=%x frames=%d flows=4 objects=4 sha256_hits=3 clean=1 host_profile=%s missing=0 unexpected=0", sha256.Sum256(pcap), count, os.Getenv("GFW_LAB_HOST"))
	if os.Getenv("GFW_LAB_URI") == "1" {
		t.Logf("URI receipts pcap=%x frames=%d flows=4 combined=1 separate=1 uri_only=1 host_only=1 missing=0 unexpected=0", sha256.Sum256(pcap), count)
	}
}
