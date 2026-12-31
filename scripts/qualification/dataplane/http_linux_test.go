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
	final            string
}

// Parse only the private LAN Ethernet capture written by direct.py. Rebuild
// each response independently, including bytes received ahead of a hole.
// Preserve multiplicity: an identical retransmission needs its own row.
func httpReceipts(pcap []byte) (map[string]int, int, error) {
	le, be := binary.LittleEndian, binary.BigEndian
	if len(pcap) < 24 || le.Uint32(pcap) != 0xa1b2c3d4 || le.Uint32(pcap[20:]) != 1 {
		return nil, 0, fmt.Errorf("invalid HTTP pcap header")
	}
	frames := 0
	ledger := map[string]int{}
	var streams [4]webStream
	for p := pcap[24:]; len(p) > 0; {
		if len(p) < 16 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		n := int(le.Uint32(p[8:]))
		if n < 54 || n > 1514 || le.Uint32(p[12:]) != uint32(n) || n > len(p)-16 || frames >= 2048 {
			return nil, 0, fmt.Errorf("invalid HTTP frame")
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
			return nil, 0, fmt.Errorf("invalid HTTP TCP header")
		}
		src, dst := int(be.Uint16(tcp)), int(be.Uint16(tcp[2:]))
		addr := be.Uint64(ip[12:])
		inbound := src == 8080 && dst >= 8060 && dst <= 8063 && addr == 0xc6336402c0000202
		outbound := dst == 8080 && src >= 8060 && src <= 8063 && addr == 0xc0000202c6336402
		if !inbound && !outbound {
			return nil, 0, fmt.Errorf("unexpected TCP tuple")
		}
		key := fmt.Sprintf("%d\t%d\t%s", src, dst, trace)
		ledger[key+"\t0"]++
		frames++
		if !inbound {
			continue
		}
		s := &streams[dst-8060]
		seq := be.Uint32(tcp[4:])
		data := tcp[hdr:]
		if tcp[13]&2 != 0 {
			if tcp[13]&16 == 0 || len(data) != 0 || s.started && s.first != seq+1 {
				return nil, 0, fmt.Errorf("invalid SYN ACK")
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
			return nil, 0, fmt.Errorf("HTTP capture outside range")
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
		}
	}
	for i := range streams {
		s := &streams[i]
		if s.final == "" || s.high != s.contiguous {
			return nil, 0, fmt.Errorf("missing TCP data")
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
			normal := s.final + "\t0"
			if ledger[normal]--; ledger[normal] == 0 {
				delete(ledger, normal)
			}
			ledger[s.final+"\t1"]++
		}
	}
	return ledger, frames, nil
}

func verifyHTTP(t *testing.T, ctx context.Context, d traffic.Destination, run string) {
	t.Helper()
	pcap, err := os.ReadFile("/tmp/gfw-http.pcap")
	if err != nil {
		t.Fatal(err)
	}
	expected, count, err := httpReceipts(pcap)
	if err != nil {
		t.Fatal(err)
	}
	rows := directQuery(t, ctx, d, fmt.Sprintf(`WITH splitByChar('|',flow_id) AS f
 SELECT sport,dport,f[7],toUInt8(f[3]='GFW-IOC')
 FROM gfw_traffic_v1 WHERE kind='vpp' AND startsWith(event_id,'%s-v-') AND proto=6 FORMAT TabSeparated`, run))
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
		t.Fatalf("HTTP readback err=%v remaining=%d", lines.Err(), len(expected))
	}
	t.Logf("HTTP receipts pcap=%x frames=%d flows=4 objects=4 sha256_hits=3 clean=1 missing=0 unexpected=0", sha256.Sum256(pcap), count)
}
