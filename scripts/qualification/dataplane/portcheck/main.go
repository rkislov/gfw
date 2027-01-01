// Command portcheck counts a single external qualification trial at the
// Linux packet tap on each VM. No packet data is persisted. The transmit
// tap precedes the driver, so it cannot prove delivery on its own.
package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	gateway = 0x0a020004
	debian  = 0x0a02001e
	size    = 1400
	maxID   = 64 * 65536
)

var be = binary.BigEndian

type direction struct {
	seen                         []uint64
	unique, repeats, firstRepeat int
}

func (d *direction) add(seq int) bool {
	mask := uint64(1) << (seq % 64)
	if d.seen[seq/64]&mask != 0 {
		if d.repeats == 0 {
			d.firstRepeat = seq
		}
		d.repeats++
		return false
	}
	d.seen[seq/64] |= mask
	d.unique++
	return true
}

func (d *direction) summary(name string, count int) {
	var first []string
	for i := 0; i < count && len(first) < 16 && d.unique != count; i++ {
		if d.seen[i/64]&(uint64(1)<<(i%64)) == 0 {
			first = append(first, strconv.Itoa(i))
		}
	}
	missing := "-"
	if len(first) > 0 {
		missing = strings.Join(first, ",")
	}
	fmt.Printf("port_ids direction=%s unique=%d missing=%d repeats=%d first_missing=%s first_repeat=%d\n", name, d.unique, count-d.unique, d.repeats, missing, d.firstRepeat)
}

type trace struct {
	tag                              []byte
	q, r                             direction
	frames, invalid, joined, planned int
	sent                             []uint64
	samples, reversed, peak          uint64
	hist                             [100001]uint32 // microseconds, last bucket includes the tail
}

func newTrace(tag string, n int, source bool) *trace {
	t := &trace{tag: []byte(tag), planned: n}
	for _, d := range []*direction{&t.q, &t.r} {
		d.seen = make([]uint64, (n+63)/64)
		d.firstRepeat = -1
	}
	if source {
		t.sent = make([]uint64, n)
	}
	return t
}

func sequence(b []byte) int {
	n := 0
	for _, c := range b {
		switch {
		case c >= '0' && c <= '9':
			n = 16*n + int(c-'0')
		case c >= 'a' && c <= 'f':
			n = 16*n + int(c-'a') + 10
		default:
			return -1
		}
		if n >= maxID {
			return -1
		}
	}
	return n
}

// The filter selects a single lab tag. Recheck direction, tag, DNS ID and
// lane independently, including every logical datagram in a UDP GSO frame.
func (t *trace) packet(p []byte, wire int, us uint64) bool {
	if len(p) < 72 || be.Uint16(p[12:14]) != 0x0800 || p[14] != 0x45 || p[23] != 17 || be.Uint16(p[20:22])&0x3fff != 0 {
		return false
	}
	n := int(be.Uint16(p[16:18])) - 28
	if n <= 0 || n%size != 0 || wire != n+42 || int(be.Uint16(p[38:40])) != n+8 || len(p) < 72+n-size {
		return false
	}
	src, dst := be.Uint32(p[26:30]), be.Uint32(p[30:34])
	sport, dport := int(be.Uint16(p[34:36])), int(be.Uint16(p[36:38]))
	reply := src == debian && dst == gateway && sport == 41236
	lane := sport - 41204
	flags := uint16(0x0100)
	if reply {
		lane = dport - 41204
		flags = 0x8180
	} else if src != gateway || dst != debian || dport != 41236 {
		return false
	}
	if n > size {
		t.joined += n/size - 1
	}
	for off := 42; off < n+42; off += size {
		b := p[off : off+30]
		id := sequence(b[13:21])
		if id < 0 || id >= t.planned || id>>4&3 != lane || int(be.Uint16(b)) != id/64 || be.Uint16(b[2:4]) != flags || b[12] != 8 || b[21] != 8 || !bytes.Equal(b[22:30], t.tag) {
			return false
		}
		if !reply {
			if t.q.add(id) && t.sent != nil {
				t.sent[id] = us
			}
		} else if t.r.add(id) && t.sent != nil {
			start := t.sent[id]
			if start == 0 || us < start {
				t.reversed++
				continue
			}
			dt := us - start
			t.peak = max(t.peak, dt)
			t.hist[min(dt, 100000)]++
			t.samples++
		}
	}
	return true
}

func (t *trace) quantile(p uint64) int {
	var sum uint64
	for i, n := range t.hist {
		sum += uint64(n)
		if sum*100 >= t.samples*p {
			return i
		}
	}
	return -1
}

func (t *trace) read(in io.Reader) error {
	r := bufio.NewReaderSize(in, 256<<10)
	le := binary.LittleEndian
	var head [24]byte
	if _, e := io.ReadFull(r, head[:]); e != nil {
		return e
	}
	if le.Uint32(head[:]) != 0xa1b2c3d4 || le.Uint32(head[4:]) != 0x00040002 || le.Uint32(head[20:]) != 1 {
		return errors.New("expected Ethernet pcap with microsecond timestamps")
	}
	for {
		if _, e := io.ReadFull(r, head[:16]); e != nil {
			if e == io.EOF {
				return nil
			}
			return e
		}
		length, wire := int(le.Uint32(head[8:])), int(le.Uint32(head[12:]))
		sec, usec := le.Uint32(head[:]), le.Uint32(head[4:])
		if sec == 0 || usec >= 1e6 || length > 65535 || length > wire || length < 1 {
			return errors.New("invalid pcap record")
		}
		frame, e := r.Peek(length)
		if e != nil {
			return io.ErrUnexpectedEOF
		}
		t.frames++
		if !t.packet(frame, wire, uint64(sec)*1e6+uint64(usec)) {
			t.invalid++
		}
		if _, e = r.Discard(length); e != nil {
			return e
		}
	}
}

func filter(tag string) string {
	return fmt.Sprintf("ip and ip[0] = 0x45 and udp and ((src host 10.2.0.4 and dst host 10.2.0.30 and src portrange 41204-41207 and dst port 41236) or (src host 10.2.0.30 and dst host 10.2.0.4 and src port 41236 and dst portrange 41204-41207)) and udp[30:4] = 0x%x and udp[34:4] = 0x%x", tag[:4], tag[4:])
}

func run() error {
	if len(os.Args) != 4 || os.Geteuid() == 0 {
		return errors.New("as roman: portcheck TAG MBPS SECONDS")
	}
	tag := os.Args[1]
	_, err := hex.DecodeString(tag)
	rate, e1 := strconv.Atoi(os.Args[2])
	secs, e2 := strconv.Atoi(os.Args[3])
	if len(tag) != 8 || err != nil || strings.ToLower(tag) != tag || e1 != nil || e2 != nil || rate < 1 || rate > 1000 || secs < 1 || secs > 30 {
		return errors.New("invalid external trial")
	}
	host, _ := os.Hostname()
	dev := "eth1"
	if host == "dlpgw2" {
		dev = "eth2"
	} else if host != "dlp-gw" {
		return errors.New("wrong VM")
	}
	t := newTrace(tag, rate*1000000*secs/11424, dev == "eth1")
	// Only tcpdump needs privilege. It drops to roman and exits on a hard
	// deadline even if the SSH client goes away. Never use promiscuous mode.
	// Both virtio interfaces expose segmented datagrams. Reject a
	// truncated aggregate rather than guessing the remaining IDs.
	snap := "96"
	cmd := exec.Command("/usr/bin/sudo", "-n", "/usr/bin/timeout", "--preserve-status", "-k", "3", "-s", "TERM", strconv.Itoa(secs+15), "/usr/bin/tcpdump", "-Z", "roman", "-p", "-n", "-B", "16384", "-s", snap, "-i", dev, "-w", "-", filter(tag))
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	start := time.Now()
	done := make(chan error, 1)
	go func() {
		err := t.read(stdout)
		if err != nil {
			_, _ = io.Copy(io.Discard, stdout)
		}
		done <- err
	}()
	ready := false
	captured, filtered, dropped := -1, -1, -1
	stat := regexp.MustCompile("^([0-9]+) packets? (captured|received by filter|dropped by kernel)$")
	s := bufio.NewScanner(stderr)
	for s.Scan() {
		line := s.Text()
		if strings.Contains(line, "listening on "+dev+", link-type EN10MB") && !ready {
			ready = true
			fmt.Printf("port_ready dev=%s tag=%s planned=%d\n", dev, tag, t.planned)
		} else if m := stat.FindStringSubmatch(line); m != nil {
			n, _ := strconv.Atoi(m[1])
			switch m[2] {
			case "captured":
				captured = n
			case "received by filter":
				filtered = n
			case "dropped by kernel":
				dropped = n
			}
		} else if line != "" {
			fmt.Fprintln(os.Stderr, line)
		}
	}
	parseErr := <-done
	waitErr := cmd.Wait()
	t.q.summary("query", t.planned)
	t.r.summary("reply", t.planned)
	if t.sent != nil {
		fmt.Printf("port_rtt samples=%d reversed=%d p50_us=%d p99_us=%d max_us=%d\n", t.samples, t.reversed, t.quantile(50), t.quantile(99), t.peak)
	}
	fmt.Printf("port_end dev=%s tag=%s planned=%d frames=%d joined=%d invalid=%d captured=%d filtered=%d dropped=%d seconds=%.3f\n", dev, tag, t.planned, t.frames, t.joined, t.invalid, captured, filtered, dropped, time.Since(start).Seconds())
	if e := errors.Join(s.Err(), parseErr, waitErr); e != nil {
		return e
	}
	if !ready || captured != t.frames || filtered != captured || dropped != 0 || t.invalid != 0 || t.r.unique != t.planned || t.q.unique != t.planned || t.r.repeats+t.q.repeats != 0 || t.reversed != 0 {
		return errors.New("incomplete or inconsistent port evidence")
	}
	fmt.Println("port_ok")
	return nil
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
