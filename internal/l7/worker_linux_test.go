package l7

import (
	"container/list"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOffline(t *testing.T) {
	file := os.Getenv("GFW_L7_PCAP")
	if file == "" {
		t.Skip("requires isolated fixture")
	}
	data, e := os.ReadFile(file)
	if e != nil {
		t.Fatal(e)
	}
	w, e := start()
	if e != nil {
		t.Fatal(e)
	}
	defer w.close()
	got := map[int]Class{}
	for data = data[24:]; len(data) > 0; {
		n := int(binary.LittleEndian.Uint32(data[8:]))
		pkt := data[30 : 16+n]
		data = data[16+n:]
		key := max(binary.BigEndian.Uint16(pkt[20:]), binary.BigEndian.Uint16(pkt[22:]))
		c, err := w.detect(uint64(key), pkt, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		got[int(key)] = c
	}
	fmt.Println(got)
	for i, want := range []string{"HTTP", "SSH", "YouTube", "TLS", "TLS", "Unknown", "DNS"} {
		if got[i+50001].App != want {
			t.Errorf("%d want %s", i, want)
		}
	}
}

func TestQueue(t *testing.T) {
	if os.Getenv("GFW_L7_NETNS") != "1" {
		t.Skip("requires isolated network namespace")
	}
	fd, e := listen()
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(fd)
	conn, e := net.Dial("udp4", "127.0.0.1:53123")
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	if _, e = conn.Write([]byte("test")); e != nil {
		t.Fatal(e)
	}
	buf := make([]byte, 65536)
	n, _, e := unix.Recvfrom(fd, buf, 0)
	if e != nil {
		t.Fatal(e)
	}
	f, ok := decode(nil, buf[:n])
	if !ok || f.label != 5 {
		t.Fatalf("frame %+v raw %x", f, buf[:n])
	}
	if e = verdict(fd, f.id, true); e != nil {
		t.Fatal(e)
	}
}

func TestCacheExpiryAndQuota(t *testing.T) {
	e := &Engine{}
	s := shard{Engine: e, cache: map[flowKey]*list.Element{}}
	f := frame{label: 7, packet: make([]byte, 1500)}
	f.event.FlowID = "flow"
	f.event.Source = "192.0.2.1"
	d := prepare(Binding{Policy: &Policy{Unknown: "drop", Except: []string{"192.0.2.0/24"}}})
	at := time.Now()
	for i := range 20000 {
		if !s.handle(f, d, at.Add(time.Duration(i)*time.Millisecond)) {
			t.Fatal(i)
		}
	}
	if e.hits.Load() != 19999 || e.classified.Load() != 1 {
		t.Fatal(e.Status())
	}
	if !s.handle(f, d, at.Add(3*time.Minute)) || e.classified.Load() != 2 {
		t.Fatal("stale")
	}
	for i := range 20000 {
		f.event.FlowID = strconv.Itoa(i)
		s.handle(f, d, at)
	}
	if len(s.cache) != 16384 || s.recent.Len() != 16384 {
		t.Fatal("unbounded cache")
	}
}
