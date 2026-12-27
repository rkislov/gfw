package l7

import (
	"encoding/binary"
	"fmt"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"testing"
	"time"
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
	f, ok := decode(buf[:n])
	if !ok || f.label != 5 {
		t.Fatalf("frame %+v raw %x", f, buf[:n])
	}
	if e = verdict(fd, f.id, true); e != nil {
		t.Fatal(e)
	}
}
