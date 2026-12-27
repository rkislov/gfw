package netconfig

import (
	"context"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestLiveQueueLifecycle(t *testing.T) {
	if os.Getenv("GFW_ISOLATED_QOS_TEST") != "1" {
		t.Skip("requires disposable network namespace")
	}
	run := func(args ...string) {
		if b, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v %s %v", args, b, err)
		}
	}
	run("ip", "link", "add", "labq0", "type", "veth", "peer", "name", "labq1")
	defer exec.Command("ip", "link", "del", "labq0").Run()
	run("ip", "link", "set", "labq0", "up")
	run("ip", "link", "set", "labq1", "up")
	run("ip", "addr", "add", "192.0.2.1/24", "dev", "labq0")
	run("ip", "neigh", "replace", "192.0.2.2", "lladdr", "02:00:00:00:00:02", "dev", "labq0")
	l := Linux{}
	q := &QoSConfig{[]QoSInterface{{"labq0", 10000000, []QoSClass{{ID: "one", Name: "UDP", Protocol: "udp", DestinationPort: 1053, Priority: 2, MinRate: 1000000, MaxRate: 2000000}}}}}
	q.Interfaces[0].Classes = append(q.Interfaces[0].Classes, QoSClass{ID: "video", Name: "nDPI", Protocol: "any", Priority: 1, MinRate: 1000000, MaxRate: 2000000, L7Tag: 42})
	if err := l.applyQoS(q, nil); err != nil {
		t.Fatal(err)
	}
	for _, port := range []string{"1053", "1054", "1055"} {
		conn, err := net.Dial("udp4", "192.0.2.2:"+port)
		if err != nil {
			t.Fatal(err)
		}
		if port == "1055" {
			raw, e := conn.(*net.UDPConn).SyscallConn()
			if e != nil {
				t.Fatal(e)
			}
			if e = raw.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, 0x4c37002a) }); e != nil || err != nil {
				t.Fatal(e, err)
			}
		}
		_, err = conn.Write([]byte("test"))
		conn.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(250 * time.Millisecond)
	rows, err := QueueStats(context.Background(), q)
	if err != nil || len(rows) != 4 {
		t.Fatal(rows, err)
	}
	t.Log(rows)
	for _, r := range rows {
		if r.Packets == 0 {
			t.Fatal(rows)
		}
	}
	next := &QoSConfig{[]QoSInterface{{"labq0", 10000000, nil}}}
	if err = l.applyQoS(next, q); err != nil {
		t.Fatal(err)
	}
	if err = l.applyQoS(nil, next); err != nil {
		t.Fatal(err)
	}
	if err = l.checkQoSRoot("labq0", false); err != nil {
		t.Fatal(err)
	}
}
