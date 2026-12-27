package policy

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/l7"
)

func TestL7Forward(t *testing.T) {
	if os.Getenv("GFW_L7_FORWARD") != "isolated" {
		t.Skip("requires disposable Linux container with two namespaces")
	}
	c := Default()
	c.Rules = []Rule{{Enabled: true, ID: "client", Name: "client", Chain: "forward", Family: "ipv4", Protocol: "tcp", Action: "accept", L7: &l7.Policy{Unknown: "log", Groups: []l7.Group{{Name: "shell", Apps: []string{"SSH"}, Action: "drop"}, {Name: "web", Apps: []string{"HTTP"}, Action: "log", QoS: 42}}}}}
	safe := Safety{LANInterface: "left", ManagementPort: 8443}
	cfg, err := CompileManaged(c, safe)
	if err != nil {
		t.Fatal(err)
	}
	e, err := l7.Open(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.Sync(c.L7Bindings(safe, 4))
	nft := exec.Command("nft", "-f", "-")
	nft.Stdin = strings.NewReader(cfg + "\nadd table inet verify\nadd chain inet verify post { type filter hook postrouting priority 100; }\nadd rule inet verify post meta mark 0x4c37002a counter\n")
	if msg, err := nft.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, msg)
	}
	server := exec.Command("ip", "netns", "exec", "right", "python3", "-u", "-c", `import socket,threading
s=socket.socket()
s.bind(('198.51.100.2',443))
s.listen()
def echo(c):
 with c:
  if c.recv(4096): c.sendall(b'OK')
for i in range(2):threading.Thread(target=echo,args=(s.accept()[0],)).start()`)
	server.Stderr = os.Stderr
	if err = server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { server.Process.Kill(); server.Wait() }()
	time.Sleep(180 * time.Millisecond)
	msg, err := exec.Command("ip", "netns", "exec", "left", "python3", "-c", `import socket
for app,expected in [(b'SSH-2.0-OpenSSH_9.6\r\n',False),(b'GET / HTTP/1.1\r\nHost: example.org\r\n\r\n',True)]:
 with socket.create_connection(('198.51.100.2',443),timeout=2) as c:
  c.sendall(app)
  try: ok=c.recv(2)==b'OK'
  except TimeoutError: ok=False
  assert ok==expected,(app,ok)`).CombinedOutput()
	out, check := exec.Command("nft", "list", "chain", "inet", "verify", "post").CombinedOutput()
	t.Log(string(out))
	if check != nil || !strings.Contains(string(out), "counter packets ") || strings.Contains(string(out), "counter packets 0 ") {
		t.Error("expected QoS mark on HTTP")
	}
	t.Logf("runtime %+v", e.Status())
	if err != nil || e.Status().Denied == 0 || e.Status().Errors > 0 || e.Status().Hits == 0 {
		t.Fatalf("%v %s", err, msg)
	}
}
