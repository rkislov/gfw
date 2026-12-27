package policy

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/feed"
	"github.com/rkislov/gfw/internal/l7"
	"github.com/rkislov/gfw/internal/traffic"
)

// See scripts/qualification/l7.sh. Uses real TLS ClientHello and HTTP
// request bytes, but never contacts an external service.
func TestL7Profiles(t *testing.T) {
	if os.Getenv("GFW_L7_FORWARD") != "isolated" {
		t.Skip("requires disposable Linux container")
	}
	catalog, err := l7.Catalog()
	if err != nil || len(catalog.Apps) != 281 || !strings.HasPrefix(catalog.Version, "4.2") {
		t.Fatal("unexpected nDPI catalog", err, len(catalog.Apps))
	}
	cats, apps := map[string]bool{}, map[string]bool{}
	for _, d := range catalog.Apps {
		if apps[d.Name] {
			t.Fatal("duplicate", d.Name)
		}
		apps[d.Name] = true
		if d.Category != "" {
			cats[d.Category] = true
		}
	}
	if len(cats) != 25 {
		t.Fatal("missing categories", cats)
	}
	t.Log(catalog.Version, len(apps), "protocols", len(cats), "categories")
	raw, err := os.ReadFile(os.Getenv("GFW_L7_PROFILES"))
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := feed.ParseProfiles(raw)
	if err != nil || len(profiles) != 13 {
		t.Fatal(err)
	}
	hosts := map[string]string{"media": "www.youtube.com", "chat": "web.telegram.org", "telegram": "web.telegram.org", "youtube": "www.youtube.com", "google": "www.google.com", "github": "github.com", "discord": "discord.com", "whatsapp": "web.whatsapp.com"}
	c := Default()
	var clients []string
	for i, p := range profiles {
		if len(p.HostSuffixes) == 0 {
			for _, name := range p.Apps {
				if !apps[name] {
					t.Fatal(p.ID, name)
				}
			}
			for _, name := range p.Categories {
				if !cats[name] {
					t.Fatal(p.ID, name)
				}
			}
		}
		g := l7.Group{Name: p.Name, Apps: p.Apps, Categories: p.Categories, HostSuffixes: p.HostSuffixes, Action: "drop"}
		c.Rules = append(c.Rules, Rule{Enabled: true, ID: p.ID, Name: p.Name, Chain: "forward", Family: "ipv4", Protocol: "tcp", DestinationPort: 20443 + i, Action: "accept", L7: &l7.Policy{Unknown: "log", Groups: []l7.Group{g}}})
		h := hosts[p.ID]
		if len(p.HostSuffixes) > 0 {
			h = "test." + p.HostSuffixes[0]
		}
		if h == "" {
			t.Fatal(p.ID)
		}
		clients = append(clients, h)
	}
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var saved Config
	if err = json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	safe := Safety{LANInterface: "left", ManagementPort: 8443}
	cfg, err := CompileManaged(saved, safe)
	if err != nil {
		t.Fatal(err)
	}
	collector, err := traffic.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer collector.Close()
	e, err := l7.Open(collector)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.Sync(saved.L7Bindings(safe, 8))
	nft := exec.Command("nft", "-f", "-")
	nft.Stdin = strings.NewReader(cfg)
	if msg, err := nft.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, msg)
	}
	server := exec.Command("ip", "netns", "exec", "right", "python3", "-u", "-c", `import socket,threading
def echo(c):
 with c:
  if c.recv(4096): c.sendall(b'OK')
def serve(s):
 while True: threading.Thread(target=echo,args=(s.accept()[0],),daemon=True).start()
for i in range(13):
 s=socket.socket()
 s.bind(('198.51.100.2',20443+i))
 s.listen()
 threading.Thread(target=serve,args=(s,),daemon=True).start()
threading.Event().wait()`)
	server.Stderr = os.Stderr
	if err = server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { server.Process.Kill(); server.Wait() }()
	time.Sleep(250 * time.Millisecond)
	script := `import socket,ssl,sys,concurrent.futures
def hello(h):
 ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
 ctx.check_hostname=False
 out=ssl.MemoryBIO()
 tls=ctx.wrap_bio(ssl.MemoryBIO(),out,server_hostname=h)
 try:tls.do_handshake()
 except ssl.SSLWantReadError:pass
 return out.read()
def check(x):
 i,h=x
 cases=[hello(h),hello('www.example.org')]
 if i>=8:
  base=h.split('.',1)[1]
  cases.extend([('GET / HTTP/1.1\r\nHost: '+base.upper()+'.:8080\r\n\r\n').encode(),hello('not'+base),hello(base+'.example'),hello(None)])
 out=''
 for j,b in enumerate(cases):
  with socket.socket() as s:
   s.settimeout(1)
   s.bind(('192.0.2.2',30000+i*10+j))
   s.connect(('198.51.100.2',20443+i))
   s.sendall(b)
   try: out+='P' if s.recv(2)==b'OK' else '?'
   except TimeoutError: out+='D'
 return out
with concurrent.futures.ThreadPoolExecutor(5) as pool:
 for row in pool.map(check,enumerate(sys.argv[1:])):print(row)`
	msg, err := exec.Command("ip", append([]string{"netns", "exec", "left", "python3", "-c", script}, clients...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, msg)
	}
	results := strings.Fields(string(msg))
	time.Sleep(300 * time.Millisecond)
	batch, err := collector.Peek(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	events := map[int]traffic.Event{}
	for _, v := range batch.Events {
		if v.Kind == "l7" {
			if _, ok := events[int(v.SourcePort)]; ok {
				t.Errorf("duplicate %d", v.SourcePort)
			}
			events[int(v.SourcePort)] = v
		}
	}
	if len(results) != len(profiles) || e.Status().Errors != 0 {
		t.Fatal(results, e.Status())
	}
	for i, p := range profiles {
		want := "DP"
		if len(p.HostSuffixes) > 0 {
			want = "DPDPPP"
		}
		if results[i] != want {
			t.Errorf("%s wire %s want %s", p.ID, results[i], want)
		}
		for j, pass := range want {
			v := events[30000+i*10+j]
			a := strings.Split(v.FlowID, "|")
			if len(a) != 5 || v.Rule != p.ID || v.Revision != 8 {
				t.Errorf("%s case %d missing or incorrect event: %v", p.ID, j, v)
				continue
			}
			if pass == 'D' {
				if v.Action != "drop" || a[4] != p.Name || a[2] != p.Apps[0] && len(p.HostSuffixes) > 0 {
					t.Errorf("%s case %d: %s %v", p.ID, j, v.Action, a)
				}
			} else if v.Action != "log" || a[4] != "" {
				t.Errorf("%s negative %d: %s %v", p.ID, j, v.Action, a)
			}
			if j == 0 {
				t.Log(p.ID, results[i], a[1:], v.Action)
			}
		}
	}
}
