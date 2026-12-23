package backup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestProxyProfileRoundtrip(t *testing.T) {
	dir := t.TempDir()
	l := layout{dirs: map[string]string{"nginx": dir}}
	if err := os.Mkdir(filepath.Join(dir, "tls"), 0700); err != nil {
		t.Fatal(err)
	}
	f := files{}
	if err := l.proxyFiles(f, "read"); err != nil {
		t.Fatal(err)
	}
	profile := filepath.Join(dir, "confirmed.json")
	cert := filepath.Join(dir, "tls/site.pem")
	if os.WriteFile(profile, []byte("{}"), 0600) != nil || os.WriteFile(cert, []byte("pem"), 0600) != nil {
		t.Fatal("setup")
	}
	snapshot := files{}
	if err := l.proxyFiles(snapshot, "read"); err != nil {
		t.Fatal(err)
	}
	if err := l.proxyFiles(f, "undo"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cert); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := l.proxyFiles(snapshot, "check"); err != nil {
		t.Fatal(err)
	}
	if err := l.proxyFiles(snapshot, "write"); err != nil {
		t.Fatal(err)
	}
	if err := l.proxyFiles(files{}, "write"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(cert); string(b) != "pem" {
		t.Fatal("missing PEM")
	}
	snapshot["plugins/nginx.json"], _ = json.Marshal(files{"../escape": []byte("bad")})
	if l.proxyFiles(snapshot, "check") == nil {
		t.Fatal("path accepted")
	}
	if os.Symlink(profile, filepath.Join(dir, "tls/link.pem")) != nil || l.proxyFiles(f, "read") == nil {
		t.Fatal("symlink accepted")
	}
}
