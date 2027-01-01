package backup

import (
	"bytes"
	"mime/multipart"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// Two independent roots and signing keys. No production archives, credentials,
// network adapters or service manager are required for this rehearsal.
func TestSignedMigrationToNewGateway(t *testing.T) {
	from, to := fixture(t), fixture(t)
	write := func(m *manager, area, name string, b []byte) {
		t.Helper()
		p := filepath.Join(m.layout.dirs[area], name)
		must(t, os.MkdirAll(filepath.Dir(p), 0700))
		must(t, os.WriteFile(p, b, 0600))
	}
	env := []byte("GFW_LAN_INTERFACE=eth1\nGFW_MANAGEMENT_PORT=8443\n")
	write(from, "etc", "gfw/agent.env", env)
	write(from, "agent", "journal.json", []byte(`{"version":28,"network_backend":"netplan","confirmed_revision":20,"safety":{"lan_interface":"eth1","management_port":8443},"confirmed":{"exists":true}}`))
	keys := []string{"wireguard/wg0.key", "openvpn/client.pem", "ipsec/peer.key"}
	for _, name := range keys {
		write(from, "agent", name, random(32))
		write(to, "agent", name, random(32))
	}
	write(from, "etc", "gfw/vpn-auth.key", random(32))
	source, err := from.layout.capture()
	must(t, err)
	key, err := derive(password, nil)
	must(t, err)
	must(t, from.create("manual", "admin", key))
	blob, err := os.ReadFile(from.path(from.Entries[0].ID + ".gfw"))
	must(t, err)
	upload := func() error {
		var b bytes.Buffer
		form := multipart.NewWriter(&b)
		must(t, form.WriteField("password", password))
		part, err := form.CreateFormFile("archive", "migration.gfw")
		must(t, err)
		_, err = part.Write(blob)
		must(t, err)
		must(t, form.Close())
		req := httptest.NewRequest("POST", "/import", &b)
		req.Header.Set("Content-Type", form.FormDataContentType())
		return to.upload(httptest.NewRecorder(), req, "admin")
	}
	write(to, "etc", "gfw/agent.env", env)
	if err := upload(); err == nil {
		t.Fatal("untrusted archive accepted")
	}
	write(to, "etc", "gfw/backup-trusted.pub", []byte(from.PublicKey+"\n"))
	reloaded, err := open(to.dir, to.layout)
	must(t, err)
	reloaded.services, reloaded.ready = to.services, to.ready
	to = reloaded
	write(to, "etc", "gfw/agent.env", []byte("GFW_LAN_INTERFACE=eth2\nGFW_MANAGEMENT_PORT=8443\n"))
	if err := upload(); err == nil {
		t.Fatal("different LAN accepted")
	}
	write(to, "etc", "gfw/agent.env", env)
	write(to, "agent", "journal.json", []byte(`{"version":28,"network_backend":"etcnet"}`))
	if err := upload(); err == nil {
		t.Fatal("different backend accepted")
	}
	write(to, "agent", "journal.json", []byte(`{"version":28,"network_backend":"netplan"}`))
	must(t, upload())
	if len(to.Entries) != 1 {
		t.Fatal("import count")
	}
	entry := to.Entries[0].ID
	initial, err := to.layout.capture()
	must(t, err)
	verify := func(want image) {
		t.Helper()
		got, err := to.layout.capture()
		must(t, err)
		for _, name := range []string{"agent/wireguard/wg0.key", "agent/openvpn/client.pem", "agent/ipsec/peer.key", "etc/gfw/vpn-auth.key", "agent/journal.json", "panel/pki/device.key", "panel/identity/secrets/device.key"} {
			if len(want.Files[name]) == 0 || !bytes.Equal(got.Files[name], want.Files[name]) {
				t.Fatalf("restore mismatch for %s", name)
			}
		}
	}
	for i := 0; i < 2; i++ {
		fn, err := to.restore(entry, "admin", password, 120)
		must(t, err)
		fn()
		if to.Pending == nil {
			t.Fatal("no pending restore")
		}
		verify(source)
		if i == 0 {
			must(t, to.rollback("admin"))
			verify(initial)
		} else {
			must(t, to.confirm(to.Pending.ID, "admin"))
			verify(source)
		}
	}
}
