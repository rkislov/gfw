package plugins

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSignedMirror(t *testing.T) {
	ctx := context.Background()
	c, err := Load(ctx, "", "")
	if err != nil || len(c.Plugins) < 2 {
		t.Fatal(err)
	}
	c.Expires = time.Now().Add(time.Hour)
	pub, key, _ := ed25519.GenerateKey(nil)
	raw, err := Sign(c, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	index, pin := filepath.Join(dir, "index.json"), filepath.Join(dir, "key.pub")
	pk, _ := x509.MarshalPKIXPublicKey(pub)
	if os.WriteFile(index, raw, 0600) != nil || os.WriteFile(pin, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pk}), 0600) != nil {
		t.Fatal("write")
	}
	got, e := Load(ctx, index, pin)
	if e != nil || len(got.Plugins) != len(c.Plugins) {
		t.Fatal(e)
	}
	if _, err = Verify(raw, pub, c.Expires); err == nil {
		t.Fatal("expired")
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if _, err = Verify(raw, other, time.Now()); err == nil {
		t.Fatal("wrong key")
	}
	raw[len(raw)/2] ^= 1
	if _, err = Verify(raw, pub, time.Now()); err == nil {
		t.Fatal("modified")
	}
	c.Plugins = append(c.Plugins, c.Plugins[0])
	if _, err = Sign(c, key); err == nil {
		t.Fatal("duplicate id")
	}
	c.Plugins[0].Options["cmd"] = "invalid"
	if c.Plugins[0].Validate() == nil {
		t.Fatal("unrecognized capability")
	}
}

func TestDependencies(t *testing.T) {
	a := Manifest{ID: "first", Version: 1, Requires: map[string]int{"second": 2}}
	b := Manifest{ID: "second", Version: 1}
	if CheckDependencies([]Manifest{a, b}) == nil {
		t.Fatal("old dependency")
	}
	b.Version = 2
	if CheckDependencies([]Manifest{a, b}) != nil {
		t.Fatal("valid dependency")
	}
	b.Requires = map[string]int{"first": 1}
	if CheckDependencies([]Manifest{a, b}) == nil {
		t.Fatal("cycle")
	}
}
