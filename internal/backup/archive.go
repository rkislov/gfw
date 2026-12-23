// Package backup stores complete GFW configuration snapshots. Only the
// independent recovery service holds signing and unattended backup keys.
package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"golang.org/x/crypto/argon2"
	"io"
	"path"
	"strings"
)

const (
	MaxArchive = 256 << 20
	maxPlain   = 512 << 20
	maxFiles   = 16384
	magic      = "GFWBAK01"
)

var invalid = errors.New("повреждённая или несовместимая копия")
var tooLarge = errors.New("превышен лимит копии (256 МиБ в архиве, 512 МиБ исходных данных)")

type files map[string][]byte
type key struct{ Salt, Secret []byte }

func derive(password string, salt []byte) (key, error) {
	if len(password) < 12 || len(password) > 512 || strings.TrimSpace(password) == "" {
		return key{}, errors.New("для копии нужен пароль от 12 до 512 байт")
	}
	if salt == nil {
		salt = random(16)
	}
	return key{salt, argon2.IDKey([]byte(password), salt, 3, 64*1024, 2, 32)}, nil
}
func random(n int) []byte { b := make([]byte, n); _, _ = rand.Read(b); return b }
func id() string          { return hex.EncodeToString(random(16)) }
func aead(k key) (cipher.AEAD, error) {
	if len(k.Salt) != 16 || len(k.Secret) != 32 {
		return nil, invalid
	}
	b, err := aes.NewCipher(k.Secret)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(b)
}

// A passphrase alone must never authorize an attacker-supplied root journal.
func seal(f files, k key, signer ed25519.PrivateKey) ([]byte, error) {
	a, err := aead(k)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	w := tar.NewWriter(gz)
	size := 0
	if len(f) > maxFiles {
		return nil, tooLarge
	}
	for name, b := range f {
		size += len(b)
		if size > maxPlain {
			return nil, tooLarge
		}
		if !allowed(name) {
			return nil, invalid
		}
		if err = w.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(b))}); err != nil {
			return nil, err
		}
		if _, err = w.Write(b); err != nil {
			return nil, err
		}
	}
	if err = w.Close(); err != nil {
		return nil, err
	}
	if err = gz.Close(); err != nil {
		return nil, err
	}
	header := append([]byte(magic), k.Salt...)
	if buf.Len()+len(header)+a.Overhead()+ed25519.SignatureSize > MaxArchive {
		return nil, tooLarge
	}
	out := a.Seal(header, nil, buf.Bytes(), header)
	return append(out, ed25519.Sign(signer, out)...), nil
}
func unseal(raw []byte, password string, local *key, trusted ...ed25519.PublicKey) (files, error) {
	const h = len(magic) + 16
	if len(raw) < h+28+ed25519.SignatureSize || len(raw) > MaxArchive || string(raw[:len(magic)]) != magic {
		return nil, invalid
	}
	payload := raw[:len(raw)-ed25519.SignatureSize]
	ok := false
	for _, pub := range trusted {
		if len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, payload, raw[len(payload):]) {
			ok = true
			break
		}
	}
	if !ok {
		return nil, errors.New("подпись не прошла проверку. Для переноса добавьте открытый ключ исходного узла в доверенные")
	}
	var k key
	if local != nil {
		k = *local
	} else {
		var err error
		k, err = derive(password, raw[len(magic):h])
		if err != nil {
			return nil, err
		}
	}
	a, err := aead(k)
	if err != nil {
		return nil, err
	}
	plain, err := a.Open(nil, nil, payload[h:], payload[:h])
	if err != nil {
		return nil, errors.New("неверный пароль или повреждённая копия")
	}
	gz, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return nil, invalid
	}
	defer gz.Close()
	r := tar.NewReader(io.LimitReader(gz, maxPlain+(maxFiles<<12)))
	f := files{}
	remaining := int64(maxPlain)
	for {
		entry, e := r.Next()
		if e == io.EOF {
			break
		}
		if e != nil || entry.Typeflag != tar.TypeReg || !allowed(entry.Name) || entry.Size < 0 || entry.Size > remaining || len(f) >= maxFiles {
			return nil, invalid
		}
		if _, ok := f[entry.Name]; ok {
			return nil, invalid
		}
		b, e := io.ReadAll(r)
		if e != nil {
			return nil, invalid
		}
		f[entry.Name] = b
		remaining -= entry.Size
	}
	return f, nil
}

// No recursive extraction, user-defined destinations, devices or link entries.
var trees = map[string][]string{
	"panel": {"identity/secrets", "feed", "traffic", "monitor"},
	"agent": {"wireguard", "openvpn", "ipsec", "services"},
}
var fixed = map[string][]string{
	"plugins": {"nginx.json", "haproxy.json"},
	"panel":   {"admin.token", "gfw.db", "identity/identity.db", "pki/device.key", "pki/pki.db"},
	"agent":   {"journal.json"},
	"etc":     {"gfw/agent.env", "gfw/controller.env", "gfw/vpn-auth.key", "gfw/tls/server.crt", "gfw/tls/server.key", "sysctl.d/80-gfw-performance.conf"},
}

func allowed(name string) bool {
	if len(name) > 300 || name != path.Clean(name) || strings.ContainsAny(name, "\\\x00") {
		return false
	}
	if name == "queue-limit" || name == "revisions.json" {
		return true
	}
	root, rel, _ := strings.Cut(name, "/")
	for _, item := range fixed[root] {
		if rel == item {
			return true
		}
	}
	for _, dir := range trees[root] {
		if path.Dir(rel) != dir || strings.HasPrefix(path.Base(rel), ".") {
			continue
		}
		if dir == "services" {
			return strings.HasPrefix(path.Base(rel), "leases-") && strings.HasSuffix(rel, ".db")
		}
		return !strings.HasSuffix(rel, ".lock")
	}
	return false
}
