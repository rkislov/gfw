// Command gfw-mirror builds a single signed, statically hostable catalog.
package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"github.com/rkislov/gfw/internal/plugins"
	"io"
	"log"
	"os"
	"path/filepath"
	"time"
)

func main() {
	keyFile := flag.String("key", "", "Ed25519 PKCS8 PEM signing key")
	out := flag.String("out", "dist/mirror", "public directory")
	days := flag.Int("days", 30, "validity in days (1–90)")
	renew := flag.Int("renew-before", 0, "extend a valid signed index when fewer than N days remain, without changing plugins")
	flag.Parse()
	if (*renew == 0) == (flag.NArg() == 0) || *renew < 0 || *renew >= *days || *days < 1 || *days > 90 {
		log.Fatal("gfw-mirror -key KEY.pem [-out DIR] PLUGIN.json ...")
	}
	raw, err := os.ReadFile(*keyFile)
	if err != nil {
		log.Fatal(err)
	}
	b, _ := pem.Decode(raw)
	if b == nil {
		log.Fatal("invalid signing key")
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	key, ok := k.(ed25519.PrivateKey)
	if err != nil || !ok {
		log.Fatal("expected Ed25519 PKCS8")
	}
	c := plugins.Catalog{Expires: time.Now().UTC().AddDate(0, 0, *days)}
	if *renew > 0 {
		file, err := os.Open(filepath.Join(*out, "index.json"))
		if err != nil {
			log.Fatal(err)
		}
		old, err := io.ReadAll(io.LimitReader(file, plugins.Limit+1))
		file.Close()
		if err != nil {
			log.Fatal(err)
		}
		verified, err := plugins.Verify(old, key.Public().(ed25519.PublicKey), time.Now())
		if err != nil {
			log.Fatal(err)
		}
		if time.Until(verified.Expires) > time.Duration(*renew)*24*time.Hour {
			log.Print("catalog still current")
			return
		}
		c.Plugins = verified.Plugins
	}
	for _, name := range flag.Args() {
		raw, err := os.ReadFile(name)
		if err != nil {
			log.Fatal(err)
		}
		m, err := plugins.Parse(raw)
		if err != nil {
			log.Fatal(name, ": ", err)
		}
		c.Plugins = append(c.Plugins, m)
	}
	data, err := plugins.Sign(c, key)
	if err != nil {
		log.Fatal(err)
	}
	if err = os.MkdirAll(*out, 0755); err != nil {
		log.Fatal(err)
	}
	f, err := os.CreateTemp(*out, ".index-")
	if err != nil {
		log.Fatal(err)
	}
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(0644)
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(f.Name(), filepath.Join(*out, "index.json"))
	}
	if err != nil {
		os.Remove(f.Name())
		log.Fatal(err)
	}
	log.Printf("catalog ready, %d plugins", len(c.Plugins))
}
