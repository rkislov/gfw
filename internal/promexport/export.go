// Package promexport serves only a bounded, pre-rendered snapshot. Scrapes
// cannot trigger agent queries or SQLite / ClickHouse work.
package promexport

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const Directory = "/run/gfw-metrics"
const Snapshot = Directory + "/gfw.prom"
const Unit = "/usr/lib/systemd/system/gfw-prometheus.service"
const Address = "127.0.0.1:9797"
const maxSize = 4 << 20

func Write(path string, b []byte) error {
	if len(b) == 0 || len(b) > maxSize {
		return errors.New("invalid Prometheus snapshot size")
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".metrics-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(0644)
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func Handler(path string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		unavailable := func() { http.Error(w, "GFW metrics unavailable", http.StatusServiceUnavailable) }
		f, err := os.Open(path)
		if err != nil {
			unavailable()
			return
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() || st.Size() == 0 || st.Size() > maxSize || time.Since(st.ModTime()) > 15*time.Second || time.Until(st.ModTime()) > time.Second {
			unavailable()
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = io.CopyN(w, f, st.Size())
	})
	return mux
}
func Serve() error {
	s := http.Server{Addr: Address, Handler: Handler(Snapshot), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192}
	return s.ListenAndServe()
}
