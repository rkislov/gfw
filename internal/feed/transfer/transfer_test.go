package transfer

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	syncatomic "sync/atomic"
	"testing"
	"time"
)

func TestTransferRetry(t *testing.T) {
	var calls syncatomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "fixture" || r.Header.Get("Range") != "" {
			t.Error("wrong request")
		}
		switch calls.Add(1) {
		case 1:
			w.WriteHeader(503)
		case 2:
			w.Header().Set("Content-Length", "10")
			fmt.Fprint(w, "invalid")
		case 3:
			fmt.Fprint(w, "valid")
		default:
			t.Error("too many attempts")
		}
	}))
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL, nil)
	req.Header.Set("X-Api-Key", "fixture")
	b, _, err := fetchWithRetry(t.Context(), srv.Client(), req, 10, time.Second, time.Millisecond)
	if err != nil || string(b) != "valid" || calls.Load() != 3 {
		t.Fatal(err, string(b), calls.Load())
	}
}

func TestTransferBounds(t *testing.T) {
	for _, tc := range []struct {
		name       string
		code, want int
	}{{"denied", 403, 1}, {"oversize", 200, 1}, {"idle", 0, 3}, {"throttled", 429, 3}} {
		t.Run(tc.name, func(t *testing.T) {
			var calls syncatomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if tc.code == 0 {
					fmt.Fprint(w, "a")
					w.(http.Flusher).Flush()
					<-r.Context().Done()
					return
				}
				w.WriteHeader(tc.code)
				fmt.Fprint(w, "fixture-secret")
			}))
			defer srv.Close()
			req, _ := http.NewRequest("GET", srv.URL+"/fixture-secret", nil)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			b, _, err := fetchWithRetry(ctx, srv.Client(), req, 4, 100*time.Millisecond, time.Millisecond)
			if err == nil || len(b) != 0 || strings.Contains(err.Error(), "fixture-secret") || int(calls.Load()) != tc.want {
				t.Fatal(err, calls.Load())
			}
			if tc.code == 0 && !errors.Is(err, errIdle) {
				t.Fatal(err)
			}
		})
	}
}
