package feed

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestSlowIOC(t *testing.T) {
	if os.Getenv("GFW_SLOW_FEED") != "1" {
		t.Skip("GFW_SLOW_FEED=1 for a real 65-second TLS transfer")
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/feeds/v1/iocs.json" {
			t.Error("wrong path")
		}
		fmt.Fprint(w, "[")
		for i := range 65 {
			if i > 0 {
				fmt.Fprint(w, ",")
			}
			fmt.Fprintf(w, `{"type":"sha256_hash","value":"%064x","source":"test"}`, i)
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(time.Second):
			}
		}
		fmt.Fprint(w, "]")
	}))
	defer srv.Close()
	c := newClient(srv.URL, srv.Client().Transport)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	e, err := c.fetch(ctx, "fixture", "iocs.json", 96<<20)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := countIOCs(e.Raw); n != 65 || err != nil {
		t.Fatal(n, err)
	}
}
