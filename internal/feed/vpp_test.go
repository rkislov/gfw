package feed

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func TestVPPSnapshot(t *testing.T) {
	source := strings.Repeat("a", 64)
	const body = "sample bytes"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	for _, kind := range []string{"ok", "changed", "race", "stale", "source", "wrong_path", "redirect", "size", "checksum", "etag", "header", "denied"} {
		t.Run(kind, func(t *testing.T) {
			var gets, catalogs atomic.Int32
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Api-Key") != "fixture-secret" || r.URL.RawQuery != "" {
					t.Error("wrong credential handling")
				}
				switch r.URL.Path {
				case vppCatalogPath:
					round := catalogs.Add(1)
					cat := map[string]any{"download_path": vppBundlePath, "source_sha256": source, "sha256": digest, "size_bytes": len(body), "source_current": true}
					switch kind {
					case "stale":
						cat["source_current"] = false
					case "source":
						cat["source_sha256"] = digest
					case "wrong_path":
						cat["download_path"] = "https://example.invalid"
					case "redirect":
						http.Redirect(w, r, "/other", 302)
						return
					case "size":
						cat["size_bytes"] = 71 << 20
					case "changed":
						if round == 1 {
							cat["sha256"] = source
						}
					case "denied":
						w.WriteHeader(403)
						return
					}
					json.NewEncoder(w).Encode(cat)
				case vppBundlePath:
					n := gets.Add(1)
					tag := strconv.Quote(digest)
					if kind == "changed" && n == 1 {
						tag = strconv.Quote(source)
					}
					if r.Header.Get("If-Match") != tag {
						t.Error("missing or stale If-Match")
					}
					if kind == "race" || (kind == "changed" && n == 1) {
						w.WriteHeader(412)
						return
					}
					w.Header().Set("ETag", tag)
					w.Header().Set("X-Source-SHA256", source)
					switch kind {
					case "etag":
						w.Header().Del("ETag")
					case "header":
						w.Header().Set("X-Source-SHA256", digest)
					case "checksum":
						fmt.Fprint(w, strings.ToUpper(body))
						return
					}
					fmt.Fprint(w, body)
				default:
					t.Error("followed redirect or untrusted URL")
					w.WriteHeader(400)
				}
			}))
			defer s.Close()
			entry, err := newClient(s.URL, s.Client().Transport).VPPSnapshot(t.Context(), "fixture-secret", source)
			if kind == "ok" || kind == "changed" {
				if err != nil || entry.SHA256 != digest || string(entry.Raw) != body {
					t.Fatalf("bad snapshot %v", err)
				}
			} else if err == nil || entry.Raw != nil || strings.Contains(err.Error(), "fixture-secret") {
				t.Fatalf("unexpected result %v", err)
			}
			want := int32(1)
			switch kind {
			case "stale", "source", "wrong_path", "redirect", "size", "denied":
				want = 0
			case "race", "changed":
				want = 2
			}
			if gets.Load() != want || catalogs.Load() != max(want, 1) {
				t.Fatalf("catalogs=%d downloads=%d", catalogs.Load(), gets.Load())
			}
		})
	}
}
