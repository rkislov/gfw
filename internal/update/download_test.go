package update

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

type downloadTransport func(*http.Request) (*http.Response, error)

func (fn downloadTransport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func testPackage(data string) Candidate {
	return Candidate{Name: "gfw.deb", Version: "0.22.7-dev.20.1", SHA: fmt.Sprintf("%x", sha256.Sum256([]byte(data)))}
}
func response(code int, body, span string) *http.Response {
	h := make(http.Header)
	if span != "" {
		h.Set("Content-Range", span)
	}
	return &http.Response{StatusCode: code, Header: h, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}
}
func TestResumeDownload(t *testing.T) {
	dir := t.TempDir()
	c := testPackage("abcdef")
	calls := 0
	var last progress
	g := githubClient()
	g.report = func(p progress) { last = p }
	g.client.Transport = downloadTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != asset(c.Version, c.Name) || r.Header.Get("Accept-Encoding") != "identity" {
			t.Fatal(r.URL)
		}
		if calls == 1 {
			if r.Header.Get("Range") != "" {
				t.Fatal("unexpected range")
			}
			x := response(200, "abc", "")
			x.ContentLength = 6
			return x, nil
		}
		if r.Header.Get("Range") != "bytes=3-" {
			t.Fatal("wrong offset")
		}
		if calls == 2 {
			return response(503, "unavailable", ""), nil
		}
		return response(206, "def", "bytes 3-5/6"), nil
	})
	if err := g.download(t.Context(), c, dir); err != nil {
		t.Fatal(err)
	}
	if calls != 3 || last.Bytes != 6 || last.Total != 6 || last.Retry != 2 {
		t.Fatal(calls, last)
	}
	if err := g.download(t.Context(), c, dir); err != nil || calls != 3 {
		t.Fatal("cache", err)
	}
	if err := prune(dir, c, testPackage("new")); err != nil {
		t.Fatal(err)
	}
	if err := verifyFile(partial(dir, c), c); err != nil {
		t.Fatal(err)
	}
	if err := prune(dir, testPackage("old"), testPackage("new")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(partial(dir, c)); !os.IsNotExist(err) {
		t.Fatal("stale partial")
	}
}
func TestResumeResponses(t *testing.T) {
	for _, tc := range []struct {
		name string
		res  *http.Response
		ok   bool
	}{
		{"range ignored", response(200, "abcdef", ""), true},
		{"restored from disk", response(206, "def", "bytes 3-5/6"), true},
		{"wrong offset", response(206, "def", "bytes 2-4/5"), false},
		{"truncated range", response(206, "def", "bytes 3-5/7"), false},
		{"over limit", response(206, "def", "bytes 3-134217728/134217729"), false},
		{"length mismatch", response(206, "def", "bytes 3-6/7"), false},
		{"missing range", response(206, "def", ""), false},
		{"not found", response(404, "", ""), false},
		{"tampered", response(206, "xyz", "bytes 3-5/6"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			c := testPackage("abcdef")
			path := partial(dir, c)
			if err := os.WriteFile(path, []byte("abc"), 0600); err != nil {
				t.Fatal(err)
			}
			g := githubClient()
			calls := 0
			g.client.Transport = downloadTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Header.Get("Range") != "bytes=3-" {
					t.Fatal(r.Header)
				}
				return tc.res, nil
			})
			err := g.download(t.Context(), c, dir)
			if (err == nil) != tc.ok || calls != 1 {
				t.Fatal(err, calls)
			}
			if tc.ok && verifyFile(path, c) != nil {
				t.Fatal("invalid result")
			}
			if tc.name == "tampered" {
				if _, e := os.Stat(path); !os.IsNotExist(e) {
					t.Fatal("bad digest retained")
				}
			}
		})
	}
}
func TestRetryLimits(t *testing.T) {
	calls := 0
	err := retry(t.Context(), maxRetries, 0, func() (bool, error) { calls++; return true, io.ErrUnexpectedEOF })
	if calls != maxRetries+1 || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(calls, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err = retry(ctx, maxRetries, time.Hour, func() (bool, error) { cancel(); return true, io.ErrUnexpectedEOF })
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
func TestIdleDownload(t *testing.T) {
	dir := t.TempDir()
	c := testPackage("abc")
	f, err := os.Create(partial(dir, c))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	g := githubClient()
	g.client.Transport = downloadTransport(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if again, e := g.transfer(ctx, c, f, 20*time.Millisecond, 0); e == nil || !again || ctx.Err() != nil {
		t.Fatal(again, e, ctx.Err())
	}
}
