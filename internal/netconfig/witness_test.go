package netconfig

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExclusiveLease(t *testing.T) {
	n := time.Now()
	keys := [2]string{strings.Repeat("x", 32), strings.Repeat("b", 32)}
	h, e := Witness(keys, func() time.Time { return n })
	if e != nil {
		t.Fatal(e)
	}
	check := func(token string, status int) {
		t.Helper()
		req := httptest.NewRequest("POST", "https://node/lease", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatal(w.Code)
		}
	}
	check(keys[0], 409)
	n = n.Add(16 * time.Second)
	check("invalid", 404)
	check(keys[0], 204)
	check(keys[1], 409)
	n = n.Add(13 * time.Second)
	check(keys[0], 204)
	n = n.Add(4 * time.Second)
	check(keys[1], 409)
	n = n.Add(12 * time.Second)
	check(keys[1], 204)
	check(keys[0], 409)
}
