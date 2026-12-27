package netconfig

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Run one witness per pair on a third host. A restart must outlive the last
// lease before another client is allowed to hold the VIP.
func Witness(tokens [2]string, now func() time.Time) (http.Handler, error) {
	if len(tokens[0]) < 32 || len(tokens[1]) < 32 || tokens[0] == tokens[1] {
		return nil, fmt.Errorf("two distinct node credentials required")
	}
	var mu sync.Mutex
	owner := -1
	until := now().Add(15 * time.Second)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/lease" || r.TLS == nil {
			http.NotFound(w, r)
			return
		}
		supplied := sha256.Sum256([]byte(r.Header.Get("Authorization")))
		id := -1
		for i, t := range tokens {
			want := sha256.Sum256([]byte("Bearer " + t))
			if subtle.ConstantTimeCompare(want[:], supplied[:]) == 1 {
				id = i
			}
		}
		if id < 0 {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		n := now()
		if owner != id && n.Before(until) {
			w.WriteHeader(409)
			return
		}
		owner = id
		until = n.Add(15 * time.Second)
		w.WriteHeader(204)
	}), nil
}

func leaseRequest() (*http.Request, error) {
	const path = "/etc/gfw/ha-lease"
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 4096 {
		return nil, fmt.Errorf("нужен файл /etc/gfw/ha-lease с правами 0600")
	}
	data, e := os.ReadFile(path)
	parts := strings.Fields(string(data))
	if e != nil || len(parts) != 2 || len(parts[1]) < 32 {
		return nil, fmt.Errorf("проверьте адрес и токен арбитра")
	}
	u, e := url.Parse(parts[0])
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "/lease" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("ожидался HTTPS URL арбитра с путём /lease")
	}
	req, e := http.NewRequest("POST", u.String(), nil)
	if e != nil {
		return nil, e
	}
	req.Header.Set("Authorization", "Bearer "+parts[1])
	return req, nil
}
func HasLease() bool {
	req, e := leaseRequest()
	if e != nil {
		return false
	}
	c := http.Client{Timeout: 1500 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := c.Do(req)
	if e != nil {
		return false
	}
	res.Body.Close()
	return res.StatusCode == 204
}

func (v VRRP) conntrackDaemon() daemon {
	local, _, _ := strings.Cut(v.Local, "/")
	body := fmt.Sprintf(`Sync {
 Mode FTFW { }
 UDP {
  IPv4_address %s
  IPv4_Destination_Address %s
  Port 3780
  Interface %s
  Checksum on
 }
}
General {
 HashSize 32768
 HashLimit 131072
 LockFile /run/gfw-net/conntrackd.lock
 UNIX { Path /run/gfw-net/conntrackd.sock }
 Filter From Userspace {
  Protocol Accept { TCP UDP ICMP }
  Address Ignore {
   IPv4_address 127.0.0.1
   IPv4_address %s
   IPv4_address %s
  }
 }
}
`, local, v.Peer, v.Interface, local, v.Peer)
	return daemon{"conntrackd", "conntrackd", body, []string{"-C", runDir + "/conntrackd.conf"}}
}
