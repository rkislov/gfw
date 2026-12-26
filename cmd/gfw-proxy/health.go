package main

import (
	"encoding/csv"
	"io"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/proxy"
)

// The UI cannot choose a socket, issue commands or access the raw CSV.
func (c *controller) health() []proxy.Health {
	conn, err := net.DialTimeout("unix", filepath.Join(c.dir, "gfw-stats.sock"), 200*time.Millisecond)
	if err != nil {
		return nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(400 * time.Millisecond))
	if _, err = io.WriteString(conn, "show stat\n"); err != nil {
		return nil
	}
	return readHealth(io.LimitReader(conn, 2<<20))
}

func readHealth(src io.Reader) []proxy.Health {
	dec := csv.NewReader(src)
	header, err := dec.Read()
	if err != nil {
		return nil
	}
	index := map[string]int{}
	for i, k := range header {
		index[strings.TrimPrefix(k, "# ")] = i
	}
	for _, k := range []string{"pxname", "svname", "status", "scur", "stot", "check_status"} {
		if _, ok := index[k]; !ok {
			return nil
		}
	}
	var out []proxy.Health
	for len(out) < 256 {
		row, err := dec.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil
		}
		pool, p := strings.CutPrefix(row[index["pxname"]], "pool_")
		server, s := strings.CutPrefix(row[index["svname"]], "srv_")
		if p && s {
			out = append(out, proxy.Health{Pool: pool, Server: server, Status: row[index["status"]], Active: row[index["scur"]], Total: row[index["stot"]], Check: row[index["check_status"]]})
		}
	}
	return out
}
