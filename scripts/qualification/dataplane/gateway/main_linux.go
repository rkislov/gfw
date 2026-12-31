// Command gateway runs only inside the dedicated qualification network
// namespace. It provides the VPP audit socket and the standard journal
// exporter. It does not configure a host interface, an ACL or an IP route.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/server"
	"github.com/rkislov/gfw/internal/store"
	"github.com/rkislov/gfw/internal/traffic"
	"github.com/rkislov/gfw/internal/vpncred"
)

const (
	root   = "/var/lib/gfw-gateway"
	fast   = "/run/gfw-fast"
	ready  = fast + "/collector.ready"
	status = fast + "/collector.json"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() (result error) {
	if os.Getenv("GFW_AUDIT_LAB") != "isolated" || os.Getenv("GFW_DIRECT_LAB") != "1" || os.Getenv("GFW_PACKET_WAL") != "segments" || os.Getenv("GFW_AUDIT_ASYNC") != "1" || os.Geteuid() != 0 {
		return errors.New("dedicated isolated VPP gateway required")
	}
	// The launcher attaches the two dedicated ports only after readiness.
	links, err := net.Interfaces()
	if err != nil || len(links) != 1 || links[0].Name != "lo" {
		return errors.New("start before attaching ports in a private loopback-only namespace")
	}
	syscall.Umask(0077)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	quit, stop := signal.NotifyContext(ctx, syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	col, err := traffic.OpenService(root+"/wal", "")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, col.Close()) }()
	lanes, err := col.OpenPacketLanes(4)
	if err != nil {
		return err
	}
	if len(lanes.Writers()) != 6 {
		return errors.New("missing VPP output journals")
	}
	// Reserve the paired output WALs as in TestDirectAudit. The four ingress
	// lanes are placeholders, no NFQUEUE hooks are installed in this namespace.
	for _, lane := range lanes.Queues {
		lane.SetAuditReady(true)
		defer lane.SetAuditReady(false)
	}
	st, err := col.Status(ctx)
	if err != nil {
		return err
	}
	if !st.Audit.Ready || st.Async == nil {
		return errors.New("VPP journal unavailable")
	}
	if mode := os.Getenv("GFW_LAB_QUEUE_MODE"); mode != "" {
		if err := col.SetQueueConfig(ctx, traffic.QueueConfig{Limit: st.Capacity, Mode: mode}); err != nil {
			return err
		}
	}
	d := traffic.Destination{URL: "http://127.0.0.1:8123", NativePort: "9000", Database: "default", User: "default"}
	db := traffic.Connect(d)
	defer db.Close()
	initCtx, end := context.WithTimeout(quit, 30*time.Second)
	err = db.Init(initCtx)
	end()
	if err != nil {
		return err
	}
	// Keep the agent local to this process and network namespace. The normal
	// panel delivery service verifies journal receipts before releasing rows.
	manager := &agent.Manager{}
	manager.SetTraffic(col)
	sock := fast + "/wal.sock"
	listener, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	api := &http.Server{Handler: agent.Handler(manager), ReadHeaderTimeout: 5 * time.Second}
	defer api.Close()
	failed := make(chan error, 1)
	go func() { failed <- api.Serve(listener) }()
	vaultPath := fast + "/vault"
	vault, err := vpncred.OpenVault(vaultPath)
	if err != nil {
		return err
	}
	if err = vault.Put("clickhouse", d); err != nil {
		return err
	}
	panel, err := store.Open(fast + "/panel.db")
	if err != nil {
		return err
	}
	defer panel.Close()
	exporter := &server.Server{AgentSocket: sock, Store: panel}
	if err = exporter.EnableTraffic(vaultPath); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() { defer close(done); exporter.RunTraffic(ctx) }()
	defer func() { cancel(); <-done }()
	recovered := st.Queued
	if recovered > 0 {
		log.Printf("resuming %d rows from persistent WAL", recovered)
	}
	var closeVPP func()
	defer func() {
		if closeVPP != nil {
			closeVPP()
		}
	}()
	var deadline time.Time
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		op, end := context.WithTimeout(ctx, 4*time.Second)
		st, err = col.Status(op)
		end()
		if err != nil {
			return err
		}
		if err = publish(st, col.ConfirmedRows(), recovered); err != nil {
			return err
		}
		empty := st.Buffered == 0 && st.Async.Queued == 0 && st.Queued == 0 && st.FlightRows == 0
		if quit.Err() != nil && deadline.IsZero() {
			if closeVPP != nil {
				closeVPP()
			}
			deadline = time.Now().Add(90 * time.Second)
			continue
		}
		if !deadline.IsZero() {
			if empty {
				log.Printf("drained run=%s rows=%d confirmed=%d recovered=%d", st.Run, st.Audit.RingRows, col.ConfirmedRows(), recovered)
				if st.Lost != 0 || st.Async.Lost != 0 || st.Audit.VPPErrors != 0 || st.Audit.RingRows != st.Async.VPPSaved ||
					st.Audit.RingRows != st.Audit.VPPEgress+st.Audit.VPPDenied || col.ConfirmedRows() < st.Audit.RingRows+uint64(recovered) {
					return errors.New("VPP audit incomplete at shutdown")
				}
				return nil
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("drain expired, pending WAL=%d RAM=%d", st.Queued, st.Async.Queued)
			}
		} else if empty && closeVPP == nil {
			closeVPP, err = col.ServeVPP("/run/gfw-agent/vpp-audit")
			if err != nil {
				return err
			}
			if err = os.WriteFile(ready, []byte(st.Run+"\n"), 0600); err != nil {
				return err
			}
			defer os.Remove(ready)
			log.Printf("ready run=%s recovered=%d", st.Run, recovered)
		}
		select {
		case err := <-failed:
			return err
		case <-done:
			return errors.New("journal exporter exited")
		case <-tick.C:
		}
	}
}

// Use an atomic snapshot for observers. A hung writer leaves a stale timestamp.
func publish(st traffic.Status, confirmed uint64, recovered int) error {
	data, err := json.Marshal(struct {
		At        int64  `json:"at"`
		Confirmed uint64 `json:"confirmed"`
		Recovered int    `json:"recovered"`
		traffic.Status
	}{time.Now().Unix(), confirmed, recovered, st})
	if err != nil {
		return err
	}
	if err = os.WriteFile(status+".new", data, 0600); err != nil {
		return err
	}
	return os.Rename(status+".new", status)
}
