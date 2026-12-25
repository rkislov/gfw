package httpsproxy

import (
	"context"
	"crypto/tls"
	_ "embed"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

//go:embed openssl.py
var helper string

// Only pass the already connected, pinned upstream socket. The helper has
// no access to the CA via the protocol and must complete verification before
// any HTTP bytes are sent. Fallback performs a new verified handshake.
func openssl(ctx context.Context, up net.Conn, host, mode string) (net.Conn, error) {
	defer up.Close()
	tcp, ok := up.(*net.TCPConn)
	if !ok {
		return nil, errors.New("TCP required")
	}
	f, e := tcp.File()
	if e != nil {
		return nil, e
	}
	defer f.Close()
	syscall.ForkLock.RLock()
	pair, e := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if e == nil {
		unix.CloseOnExec(pair[0])
		unix.CloseOnExec(pair[1])
	}
	syscall.ForkLock.RUnlock()
	if e != nil {
		return nil, e
	}
	a := os.NewFile(uintptr(pair[0]), "transport")
	defer a.Close()
	b := os.NewFile(uintptr(pair[1]), "helper")
	defer b.Close()
	local, e := net.FileConn(a)
	if e != nil {
		return nil, e
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-S", "-c", helper, mode, host)
	cmd.Env = []string{"PATH=/usr/bin", "LANG=C", "HOME=/nonexistent"}
	cmd.ExtraFiles = []*os.File{b, f}
	if e = cmd.Start(); e != nil {
		local.Close()
		return nil, e
	}
	b.Close()
	go cmd.Wait()
	local.SetReadDeadline(time.Now().Add(10 * time.Second))
	var ready [1]byte
	if _, e = io.ReadFull(local, ready[:]); e != nil || ready[0] != '1' {
		local.Close()
		return nil, errors.New("OpenSSL unavailable")
	}
	local.SetReadDeadline(time.Time{})
	return local, nil
}
func (p *Proxy) upstream(ctx context.Context, host, peer string) (net.Conn, string, error) {
	mode := p.policy.Engine
	if mode == "ktls" || mode == "qat" {
		up, e := p.dial(ctx, "tcp", peer)
		if e != nil {
			return nil, "", e
		}
		if c, e := openssl(ctx, up, host, mode); e == nil {
			return c, mode, nil
		}
		mode = "cpu-fallback"
	} else {
		mode = "cpu"
	}
	up, e := p.dial(ctx, "tcp", peer)
	if e != nil {
		return nil, "", e
	}
	client := tls.Client(up, &tls.Config{ServerName: host, RootCAs: p.roots, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	handshake, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if e = client.HandshakeContext(handshake); e != nil {
		up.Close()
		return nil, mode, e
	}
	return client, mode, nil
}
