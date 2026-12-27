package l7

import (
	"bufio"
	_ "embed"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

//go:embed classify.py
var program string

type worker struct {
	cmd  *exec.Cmd
	conn net.Conn
	read *bufio.Reader
}

func start() (*worker, error) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	parent, child := os.NewFile(uintptr(pair[0]), "agent"), os.NewFile(uintptr(pair[1]), "classifier")
	defer parent.Close()
	defer child.Close()
	conn, err := net.FileConn(parent)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("/usr/bin/python3", "-I", "-S", "-B", "-c", program)
	cmd.Env = []string{"LANG=C.UTF-8"}
	cmd.Dir = "/"
	cmd.Stdin, cmd.Stdout = child, child
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}, Pdeathsig: syscall.SIGKILL}
	if err = cmd.Start(); err != nil {
		conn.Close()
		return nil, err
	}
	w := &worker{cmd, conn, bufio.NewReaderSize(conn, 512)}
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	if line, err := w.read.ReadString('\n'); err != nil || line != "ready\n" {
		w.close()
		return nil, errors.New("L7 требует Python 3 и libndpi.so.4.2 (API 9811)")
	}
	return w, nil
}

func (w *worker) close() { w.conn.Close(); w.cmd.Process.Kill(); w.cmd.Wait() }

func (w *worker) detect(id uint64, packet []byte, now time.Time) (Class, error) {
	if len(packet) == 0 || len(packet) > 65535 {
		return Class{}, errors.New("invalid IP length")
	}
	msg := make([]byte, 18+len(packet))
	binary.BigEndian.PutUint64(msg, id)
	binary.BigEndian.PutUint64(msg[8:], uint64(now.UnixMilli()))
	binary.BigEndian.PutUint16(msg[16:], uint16(len(packet)))
	copy(msg[18:], packet)
	w.conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := w.conn.Write(msg); err != nil {
		return Class{}, err
	}
	line, err := w.read.ReadSlice('\n')
	if err != nil {
		return Class{}, err
	}
	fields := strings.Split(string(line[:len(line)-1]), "\t")
	if len(fields) != 3 || fields[1] == "" || strings.ContainsAny(string(line), "|\r\x00") {
		return Class{}, errors.New("invalid nDPI reply")
	}
	return Class{fields[0], fields[1], fields[2]}, nil
}
