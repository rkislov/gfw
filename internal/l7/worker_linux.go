package l7

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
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

func classifierCommand(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", append([]string{"-I", "-S", "-B", "-c", program}, args...)...)
	cmd.Env = []string{"LANG=C.UTF-8"}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	return cmd
}

// Avoid spawning a classifier per concurrent browser request.
var catalogCache struct {
	sync.Mutex
	until time.Time
	data  CatalogData
}

func Catalog() (CatalogData, error) {
	catalogCache.Lock()
	defer catalogCache.Unlock()
	if time.Now().Before(catalogCache.until) {
		return catalogCache.data, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b, err := classifierCommand(ctx, "catalog").Output()
	var d CatalogData
	if err != nil || json.Unmarshal(b, &d) != nil || d.Version == "" || len(d.Apps) == 0 || len(d.Apps) > 512 {
		return CatalogData{}, errors.New("Установите Python 3 и nDPI 4.2 (API 9811) через системные плагины")
	}
	for _, a := range d.Apps {
		if !ValidNames([]string{a.Name}) || a.Category != "" && !ValidNames([]string{a.Category}) {
			return CatalogData{}, errors.New("Некорректный каталог nDPI")
		}
	}
	slices.SortFunc(d.Apps, func(a, b Detector) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	catalogCache.data = d
	catalogCache.until = time.Now().Add(10 * time.Second)
	return d, nil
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
	cmd := classifierCommand(context.Background())
	cmd.Stdin, cmd.Stdout = child, child
	if err = cmd.Start(); err != nil {
		conn.Close()
		return nil, err
	}
	w := &worker{cmd, conn, bufio.NewReaderSize(conn, 512)}
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	if line, err := w.read.ReadSlice('\n'); err != nil || string(line) != "ready\n" {
		w.close()
		return nil, errors.New("L7 требует Python 3 и libndpi.so.4.2 (API 9811)")
	}
	return w, nil
}

func (w *worker) close() { w.conn.Close(); w.cmd.Process.Kill(); w.cmd.Wait() }

func (w *worker) detect(id uint64, packet []byte, now time.Time) (Class, error) {
	return w.detectWithin(id, packet, now, 500*time.Millisecond)
}

func (w *worker) detectWithin(id uint64, packet []byte, now time.Time, timeout time.Duration) (Class, error) {
	if len(packet) == 0 || len(packet) > 65535 {
		return Class{}, errors.New("invalid IP length")
	}
	msg := make([]byte, 18+len(packet))
	binary.BigEndian.PutUint64(msg, id)
	binary.BigEndian.PutUint64(msg[8:], uint64(now.UnixMilli()))
	binary.BigEndian.PutUint16(msg[16:], uint16(len(packet)))
	copy(msg[18:], packet)
	if err := w.conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return Class{}, err
	}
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
