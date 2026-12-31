package ids

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"golang.org/x/sys/unix"
)

// Rotate before any client port can repeat in the offline capture.
const downloadsPerWorker = 30000

// One private offline engine for HTTPS. Never submit jobs to a live IPS worker.
type downloadService struct {
	mu     sync.Mutex
	closed bool
	worker *downloadWorker
	idle   *time.Timer
}

type downloadWorker struct {
	cfg         Config
	dir         string
	cmd         *exec.Cmd
	done        chan struct{}
	write, read *os.File
	seq         uint16
	input       *bufio.Scanner
}

// Snapshot the mutable parts once per worker. Avoid encoding or hashing many
// megabytes of compressed subscriptions again for each small download.
func downloadConfig(c Config) Config {
	c.HomeNet = slices.Clone(c.HomeNet)
	c.Interfaces = slices.Clone(c.Interfaces)
	c.Passive = slices.Clone(c.Passive)
	c.Profiles = slices.Clone(c.Profiles)
	if c.ET != nil {
		et := *c.ET
		et.Packed = bytes.Clone(et.Packed)
		et.Categories = maps.Clone(et.Categories)
		if et.Dependencies != nil {
			n := *et.Dependencies
			et.Dependencies = &n
		}
		c.ET = &et
	}
	if c.FileIOC != nil {
		ioc := *c.FileIOC
		ioc.Lists = maps.Clone(ioc.Lists)
		c.FileIOC = &ioc
	}
	return c
}

func (s *downloadService) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.discard()
}

func (s *downloadService) discard() {
	if s.idle != nil {
		s.idle.Stop()
		s.idle = nil
	}
	if s.worker != nil {
		s.worker.stop()
		s.worker = nil
	}
}

func (w *downloadWorker) stop() {
	if w.write != nil {
		w.write.Close()
	}
	if w.read != nil {
		w.read.Close()
	}
	if w.cmd != nil && w.cmd.Process != nil {
		w.cmd.Process.Kill()
		<-w.done
	}
	os.RemoveAll(w.dir)
}

func (s *downloadService) scan(ctx context.Context, r *Runtime, c Config, d Download, v Verdict) (Verdict, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return v, errors.New("сканер остановлен")
	}
	if err := ctx.Err(); err != nil {
		return v, err
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	start := time.Now()
	if w := s.worker; w != nil {
		select {
		case <-w.done:
			s.discard()
		default:
			if w.seq >= downloadsPerWorker || !reflect.DeepEqual(c, w.cfg) {
				s.discard()
			}
		}
	}
	if s.worker == nil {
		var err error
		s.worker, err = r.startDownload(ctx, c)
		if err != nil {
			return v, err
		}
	} else {
		v.Reused = true
	}
	result, err := s.worker.inspect(ctx, d, v)
	if err != nil {
		// Never reuse a process when the completion boundary is uncertain.
		s.discard()
		return v, err
	}
	if s.idle != nil {
		s.idle.Stop()
	}
	var timer *time.Timer
	timer = time.AfterFunc(10*time.Minute, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.idle == timer {
			s.discard()
		}
	})
	s.idle = timer
	result.ScanMS = time.Since(start).Milliseconds()
	return result, nil
}

func (r *Runtime) startDownload(ctx context.Context, c Config) (*downloadWorker, error) {
	dir, err := r.stageOutput(c, true, nil)
	if err != nil {
		return nil, err
	}
	w := &downloadWorker{dir: dir, done: make(chan struct{}), cfg: downloadConfig(c)}
	ok := false
	defer func() {
		if !ok {
			w.stop()
		}
	}()
	if err = os.WriteFile(filepath.Join(dir, "suricata.yaml"), []byte(downloadYAML(c, dir)), 0640); err != nil {
		return nil, err
	}

	in, out, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	w.write = out
	defer in.Close()
	w.read, out, err = os.Pipe()
	if err != nil {
		return nil, err
	}
	defer out.Close()
	// Suricata reopens the two descriptors by name after dropping privileges.
	for f, mode := range map[*os.File]os.FileMode{in: 0640, out: 0620} {
		if err = f.Chown(0, int(r.gid)); err != nil {
			return nil, err
		}
		if err = f.Chmod(mode); err != nil {
			return nil, err
		}
	}
	cmd := r.command(context.Background(), dir, c, false)
	cmd.Args = append(cmd.Args[:len(cmd.Args)-1], "-l", filepath.Join(dir, "output"), "-k", "all", "-r", "/dev/stdin", "--runmode", "single")
	cmd.Stdin = in
	cmd.ExtraFiles = []*os.File{out}
	cmd.Stdout = newSensorLog()
	cmd.Stderr = cmd.Stdout
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	w.cmd = cmd
	go func() { cmd.Wait(); close(w.done) }()
	if err = pcapgo.NewWriter(w.write).WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		return nil, err
	}
	// libpcap reads ahead while parsing the global header. Suricata
	// then replaces its stdio buffer. Do not send any packet until the
	// header alone has been consumed, or the first packets can be lost.
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		n, err := unix.IoctlGetInt(int(in.Fd()), unix.TIOCINQ)
		if err != nil {
			return nil, err
		}
		if n == 0 {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-w.done:
			return nil, errors.New("Suricata не запустила обработчик загрузок")
		case <-tick.C:
		}
	}
	w.input = bufio.NewScanner(w.read)
	w.input.Buffer(nil, 1<<20)
	ok = true
	return w, nil
}
