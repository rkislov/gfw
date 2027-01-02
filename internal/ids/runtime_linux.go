//go:build linux

package ids

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/rkislov/gfw/internal/tuning"
	"golang.org/x/sys/unix"

	"github.com/rkislov/gfw/internal/inspection"
)

type Runtime struct {
	downloads downloadService
	tlsLog    *tlsHistory
	workers   map[inspection.Profile]*Runtime
	profile   inspection.Profile
	cpuSlot   int
	passive   *Runtime
	mu        sync.Mutex
	path      string
	work      string
	uid, gid  uint32
	db        *sql.DB
	lock      *os.File
	current   *sensor
	error     string
	dropped   atomic.Uint64
	lastLogs  []string
}

type sensor struct {
	files      fileCounters
	ruleHash   string
	cmd        *exec.Cmd
	done       chan struct{}
	stopIO     func()
	dir        string
	config     Config
	links      []int
	queuePeers []uint64
	cpus       []int
	log        *sensorLog
}

type sensorLog struct {
	mu      sync.Mutex
	lines   []string
	partial string
	ready   chan struct{}
	once    sync.Once
}

func newSensorLog() *sensorLog { return &sensorLog{ready: make(chan struct{})} }

func (l *sensorLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, chunk := range strings.SplitAfter(string(p), "\n") {
		line := strings.TrimSuffix(chunk, "\n")
		if len(l.partial) < 768 {
			l.partial += cleanText(line, 768-len(l.partial))
		}
		if !strings.HasSuffix(chunk, "\n") {
			continue
		}
		if strings.Contains(strings.ToLower(l.partial), "engine started") {
			l.once.Do(func() { close(l.ready) })
		}
		if len(l.lines) >= 100 {
			copy(l.lines, l.lines[1:])
			l.lines = l.lines[:99]
		}
		l.lines = append(l.lines, l.partial)
		l.partial = ""
	}
	return len(p), nil
}

func (l *sensorLog) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string{}, l.lines...)
}

func NewRuntime(path, work, state string, uid, gid uint32) (*Runtime, error) {
	if !filepath.IsAbs(path) || !filepath.IsAbs(work) || uid == 0 || gid == 0 {
		return nil, errors.New("IDS needs absolute paths and a dedicated unprivileged user/group")
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || !fi.Mode().IsRegular() || (fi.Mode().Perm()&0022 != 0 || fi.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0) || fi.Mode().Perm()&0111 == 0 {
		return nil, errors.New("Suricata must be a trusted root-owned executable without setuid/setgid")
	}
	if err = os.MkdirAll(work, 0750); err != nil {
		return nil, err
	}
	fi, err = os.Lstat(work)
	if err != nil {
		return nil, err
	}
	st, ok = fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
		return nil, errors.New("IDS runtime directory must be root-owned and protected from writes")
	}
	if err = os.Chown(work, 0, int(gid)); err != nil {
		return nil, err
	}
	if err = os.Chmod(work, 0750); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(work, "lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*Runtime, error) { _ = lock.Close(); return nil, err }
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fail(errors.New("IDS runtime is owned by another agent"))
	}
	if err = restoreOffloads(work); err != nil {
		return fail(err)
	}
	entries, err := os.ReadDir(work)
	if err != nil {
		return fail(err)
	}
	for _, entry := range entries {
		if entry.IsDir() && strings.HasPrefix(entry.Name(), "ids-") {
			if err = os.RemoveAll(filepath.Join(work, entry.Name())); err != nil {
				return fail(err)
			}
		}
	}
	if err = os.MkdirAll(state, 0700); err != nil {
		return fail(err)
	}
	db, err := openEvents(state)
	if err != nil {
		return fail(err)
	}
	history := &tlsHistory{}
	secondary := &Runtime{tlsLog: history, path: path, work: work, db: db, uid: uid, gid: gid}
	return &Runtime{tlsLog: history, path: path, work: work, db: db, lock: lock, uid: uid, gid: gid, passive: secondary}, nil
}

func interfaces(c Config) ([]int, error) {
	var indices []int
	for _, name := range c.Interfaces {
		link, err := net.InterfaceByName(name)
		if err != nil || link.Flags&net.FlagUp == 0 || len(link.HardwareAddr) != 6 {
			return nil, fmt.Errorf("IDS: интерфейс %s должен быть поднятым Ethernet-совместимым интерфейсом", name)
		}
		indices = append(indices, link.Index)
	}
	return indices, nil
}

func (r *Runtime) stageOutput(c Config, download bool, cpus []int) (string, error) {
	dir, err := os.MkdirTemp(r.work, "ids-")
	if err != nil {
		return "", err
	}
	success := false
	defer func() {
		if !success {
			_ = os.RemoveAll(dir)
		}
	}()
	if err = os.Chown(dir, 0, int(r.gid)); err != nil {
		return "", err
	}
	if err = os.Chmod(dir, 0750); err != nil {
		return "", err
	}
	output := filepath.Join(dir, "output")
	if err = os.Mkdir(output, 0700); err != nil {
		return "", err
	}
	if download {
		// The agent lacks CAP_DAC_OVERRIDE. Keep the directory agent-owned
		// so it can read and remove the report without giving the sensor
		// permission to replace it. Suricata requires a writable log directory.
		if err = os.Chown(output, 0, int(r.gid)); err != nil {
			return "", err
		}
		if err = os.Chmod(output, os.ModeSticky|0770); err != nil {
			return "", err
		}
	} else if err = os.Chown(output, int(r.uid), int(r.gid)); err != nil {
		return "", err
	}
	files := map[string]string{"suricata.yaml": render(c, dir) + affinityYAML(cpus), "local.rules": c.Rules + "\n"}
	et, err := c.ET.render(c.Inline(), c.Rules)
	if err != nil {
		return "", err
	}
	files["local.rules"] = signatureActions(files["local.rules"]+et, r.profile.Signatures)
	c.FileIOC.AddInlineRules(files, r.profile.Files)
	for _, name := range []string{"classification.config", "reference.config"} {
		source, err := os.Open(filepath.Join("/etc/gfw/ids", name))
		if err != nil {
			return "", err
		}
		data, err := io.ReadAll(io.LimitReader(source, (1<<20)+1))
		source.Close()
		if err != nil {
			return "", err
		}
		if len(data) > 1<<20 {
			return "", errors.New("Suricata metadata file exceeds 1 MiB")
		}
		files[name] = string(data)
	}
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err = os.WriteFile(path, []byte(content), 0600); err != nil {
			return "", err
		}
		if err = os.Chown(path, 0, int(r.gid)); err != nil {
			return "", err
		}
		if err = os.Chmod(path, 0640); err != nil {
			return "", err
		}
	}
	success = true
	return dir, nil
}

func render(c Config, dir string) string {
	var b strings.Builder
	pendingPackets := 1024
	if c.Inline() {
		// Suricata 8 derives the NFQUEUE limit as four times this value.
		// Leave room for short scheduler stalls while preserving the configured verdict policy.
		pendingPackets = 4096
	}
	fmt.Fprintf(&b, `%%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: %q
    EXTERNAL_NET: "!$HOME_NET"
    HTTP_SERVERS: "$HOME_NET"
    DNS_SERVERS: "$HOME_NET"
    SMTP_SERVERS: "$HOME_NET"
    SQL_SERVERS: "$HOME_NET"
    TELNET_SERVERS: "$HOME_NET"
    DNP3_SERVER: "$HOME_NET"
    DNP3_CLIENT: "$HOME_NET"
    MODBUS_CLIENT: "$HOME_NET"
    MODBUS_SERVER: "$HOME_NET"
    ENIP_CLIENT: "$HOME_NET"
    ENIP_SERVER: "$HOME_NET"
  port-groups:
    HTTP_PORTS: "[80,8080]"
    SHELLCODE_PORTS: "!80"
    ORACLE_PORTS: 1521
    SSH_PORTS: 22
    DNP3_PORTS: 20000
    MODBUS_PORTS: 502
    FILE_DATA_PORTS: "[$HTTP_PORTS,110,143]"
capture:
  disable-offloading: false
default-log-dir: %q
default-rule-path: %q
rule-files: [local.rules]
classification-file: %q
reference-config-file: %q
runmode: workers
max-pending-packets: %d
unix-command:
  enabled: no
security:
  lua:
    allow-rules: false
datasets:
  rules:
    allow-absolute-filenames: false
    allow-write: false
stats:
  enabled: no
flow:
  memcap: 32mb
stream:
  inline: %s
  memcap: 32mb
  reassembly:
    memcap: 64mb
    depth: 1mb
logging:
  default-log-level: notice
  outputs:
    - console:
        enabled: yes
outputs:
  - eve-log:
      enabled: yes
      filetype: unix_dgram
      filename: %q
      types:
        - alert:
            metadata: no
            payload: no
            packet: no
`, "["+strings.Join(c.HomeNet, ",")+"]", filepath.Join(dir, "output"), dir, filepath.Join(dir, "classification.config"), filepath.Join(dir, "reference.config"), pendingPackets, yesNo(c.Inline()), filepath.Join(dir, "eve.sock"))
	if c.TLSLog {
		b.WriteString("        - tls:\n            extended: yes\n            session-resumption: yes\n")
	}
	if c.FileIOC != nil {
		b.WriteString("        - files:\n            force-magic: no\n")
	}
	if c.TLSLog || c.ET.HasPT() {
		b.WriteString("app-layer:\n  protocols:\n    tls:\n      enabled: yes\n      ja3-fingerprints: yes\n      ja4-fingerprints: yes\n")
		if c.ET.HasPT() {
			b.WriteString("      encryption-handling: full\n")
		}
	}
	if c.Inline() {
		fmt.Fprintf(&b, "nfq:\n  mode: accept\n  fail-open: %s\n", yesNo(c.FailurePolicy == "open"))
		return b.String()
	}
	threads := max(1, c.CaptureThreads)
	if c.CaptureThreads == -1 {
		threads = max(1, min(4, tuning.CurrentCPUs().WorkerBudget(runtime.GOMAXPROCS(0))/max(1, len(c.Interfaces))))
	}
	b.WriteString("af-packet:\n")
	for i, name := range c.Interfaces {
		fmt.Fprintf(&b, "  - interface: %q\n    threads: %d\n    cluster-id: %d\n    cluster-type: cluster_flow\n    disable-promisc: yes\n    ring-size: 2048\n    tpacket-v3: yes\n    block-size: 262144\n", name, threads, 37910+i)
	}
	return b.String()
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func queueGroup(number int) (*QueueStatus, []uint64, error) {
	return new(queueSnapshot).group(number)
}

// Keep one coherent /proc view for a status request, never across calls
// or sensor restarts. Startup and ownership checks still read fresh data.
type queueSnapshot struct {
	loaded bool
	raw    string
	err    error
}

func (s *queueSnapshot) group(number int) (*QueueStatus, []uint64, error) {
	if !s.loaded {
		s.loaded = true
		raw, err := os.ReadFile("/proc/net/netfilter/nfnetlink_queue")
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			s.err = err
		} else if err == nil {
			s.raw = string(raw)
		}
	}
	if s.err != nil || s.raw == "" {
		return nil, nil, s.err
	}
	return parseQueueGroup(s.raw, IPSQueues(number))
}

func (r *Runtime) command(ctx context.Context, dir string, c Config, capture bool) *exec.Cmd {
	args := []string{"-c", filepath.Join(dir, "suricata.yaml"), "--init-errors-fatal"}
	if capture && c.Inline() {
		plan := IPSQueues(r.queueNumber())
		for i := range plan.Count {
			args = append(args, "-q", strconv.Itoa(plan.First+i))
		}
	} else if capture {
		args = append(args, "--af-packet")
	} else {
		args = append(args, "-T")
	}
	cmd := exec.CommandContext(ctx, r.path, args...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/bin:/usr/sbin", "LANG=C", "HOME=/nonexistent", "TZ=UTC"}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: r.uid, Gid: r.gid, Groups: []uint32{}},
		Pdeathsig:  syscall.SIGKILL,
	}
	if capture && c.Inline() {
		cmd.SysProcAttr.AmbientCaps = []uintptr{unix.CAP_NET_ADMIN}
	} else if capture {
		cmd.SysProcAttr.AmbientCaps = []uintptr{unix.CAP_NET_RAW}
	}
	cmd.WaitDelay = time.Second
	return cmd
}

func (r *Runtime) Prepare(c Config) (Plan, error) {
	p := Preview(c)
	if err := Validate(c); err != nil {
		return p, err
	}
	main, passive := c.split()
	for _, profile := range c.Profiles {
		if !profile.Inspect() {
			continue
		}
		if _, err := r.worker(profile).prepare(profileConfig(main, profile)); err != nil {
			return p, err
		}
	}
	if _, err := r.prepare(main); err != nil {
		return p, err
	}
	if passive.Enabled {
		if _, err := r.passive.prepare(passive); err != nil {
			return p, err
		}
	}
	p.Checked, p.CanApply = true, true
	return p, nil
}
func (r *Runtime) prepare(c Config) (Plan, error) {
	p := Preview(c)
	if err := Validate(c); err != nil {
		return p, err
	}
	if !c.Enabled {
		p.Checked, p.CanApply = true, true
		return p, nil
	}
	if _, err := interfaces(c); err != nil {
		return p, err
	}
	cpus, err := r.workerCPUs(c)
	if err != nil {
		return p, err
	}
	dir, err := r.stageOutput(c, false, cpus)
	if err != nil {
		return p, err
	}
	defer os.RemoveAll(dir)
	// Suricata initializes EVE during -T. Create the private socket first.
	sock, err := r.listen(dir)
	if err != nil {
		return p, err
	}
	defer sock.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := r.command(ctx, dir, c, false)
	log := newSensorLog()
	cmd.Stdout, cmd.Stderr = log, log
	if err = cmd.Run(); err != nil {
		return p, fmt.Errorf("suricata -T: %w\n%s", err, strings.Join(log.snapshot(), "\n"))
	}
	p.Checked, p.CanApply = true, true
	return p, nil
}

func (r *Runtime) listen(dir string) (*net.UnixConn, error) {
	path := filepath.Join(dir, "eve.sock")
	sock, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return nil, err
	}
	if err = os.Chown(path, 0, int(r.gid)); err == nil {
		err = os.Chmod(path, 0660)
	}
	if err != nil {
		sock.Close()
		return nil, err
	}
	_ = sock.SetReadBuffer(512 << 10)
	return sock, nil
}

func (r *Runtime) collect(sock *net.UnixConn, hash string, files *fileCounters) func() {
	queue := make(chan Alert, 1024)
	readerDone, writerDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(readerDone)
		defer close(queue)
		buf := make([]byte, 32<<10)
		for {
			n, _, flags, _, err := sock.ReadMsgUnix(buf, nil)
			if err != nil {
				return
			}
			if flags&unix.MSG_TRUNC != 0 {
				r.dropped.Add(1)
				continue
			}
			e, ok := parseSensorEVE(buf[:n], hash, files, r.tlsLog)
			if !ok {
				r.dropped.Add(1)
				continue
			}
			if e.SID == 0 {
				continue
			}
			files.alert(e)
			if r.profile.Inspect() {
				e.Message += fmt.Sprintf(" · Правила МСЭ · NFQUEUE %d", r.queueNumber())
			}
			select {
			case queue <- e:
			default:
				r.dropped.Add(1)
			}
		}
	}()
	go func() {
		defer close(writerDone)
		timer := time.NewTicker(250 * time.Millisecond)
		defer timer.Stop()
		batch := make([]Alert, 0, 64)
		flush := func() {
			if len(batch) != 0 {
				if err := writeEvents(r.db, batch); err != nil {
					r.dropped.Add(uint64(len(batch)))
				}
				batch = batch[:0]
			}
		}
		for {
			select {
			case e, ok := <-queue:
				if !ok {
					flush()
					return
				}
				batch = append(batch, e)
				if len(batch) == cap(batch) {
					flush()
				}
			case <-timer.C:
				flush()
			}
		}
	}()
	return func() {
		_ = sock.Close()
		<-readerDone
		<-writerDone
	}
}

func (r *Runtime) stop() error {
	s := r.current
	if s == nil {
		return nil
	}
	if err := s.cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("stop Suricata: %w", err)
	}
	select {
	case <-s.done:
	case <-time.After(3 * time.Second):
		if err := s.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return fmt.Errorf("kill Suricata: %w", err)
		}
		select {
		case <-s.done:
		case <-time.After(2 * time.Second):
			return errors.New("Suricata did not stop")
		}
	}
	s.stopIO()
	r.lastLogs = s.log.snapshot()
	_ = os.RemoveAll(s.dir)
	r.current = nil
	return nil
}

func (r *Runtime) stopSensors() error {
	if err := errors.Join(r.stopProfiles(), r.stop(), r.passive.stop()); err != nil {
		return err
	}
	return restoreOffloads(r.work)
}

func (r *Runtime) Activate(c Config) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := Validate(c); err != nil {
		return err
	}
	main, passive := c.split()
	if _, err := r.workerCPUs(main); err != nil {
		return err
	}
	err := r.stopSensors()
	if err == nil {
		err = r.configureOffloads(c)
	}
	if err == nil {
		err = r.start(main)
	}
	if err == nil && passive.Enabled {
		err = r.passive.start(passive)
	}
	if err == nil {
		err = r.syncProfiles(main, c.Profiles)
	}
	r.error = ""
	if err != nil {
		err = errors.Join(err, r.stopSensors())
		r.error = err.Error()
	}
	return err
}

func (r *Runtime) start(c Config) error {
	if err := Validate(c); err != nil {
		return err
	}
	if !c.Enabled {
		return nil
	}
	links, err := interfaces(c)
	if err != nil {
		return err
	}
	if c.Inline() {
		q, peers, err := queueGroup(r.queueNumber())
		if err != nil {
			return err
		}
		if q != nil || len(peers) > 0 {
			return fmt.Errorf("Очередь NFQUEUE %s уже занята", IPSQueues(r.queueNumber()))
		}
	}
	cpus, err := r.workerCPUs(c)
	if err != nil {
		return err
	}
	dir, err := r.stageOutput(c, false, cpus)
	if err != nil {
		return err
	}
	sock, err := r.listen(dir)
	if err != nil {
		_ = os.RemoveAll(dir)
		return err
	}
	s := &sensor{dir: dir, config: c, links: links, cpus: cpus, done: make(chan struct{}), log: newSensorLog()}
	s.files.config = c.FileIOC
	s.files.hashes = c.FileIOC.Count()
	s.files.started = time.Now().Unix()
	s.ruleHash = profileHash(c, r.profile)
	s.stopIO = r.collect(sock, s.ruleHash, &s.files)
	s.cmd = r.command(context.Background(), dir, c, true)
	s.cmd.Stdout, s.cmd.Stderr = s.log, s.log
	if err = s.cmd.Start(); err != nil {
		s.stopIO()
		_ = os.RemoveAll(dir)
		return err
	}
	r.current = s
	go func() {
		_ = s.cmd.Wait()
		close(s.done)
	}()
	select {
	case <-s.log.ready:
		if c.Inline() && c.FailurePolicy == "open" {
			for _, line := range s.log.snapshot() {
				if strings.Contains(line, "can't set fail-open mode") || strings.Contains(line, "set but NFQ library has no support") {
					return errors.Join(errors.New("Ядро или Suricata не применили fail-open для переполнения"), r.stop())
				}
			}
		}
		if c.Inline() {
			_, s.queuePeers, err = queueGroup(r.queueNumber())
			if err != nil {
				return errors.Join(err, r.stop())
			}
		}
		if err = r.verify(c); err == nil {
			return nil
		}
	case <-s.done:
		err = errors.New("Suricata завершился при запуске")
	case <-time.After(60 * time.Second):
		err = errors.New("Suricata не подтвердил готовность за 60 секунд")
	}
	return errors.Join(err, r.stop())
}

func (r *Runtime) verify(c Config) error {
	_, err := r.verifyQueue(c, new(queueSnapshot))
	return err
}

func (r *Runtime) verifyQueue(c Config, snapshot *queueSnapshot) (*QueueStatus, error) {
	if !c.Enabled && r.current == nil {
		return nil, nil
	}
	s := r.current
	if s == nil || !reflect.DeepEqual(s.config, c) {
		return nil, errors.New("Suricata не запущен с нужной конфигурацией")
	}
	select {
	case <-s.done:
		return nil, errors.New("Процесс Suricata остановлен")
	default:
	}
	var stats *QueueStatus
	if c.Inline() {
		q, peers, err := snapshot.group(r.queueNumber())
		if err != nil || q == nil || !reflect.DeepEqual(peers, s.queuePeers) {
			return nil, errors.New("Suricata не владеет очередью NFQUEUE")
		}
		stats = q
		if len(s.cpus) != 0 {
			if err := verifyTasks(fmt.Sprintf("/proc/%d/task", s.cmd.Process.Pid), s.cpus, IPSQueues(r.queueNumber())); err != nil {
				return stats, err
			}
		}
	}
	links, err := interfaces(c)
	if err != nil || !reflect.DeepEqual(s.links, links) {
		return stats, errors.New("Интерфейс Suricata недоступен или был пересоздан")
	}
	return stats, nil
}

func (r *Runtime) Verify(c Config) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	main, passive := c.split()
	return errors.Join(r.verify(main), r.passive.verify(passive), r.verifyProfiles(main))
}

func (r *Runtime) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	var snapshot queueSnapshot
	s := Status{Interfaces: []string{}, Dropped: r.dropped.Load(), Error: r.error}
	if r.current != nil {
		c := r.current.config
		s.Mode = "ids"
		if c.Inline() {
			s.Mode = "ips"
		}
		s.Interfaces, s.RuleSHA256 = c.Interfaces, r.current.ruleHash
		if c.ET != nil {
			s.ETCount = c.ET.Count
		}
		if c.FileIOC != nil {
			s.FileIOCSnapshot = c.FileIOC.Snapshot
			s.FileActivity = &FileActivity{Hashes: r.current.files.hashes, Started: r.current.files.started}
			r.current.files.addTo(s.FileActivity)
		}
		q, err := r.verifyQueue(c, &snapshot)
		s.Queue = q
		if err != nil {
			s.Error = err.Error()
		} else {
			s.Running = true
		}
	}
	s.Dropped += r.passive.dropped.Load()
	if p := r.passive.current; p != nil {
		s.Passive = p.config.Interfaces
		if s.FileActivity != nil {
			p.files.addTo(s.FileActivity)
		}
		if err := r.passive.verify(p.config); err != nil {
			s.Running = false
			s.Error = err.Error()
		}
	}
	r.profileStatus(&s, &snapshot)
	return s
}

func (r *Runtime) Alerts(limit int, before int64) ([]Alert, error) {
	return readEvents(r.db, limit, before)
}

func (r *Runtime) IOCAlerts(limit int, before int64) ([]Alert, error) {
	return readIOCEvents(r.db, limit, before)
}

func (r *Runtime) AlertsAfter(id int64) ([]Alert, error) {
	return queryEvents(r.db, " WHERE id>? ORDER BY id LIMIT 100", id)
}

func (r *Runtime) Logs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current != nil {
		lines := r.current.log.snapshot()
		if p := r.passive.current; p != nil {
			lines = append(lines, p.log.snapshot()...)
		}
		return lines
	}
	return append([]string{}, r.lastLogs...)
}

func (r *Runtime) Close() error {
	r.downloads.close()
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.stopSensors(); err != nil {
		return err
	}
	return errors.Join(r.db.Close(), r.lock.Close())
}
func (r *Runtime) TLSLog() []TLSEvent { return r.tlsLog.list() }

func (r *Runtime) PacketAlerts(p PacketQuery) ([]Alert, error) { return packetAlerts(r.db, p) }
