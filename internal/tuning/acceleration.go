package tuning

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/cpu"
)

//go:embed opencl.py
var gpuProgram string

type Acceleration struct {
	CPU     string            `json:"cpu"`
	Cores   int               `json:"cores"`
	AES     bool              `json:"aes"`
	VAES    bool              `json:"vaes"`
	KTLS    map[string]string `json:"ktls"`
	QAT     []string          `json:"qat"`
	GPUs    []string          `json:"gpus"`
	AESRate int64             `json:"aes_rate,omitempty"`
	CPURate int64             `json:"cpu_rate,omitempty"`
	GPU     struct {
		Device string `json:"device"`
		Rate   int64  `json:"rate"`
	} `json:"gpu"`
	Error string `json:"error,omitempty"`
}

func Hardware() Acceleration {
	a := Acceleration{CPU: runtime.GOARCH, Cores: runtime.NumCPU(), AES: cpu.X86.HasAES || cpu.ARM64.HasAES, KTLS: map[string]string{}}
	info, _ := os.ReadFile("/proc/cpuinfo")
	for _, line := range strings.Split(string(info), "\n") {
		k, v, _ := strings.Cut(line, ":")
		if strings.TrimSpace(k) == "model name" {
			a.CPU = strings.TrimSpace(v)
		}
		if strings.TrimSpace(k) == "flags" {
			a.VAES = slices.Contains(strings.Fields(v), "vaes")
			break
		}
	}
	b, _ := os.ReadFile("/proc/net/tls_stat")
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 {
			a.KTLS[f[0]] = f[1]
		}
	}
	paths, _ := filepath.Glob("/sys/bus/pci/devices/*")
	for _, p := range paths {
		driver, _ := os.Readlink(p + "/driver")
		name := filepath.Base(driver)
		if strings.Contains(name, "qat") {
			a.QAT = append(a.QAT, name+" · "+filepath.Base(p))
		}
		if slices.Contains([]string{"nvidia", "amdgpu", "i915", "xe", "nouveau"}, name) {
			a.GPUs = append(a.GPUs, name+" · "+filepath.Base(p))
		}
	}
	return a
}

var measuring atomic.Bool

func Benchmark(ctx context.Context) (Acceleration, error) {
	if !measuring.CompareAndSwap(false, true) {
		return Acceleration{}, errors.New("уже выполняется замер")
	}
	defer measuring.Store(false)
	a := Hardware()
	// Synthetic data only. Unique nonces within this ephemeral benchmark.
	b, e := aes.NewCipher(make([]byte, 16))
	if e != nil {
		return a, e
	}
	g, e := cipher.NewGCM(b)
	if e != nil {
		return a, e
	}
	payload := make([]byte, 16384)
	nonce := make([]byte, g.NonceSize())
	out := make([]byte, 0, len(payload)+g.Overhead())
	start := time.Now()
	var count int64
	for time.Since(start) < 250*time.Millisecond {
		binary.BigEndian.PutUint64(nonce, uint64(count))
		out = g.Seal(out[:0], nonce, payload, nil)
		count++
	}
	a.AESRate = int64(float64(count*16384) / time.Since(start).Seconds())
	a.CPURate = lookupRate()
	if os.Geteuid() == 0 {
		a.Error = "Запуск теста GPU от root запрещён"
		return a, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-S", "-c", gpuProgram)
	cmd.Env = []string{"PATH=/usr/bin", "LANG=C", "HOME=/nonexistent"}
	raw, e := cmd.Output()
	if e != nil || json.Unmarshal(raw, &a.GPU) != nil || a.GPU.Rate <= 0 {
		a.Error = "Тест OpenCL недоступен или результат не прошёл проверку"
	}
	return a, nil
}
func lookupRate() int64 {
	const n = 65536
	table := make([][8]uint32, n)
	query := make([][8]uint32, n)
	for i := range table {
		for j := range table[i] {
			table[i][j] = uint32(i*2 + j)
		}
	}
	for i := range query {
		query[i] = table[(i*251)%n]
		query[i][7] += uint32(i % 2)
	}
	out := make([]bool, n)
	start := time.Now()
	for range 20 {
		for i, q := range query {
			pos := sort.Search(n, func(j int) bool { return table[j][0] >= q[0] })
			out[i] = pos < n && table[pos] == q
		}
	}
	elapsed := time.Since(start).Seconds()
	for i, v := range out {
		if v != (i%2 == 0) {
			return 0
		}
	}
	return int64(n * 20 / elapsed)
}
