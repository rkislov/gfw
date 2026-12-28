// Package bench runs a bounded comparison in disposable Linux namespaces.
package bench

import (
	"context"
	"embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/policy"
	"github.com/rkislov/gfw/internal/tuning"
)

//go:embed setup.sh profile.json bench.sh bench.py
var files embed.FS

func Run(ctx context.Context, engine string) error {
	switch engine {
	case "linux", "flow", "af-xdp", "af-packet", "all":
	default:
		return fmt.Errorf("выберите linux, flow, af-xdp, af-packet или all")
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("для создания изолированного стенда нужен root")
	}
	allocation := tuning.CurrentCPUs()
	if len(allocation.Workers) == 0 || len(allocation.Panel) == 0 {
		return fmt.Errorf("нужен резерв CPU панели")
	}
	ids := make([]string, len(allocation.Workers))
	for i, cpu := range allocation.Workers {
		ids[i] = strconv.Itoa(cpu)
	}
	agent, err := os.Executable()
	if err != nil {
		return err
	}
	d, err := os.MkdirTemp("/tmp", "gfw-bench-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(d)
	for _, name := range []string{"setup.sh", "profile.json", "bench.sh", "bench.py"} {
		data, e := files.ReadFile(name)
		if e != nil {
			return e
		}
		if e = os.WriteFile(filepath.Join(d, name), data, 0600); e != nil {
			return e
		}
	}
	for _, mode := range []string{"linux", "flow"} {
		text, e := rules(mode == "flow")
		if e != nil {
			return e
		}
		if e = os.WriteFile(filepath.Join(d, mode+".nft"), []byte(text), 0600); e != nil {
			return e
		}
	}
	// No host network, no host runtime sockets. Death of PID 1 terminates
	// both endpoints, VPP and all temporary network namespace holders.
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/unshare", "--mount", "--net", "--pid", "--fork", "--kill-child", "--mount-proc", "--propagation", "private", "/bin/bash", "bench.sh", engine, agent)
	cmd.Dir = d
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "GFW_FAST_LAB=1", "GFW_BENCH_CPUS=" + strings.Join(ids, ","), "PYTHONDONTWRITEBYTECODE=1"}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func rules(fast bool) (string, error) {
	c := policy.Default()
	c.Zones[0].Interfaces = []string{"fast0"}
	c.Zones[1].Interfaces = []string{"fast1"}
	c.Rules = []policy.Rule{{ID: "bench", Name: "TCP", Enabled: true, Family: "ipv4", Chain: "forward", Action: "accept", Protocol: "tcp", SourceZone: "lan", DestinationZone: "wan", DestinationPort: 8443, FastPath: fast}}
	safety := policy.Safety{LANInterface: "fast0", ManagementPort: 443}
	if fast {
		c.Flowtable = &policy.FlowConfig{Interfaces: []string{"fast0", "fast1"}}
	}
	text, e := policy.CompileManaged(c, safety)
	if e == nil && fast {
		text += policy.CompileFlow(c, safety, c.Flowtable.Interfaces)
	}
	return text, e
}
