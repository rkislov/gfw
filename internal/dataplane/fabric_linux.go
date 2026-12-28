package dataplane

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/l7"
)

// Require an unconditional FORWARD audit before bringing up physical
// ports. No fallback to a permissive queue or to standalone VPP routing.
func strictHook(raw []byte) bool {
	var data struct {
		NFTables []struct {
			Chain *struct {
				Name, Hook, Policy, Type string
				Prio                     int
			}
			Rule *struct {
				Chain string
				Expr  []map[string]json.RawMessage
			}
		}
	}
	if json.Unmarshal(raw, &data) != nil {
		return false
	}
	var chain, rule bool
	for _, obj := range data.NFTables {
		if c := obj.Chain; c != nil && c.Name == "packet_audit" {
			chain = c.Hook == "forward" && c.Policy == "drop" && c.Type == "filter" && c.Prio == -5
		}
		if r := obj.Rule; r != nil && r.Chain == "packet_audit" {
			if rule || len(r.Expr) != 2 || len(r.Expr[0]) != 1 || r.Expr[0]["counter"] == nil || len(r.Expr[1]) != 1 {
				return false
			}
			var q map[string]int
			if json.Unmarshal(r.Expr[1]["queue"], &q) != nil || len(q) != 1 || q["num"] != l7.AuditQueue {
				return false
			}
			rule = true
		}
	}
	return rule && chain
}

func fabricGuard(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	st, e := os.Lstat("/run/gfw-agent/vpp-audit/vpp.sock")
	if e != nil || st.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("не запущен обработчик выходного аудита VPP")
	}
	data, e := exec.CommandContext(ctx, "/usr/sbin/nft", "-j", "list", "chain", "inet", "gfw", "packet_audit").Output()
	if e != nil || !strictHook(data) {
		return fmt.Errorf("не подтверждена обязательная очередь аудита Linux FORWARD")
	}
	return nil
}

// VPP must have exactly the requested input ACL on each interface.
func bound(interfaces, bindings string, step ACLStep) bool {
	index := ""
	for _, line := range strings.Split(interfaces, "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[0] == step.Side {
			index = f[1]
		}
	}
	if index == "" {
		return false
	}
	active := false
	for _, line := range strings.Split(bindings, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "sw_if_index ") {
			active = line == "sw_if_index "+index+":"
		}
		if active && strings.HasPrefix(line, "input acl(s):") {
			return line == "input acl(s): "+strconv.Itoa(step.Index)
		}
	}
	return false
}

func attachFabric(ctx context.Context, p Plan) error {
	for _, step := range p.Bindings {
		file, e := os.CreateTemp(Dir, "acl-*")
		if e != nil {
			return e
		}
		defer os.Remove(file.Name())
		_, e = file.WriteString(step.Create)
		closeErr := file.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
		out, e := ctl(ctx, "exec "+file.Name())
		if e != nil || out != "" && out != fmt.Sprintf("ACL index:%d", step.Index) {
			return fmt.Errorf("VPP отклонил ACL %s: %.120s", step.Side, out)
		}
		out, e = ctl(ctx, fmt.Sprintf("show acl-plugin acl index %d", step.Index))
		if e != nil || !strings.HasPrefix(out, fmt.Sprintf("acl-index %d count %d ", step.Index, step.Count)) {
			return fmt.Errorf("длина ACL %s не совпала", step.Side)
		}
		if out, e = ctl(ctx, step.Attach); e != nil || out != "" {
			return fmt.Errorf("не удалось применить ACL %s", step.Side)
		}
	}
	ports, e := ctl(ctx, "show interface")
	if e != nil {
		return e
	}
	bindings, e := ctl(ctx, "show acl-plugin interface")
	if e != nil {
		return e
	}
	for _, step := range p.Bindings {
		if !bound(ports, bindings, step) {
			return fmt.Errorf("привязка ACL %s не подтверждена", step.Side)
		}
	}
	if err := fabricGuard(ctx); err != nil {
		return err
	}
	for _, cmd := range p.Activate {
		if out, e := ctl(ctx, cmd); e != nil || out != "" {
			return fmt.Errorf("ошибка включения порта %s", cmd)
		}
	}
	return nil
}
