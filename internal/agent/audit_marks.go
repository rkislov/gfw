package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"time"

	"github.com/rkislov/gfw/internal/policy"
	"github.com/rkislov/gfw/internal/traffic"
)

// Check both families before compiling a ticketed policy. A masked routing
// selector intersects the reservation if all bits fixed by both agree.
func checkRouteMarks(data []byte) error {
	var rules []struct {
		Mark any `json:"fwmark"`
		Mask any `json:"fwmask"`
	}
	if err := json.Unmarshal(data, &rules); err != nil {
		return err
	}
	parse := func(x any) (uint32, error) {
		if f, ok := x.(float64); ok && f >= 0 && f <= 4294967295 && float64(uint32(f)) == f {
			return uint32(f), nil
		}
		n, e := strconv.ParseUint(fmt.Sprint(x), 0, 32)
		return uint32(n), e
	}
	for _, r := range rules {
		if r.Mark == nil && r.Mask == nil {
			continue
		}
		mark, err := parse(r.Mark)
		if err != nil {
			return err
		}
		mask := ^uint32(0)
		if r.Mask != nil {
			mask, err = parse(r.Mask)
			if err != nil {
				return err
			}
		}
		if (mark^traffic.TicketBase)&mask&traffic.TicketMask == 0 {
			return fmt.Errorf("нумерация FORWARD конфликтует с ip rule fwmark %#x/%#x", mark, mask)
		}
	}
	return nil
}

func checkTicketHooks(data []byte) error {
	var doc struct {
		NFTables []struct {
			Table *struct{ Family, Name, Comment string }
			Chain *struct {
				Family, Table, Hook, Name string
				Prio                      *int
			}
		}
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	if doc.NFTables == nil {
		return fmt.Errorf("нет данных о цепочках nftables")
	}
	owned := false
	for _, e := range doc.NFTables {
		if t := e.Table; t != nil && t.Family == "inet" && t.Name == "gfw" && t.Comment == policy.Owner {
			owned = true
		}
	}
	for _, e := range doc.NFTables {
		c := e.Chain
		if c == nil || c.Hook != "forward" || (c.Family != "ip" && c.Family != "ip6" && c.Family != "inet") {
			continue
		}
		if owned && c.Family == "inet" && c.Table == "gfw" {
			continue
		}
		if c.Prio == nil || (*c.Prio >= -6 && *c.Prio <= 6) {
			return fmt.Errorf("для нумерации FORWARD нужны свободные приоритеты −6…6, обнаружена цепочка %s/%s/%s", c.Family, c.Table, c.Name)
		}
	}
	return nil
}
func (n NFT) checkTicketSpace() error {
	data, err := n.run("", "-j", "-t", "list", "ruleset")
	if err != nil {
		return err
	}
	if err = checkTicketHooks(data); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	for _, family := range []string{"-4", "-6"} {
		raw, e := exec.CommandContext(ctx, "ip", "-j", family, "rule", "show").Output()
		if e != nil {
			return fmt.Errorf("ip %s rule: %w", family, e)
		}
		if e = checkRouteMarks(raw); e != nil {
			return e
		}
	}
	return nil
}
