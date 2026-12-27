package netconfig

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/routing"
)

type RoutingStatus struct {
	Neighbors []string `json:"neighbors,omitempty"`
	Installed bool     `json:"installed"`
	Enabled   bool     `json:"enabled"`
	Running   bool     `json:"running"`
	Standby   bool     `json:"standby"`
	Daemons   []string `json:"daemons,omitempty"`
	Peers     int      `json:"peers"`
	Up        int      `json:"up"`
	Received  int      `json:"received"`
	Sent      int      `json:"sent"`
	Output    string   `json:"output,omitempty"`
	Error     string   `json:"error,omitempty"`
}

func (s *RoutingStatus) bgp(data []byte) error {
	var summary map[string]struct {
		Peers map[string]struct {
			State  string
			PfxRcd int
			PfxSnt int
		}
	}
	if err := json.Unmarshal(data, &summary); err != nil {
		return err
	}
	for _, af := range summary {
		for _, p := range af.Peers {
			s.Peers++
			if p.State == "Established" {
				s.Up++
				s.Received += p.PfxRcd
				s.Sent += p.PfxSnt
			}
		}
	}
	return nil
}

var routingCommands = map[string]string{
	"bgp-detail": "show bgp neighbors", "ospf-detail": "show ip ospf interface", "ospf6-detail": "show ipv6 ospf6 interface", "bfd-counters": "show bfd peers counters", "bgp": "show bgp summary", "ospf": "show ip ospf neighbor", "ospf6": "show ipv6 ospf6 neighbor", "isis": "show isis neighbor", "rip": "show ip rip", "ripng": "show ipv6 ripng", "bfd": "show bfd peers", "ipv4": "show ip route", "ipv6": "show ipv6 route", "summary": "show ip route summary", "policy": "show route-map",
}

func RoutingReport(parent context.Context, a Advanced, view, peer string) RoutingStatus {
	_, err := os.Stat(frrMarker)
	s := RoutingStatus{Installed: err == nil, Enabled: a.FRR != nil && a.FRR.Enabled}
	if !s.Enabled {
		return s
	}
	for _, p := range a.FRR.Peers {
		s.Neighbors = append(s.Neighbors, p.Address)
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	s.Standby = a.FRR.MasterOnly && a.VRRP != nil && !hasVIP(a.VRRP.Interface, a.VRRP.VIP)
	if s.Standby {
		s.Running = unitActive(ctx, "gfw-net-frr.service")
		return s
	}
	query := func(cmd string) ([]byte, error) { return queryFRR(ctx, cmd) }
	out, err := query("show daemons")
	if err == nil {
		s.Daemons = strings.Fields(string(out))
	}
	p, pe := routing.Compile(a.FRR)
	s.Running = err == nil && pe == nil
	for _, daemon := range append(p.Daemons, "zebra") {
		if !strings.Contains(" "+strings.Join(s.Daemons, " ")+" ", " "+daemon+" ") {
			s.Running = false
		}
	}
	if !s.Running {
		s.Error = "Отсутствует связь с демонами FRR"
	}
	if len(a.FRR.Peers) > 0 && s.Running {
		data, e := query("show bgp summary json")
		if e != nil || s.bgp(data) != nil {
			s.Error = "Нет сводки BGP"
		}
	}
	if view == "" {
		return s
	}
	cmd := routingCommands[view]
	if view == "received" || view == "advertised" {
		for _, n := range a.FRR.Peers {
			if n.Address == peer && pe == nil {
				af := "ipv4"
				if strings.Contains(peer, ":") {
					af = "ipv6"
				}
				suffix := "routes"
				if view == "advertised" {
					suffix = "advertised-routes"
				}
				cmd = fmt.Sprintf("show bgp %s unicast neighbors %s %s", af, peer, suffix)
			}
		}
	}
	if view == "log" {
		out, err = tool(ctx, "journalctl", "-u", "gfw-net-frr.service", "-n", "120", "--no-pager", "-o", "short-iso")
	} else if cmd != "" {
		out, err = query(cmd)
	} else {
		s.Error = "Выберите раздел и настроенного соседа"
		return s
	}
	if err != nil {
		s.Error = "Отчёт недоступен. Проверьте состояние протокола и объём таблицы"
		return s
	}
	if len(out) > 512<<10 {
		out = append(out[:512<<10], []byte("\n… показаны первые 512 КиБ")...)
	}
	var report strings.Builder
	for _, line := range strings.Split(string(out), "\n") {
		lower := strings.ToLower(line)
		if !strings.Contains(lower, "password") && !strings.Contains(lower, "md5") && !strings.Contains(lower, "key-string") {
			report.WriteString(line)
			report.WriteByte('\n')
		}
	}
	s.Output = report.String()
	return s
}
