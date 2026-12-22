package netdiag

import (
	"errors"
	"net"
	"strconv"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const maxRows = 8192

var neighborStates = map[int]string{0: "NONE", 1: "INCOMPLETE", 2: "REACHABLE", 4: "STALE", 8: "DELAY", 16: "PROBE", 32: "FAILED", 64: "NOARP", 128: "PERMANENT"}

var routeTypes = map[int]string{1: "unicast", 2: "local", 3: "broadcast", 5: "multicast", 6: "blackhole", 7: "unreachable", 8: "prohibit", 9: "throw"}

func tables(out *Result) error {
	list, err := net.Interfaces()
	if err != nil {
		return errors.New("Не удалось получить интерфейсы")
	}
	names := map[int]string{}
	for _, link := range list {
		names[link.Index] = link.Name
		if out.Request.Tool == "interfaces" || out.Request.Tool == "report" {
			i := Interface{Name: link.Name, Up: link.Flags&net.FlagUp != 0, MTU: link.MTU}
			addrs, e := link.Addrs()
			if e != nil {
				out.Warnings = append(out.Warnings, "Нет данных об адресах "+link.Name)
			}
			for _, a := range addrs {
				i.Addresses = append(i.Addresses, a.String())
			}
			out.Interfaces = append(out.Interfaces, i)
		}
	}
	name := func(idx int) string {
		if idx != 0 && names[idx] == "" {
			return "#" + strconv.Itoa(idx)
		}
		return names[idx]
	}
	if out.Request.Tool == "neighbors" || out.Request.Tool == "report" {
	neighbors:
		for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
			rows, e := netlink.NeighList(0, family)
			if e != nil {
				out.Warnings = append(out.Warnings, "Не удалось получить таблицу соседей "+familyName(family))
				continue
			}
			for _, n := range rows {
				if len(out.Neighbors) >= maxRows {
					out.Warnings = append(out.Warnings, "Показаны первые 8192 соседа")
					break neighbors
				}
				if n.IP == nil {
					continue
				}
				state := neighborStates[n.State]
				if state == "" {
					state = strconv.Itoa(n.State)
				}
				out.Neighbors = append(out.Neighbors, Neighbor{name(n.LinkIndex), n.IP.String(), n.HardwareAddr.String(), state})
			}
		}
	}
	if out.Request.Tool == "routes" || out.Request.Tool == "report" {
		truncated := false
		for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
			err := netlink.RouteListFilteredIter(family, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE, func(r netlink.Route) bool {
				prefix := "0.0.0.0/0"
				if family == unix.AF_INET6 {
					prefix = "::/0"
				}
				if r.Dst != nil {
					prefix = r.Dst.String()
				}
				kind := routeTypes[r.Type]
				if kind == "" {
					kind = strconv.Itoa(r.Type)
				}
				add := func(idx int, gw net.IP) bool {
					if len(out.Routes) >= maxRows {
						truncated = true
						return false
					}
					row := Route{Destination: prefix, Interface: name(idx), Table: r.Table, Metric: r.Priority, Protocol: r.Protocol.String(), Type: kind}
					if gw != nil {
						row.Gateway = gw.String()
					}
					out.Routes = append(out.Routes, row)
					return true
				}
				if len(r.MultiPath) == 0 {
					return add(r.LinkIndex, r.Gw)
				}
				for _, path := range r.MultiPath {
					if !add(path.LinkIndex, path.Gw) {
						return false
					}
				}
				return true
			})
			if err != nil {
				out.Warnings = append(out.Warnings, "Таблица маршрутов "+familyName(family)+" может быть неполной")
			}
			if truncated {
				out.Warnings = append(out.Warnings, "Показаны первые 8192 маршрута")
				break
			}
		}
	}
	return nil
}
func familyName(family int) string {
	if family == unix.AF_INET {
		return "IPv4"
	}
	return "IPv6"
}
