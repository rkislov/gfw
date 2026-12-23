package netconfig

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// VRRP binds a floating address to a pair of existing, distinct on-link hosts.
type VRRP struct {
	Interface string `json:"interface"`
	Local     string `json:"local"`
	Peer      string `json:"peer"`
	VIP       string `json:"vip"`
	ID        int    `json:"vrid"`
	Priority  int    `json:"priority"`
}

func (v VRRP) validate() error {
	prefix, err := netip.ParsePrefix(v.Local)
	if err != nil || !prefix.Addr().Is4() || prefix.Bits() > 29 || prefix.String() != v.Local ||
		!Name.MatchString(v.Interface) || len(v.Interface) > 9 || strings.Contains(v.Interface, ":") || v.Interface == "lo" ||
		v.ID < 1 || v.ID > 255 || v.Priority < 1 || v.Priority > 254 {
		return errors.New("VRRP требует интерфейс до 9 символов, локальный IPv4 с маской до /29, VRID 1–255 и приоритет 1–254")
	}
	seen := map[netip.Addr]bool{}
	for _, ip := range []string{prefix.Addr().String(), v.Peer, v.VIP} {
		a, e := netip.ParseAddr(ip)
		if e != nil || !a.IsGlobalUnicast() || !prefix.Contains(a) || !prefix.Contains(a.Next()) || a == prefix.Masked().Addr() || seen[a] {
			return errors.New("укажите три разных адреса узлов одной сети IPv4")
		}
		seen[a] = true
	}
	return nil
}
func (v VRRP) checkLinks(links map[string]Link) error {
	l, ok := links[v.Interface]
	if !ok || !l.Up || !slices.Contains(l.Addresses, v.Local) || slices.Contains(l.VirtualIPs, v.Local) {
		return errors.New("VRRP требует действующий основной адрес выбранного интерфейса")
	}
	for _, link := range links {
		for _, cidr := range link.Addresses {
			ip, _, _ := strings.Cut(cidr, "/")
			if ip == v.VIP || ip == v.Peer {
				return errors.New("VRRP: виртуальный адрес или адрес соседа уже назначен локально")
			}
		}
	}
	return nil
}
func (v VRRP) daemon() daemon {
	local, _, _ := strings.Cut(v.Local, "/")
	body := fmt.Sprintf(`global_defs {
 router_id GFW_%d
}
vrrp_instance GFW {
 state BACKUP
 interface %s
 virtual_router_id %d
 priority %d
 advert_int 1
 version 3
 unicast_src_ip %s
 check_unicast_src
 unicast_peer {
  %s min_ttl 255 max_ttl 255
 }
 virtual_ipaddress {
  %s/32 dev %s label %s:gfwha
 }
}
`, v.ID, v.Interface, v.ID, v.Priority, local, v.Peer, v.VIP, v.Interface, v.Interface)
	return daemon{"vrrp", "keepalived", body, []string{"-n", "-P", "-l", "-f", runDir + "/vrrp.conf", "-p", runDir + "/ha.pid", "-r", runDir + "/ha-child.pid"}}
}

// VRRPStatus checks only the unit owned by GFW. Absence of the VIP is
// expected on standby and must not trigger service recovery.
func (v VRRP) VRRPStatus() (bool, string) {
	ok, _, detail := v.VRRPState()
	return ok, detail
}
func (v VRRP) VRRPState() (bool, bool, string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if !unitActive(ctx, v.daemon().unit()) {
		return false, false, "Служба keepalived недоступна"
	}
	iface, e := net.InterfaceByName(v.Interface)
	if e != nil || iface.Flags&net.FlagUp == 0 {
		return false, false, "Интерфейс недоступен"
	}
	addresses, e := iface.Addrs()
	if e != nil {
		return false, false, "Не удалось проверить адреса"
	}
	local, active := false, false
	for _, a := range addresses {
		p, e := netip.ParsePrefix(a.String())
		if e != nil {
			continue
		}
		if p.String() == v.Local {
			local = true
		}
		if p.Addr().String() == v.VIP {
			active = true
		}
	}
	if !local {
		return false, false, "Нет основного адреса VRRP"
	}
	if active {
		return true, true, "Общий адрес на этом узле"
	}
	return true, false, "Служба работает, общий адрес отсутствует на этом узле"
}
