package policy

import (
	"errors"
	"slices"
	"strings"
)

// These definitions exist independently of a user's draft. Only objects
// referenced by rules need a snapshot in the portable policy.
const SystemPrefix = "gfw-sys-"

type NetworkList struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Note string `json:"note"`
}

var SystemLists = []NetworkList{
	{"rkn", "Список блокировок РКН", "IP и CIDR из реестра BlockedIn"},
	{"local", "Локальные сети", "Частные, loopback и link-local сети без CGNAT"},
	{"telegram", "Telegram", "Официальные сети и маршруты BGP"},
	{"google", "Google", "Включает облачные сервисы и сети YouTube"},
	{"youtube", "YouTube", "Часть сетей используется другими сервисами Google"},
	{"rutube", "RUTUBE", "Сети и узлы RUTUBE"},
	{"max", "MAX", "Возможны пересечения с Mail.ru и ОК"},
	{"yandex", "Яндекс", "Сети и узлы Яндекса"},
	{"mailru", "Mail.ru", "Возможны пересечения с MAX и ОК"},
	{"vk", "ВКонтакте", "Сети и узлы ВКонтакте"},
	{"whatsapp", "WhatsApp", "Включает общую инфраструктуру Meta"},
	{"discord", "Discord", "Возможны пересечения с i3D и CDN"},
	{"github", "GitHub", "GitHub Meta и адреса хостов"},
}
var SystemServices = []ServiceGroup{
	{"gfw-sys-http", "HTTP", "tcp", []string{"80"}},
	{"gfw-sys-https", "HTTPS", "tcp", []string{"443"}},
	{"gfw-sys-dns", "DNS", "tcp_udp", []string{"53"}},
	{"gfw-sys-dhcp", "DHCPv4", "udp", []string{"67-68"}},
	{"gfw-sys-dhcp6", "DHCPv6", "udp", []string{"546-547"}},
	{"gfw-sys-bgp", "BGP", "tcp", []string{"179"}},
	{"gfw-sys-bfd", "BFD (single hop)", "udp", []string{"3784"}},
	{"gfw-sys-rip", "RIPv2", "udp", []string{"520"}},
	{"gfw-sys-ripng", "RIPng", "udp", []string{"521"}},
	{"gfw-sys-ntp", "NTP", "udp", []string{"123"}},
	{"gfw-sys-ssh", "SSH", "tcp", []string{"22"}},
	{"gfw-sys-quic", "HTTP/3 (QUIC)", "udp", []string{"443"}},
	{"gfw-sys-dot", "DNS over TLS", "tcp", []string{"853"}},
	{"gfw-sys-smtp", "SMTP", "tcp", []string{"25"}},
	{"gfw-sys-submission", "SMTP Submission", "tcp", []string{"465", "587"}},
	{"gfw-sys-imaps", "IMAPS", "tcp", []string{"993"}},
	{"gfw-sys-pop3s", "POP3S", "tcp", []string{"995"}},
	{"gfw-sys-ldap", "LDAP", "tcp", []string{"389"}},
	{"gfw-sys-ldaps", "LDAPS", "tcp", []string{"636"}},
	{"gfw-sys-smb", "SMB", "tcp", []string{"445"}},
	{"gfw-sys-rdp", "RDP", "tcp_udp", []string{"3389"}},
	{"gfw-sys-snmp", "SNMP", "udp", []string{"161"}},
	{"gfw-sys-syslog", "Syslog", "udp", []string{"514"}},
	{"gfw-sys-wg", "WireGuard", "udp", []string{"51820"}},
	{"gfw-sys-openvpn", "OpenVPN", "udp", []string{"1194"}},
	{"gfw-sys-ike", "IPsec (IKE и NAT-T)", "udp", []string{"500", "4500"}},
}

var errSystemObject = errors.New("Встроенные группы доступны только для чтения. Создайте копию для изменения")

func checkSystemService(g ServiceGroup) error {
	if !strings.HasPrefix(g.ID, SystemPrefix) {
		return nil
	}
	for _, v := range SystemServices {
		if g.ID == v.ID && g.Name == v.Name && g.Protocol == v.Protocol && slices.Equal(g.Ports, v.Ports) {
			return nil
		}
	}
	return errSystemObject
}

func (l NetworkList) URL() string {
	return "https://feed.kislovs.ru/feeds/v1/networks/" + l.ID + ".txt"
}
func (l NetworkList) GroupID(family string) string { return SystemPrefix + l.ID + "-" + family }

func checkSystemAddress(g AddressGroup) error {
	if !strings.HasPrefix(g.ID, SystemPrefix) {
		return nil
	}
	if len(g.Sources) != 1 || len(g.Networks) != 0 {
		return errSystemObject
	}
	s := g.Sources[0]
	for _, v := range SystemLists {
		if g.ID == v.GroupID(g.Family) && g.Name == v.Name+" · "+"IP"+strings.TrimPrefix(g.Family, "ip") && s.Kind == "https" && s.Name == v.URL() && s.IntervalMinutes == 360 {
			return nil
		}
	}
	return errSystemObject
}
