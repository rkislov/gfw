// Package policy validates a deliberately small, explicit firewall model.
// Compilation never applies the resulting rules to the operating system.
package policy

import (
	"errors"
	"fmt"
	"github.com/rkislov/gfw/internal/traffic"
	"net/netip"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rkislov/gfw/internal/feed"
	"github.com/rkislov/gfw/internal/inspection"
	"github.com/rkislov/gfw/internal/l7"
)

type Rule struct {
	AccessGroup       string              `json:"access_group,omitempty"`
	Gateway           string              `json:"gateway,omitempty"`
	L7                *l7.Policy          `json:"l7,omitempty"`
	SourceInvert      bool                `json:"source_invert,omitempty"`
	DestinationInvert bool                `json:"destination_invert,omitempty"`
	HTTPS             *inspection.HTTPS   `json:"https,omitempty"`
	Inspection        *inspection.Profile `json:"inspection,omitempty"`
	Groups            []string            `json:"groups,omitempty"`
	Separator         string              `json:"separator,omitempty"`
	Limits            *Limits             `json:"limits,omitempty"`
	Schedule          *Schedule           `json:"schedule,omitempty"`
	FastPath          bool                `json:"fast_path,omitempty"`
	LogMode           string              `json:"log_mode,omitempty"`
	LogRequired       bool                `json:"log_required,omitempty"`
	SourceZone        string              `json:"source_zone,omitempty"`
	DestinationZone   string              `json:"destination_zone,omitempty"`
	SourceGroup       string              `json:"source_group,omitempty"`
	DestinationGroup  string              `json:"destination_group,omitempty"`
	Service           string              `json:"service,omitempty"`
	ID                string              `json:"id"`
	Name              string              `json:"name"`
	Chain             string              `json:"chain"`
	Family            string              `json:"family"`
	Source            string              `json:"source"`
	Destination       string              `json:"destination"`
	Protocol          string              `json:"protocol"`
	DestinationPort   int                 `json:"destination_port"`
	Action            string              `json:"action"`
	Enabled           bool                `json:"enabled"`
}

type Config struct {
	AuditLocal     bool           `json:"audit_local,omitempty"`
	AuditTickets   bool           `json:"audit_tickets,omitempty"`
	PacketAudit    bool           `json:"packet_audit,omitempty"`
	Quarantine     *Quarantine    `json:"quarantine,omitempty"`
	Flowtable      *FlowConfig    `json:"flowtable,omitempty"`
	SecurityFeed   *feed.Filter   `json:"security_feed,omitempty"`
	Stateful       bool           `json:"stateful"`
	Zones          []Zone         `json:"zones"`
	AddressGroups  []AddressGroup `json:"address_groups"`
	ServiceGroups  []ServiceGroup `json:"service_groups"`
	NAT            []NAT          `json:"nat"`
	DefaultInput   string         `json:"default_input"`
	DefaultForward string         `json:"default_forward"`
	Rules          []Rule         `json:"rules"`
}

func Default() Config {
	return Config{DefaultInput: "drop", DefaultForward: "drop", Rules: []Rule{}, Stateful: true, Zones: []Zone{{ID: "lan", Name: "LAN", Kind: "lan", Interfaces: []string{}}, {ID: "wan", Name: "WAN", Kind: "wan", Interfaces: []string{}}, {ID: "dmz", Name: "DMZ", Kind: "dmz", Interfaces: []string{}}, {ID: "vpn", Name: "VPN", Kind: "vpn", Interfaces: []string{}}}, AddressGroups: []AddressGroup{}, ServiceGroups: []ServiceGroup{}, NAT: []NAT{}}
}

var identifier = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

func validCaption(value string, length int) bool {
	return value != "" && strings.TrimSpace(value) == value && utf8.RuneCountInString(value) <= length && strings.IndexFunc(value, unicode.IsControl) == -1
}

func Validate(c Config) error { return validateRules(c, 10000) }

// The post-NAT VPP ACL is a separate, bounded list, never a Linux policy.
func ValidateEgress(c Config) error { return validateRules(c, 50000) }

// Direct VPP has two independently bounded legs. Split only after validation.
const DirectLegLimit = 262144

func ValidateDirect(c Config) error { return validateRules(c, 2*DirectLegLimit) }

func validateRules(c Config, limit int) error {
	if c.AuditLocal && !c.PacketAudit {
		return errors.New("наблюдение за подключениями к шлюзу требует аудита")
	}
	if c.AuditTickets && !c.PacketAudit {
		return errors.New("метки пакетов требуют строгого аудита")
	}
	if c.PacketAudit {
		if !c.Stateful || c.Flowtable != nil {
			return errors.New("аудит пакетов требует stateful и выключенного flowtable")
		}
		for _, r := range c.Rules {
			if r.Enabled && r.Chain == "forward" && (r.FastPath || r.LogMode != "") {
				return fmt.Errorf("аудит требует полного журнала и отключения ускорения для правила %s", r.ID)
			}
		}
	}
	if err := c.validateQuarantine(); err != nil {
		return err
	}
	if err := c.SecurityFeed.Validate("ip"); err != nil {
		return err
	}
	if c.Rules == nil {
		return errors.New("rules должен быть JSON-массивом, в том числе пустым")
	}
	if c.DefaultInput != "drop" || c.DefaultForward != "drop" {
		return errors.New("базовая политика input/forward должна быть drop")
	}
	if len(c.Rules) > limit {
		return fmt.Errorf("не более %d правил", limit)
	}
	ids := map[string]bool{}
	for i, r := range c.Rules {
		if r.AccessGroup != "" {
			validZone := false
			for _, z := range c.Zones {
				if z.ID == r.SourceZone && (z.Kind == "lan" || z.Kind == "vpn" || z.Kind == "dmz") {
					validZone = true
				}
			}
			if !c.Stateful || !accessName.MatchString(r.AccessGroup) || !validZone || r.Chain != "forward" || r.Action != "accept" || r.FastPath || r.HTTPS != nil || r.Gateway != "" || r.Family != "ipv4" && r.Family != "ipv6" || c.DefaultForward != "drop" {
				return fmt.Errorf("правило %d: группе нужен контроль состояния и разрешённый транзит IPv4 или IPv6 из LAN, VPN или DMZ без Fast Path, HTTPS-прокси и выбора WAN, с запретом транзита по умолчанию", i+1)
			}
		}
		if err := validateGateway(c, r); err != nil {
			return fmt.Errorf("правило %d: %w", i+1, err)
		}
		if err := validateLogging(c, r); err != nil {
			return fmt.Errorf("правило %d: %w", i+1, err)
		}
		if err := validateL7(c, r); err != nil {
			return fmt.Errorf("правило %d: %w", i+1, err)
		}
		if err := validateInspection(c, r); err != nil {
			return fmt.Errorf("правило %d: %w", i+1, err)
		}
		if err := validateLimits(c, r); err != nil {
			return fmt.Errorf("правило %d: %w", i+1, err)
		}
		if err := r.Schedule.Validate(); err != nil {
			return fmt.Errorf("правило %d: %w", i+1, err)
		}
		if r.Schedule != nil && r.Schedule.ResetStates && (r.Action != "accept" || !c.Stateful) {
			return fmt.Errorf("правило %d: сброс состояний требует разрешающего правила и stateful", i+1)
		}
		if r.Schedule != nil && r.FastPath {
			return fmt.Errorf("правило %d: ускорение несовместимо с расписанием", i+1)
		}
		fail := func(s string) error { return fmt.Errorf("правило %d: %s", i+1, s) }
		if r.SourceInvert && r.Source == "" && r.SourceGroup == "" {
			return fail("для «НЕ» в поле «Откуда» выберите группу или укажите IP/CIDR")
		}
		if r.DestinationInvert && r.Destination == "" && r.DestinationGroup == "" {
			return fail("для «НЕ» в поле «Куда» выберите группу или укажите IP/CIDR")
		}
		if r.Separator != "" && !validCaption(r.Separator, 100) {
			return fail("укажите до 100 символов в заголовке разделителя")
		}
		if len(r.Groups) > 8 {
			return fail("можно выбрать до 8 групп")
		}
		seen := map[string]bool{}
		for _, group := range r.Groups {
			key := strings.ToLower(group)
			if !validCaption(group, 40) || strings.Contains(group, ",") || seen[key] {
				return fail("нужны разные имена групп до 40 символов без запятых")
			}
			seen[key] = true
		}
		if !identifier.MatchString(r.ID) || ids[r.ID] {
			return fail("нужен уникальный ID из букв, цифр, _ и -")
		}
		ids[r.ID] = true
		if len(r.Name) == 0 || len(r.Name) > 200 {
			return fail("имя должно содержать 1–200 байт")
		}
		if r.Chain != "input" && r.Chain != "forward" && r.Chain != "output" {
			return fail("неизвестное направление трафика")
		}
		if r.Family != "any" && r.Family != "ipv4" && r.Family != "ipv6" {
			return fail("неизвестное семейство")
		}
		if r.Protocol != "any" && r.Protocol != "tcp" && r.Protocol != "udp" && r.Protocol != "icmp" && r.Protocol != "icmpv6" && r.Protocol != "vrrp" && r.Protocol != "ospf" {
			return fail("неизвестный протокол")
		}
		if ((r.Protocol == "icmp" || r.Protocol == "vrrp") && r.Family != "ipv4") || (r.Protocol == "icmpv6" && r.Family != "ipv6") {
			return fail("Проверьте семейство IP для ICMP или VRRP")
		}
		if r.Action != "accept" && r.Action != "drop" && r.Action != "reject" {
			return fail("неизвестное действие")
		}
		if r.DestinationPort < 0 || r.DestinationPort > 65535 {
			return fail("порт должен быть в диапазоне 1–65535 или 0 (любой)")
		}
		if r.DestinationPort != 0 && r.Protocol != "tcp" && r.Protocol != "udp" {
			return fail("порт допустим только для TCP/UDP")
		}
		for side, s := range []string{r.Source, r.Destination} {
			if s == "" {
				continue
			}
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return fail("адрес должен быть IP/CIDR")
			}
			if r.Family == "any" {
				return fail("для IP/CIDR выберите семейство")
			}
			if (p.Addr().Is4() && r.Family != "ipv4") || (!p.Addr().Is4() && r.Family != "ipv6") {
				return fail("CIDR не соответствует семейству")
			}
			if p.Bits() == 0 && (side == 0 && r.SourceInvert || side == 1 && r.DestinationInvert) {
				return fail("инверсия сети /0 исключает все адреса")
			}
			if p != p.Masked() {
				return fail("CIDR содержит биты хоста; укажите адрес сети")
			}
		}
	}
	if err := validateObjects(c); err != nil {
		return err
	}
	return validateFlow(c)
}

const Owner = "gfw-managed-v1"

type Safety struct {
	LANInterface   string `json:"lan_interface"`
	ManagementPort int    `json:"management_port"`
}

func (s Safety) Validate() error {
	if !regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`).MatchString(s.LANInterface) || s.ManagementPort < 1 || s.ManagementPort > 65535 {
		return errors.New("нужны LAN-интерфейс и порт управления 1–65535")
	}
	return nil
}

// Compile is an offline preview without a host's protected management rule.
func Compile(c Config) (string, error) {
	return compile(c, nil, nil, 1)
}

// CompileManaged always inserts root-configured management protection before
// user rules. Neither a policy nor the web client can disable or reorder it.
func CompileManaged(c Config, safety Safety) (string, error) {
	if err := safety.Validate(); err != nil {
		return "", err
	}
	return compile(c, &safety, nil, 1)
}

func CompileLogged(c Config, safety Safety, revision int64) (string, error) {
	return CompileLoggedQueues(c, safety, revision, 1)
}

// CompileLoggedQueues accepts a trusted runtime queue count. The count is
// never taken from an imported policy or from a web request.
func CompileLoggedQueues(c Config, safety Safety, revision int64, lanes int) (string, error) {
	if lanes < 1 || lanes > traffic.MaxPacketLanes || (lanes > 1 && !c.PacketAudit) {
		return "", errors.New("invalid strict audit queue count")
	}
	if err := safety.Validate(); err != nil {
		return "", err
	}
	return compile(c, &safety, &revision, lanes)
}

var accessName = regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")

func AccessSet(r Rule) string { return symbol("portal", r.Family+"/"+r.AccessGroup) }
