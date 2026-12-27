package ids

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rkislov/gfw/internal/inspection"
)

const QueueNumber = 43013

type Config struct {
	CaptureThreads int  `json:"capture_threads,omitempty"`
	TLSLog         bool `json:"tls_log,omitempty"`
	// Derived from the confirmed firewall at the agent boundary, never from an IDS request.
	Profiles []inspection.Profile `json:"-"`
	ET       *Subscription        `json:"et,omitempty"`
	Passive  []string             `json:"passive,omitempty"`
	AutoET   bool                 `json:"auto_et,omitempty"`
	AutoIOC  bool                 `json:"auto_ioc,omitempty"`
	Hours    int                  `json:"update_hours,omitempty"`

	FileIOC       *FileIOC `json:"file_ioc,omitempty"`
	Mode          string   `json:"mode,omitempty"`
	FailurePolicy string   `json:"failure_policy,omitempty"`
	Enabled       bool     `json:"enabled"`
	Interfaces    []string `json:"interfaces"`
	HomeNet       []string `json:"home_net"`
	Rules         string   `json:"rules"`
}

func (c Config) Inline() bool { return c.Enabled && c.Mode == "ips" }

// Passive is the IDS-only subset of an otherwise inline configuration.
func (c Config) InlineInterfaces() []string {
	if !c.Inline() {
		return nil
	}
	if len(c.Passive) == 0 {
		return c.Interfaces
	}
	var names []string
	for _, n := range c.Interfaces {
		if !slices.Contains(c.Passive, n) {
			names = append(names, n)
		}
	}
	return names
}

func (c Config) split() (Config, Config) {
	c.Profiles = nil
	if !c.Inline() || len(c.Passive) == 0 {
		return c, Empty()
	}
	passive := c
	passive.Interfaces = c.Passive
	passive.Mode, passive.FailurePolicy, passive.Passive = "ids", "", nil
	lines := strings.Split(c.Rules, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "drop ") || strings.HasPrefix(trimmed, "drop\t") {
			lines[i] = "alert" + trimmed[4:]
		}
	}
	passive.Rules = strings.Join(lines, "\n")
	c.Interfaces, c.Passive = c.InlineInterfaces(), nil
	return c, passive
}
func Empty() Config { return Config{Interfaces: []string{}, HomeNet: []string{}} }

type Plan struct {
	CanApply bool     `json:"can_apply"`
	Checked  bool     `json:"checked"`
	Actions  []string `json:"actions"`
	Warnings []string `json:"warnings"`
}

type Status struct {
	Inspections []InspectionStatus `json:"inspections,omitempty"`
	Passive     []string           `json:"passive,omitempty"`
	ETCount     int                `json:"et_count,omitempty"`

	FileActivity    *FileActivity `json:"file_activity,omitempty"`
	FileIOCSnapshot string        `json:"file_ioc_snapshot,omitempty"`
	Mode            string        `json:"mode,omitempty"`
	Queue           *QueueStatus  `json:"queue,omitempty"`
	Running         bool          `json:"running"`
	Interfaces      []string      `json:"interfaces"`
	RuleSHA256      string        `json:"rule_sha256,omitempty"`
	Error           string        `json:"error,omitempty"`
	Dropped         uint64        `json:"dropped_events"`
}

var interfaceName = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`)
var forbiddenOption = regexp.MustCompile(`(?i)\b(dataset|datarep|lua|luajit|filestore|filemd5|filesha1|filesha256|tag|bypass)\s*[:;]`)

func Validate(c Config) error {
	if c.CaptureThreads < -1 || c.CaptureThreads > 4 {
		return errors.New("Укажите от 1 до 4 потоков захвата на интерфейс IDS")
	}
	if err := ValidateProfiles(c, c.Profiles); err != nil {
		return err
	}
	if err := c.FileIOC.Validate(); err != nil {
		return err
	}
	if c.Mode != "" && c.Mode != "ids" && c.Mode != "ips" {
		return errors.New("Выберите режим IDS или IPS")
	}
	if c.Mode == "ips" {
		if c.FailurePolicy != "open" && c.FailurePolicy != "closed" {
			return errors.New("Выберите поведение IPS при недоступности и переполнении очереди")
		}
	} else if c.FailurePolicy != "" {
		return errors.New("Политика отказа применяется только в режиме IPS")
	}
	if len(c.Interfaces) > 4 || len(c.HomeNet) > 64 || len(c.Rules) > 256<<10 || !utf8.ValidString(c.Rules) {
		return errors.New("IDS: до 4 интерфейсов, 64 подсетей HOME_NET и 256 КиБ правил UTF-8")
	}
	seen := make(map[string]bool)
	for _, name := range c.Interfaces {
		if !interfaceName.MatchString(name) || name == "lo" || seen[name] {
			return errors.New("IDS: интерфейсы должны быть уникальными, loopback исключён")
		}
		seen[name] = true
	}
	if len(c.Passive) > 0 && (c.Mode != "ips" || len(c.Passive) >= len(c.Interfaces)) {
		return errors.New("Укажите отдельные интерфейсы IDS и IPS")
	}
	for _, name := range c.Passive {
		if !seen[name] {
			return errors.New("Недопустимый или повторный интерфейс IDS")
		}
		delete(seen, name)
	}
	if c.AutoET && c.ET == nil || c.AutoIOC && c.FileIOC == nil {
		return errors.New("Сначала выберите категории ET или снимок файловых IOC для автообновления")
	}
	if c.Hours < 0 || c.Hours > 168 || (c.AutoET || c.AutoIOC) && c.Hours == 0 {
		return errors.New("Интервал обновления должен быть от 1 до 168 часов")
	}
	if c.ET != nil {
		if !ValidSource(c.ET.Source) || len(c.ET.Categories) == 0 || len(c.ET.Packed) == 0 || len(c.ET.Packed) > 16<<20 || c.ET.Count <= 0 || len(c.ET.Digest) != 64 {
			return errors.New("ET: загрузите каталог и выберите категории")
		}
		for name, action := range c.ET.Categories {
			if !categoryFile.MatchString(name+".rules") || action != "alert" && action != "drop" {
				return errors.New("ET: некорректная категория или действие")
			}
		}
	}
	for _, subnet := range c.HomeNet {
		p, err := netip.ParsePrefix(subnet)
		if err != nil || p != p.Masked() || p.Addr().Is4In6() {
			return errors.New("IDS: HOME_NET принимает IPv4/IPv6 CIDR без битов хоста")
		}
	}
	count := 0
	for i, raw := range strings.Split(c.Rules, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		count++
		if count > 2048 || len(line) > 8192 {
			return errors.New("IDS: до 2048 правил, по одному правилу на строку до 8192 байт")
		}
		fields := strings.Fields(line)
		if (fields[0] != "alert" && (c.Mode != "ips" || fields[0] != "drop")) || strings.HasSuffix(line, "\\") ||
			forbiddenOption.MatchString(line) || (c.FileIOC != nil && reservedFileSID(line)) ||
			strings.ContainsFunc(line, func(r rune) bool { return r != '\t' && unicode.IsControl(r) }) {
			return fmt.Errorf("IDS: строка %d допустимы alert для IDS, alert и drop для IPS, без файлов, скриптов и обхода проверки", i+1)
		}
	}
	if c.Enabled {
		if len(c.Interfaces) == 0 {
			return errors.New("IDS: выберите хотя бы один интерфейс наблюдения")
		}
		if len(c.HomeNet) == 0 {
			return errors.New("IDS: укажите хотя бы одну защищаемую подсеть HOME_NET")
		}
		if count == 0 && c.FileIOC == nil && c.ET == nil {
			return errors.New("Выберите категории ET, снимок в поле «Файловые IOC» или добавьте сигнатуру на вкладке «Правила и IOC».")
		}
	}
	return nil
}

func RuleHash(c Config) string {
	text := c.Rules
	if c.ET != nil {
		text += fmt.Sprintf("\x00%x:%t", sha256.Sum256(c.ET.Packed), c.Inline())
	}
	if c.FileIOC != nil {
		text += "\x00" + c.FileIOC.Snapshot
	}
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func Preview(c Config) Plan {
	p := Plan{
		Actions:  []string{"Остановить управляемый Suricata"},
		Warnings: []string{"Пассивный AF_PACKET создаёт алерты. Правила фильтрации и доступ через LAN действуют независимо."},
	}
	if c.Enabled {
		p.Actions = []string{
			"Запустить Suricata IDS на " + strings.Join(c.Interfaces, ", "),
			"HOME_NET " + strings.Join(c.HomeNet, ", "),
			"SHA-256 правил " + RuleHash(c),
		}
	}
	if c.Inline() {
		p.Actions[0] = "Проверять разрешённый firewall транзит в обоих направлениях на " + strings.Join(c.InlineInterfaces(), ", ")
		if len(c.Passive) > 0 {
			p.Actions = append(p.Actions, "Только IDS на "+strings.Join(c.Passive, ", "))
		}
		p.Warnings = []string{"NFQUEUE применяется только к транзиту. Доступ к панели через LAN вне очереди."}
		if c.FailurePolicy == "open" {
			p.Warnings = append(p.Warnings, "Без слушателя или при заполнении очереди новый трафик может пройти без проверки. При закрытии сокета ожидающие пакеты могут быть потеряны.")
		} else {
			p.Warnings = append(p.Warnings, "Без слушателя или при заполнении очереди выбранный транзит блокируется.")
		}
	}
	if c.Enabled && c.ET != nil {
		p.Actions = append(p.Actions, fmt.Sprintf("%s · категорий %d, сигнатур %d", c.ET.Source, len(c.ET.Categories), c.ET.Count))
		if c.ET.Dependencies != nil && *c.ET.Dependencies > 0 {
			p.Actions = append(p.Actions, fmt.Sprintf("Из них вспомогательных правил flowbits без оповещений и блокировок — %d", *c.ET.Dependencies))
		}
	}
	if c.Enabled && c.FileIOC != nil {
		p.Actions = append(p.Actions, fmt.Sprintf("Файловые IOC HTTP: %d хэшей, снимок %s", c.FileIOC.Count(), c.FileIOC.Snapshot))
	}
	return p
}

type QueueStatus struct {
	PortID        uint64 `json:"-"`
	Waiting       uint64 `json:"waiting"`
	KernelDropped uint64 `json:"kernel_dropped"`
	UserDropped   uint64 `json:"user_dropped"`
}

type Backend interface {
	Prepare(Config) (Plan, error)
	Activate(Config) error
	Verify(Config) error
	Status() Status
	Alerts(int, int64) ([]Alert, error)
	Logs() []string
	Close() error
}
