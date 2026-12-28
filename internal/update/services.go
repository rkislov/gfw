package update

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/rkislov/gfw/internal/proxy"
)

// Native integrations have their own release cycle. Only trusted, pinned
// binaries can be installed. Declarative mirrors cannot supply these IDs.
var exporterSHA string // digest of the package bundled with gfw-agent

var vppSHA, dpdkSHA,
	nginxSHA, haproxySHA, qemuSHA, vmwareSHA, nutSHA, ndpiSHA, frrSHA, sdwanSHA string

// Only these packages may be requested through the privileged updater.
var bundled = map[string]*string{
	"sd-wan": &sdwanSHA,
	"dpdk":   &dpdkSHA,
	"vpp":    &vppSHA,
	"nginx":  &nginxSHA, "haproxy": &haproxySHA, "prometheus": &exporterSHA,
	"qemu-guest-agent": &qemuSHA, "open-vm-tools": &vmwareSHA, "nut": &nutSHA, "ndpi": &ndpiSHA, "frr": &frrSHA,
}

func (pm packageManager) engine(id string) string {
	switch id {
	case "dpdk":
		return "dpdk-dev"
	case "prometheus", "sd-wan":
		return ""
	case "ndpi":
		if pm.ubuntu {
			return "libndpi4.2t64"
		}
		return "libndpi"
	case "nut":
		if pm.ubuntu {
			return "nut-client"
		}
	}
	return id
}

func (pm packageManager) guestUnit(id string) string {
	switch id {
	case "qemu-guest-agent":
		return "qemu-guest-agent.service"
	case "open-vm-tools":
		if pm.ubuntu {
			return "open-vm-tools.service"
		}
		return "vmtoolsd.service"
	}
	return ""
}

const guestPort = "/dev/virtio-ports/org.qemu.guest_agent.0"

func (pm packageManager) guestStatus(id string, installed bool) string {
	if id == "qemu-guest-agent" {
		if _, err := os.Stat(guestPort); err != nil {
			return "Нет канала virtio. Подключите org.qemu.guest_agent.0 в гипервизоре."
		}
	}
	if id == "open-vm-tools" {
		if vm, err := pm.run(systemctl, "show", "--property=Virtualization", "--value"); err == nil && vm != "vmware" {
			return "VMware не обнаружена."
		}
	}
	if !installed {
		return ""
	}
	active, err := pm.run(systemctl, "show", "--property=ActiveState", "--value", pm.guestUnit(id))
	if err != nil {
		return "Статус службы недоступен."
	}
	if active == "active" {
		return "Агент работает."
	}
	return "Служба " + pm.guestUnit(id) + " · " + active
}

const apt = "/usr/bin/apt-get"
const systemctl = "/usr/bin/systemctl"

type serviceTask struct {
	Running bool   `json:"running"`
	Message string `json:"message"`
	Failed  bool   `json:"failed"`
}
type serviceEntry struct {
	Status       string   `json:"status,omitempty"`
	Release      string   `json:"release"`
	ID           string   `json:"id"`
	Installed    string   `json:"installed"`
	Engine       string   `json:"engine"`
	Upgradeable  bool     `json:"upgradeable"`
	Conflict     string   `json:"conflict,omitempty"`
	Dependencies []string `json:"dependencies"`
}
type serviceView struct {
	Task    serviceTask    `json:"task"`
	Entries []serviceEntry `json:"entries"`

	Pending bool `json:"pending"`
}

type packageManager struct {
	run    func(string, ...string) (string, error)
	ubuntu bool
	dir    string
}

func (m *manager) packages() packageManager {
	return packageManager{command, m.Current.Target == "ubuntu26.04", m.dir}
}

func (pm packageManager) inventory() (map[string]string, error) {
	var out string
	var err error
	if pm.ubuntu {
		out, err = pm.run("/usr/bin/dpkg-query", "-W", "-f=${Package} ${Version} ${db:Status-Status}\\n")
	} else {
		out, err = pm.run("/usr/bin/rpm", "-qa", "--qf", "%{NAME} %{VERSION}-%{RELEASE} installed\\n")
	}
	if err != nil {
		return nil, err
	}
	pkgs := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[2] == "installed" {
			pkgs[f[0]] = f[1]
		}
	}
	if pkgs["gfw"] == "" {
		return nil, errors.New("не удалось проверить установленные пакеты GFW")
	}
	return pkgs, nil
}

func (pm packageManager) receipt(id string) string {
	return filepath.Join(pm.dir, "packages-"+id+".json")
}
func (pm packageManager) owned(id string) (map[string]string, error) {
	raw, e := os.ReadFile(pm.receipt(id))
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var deps map[string]string
	e = json.Unmarshal(raw, &deps)
	return deps, e
}

func (m *manager) serviceInfo() (serviceView, error) {
	view := serviceView{Task: m.pluginTask, Pending: m.Pending != nil}
	if view.Task.Running || view.Pending {
		return view, nil
	}
	pm := m.packages()
	pkgs, err := pm.inventory()
	if err != nil {
		return view, err
	}
	for _, id := range []string{"nginx", "haproxy", "prometheus", "qemu-guest-agent", "open-vm-tools", "nut", "ndpi", "dpdk", "vpp", "frr", "sd-wan"} {
		entry := serviceEntry{ID: id, Installed: pkgs["gfw-"+id], Engine: pkgs[pm.engine(id)], Release: m.Current.Version}
		entry.Upgradeable, entry.Conflict = pluginUpdate(m.Current, entry.Installed)
		if pm.guestUnit(id) != "" {
			entry.Status = pm.guestStatus(id, entry.Engine != "")
		}
		deps, e := pm.owned(id)
		if e != nil {
			return view, e
		}
		for name, version := range deps {
			if version == pkgs[name] {
				entry.Dependencies = append(entry.Dependencies, name)
			}
		}
		slices.Sort(entry.Dependencies)
		view.Entries = append(view.Entries, entry)
	}
	return view, nil
}

func (m *manager) startServiceTask(id string, action string, actor string) error {
	if id == "dpdk" || id == "vpp" {
		if _, err := os.Stat("/run/gfw-fast/active"); !os.IsNotExist(err) {
			return errors.New("сначала остановите ускоренный транзит GFW")
		}
	}
	if bundled[id] == nil {
		return errors.New("неизвестный плагин службы")
	}
	if m.Pending != nil || m.pluginTask.Running {
		return errors.New("дождитесь завершения операции с пакетами")
	}
	label := "Установка gfw-" + id
	if action == "/plugins/upgrade" {
		label = "Обновление gfw-" + id
	}
	if action == "/plugins/remove" {
		label = "Удаление gfw-" + id
	}
	if e := m.transition(nil, actor, label); e != nil {
		return e
	}
	m.pluginTask = serviceTask{Running: true, Message: label}
	pm := m.packages()
	platform := m.Current

	go func() {
		var msg string
		var err error
		if action == "/plugins/remove" {
			if id == "sd-wan" {
				msg, err = removeSDWAN(pm)
			} else if id == "frr" {
				msg, err = removeFRR(pm)
			} else if id == "ndpi" {
				msg, err = removeNDPI(pm)
			} else {
				msg, err = pm.remove(id)
			}
		} else {
			var path string
			path, err = pm.fetch(platform, id)
			if err == nil {
				msg, err = pm.applyPackage(id, path, platform, action == "/plugins/upgrade")
			}
		}
		if err != nil {
			msg = label + " · " + err.Error()
		}
		m.Lock()
		defer m.Unlock()
		m.pluginTask = serviceTask{Message: msg, Failed: err != nil}
		if e := m.transition(nil, actor, msg); e != nil {
			slog.Error("record plugin operation", "error", e)
		}
	}()
	return nil
}

func pluginUpdate(p Platform, installed string) (bool, string) {
	if installed == "" {
		return false, ""
	}
	old, err := parsePackage("gfw "+installed+" "+p.Arch, runtime.GOARCH)
	if err != nil || old.Target != p.Target {
		return false, "Другая платформа или неизвестная версия"
	}
	a, _ := strconv.Atoi(old.Build)
	b, _ := strconv.Atoi(p.Build)
	if old.Version == p.Version && a == b {
		return false, ""
	}
	if newer(p.Version, old.Version) || old.Version == p.Version && b > a {
		return true, ""
	}
	return false, "Установлен более новый пакет. Понижение запрещено"
}
func (pm packageManager) fetch(p Platform, id string) (string, error) {
	hash := bundled[id]
	if hash == nil || *hash == "" {
		return "", errors.New("нет встроенного пакета для этой версии GFW")
	}
	ext := ".rpm"
	if pm.ubuntu {
		ext = ".deb"
	}
	path := "/usr/share/gfw/plugins/gfw-" + id + ext
	c := Candidate{SHA: *hash, Version: p.Version, Name: "gfw-" + id + strings.TrimPrefix(p.name(p.Version), "gfw")}
	if err := verifyNamedPackage(path, c, "gfw-"+id); err != nil {
		return "", err
	}
	return path, nil
}

var depName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9+_.-]*$`)

func newDependencies(plan, plugin string, before map[string]string) ([]string, error) {
	var deps []string
	found := false
	for _, line := range strings.Split(plan, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "Remv", "Purg":
			return nil, errors.New("установка требует удаления системных пакетов")
		case "Inst":
			if len(f) >= 3 && f[1] == plugin && !found {
				found = true
				continue
			}
			if len(f) < 3 || !depName.MatchString(f[1]) || before[f[1]] != "" || strings.HasPrefix(f[2], "[") {
				return nil, errors.New("план APT затрагивает установленные пакеты. Сначала обновите ОС отдельно")
			}
			deps = append(deps, f[1])
		}
	}
	if !found {
		return nil, errors.New("APT не подтвердил установку выбранного плагина")
	}
	return deps, nil
}

// Block first-start of the distro's default server while installing its
// binaries. Never mask or stop a pre-existing service.
func (pm packageManager) install(id, path string) (string, error) {
	return pm.applyPackage(id, path, Platform{}, false)
}
func (pm packageManager) applyPackage(id, path string, p Platform, upgrade bool) (string, error) {
	plugin := "gfw-" + id
	before, e := pm.inventory()
	if e != nil {
		return "", e
	}
	owned := map[string]string{}
	if upgrade {
		ok, reason := pluginUpdate(p, before[plugin])
		if !ok {
			return "", fmt.Errorf("обновление недоступно для %s. %s", plugin, reason)
		}
		old, err := pm.owned(id)
		if err != nil {
			return "", err
		}
		for dep, ver := range old {
			if before[dep] == ver && ver != "" {
				owned[dep] = ver
			}
		}
	} else if before[plugin] != "" {
		return "", errors.New("плагин уже установлен")
	}
	args := []string{"--no-remove"}
	if pm.ubuntu {
		args = append(args, "--no-install-recommends")
	}
	args = append(args, "install", path)
	plan, e := pm.run(apt, append([]string{"-s"}, args...)...)
	if e != nil {
		return "", fmt.Errorf("проверьте доступность зависимостей в APT. %w", e)
	}
	deps, e := newDependencies(plan, plugin, before)
	if e != nil {
		return "", e
	}
	unit := id + ".service"
	masked := false
	if (proxy.ValidEngine(id) || id == "frr" || id == "vpp") && before[id] == "" {
		state, err := pm.run(systemctl, "show", "--property=LoadState", "--value", unit)
		if err != nil || state != "not-found" && state != "masked" {
			return "", errors.New("проверьте существующую службу " + unit)
		}
		if state == "not-found" {
			if _, err = pm.run(systemctl, "mask", "--runtime", unit); err != nil {
				return "", err
			}
			masked = true
		}
	}
	_, installErr := pm.run(apt, append([]string{"-y"}, args...)...)
	if masked {
		_, unmaskErr := pm.run(systemctl, "unmask", "--runtime", unit)
		if unmaskErr != nil {
			return "", unmaskErr
		}
	}
	after, e := pm.inventory()
	if e != nil {
		return "", e
	}
	if masked && after[id] != "" {
		if _, e = pm.run(systemctl, "disable", unit); e != nil {
			return "", e
		}
	}
	if p.Version != "" && after[plugin] != strings.Replace(p.Version, "-", "~", 1)+"-"+p.Build+"."+p.Target {
		return "", errors.New("APT не установил ожидаемую версию плагина")
	}
	if after[plugin] != "" {
		for _, dep := range deps {
			if after[dep] != "" {
				owned[dep] = after[dep]
			}
		}
		b, err := json.Marshal(owned)
		if err != nil {
			return "", err
		}
		if err = atomic(pm.receipt(id), b); err != nil {
			return "", err
		}
	}
	if installErr != nil {
		return "", installErr
	}
	if after[plugin] == "" || (pm.engine(id) != "" && after[pm.engine(id)] == "") {
		return "", errors.New("установка не завершена")
	}
	if proxy.ValidEngine(id) || id == "prometheus" {
		if _, e = pm.run(systemctl, "is-active", "--quiet", plugin+".service"); e != nil {
			return "", e
		}
	} else if guest := pm.guestUnit(id); guest != "" && before[id] == "" {
		// Never change startup policy on a guest agent supplied by the image.
		if id == "qemu-guest-agent" {
			if _, err := os.Stat(guestPort); err == nil {
				_, e = pm.run(systemctl, "start", "--no-block", guest)
			}
		} else if vm, err := pm.run(systemctl, "show", "--property=Virtualization", "--value"); err == nil && vm == "vmware" {
			_, e = pm.run(systemctl, "enable", "--now", guest)
		}
		if e != nil {
			return "", fmt.Errorf("пакет установлен, проверьте службу %s: %w", guest, e)
		}
	}
	if upgrade {
		return "Обновлён " + plugin + " · " + after[plugin], nil
	}
	return "Установлен " + plugin + " · " + after[plugin], nil
}

// No system-wide autoremove. Check the exact removal set against the
// native package database and let it enforce reverse dependencies again.
func (pm packageManager) erase(test bool, names []string) error {
	program, action, flag := "/usr/bin/rpm", "-e", "--test"
	if pm.ubuntu {
		program, action, flag = "/usr/bin/dpkg", "--remove", "--no-act"
	}
	args := []string{action}
	if test {
		args = []string{flag, action}
	}
	_, e := pm.run(program, append(args, names...)...)
	return e
}

func (pm packageManager) remove(id string) (string, error) {
	plugin := "gfw-" + id
	before, e := pm.inventory()
	if e != nil {
		return "", e
	}
	if before[plugin] == "" {
		return "", errors.New("плагин не установлен")
	}
	owned, e := pm.owned(id)
	if e != nil {
		return "", e
	}
	names := []string{plugin}
	if len(owned) > 0 {
		auto, err := pm.run("/usr/bin/apt-mark", "showauto")
		if err != nil {
			return "", err
		}
		automatic := strings.Fields(auto)
		stockInUse := false
		if _, ok := owned[id]; ok && (proxy.ValidEngine(id) || id == "frr" || id == "vpp") {
			active, err := pm.run(systemctl, "show", "--property=ActiveState", "--value", id+".service")
			if err != nil {
				return "", err
			}
			enabled, err := pm.run(systemctl, "show", "--property=UnitFileState", "--value", id+".service")
			if err != nil {
				return "", err
			}
			stockInUse = active != "inactive" || enabled != "disabled"
		}
		// Do not remove a NUT client that is now monitoring shutdowns independently.
		if id == "nut" && owned[pm.engine(id)] != "" {
			for _, prop := range []string{"ActiveState", "UnitFileState"} {
				state, err := pm.run(systemctl, "show", "--property="+prop, "--value", "nut-monitor.service")
				if err != nil || state != "inactive" && state != "disabled" {
					stockInUse = true
				}
			}
		}
		for name, version := range owned {
			if !stockInUse && depName.MatchString(name) && name != "gfw" && !strings.HasPrefix(name, "gfw-") && version != "" && before[name] == version && slices.Contains(automatic, name) {
				names = append(names, name)
			}
		}
		slices.Sort(names[1:])
	}
	// If an outside package needs a library, retain it. Add only groups
	// that the native solver permits, retrying after their users are removed.
	if len(names) > 1 && pm.erase(true, names) != nil {
		keep := names[1:]
		names = []string{plugin}
		for len(keep) > 0 {
			var next []string
			for _, name := range keep {
				if pm.erase(true, append(names, name)) == nil {
					names = append(names, name)
				} else {
					next = append(next, name)
				}
			}
			if len(next) == len(keep) {
				break
			}
			keep = next
		}
	}
	if e = pm.erase(true, names); e != nil {
		return "", e
	}
	if e = pm.erase(false, names); e != nil {
		return "", e
	}
	after, e := pm.inventory()
	if e != nil {
		return "", e
	}
	for _, name := range names {
		if after[name] != "" {
			return "", errors.New("не удалось удалить " + name)
		}
	}
	if e = os.Remove(pm.receipt(id)); e != nil && !os.IsNotExist(e) {
		return "", e
	}
	return "Удалены пакеты · " + strings.Join(names, ", "), nil
}
