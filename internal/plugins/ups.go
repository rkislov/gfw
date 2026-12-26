package plugins

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// UPS is a read-only NUT endpoint. Never accept arbitrary command options,
// host names, URLs or ports from either the panel or restored configuration.
type UPS struct {
	Address string `json:"address"`
	Name    string `json:"name"`
}

var upsName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)

func (u UPS) Valid() bool {
	ip, err := netip.ParseAddr(u.Address)
	return err == nil && ip.Zone() == "" && !ip.Is4In6() && (ip.IsPrivate() || ip.IsLoopback()) && upsName.MatchString(u.Name)
}

func UPSInstalled() bool {
	_, err := os.Stat("/usr/share/gfw/integrations/nut/NOTICE")
	return err == nil
}

type limitedOutput struct{ data bytes.Buffer }

func (b *limitedOutput) Write(p []byte) (int, error) {
	if b.data.Len()+len(p) > 65536 {
		return 0, errors.New("ответ NUT слишком большой")
	}
	return b.data.Write(p)
}

func (u UPS) Read(ctx context.Context) (map[string]string, error) {
	if !u.Valid() {
		return nil, errors.New("проверьте адрес сервера и имя ИБП")
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	host := u.Address
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/upsc", u.Name+"@"+host+":3493")
	cmd.Env = []string{"LC_ALL=C"}
	var out limitedOutput
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, errors.New("нет ответа от NUT. Проверьте адрес, имя ИБП и доступ к TCP 3493")
	}
	return parseUPS(out.data.String())
}

func parseUPS(text string) (map[string]string, error) {
	data := make(map[string]string)
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		if !ok || len(value) > 160 || value == "" {
			continue
		}
		switch key {
		case "ups.status", "device.model", "ups.model", "ups.load", "battery.charge", "battery.runtime", "input.voltage", "output.voltage", "battery.temperature":
			data[key] = value
		}
	}
	if data["ups.status"] == "" {
		return nil, errors.New("сервер NUT не вернул состояние ИБП")
	}
	return data, nil
}
