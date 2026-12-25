package tuning

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Only tune round-robin tables that ethtool -X equal can fully restore.
// Keep the RSS key out of the API, logs and rollback journal.
func regularRSS(raw string) (int, error) {
	var table []int
	for _, line := range strings.Split(raw, "\n") {
		left, right, ok := strings.Cut(line, ":")
		start, e := strconv.Atoi(strings.TrimSpace(left))
		if !ok || e != nil {
			continue
		}
		if start != len(table) {
			return 0, errors.New("неполная таблица RSS")
		}
		for _, s := range strings.Fields(right) {
			n, e := strconv.Atoi(s)
			if e != nil || n < 0 || n > 8191 {
				return 0, errors.New("неверная таблица RSS")
			}
			table = append(table, n)
		}
	}
	if len(table) == 0 {
		return 0, errors.New("нет таблицы RSS")
	}
	count := 0
	for _, id := range table {
		count = max(count, id+1)
	}
	for i, id := range table {
		if id != i%count {
			return 0, errors.New("нестандартное распределение RSS")
		}
	}
	return count, nil
}
func tool(n, flag string, args ...string) ([]byte, error) {
	path, e := exec.LookPath("ethtool")
	if e != nil || !filepath.IsAbs(path) || strings.HasPrefix(n, "-") {
		return nil, errors.New("ethtool недоступен")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, append([]string{flag, n}, args...)...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/usr/sbin"}
	return cmd.Output()
}

type feature struct{ Active, Writable bool }

func features(n string) (map[string]feature, error) {
	b, e := tool(n, "-k")
	if e != nil {
		return nil, e
	}
	fs := map[string]feature{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), ":")
		f := strings.Fields(v)
		if len(f) > 0 && (f[0] == "on" || f[0] == "off") {
			fs[k] = feature{f[0] == "on", len(f) == 1}
		}
	}
	return fs, nil
}
func rss(n, value string) (string, error) {
	if value != "" {
		v, e := strconv.Atoi(value)
		if e != nil || v < 1 || v > 8192 {
			return "", errors.New("недопустимое число очередей")
		}
		_, e = tool(n, "-X", "equal", value)
		return "", e
	}
	out, e := tool(n, "-x")
	if e != nil {
		return "", e
	}
	v, e := regularRSS(string(out))
	return strconv.Itoa(v), e
}
