package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/rkislov/gfw/internal/backup"
	"github.com/rkislov/gfw/internal/monitor"
	"github.com/rkislov/gfw/internal/netconfig"
	"github.com/rkislov/gfw/internal/plugins"
	"github.com/rkislov/gfw/internal/policy"
	"golang.org/x/sys/unix"
)

func spaceCheck(dir string) monitor.Check {
	var fs unix.Statfs_t
	if dir == "" || unix.Statfs(dir, &fs) != nil || fs.Blocks == 0 {
		return monitor.Probe("panel-disk", "Раздел данных GFW", true, false, "Не удалось измерить свободное место")
	}
	free := uint64(fs.Bavail) * uint64(fs.Bsize)
	return monitor.Probe("panel-disk", "Раздел данных GFW", true, free >= 1<<30, fmt.Sprintf("Свободно %.2f ГиБ (%.1f %%) · порог 1 ГиБ", float64(free)/(1<<30), 100*float64(fs.Bavail)/float64(fs.Blocks)))
}
func (s *Server) archiveCheck(ctx context.Context) monitor.Check {
	c := monitor.Probe("archives", "Резервные копии", true, false, "Служба резервирования недоступна")
	if s.backups == nil {
		return c
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://backup/state", nil)
	req.Header.Set("X-GFW-Actor", "system")
	resp, err := s.backups.Do(req)
	if err != nil {
		return c
	}
	defer resp.Body.Close()
	var view backup.View
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&view) != nil {
		return c
	}
	return archiveStatus(view, time.Now())
}

func archiveStatus(view backup.View, now time.Time) monitor.Check {
	c := monitor.Probe("archives", "Резервные копии", true, false, "")
	switch {
	case view.Pending != nil:
		c.Detail = "Восстановление ещё не подтверждено"
	case view.LastError != "":
		c.Detail = "Проверьте ошибку в истории резервирования"
	case view.Schedule.Minutes > 0 && (view.Schedule.Next.IsZero() || now.Sub(view.Schedule.Next) > 5*time.Minute):
		c.Detail = "Просрочен запуск копирования по расписанию. Проверьте службу резервирования"
	case len(view.Entries) == 0:
		c.Detail = "Создайте первую копию"
	case view.Entries[0].Created.IsZero() || view.Entries[0].Created.After(now.Add(5*time.Minute)):
		c.Detail = "Проверьте время создания последней копии и часы шлюза"
	default:
		c.State = "ok"
		c.Detail = fmt.Sprintf("Копий %d · последняя %s UTC", len(view.Entries), view.Entries[0].Created.UTC().Format("02.01.2006 15:04"))
		if view.Schedule.Minutes == 0 && !view.Schedule.Changes {
			c.Detail += " · автоматические копии отключены"
		}
	}
	return c
}

// Report only the result, never filesystem paths or credential contents.
func privateCredentials(dir string) bool {
	if dir == "" {
		return false
	}
	for _, name := range []string{"admin.token", "identity/identity.db"} {
		st, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
			return false
		}
	}
	return true
}

func (s *Server) readiness(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	checks := []monitor.Check{spaceCheck(s.dataDir)}
	add := func(id, name string, ok bool) {
		detail := "Проверка пройдена"
		if !ok {
			detail = "Проверка не пройдена. Проверьте доступность и резервные копии."
		}
		checks = append(checks, monitor.Probe(id, name, true, ok, detail))
	}
	add("db", "SQLite · конфигурация", s.Store.QuickCheck(ctx))
	add("identity", "SQLite · учётные записи", s.identity != nil && s.identity.QuickCheck(ctx))
	checks = append(checks, monitor.Probe("credentials", "Защита токена и базы учётных записей", true, privateCredentials(s.dataDir), "Только обычные файлы без доступа для группы и остальных пользователей"))
	snap, err := s.Store.Read(ctx)
	add("policy", "Правила и ссылки на объекты", err == nil && policy.Validate(snap.Config) == nil)
	if s.AgentSocket != "" && err == nil {
		agentCtx, stop := context.WithTimeout(ctx, 1500*time.Millisecond)
		fw, e := s.agentState(r.WithContext(agentCtx))
		stop()
		check := monitor.Probe("confirmed", "Действующая политика МСЭ", true, false, "Нет ответа агента")
		switch {
		case e != nil:
		case fw.Pending != nil:
			check.Detail = "Изменения ожидают подтверждения или отката"
		case !fw.Enabled:
			check.Detail = "Фильтрация GFW отключена"
		case fw.ConfirmedRevision != snap.Revision:
			check.Detail = "Сохранённая ревизия отличается от подтверждённой. Проверьте черновик"
		default:
			check.State = "ok"
			check.Detail = "Сохранённая ревизия подтверждена"
		}
		checks = append(checks, check)
	}
	network, err := s.Store.ReadNetwork(ctx)
	add("network", "Сеть и зависимости интерфейсов", err == nil && netconfig.Validate(network.Config) == nil)
	installed, err := s.Store.Installed(ctx)
	add("plugins", "Установленные плагины и зависимости", err == nil && plugins.CheckDependencies(installed) == nil)
	checks = append(checks, s.archiveCheck(ctx))
	var checked time.Time
	if s.monitor != nil {
		v := s.monitor.View()
		checked = v.Checked
		for _, c := range v.Checks {
			if c.ID == "panel-disk" || c.State == "off" {
				continue
			}
			// Do not export service configuration, logs or endpoint details.
			checks = append(checks, monitor.Check{ID: c.ID, Name: c.Name, State: c.State, Detail: "По данным мониторинга"})
		}
	}
	add("fresh", "Опрос служб за последние две минуты", !checked.IsZero() && time.Since(checked) < 2*time.Minute)
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, map[string]any{"version": version, "at": time.Now().UTC(), "checks": checks, "monitor_at": checked})
}
