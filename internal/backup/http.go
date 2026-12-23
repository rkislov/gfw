package backup

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

type request struct {
	ID       string   `json:"id"`
	Password string   `json:"password"`
	Seconds  int      `json:"seconds"`
	Schedule Schedule `json:"schedule"`
}

func (m *manager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	fail := func(code int, msg string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
	if !m.TryLock() {
		fail(409, "Служба резервирования занята. Повторите через несколько секунд")
		return
	}
	defer m.Unlock()
	actor := r.Header.Get("X-GFW-Actor")
	if actor == "" || len(actor) > 256 {
		fail(403, "Нужен администратор")
		return
	}
	if r.Method == "GET" && r.URL.Path == "/state" {
		_ = json.NewEncoder(w).Encode(m.View)
		return
	}
	if r.Method != "POST" {
		fail(404, "Неизвестная операция")
		return
	}
	guard, errLock := lockDirectory(m.dir, false)
	if errLock != nil {
		fail(409, "Выполняется обновление GFW")
		return
	}
	defer guard.Close()
	action := strings.TrimPrefix(r.URL.Path, "/")
	if m.Pending != nil && action != "confirm" && action != "rollback" {
		fail(409, "Сначала завершите восстановление")
		return
	}
	var in request
	var err error
	var after func()
	if action != "import" {
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		d.DisallowUnknownFields()
		if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF {
			fail(400, "Проверьте параметры")
			return
		}
	}
	switch action {
	case "create":
		var k key
		if k, err = derive(in.Password, nil); err == nil {
			err = m.create("manual", actor, k)
		}
	case "schedule":
		err = m.setSchedule(in.Schedule, in.Password, actor)
	case "changed":
		s := m.state
		if m.Automatic != nil && m.Schedule.Changes && s.Changed.IsZero() {
			s.Changed = m.now().Add(20 * time.Second)
		}
		area := r.Header.Get("X-GFW-Module")
		labels := map[string]string{"config": "правила и NAT", "changes": "активные правила", "network": "сеть", "pki": "сертификаты", "services": "DNS и DHCP", "wireguard": "WireGuard", "openvpn": "OpenVPN", "ipsec": "IPsec", "ids": "Suricata", "xdp": "XDP", "feed": "подписки", "fess": "FESS", "sysctl": "производительность", "users": "учётные записи", "monitor": "мониторинг", "siem": "SIEM", "traffic": "журналирование", "portal": "личный кабинет"}
		if label := labels[area]; label != "" {
			s.event(m.now(), "Изменение · "+label, actor, "")
		}
		err = m.commit(s)
		if err == nil {
			w.WriteHeader(204)
			return
		}
	case "import":
		err = m.upload(w, r, actor)
	case "download":
		var b []byte
		b, err = m.load(in.ID)
		if err == nil {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", "attachment; filename=\"gfw-"+in.ID+".gfw\"")
			_, _ = w.Write(b)
			return
		}
	case "delete":
		err = m.remove(in.ID, actor)
	case "verify":
		_, err = m.verified(in.ID, in.Password)
	case "restore":
		after, err = m.restore(in.ID, actor, in.Password, in.Seconds)
	case "confirm":
		err = m.confirm(in.ID, actor)
	case "rollback":
		if m.Pending == nil || m.Pending.ID != in.ID || m.Pending.Phase != "pending" {
			err = errors.New("нет такого восстановления")
		} else {
			s := m.state
			p := *s.Pending
			p.Phase = "rollback"
			s.Pending = &p
			err = m.commit(s)
			if err == nil {
				after = func() {
					m.Lock()
					defer m.Unlock()
					if e := m.rollback(actor); e != nil {
						slog.Error("manual rollback", "error", e)
					}
				}
			}
		}
	default:
		fail(404, "Неизвестная операция")
		return
	}
	if err != nil {
		slog.Warn("backup request failed", "action", action, "error", err)
		msg := err.Error()
		if strings.ContainsAny(msg, "/\\") || len(msg) > 320 || strings.HasPrefix(msg, "exit status") {
			msg = "Не удалось обработать копию. Проверьте состояние служб, TLS и свободное место"
		}
		fail(422, msg)
		return
	}
	if after != nil {
		w.WriteHeader(202)
	}
	_ = json.NewEncoder(w).Encode(m.View)
	if after != nil {
		_ = http.NewResponseController(w).Flush()
		go after()
	}
}
func (m *manager) upload(w http.ResponseWriter, r *http.Request, actor string) error {
	r.Body = http.MaxBytesReader(w, r.Body, MaxArchive+(64<<10))
	reader, err := r.MultipartReader()
	if err != nil {
		return invalid
	}
	pass, e := reader.NextPart()
	if e != nil || pass.FormName() != "password" {
		return invalid
	}
	password, e := io.ReadAll(io.LimitReader(pass, 513))
	if e != nil || len(password) > 512 {
		return invalid
	}
	file, e := reader.NextPart()
	if e != nil || file.FormName() != "archive" {
		return invalid
	}
	data, e := io.ReadAll(io.LimitReader(file, MaxArchive+1))
	if e != nil || len(data) > MaxArchive {
		return tooLarge
	}
	f, e := unseal(data, string(password), nil, m.trust...)
	if e != nil {
		return e
	}
	if e = m.layout.check(f); e != nil {
		return e
	}
	var rev revisions
	if len(f["revisions.json"]) > 8192 || json.Unmarshal(f["revisions.json"], &rev) != nil {
		return invalid
	}
	return m.save("import", actor, data, rev)
}
