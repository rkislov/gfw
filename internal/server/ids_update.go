package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/ids"
	"github.com/rkislov/gfw/internal/store"
)

type idsUpdate struct {
	Revision int64     `json:"revision"`
	At       time.Time `json:"at"`
	Message  string    `json:"message"`
	Failed   bool      `json:"failed"`
}

func (s *Server) RunIDSUpdates(ctx context.Context) {
	if s.feed == nil || s.AgentSocket == "" {
		return
	}
	timer := time.NewTimer(20 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		s.checkIDSUpdate(ctx)
		timer.Reset(time.Minute)
	}
}
func (s *Server) checkIDSUpdate(ctx context.Context) {
	draft, err := s.Store.ReadIDS(ctx)
	c := draft.Config
	if err != nil || !c.Enabled || (!c.AutoET && !c.AutoIOC) || ids.Validate(c) != nil {
		return
	}
	var last idsUpdate
	vault := s.feed.vault
	_ = vault.Get("ids-update", &last)
	delay := time.Duration(c.Hours) * time.Hour
	if last.Failed {
		delay = min(delay, 15*time.Minute)
	}
	if last.Revision == draft.Revision && time.Since(last.At) < delay {
		return
	}
	var state agent.IDSState
	if agentclient.Call(ctx, s.AgentSocket, "GET", "/v1/ids", nil, &state) != nil || state.IPSError != "" || !state.Enabled || !state.Confirmed || !state.Runtime.Running || state.Pending != nil || state.ConfirmedRevision != draft.Revision {
		return
	}
	u := idsUpdate{Revision: draft.Revision, Message: "Изменений нет"}
	changed, err := s.refreshIDS(ctx, draft)
	if err != nil {
		u.Failed = true
		u.Message = err.Error()
		_ = s.Store.LogAuditActor(ctx, "system", "ids.update.failed", draft.Revision)
	} else if changed {
		u.Revision++
		u.Message = "Обновление применено"
	}
	u.At = time.Now().UTC()
	_ = vault.Put("ids-update", u)
}

// Download outside the change lock. Never apply part of a failed update.
func (s *Server) refreshIDS(ctx context.Context, draft store.IDSSnapshot) (bool, error) {
	c := draft.Config
	changed := false
	if c.AutoET {
		_, cat, err := s.feed.et.download(ctx, c.ET.Source, "")
		if err != nil {
			return false, err
		}
		next, err := cat.Pin(c.ET.Categories)
		if err != nil {
			return false, err
		}
		if c.ET.Count >= 100 && next.Count < c.ET.Count/2 {
			return false, errors.New("ET: число сигнатур сократилось более чем вдвое. Проверьте каталог вручную")
		}
		if !bytes.Equal(c.ET.Packed, next.Packed) {
			c.ET = next
			changed = true
		}
	}
	if c.AutoIOC {
		status, err := s.Store.FeedStatus(ctx)
		if err != nil {
			return false, errors.New("Не удалось проверить Security Feed")
		}
		last, _ := time.Parse(time.RFC3339Nano, status.SuccessAt)
		if time.Since(last) >= time.Duration(c.Hours)*time.Hour {
			if err = s.refreshFeed(ctx, "ids", false); err != nil {
				return false, errors.New("Не удалось обновить Security Feed. Проверьте подписку")
			}
		}
		if !s.fileIOCMu.TryLock() {
			return false, errors.New("Выполняется проверка IOC")
		}
		sha, _, raw, err := s.Store.ReadIOCFile(ctx)
		if err == nil && sha != c.FileIOC.Snapshot {
			var next *ids.FileIOC
			next, err = pinFileIOC(ctx, sha, raw)
			if err == nil && c.FileIOC.Count() >= 100 && next.Count() < c.FileIOC.Count()/2 {
				err = errors.New("IOC: резкое уменьшение списка")
			}
			if err == nil && !maps.Equal(c.FileIOC.Lists, next.Lists) {
				c.FileIOC = next
				changed = true
			}
		}
		s.fileIOCMu.Unlock()
		if err != nil {
			return false, errors.New("Не удалось проверить новый снимок файловых IOC")
		}
	}
	if !changed {
		return false, nil
	}
	if err := ids.Validate(c); err != nil {
		return false, err
	}
	if !fitsIDS(c) {
		return false, errors.New("Снимок превышает размер запроса агента")
	}
	s.changeMu.Lock()
	defer s.changeMu.Unlock()
	current, err := s.Store.ReadIDS(ctx)
	if err != nil || current.Revision != draft.Revision {
		return false, store.ErrConflict
	}
	id := fmt.Sprintf("ids_auto_%x", rand.Text()[:16])
	req := agent.IDSRequest{ID: id, Revision: draft.Revision + 1, AutoFrom: draft.Revision, TimeoutSeconds: 180, Config: c}
	var rec agent.Record
	if err = s.Store.LogAuditActor(ctx, "system", "ids.update.request:"+id, draft.Revision); err != nil {
		return false, err
	}
	err = agentclient.Call(ctx, s.AgentSocket, "POST", "/v1/ids/apply", req, &rec)
	if err != nil || rec.ID != id || rec.Status != "pending" {
		return false, errors.New("Агент не применил обновление. Проверьте журнал Suricata")
	}
	// Commit the new revision only after the agent has verified both sensors.
	_, err = s.Store.SaveIDSUpdate(ctx, draft.Revision, c, func() error {
		var confirmed agent.Record
		e := agentclient.Call(ctx, s.AgentSocket, "POST", "/v1/firewall/"+id+"/confirm", nil, &confirmed)
		if e != nil || confirmed.ID != id || confirmed.Status != "confirmed" {
			return errors.New("Нет подтверждения агента")
		}
		return nil
	})
	if err != nil {
		undo, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
		defer cancel()
		if agentclient.Call(undo, s.AgentSocket, "POST", "/v1/firewall/"+id+"/rollback", nil, &rec) != nil {
			return false, errors.New("Не удалось подтвердить обновление и проверить откат. Сверьте ревизию агента")
		}
		return false, errors.New("Обновление отменено")
	}
	return true, nil
}
