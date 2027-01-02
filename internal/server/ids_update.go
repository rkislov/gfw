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

type idsSourceResult struct {
	Checked bool   `json:"checked"`
	Error   string `json:"error,omitempty"`
	Changed bool   `json:"changed,omitempty"`
}

type idsUpdate struct {
	ET       idsSourceResult `json:"et"`
	IOC      idsSourceResult `json:"ioc"`
	Revision int64           `json:"revision"`
	At       time.Time       `json:"at"`
	Message  string          `json:"message"`
	Failed   bool            `json:"failed"`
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
		delay = min(delay, refreshRetry)
	}
	if last.Revision == draft.Revision && time.Since(last.At) < delay {
		return
	}
	var state agent.IDSState
	if agentclient.Call(ctx, s.AgentSocket, "GET", "/v1/ids", nil, &state) != nil || state.IPSError != "" || !state.Enabled || !state.Confirmed || !state.Runtime.Running || state.Pending != nil || state.ConfirmedRevision != draft.Revision {
		return
	}
	u := idsUpdate{Revision: draft.Revision, Message: "Изменений нет"}
	changed, err := s.refreshIDS(ctx, draft, &u)
	if ctx.Err() != nil {
		return
	}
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

func (s *Server) nextET(ctx context.Context, current *ids.Subscription) (*ids.Subscription, error) {
	_, cat, err := s.feed.et.download(ctx, current.Source, "", current.HasPT())
	if err != nil {
		return nil, err
	}
	next, err := cat.Pin(current.Categories)
	if err != nil {
		return nil, err
	}
	if current.Count >= 100 && next.Count < current.Count/2 {
		return nil, errors.New("ET: число сигнатур сократилось более чем вдвое. Проверьте каталог вручную")
	}
	if bytes.Equal(current.Packed, next.Packed) {
		return nil, nil
	}
	return next, nil
}

func (s *Server) nextIOC(ctx context.Context, current *ids.FileIOC, hours int) (*ids.FileIOC, error) {
	status, err := s.Store.FeedStatus(ctx)
	if err != nil {
		return nil, errors.New("Не удалось проверить Security Feed")
	}
	last, _ := time.Parse(time.RFC3339Nano, status.SuccessAt)
	if time.Since(last) >= time.Duration(hours)*time.Hour {
		if err = s.refreshFeed(ctx, "ids", false); err != nil {
			return nil, fmt.Errorf("Security Feed: %w", err)
		}
	}
	if !s.fileIOCMu.TryLock() {
		return nil, errors.New("Выполняется проверка IOC")
	}
	defer s.fileIOCMu.Unlock()
	sha, _, raw, err := s.Store.ReadIOCFile(ctx)
	if err != nil {
		return nil, errors.New("Не удалось прочитать снимок файловых IOC")
	}
	if sha == current.Snapshot {
		return nil, nil
	}
	next, err := pinFileIOC(ctx, sha, raw)
	if err != nil {
		return nil, fmt.Errorf("Файловые IOC: %w", err)
	}
	if current.Count() >= 100 && next.Count() < current.Count()/2 {
		return nil, errors.New("IOC: резкое уменьшение списка")
	}
	if maps.Equal(current.Lists, next.Lists) {
		return nil, nil
	}
	return next, nil
}

// Check both sources independently. Only commit the pair when all requested
// downloads and validation steps succeeded and the draft is still current.
func (s *Server) refreshIDS(ctx context.Context, draft store.IDSSnapshot, u *idsUpdate) (bool, error) {
	c := draft.Config
	var fetchErr error
	if c.AutoET {
		next, err := s.nextET(ctx, c.ET)
		u.ET.Checked = true
		if err != nil {
			u.ET.Error = err.Error()
			fetchErr = err
		} else if next != nil {
			c.ET = next
			u.ET.Changed = true
		}
	}
	if c.AutoIOC {
		next, err := s.nextIOC(ctx, c.FileIOC, c.Hours)
		u.IOC.Checked = true
		if err != nil {
			u.IOC.Error = err.Error()
			fetchErr = errors.Join(fetchErr, err)
		} else if next != nil {
			c.FileIOC = next
			u.IOC.Changed = true
		}
	}
	if fetchErr != nil {
		return false, fetchErr
	}
	changed := u.ET.Changed || u.IOC.Changed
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
