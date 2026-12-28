package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/policy"
)

// Only transit and translation travel between gateways. Local interface bindings,
// INPUT/OUTPUT, VPN secrets, identities and external source credentials stay local.
type transitPolicy struct {
	Addresses []policy.AddressGroup `json:"addresses,omitempty"`
	Services  []policy.ServiceGroup `json:"services,omitempty"`
	Revision  int64                 `json:"revision"`
	Forward   string                `json:"default_forward"`
	Rules     []policy.Rule         `json:"rules"`
	NAT       []policy.NAT          `json:"nat"`
}

func exportTransit(c policy.Config, rev int64) transitPolicy {
	out := transitPolicy{Revision: rev, Forward: c.DefaultForward, Rules: []policy.Rule{}, NAT: c.NAT}
	for _, r := range c.Rules {
		if r.Chain == "forward" {
			out.Rules = append(out.Rules, r)
		}
	}
	addresses, services := transitRefs(out)
	for _, g := range c.AddressGroups {
		if addresses[g.ID] && len(g.Sources) == 0 {
			out.Addresses = append(out.Addresses, g)
		}
	}
	for _, g := range c.ServiceGroups {
		if services[g.ID] {
			out.Services = append(out.Services, g)
		}
	}
	slices.SortFunc(out.Addresses, func(a, b policy.AddressGroup) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(out.Services, func(a, b policy.ServiceGroup) int { return strings.Compare(a.ID, b.ID) })
	return out
}
func transitRefs(p transitPolicy) (map[string]bool, map[string]bool) {
	a, b := map[string]bool{}, map[string]bool{}
	for _, r := range p.Rules {
		a[r.SourceGroup] = true
		a[r.DestinationGroup] = true
		b[r.Service] = true
	}
	delete(a, "")
	delete(b, "")
	return a, b
}
func transitDigest(p transitPolicy) string {
	p.Revision = 0
	if len(p.NAT) == 0 {
		p.NAT = nil
	}
	body, _ := json.Marshal(p)
	return fmt.Sprintf("%x", sha256.Sum256(body))
}
func mergeTransit(c policy.Config, p transitPolicy) (policy.Config, error) {
	if p.Revision < 1 || p.Rules == nil {
		return c, errors.New("нет подтверждённой политики узла")
	}
	rules := []policy.Rule{}
	for _, r := range c.Rules {
		if r.Chain != "forward" {
			rules = append(rules, r)
		}
	}
	for _, r := range p.Rules {
		if r.Chain != "forward" {
			return c, errors.New("ожидались только транзитные правила")
		}
	}
	// Do not change objects shared with local INPUT/OUTPUT or external sources.
	addresses, services := transitRefs(p)
	c.AddressGroups = slices.Clone(c.AddressGroups)
	c.ServiceGroups = slices.Clone(c.ServiceGroups)
	for _, g := range p.Addresses {
		if len(g.Sources) > 0 || !addresses[g.ID] {
			return c, errors.New("недопустимая адресная группа")
		}
		delete(addresses, g.ID)
		i := slices.IndexFunc(c.AddressGroups, func(local policy.AddressGroup) bool { return g.ID == local.ID })
		if i < 0 {
			c.AddressGroups = append(c.AddressGroups, g)
		} else if !reflect.DeepEqual(g, c.AddressGroups[i]) {
			return c, fmt.Errorf("конфликт адресной группы %q", g.ID)
		}
	}
	for _, g := range p.Services {
		if !services[g.ID] {
			return c, errors.New("недопустимая группа сервисов")
		}
		delete(services, g.ID)
		i := slices.IndexFunc(c.ServiceGroups, func(local policy.ServiceGroup) bool { return g.ID == local.ID })
		if i < 0 {
			c.ServiceGroups = append(c.ServiceGroups, g)
		} else if !reflect.DeepEqual(g, c.ServiceGroups[i]) {
			return c, fmt.Errorf("конфликт группы сервисов %q", g.ID)
		}
	}
	c.Rules = append(rules, p.Rules...)
	c.NAT = p.NAT
	c.DefaultForward = p.Forward
	return c, policy.Validate(c)
}
func (s *Server) exportHA(w http.ResponseWriter, r *http.Request) {
	secret := os.Getenv("GFW_HA_EXPORT_TOKEN")
	if r.TLS == nil || len(secret) < 32 || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+secret)) != 1 {
		http.NotFound(w, r)
		return
	}
	c, e := s.Store.Read(r.Context())
	if e != nil {
		s.internal(w, e)
		return
	}
	st, e := s.agentState(r)
	if e != nil || !st.Enabled || st.Pending != nil || st.ConfirmedRevision != c.Revision {
		fail(w, 409, "проверьте подтверждение правил")
		return
	}
	if e = s.Store.LogAuditActor(r.Context(), "ha", "ha.export", c.Revision); e != nil {
		s.internal(w, e)
		return
	}
	respond(w, 200, exportTransit(c.Config, c.Revision))
}
func fetchHA(w http.ResponseWriter, r *http.Request, path string, out any) bool {
	if err := readHA(r, path, out); err != nil {
		fail(w, 422, err.Error())
		return false
	}
	return true
}
func readHA(r *http.Request, path string, out any) error {
	u, e := url.Parse(os.Getenv("GFW_HA_PEER"))
	token := os.Getenv("GFW_HA_PEER_TOKEN")
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" || len(token) < 32 {
		return errors.New("Настройте HTTPS-адрес соседа GFW_HA_PEER и отдельный ключ GFW_HA_PEER_TOKEN в службе gfwd")
	}
	u.Path = path
	req, e := http.NewRequestWithContext(r.Context(), "GET", u.String(), nil)
	if e != nil {
		return errors.New("Проверьте адрес соседа")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	client := http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Do(req)
	if e != nil {
		return errors.New("Проверьте доступность и доверие к сертификату соседа")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return errors.New("Проверьте ключ пары и подтверждение политики на соседе")
	}

	raw, e := io.ReadAll(io.LimitReader(res.Body, (2<<20)+1))
	if e != nil || len(raw) > 2<<20 || json.Unmarshal(raw, out) != nil {
		return errors.New("Некорректный ответ соседа")
	}
	return nil
}
func (s *Server) previewHA(w http.ResponseWriter, r *http.Request) {
	var p transitPolicy
	if !fetchHA(w, r, "/ha/v1/transit", &p) {
		return
	}
	c, e := s.Store.Read(r.Context())
	if e != nil {
		s.internal(w, e)
		return
	}
	merged, e := mergeTransit(c.Config, p)
	if e != nil {
		fail(w, 422, "Проверьте локальные зоны, объекты и правила. "+e.Error())
		return
	}
	b, _ := json.Marshal(merged)
	if len(b) > 2<<20 {
		fail(w, 422, "Политика превышает лимит черновика")
		return
	}
	if e = s.Store.LogAuditActor(r.Context(), requestIdentity(r).Name, "ha.preview", p.Revision); e != nil {
		s.internal(w, e)
		return
	}
	respond(w, 200, map[string]any{"added": len(merged.AddressGroups) - len(c.Config.AddressGroups) + len(merged.ServiceGroups) - len(c.Config.ServiceGroups), "local": c.Revision, "peer": p.Revision, "count": len(p.Rules), "config": merged})
}

type haHealth struct {
	// Private to the local confirmation check. Never expose the change ID to peers.
	pending *agent.Record

	VIP      string `json:"vip"`
	VRID     int    `json:"vrid"`
	Master   *bool  `json:"master"`
	Revision int64  `json:"revision"`
	Digest   string `json:"digest"`
}

func (s *Server) haLocal(r *http.Request) haHealth {
	var status haHealth
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if s.AgentSocket == "" {
		return status
	}
	var st agent.MonitorState
	if agentclient.Call(ctx, s.AgentSocket, "GET", "/v1/monitor", nil, &st) == nil {
		status.Master = st.Master
		status.VIP = st.VIP
		status.VRID = st.VRID
	}
	snap, err := s.Store.Read(ctx)
	if err != nil {
		return status
	}
	fw, err := s.agentState(r.WithContext(ctx))
	if err == nil && fw.Enabled && fw.Pending != nil {
		status.pending = fw.Pending
	}
	if err == nil && fw.Enabled && fw.Pending == nil && fw.ConfirmedRevision == snap.Revision {
		status.Revision = snap.Revision
		status.Digest = transitDigest(exportTransit(snap.Config, 0))
	}
	return status
}
func (s *Server) exportHealth(w http.ResponseWriter, r *http.Request) {
	secret := os.Getenv("GFW_HA_EXPORT_TOKEN")
	if r.TLS == nil || len(secret) < 32 || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+secret)) != 1 {
		http.NotFound(w, r)
		return
	}
	respond(w, 200, s.haLocal(r))
}
func pairState(local, peer haHealth) string {
	if local.VIP == "" || peer.VIP == "" || local.Master == nil || peer.Master == nil {
		return "Роль пары не подтверждена"
	}
	if local.VIP != peer.VIP || local.VRID != peer.VRID {
		return "Не совпадают VIP или VRID"
	}
	if *local.Master && *peer.Master {
		return "Конфликт VIP на обоих узлах"
	}
	if !*local.Master && !*peer.Master {
		return "Ни один узел не держит VIP"
	}
	if local.Digest == "" || peer.Digest == "" {
		return "Нет двух подтверждённых политик"
	}
	if local.Digest != peer.Digest {
		return "Транзитные политики различаются"
	}
	return "Транзит и NAT совпадают"
}
func haMode() string {
	switch v := os.Getenv("GFW_HA_SYNC"); v {
	case "draft", "apply":
		return v
	}
	return ""
}

func (s *Server) checkPair(w http.ResponseWriter, r *http.Request) {
	var peer haHealth
	if !fetchHA(w, r, "/ha/v1/health", &peer) {
		return
	}
	local := s.haLocal(r)
	respond(w, 200, map[string]any{"local": local, "peer": peer, "status": pairState(local, peer), "sync": haMode()})
}

// A missing role or a pending local change must inhibit unattended imports.
func canSyncHA(a, b haHealth) bool {
	return a.Master != nil && !*a.Master && b.Master != nil && *b.Master &&
		a.VIP != "" && a.VIP == b.VIP && a.VRID > 0 && a.VRID == b.VRID && a.Revision > 0 && b.Revision > 0 &&
		a.Digest != "" && b.Digest != "" && a.Digest != b.Digest
}

func (s *Server) RunHA(ctx context.Context) {
	mode := haMode()
	if mode == "" {
		return
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c, cancel := context.WithTimeout(ctx, 45*time.Second)
			if err := s.syncHA(c, mode == "apply"); err != nil {
				s.Store.LogAuditActor(ctx, "ha", "ha.sync.failed", 0)
			}
			cancel()
		}
	}
}
func (s *Server) syncHA(ctx context.Context, apply bool) error {
	return s.syncFromPeer(ctx, apply, readHA)
}

func (s *Server) syncFromPeer(ctx context.Context, apply bool, fetch func(*http.Request, string, any) error) error {
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://localhost/", nil)
	local := s.haLocal(req)
	if local.Master == nil || *local.Master || local.Digest == "" {
		return nil
	}
	var peer haHealth
	if err := fetch(req, "/ha/v1/health", &peer); err != nil {
		return err
	}
	if !canSyncHA(local, peer) {
		return nil
	}
	var tr transitPolicy
	if err := fetch(req, "/ha/v1/transit", &tr); err != nil {
		return err
	}
	if tr.Revision != peer.Revision || transitDigest(tr) != peer.Digest {
		return errors.New("статус соседа изменился")
	}
	// A transit download may outlive a promotion or a different VIP lease.
	var refreshed haHealth
	if err := fetch(req, "/ha/v1/health", &refreshed); err != nil {
		return err
	}
	if !canSyncHA(local, refreshed) || refreshed.Digest != peer.Digest || refreshed.Revision != peer.Revision {
		return errors.New("сосед сменил роль или политику до импорта")
	}
	s.changeMu.Lock()
	defer s.changeMu.Unlock()
	snap, err := s.Store.Read(ctx)
	if err != nil {
		return err
	}
	if current := s.haLocal(req); snap.Revision != local.Revision || current.Revision != local.Revision || current.Digest != local.Digest || !canSyncHA(current, peer) {
		return nil
	}
	cfg, err := mergeTransit(snap.Config, tr)
	if err != nil {
		return err
	}
	body, err := json.Marshal(cfg)
	if err != nil || len(body) > 2<<20 || transitDigest(exportTransit(cfg, 0)) != peer.Digest {
		return errors.New("несовместимая политика HA")
	}
	if cfg.HasHTTPS() && !s.https.ready() {
		return errors.New("HTTPS не подготовлен")
	}
	saved, err := s.Store.SaveHADraft(ctx, snap.Revision, cfg)
	if err != nil || !apply {
		return err
	}
	a := agent.ApplyRequest{ID: random(), Revision: saved.Revision, TimeoutSeconds: 120, Config: saved.Config}
	var rec agent.Record
	if err = agentclient.Call(ctx, s.AgentSocket, "POST", "/v1/firewall/apply", a, &rec); err != nil {
		return err
	}
	// Do not wait out the entire watchdog on loss of the peer. Limit the
	// rollback to our own pending operation, even if the request was cancelled.
	confirming := false
	defer func() {
		if confirming {
			return
		}
		undo, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer stop()
		var result agent.Record
		event := "ha.rollback"
		if e := agentclient.Call(undo, s.AgentSocket, "POST", "/v1/firewall/"+a.ID+"/rollback", nil, &result); e != nil {
			event = "ha.rollback.failed"
		}
		s.Store.LogAuditActor(undo, "ha", event, saved.Revision)
	}()
	var after haHealth
	if err = fetch(req, "/ha/v1/health", &after); err != nil {
		return err
	}
	here := s.haLocal(req)
	pending := here.pending
	if pending == nil || pending.Kind != "firewall" || pending.Status != "pending" || pending.ID != a.ID || pending.Revision != a.Revision || pending.Digest != rec.Digest || time.Until(pending.Deadline) <= 0 {
		return errors.New("агент больше не ожидает подтверждения этой политики HA")
	}
	if rec.ID != a.ID || rec.Revision != a.Revision || here.Master == nil || *here.Master || here.VIP != local.VIP || here.VRID != local.VRID || !canSyncHA(local, after) || after.Revision != peer.Revision || after.Digest != peer.Digest {
		return errors.New("роль или политика HA изменилась")
	}
	now, err := s.Store.Read(ctx)
	if err != nil || now.Revision != saved.Revision {
		return errors.New("локальная политика изменилась")
	}
	if err = s.Store.LogAuditActor(ctx, "ha", "ha.confirm.request", saved.Revision); err != nil {
		return err
	}
	confirming = true
	return agentclient.Call(ctx, s.AgentSocket, "POST", "/v1/firewall/"+a.ID+"/confirm", nil, &rec)
}
