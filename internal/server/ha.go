package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/agentclient"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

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
	u, e := url.Parse(os.Getenv("GFW_HA_PEER"))
	token := os.Getenv("GFW_HA_PEER_TOKEN")
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" || len(token) < 32 {
		fail(w, 422, "Настройте HTTPS-адрес соседа GFW_HA_PEER и отдельный ключ GFW_HA_PEER_TOKEN в службе gfwd")
		return false
	}
	u.Path = path
	req, e := http.NewRequestWithContext(r.Context(), "GET", u.String(), nil)
	if e != nil {
		fail(w, 422, "Проверьте адрес соседа")
		return false
	}
	req.Header.Set("Authorization", "Bearer "+token)
	client := http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Do(req)
	if e != nil {
		fail(w, 502, "Проверьте доступность и доверие к сертификату соседа")
		return false
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		fail(w, 502, "Проверьте ключ пары и подтверждение политики на соседе")
		return false
	}

	raw, e := io.ReadAll(io.LimitReader(res.Body, (2<<20)+1))
	if e != nil || len(raw) > 2<<20 || json.Unmarshal(raw, out) != nil {
		fail(w, 422, "Некорректный ответ соседа")
		return false
	}
	return true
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
func (s *Server) checkPair(w http.ResponseWriter, r *http.Request) {
	var peer haHealth
	if !fetchHA(w, r, "/ha/v1/health", &peer) {
		return
	}
	local := s.haLocal(r)
	respond(w, 200, map[string]any{"local": local, "peer": peer, "status": pairState(local, peer)})
}
