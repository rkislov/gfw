package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/rkislov/gfw/internal/policy"
)

// Only transit and translation travel between gateways. Local interface bindings,
// INPUT/OUTPUT, VPN secrets, identities and external source credentials stay local.
type transitPolicy struct {
	Revision int64         `json:"revision"`
	Forward  string        `json:"default_forward"`
	Rules    []policy.Rule `json:"rules"`
	NAT      []policy.NAT  `json:"nat"`
}

func exportTransit(c policy.Config, rev int64) transitPolicy {
	out := transitPolicy{Revision: rev, Forward: c.DefaultForward, Rules: []policy.Rule{}, NAT: c.NAT}
	for _, r := range c.Rules {
		if r.Chain == "forward" {
			out.Rules = append(out.Rules, r)
		}
	}
	return out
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
func (s *Server) previewHA(w http.ResponseWriter, r *http.Request) {
	u, e := url.Parse(os.Getenv("GFW_HA_PEER"))
	token := os.Getenv("GFW_HA_PEER_TOKEN")
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" || len(token) < 32 {
		fail(w, 422, "Настройте HTTPS-адрес соседа GFW_HA_PEER и отдельный ключ GFW_HA_PEER_TOKEN в службе gfwd")
		return
	}
	u.Path = "/ha/v1/transit"
	req, e := http.NewRequestWithContext(r.Context(), "GET", u.String(), nil)
	if e != nil {
		fail(w, 422, "Проверьте адрес соседа")
		return
	}
	req.Header.Set("Authorization", "Bearer "+token)
	client := http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Do(req)
	if e != nil {
		fail(w, 502, "Проверьте доступность и доверие к сертификату соседа")
		return
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		fail(w, 502, "Проверьте ключ пары и подтверждение политики на соседе")
		return
	}
	var p transitPolicy
	raw, e := io.ReadAll(io.LimitReader(res.Body, (2<<20)+1))
	if e != nil || len(raw) > 2<<20 || json.Unmarshal(raw, &p) != nil {
		fail(w, 422, "Некорректный ответ соседа")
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
	respond(w, 200, map[string]any{"local": c.Revision, "peer": p.Revision, "count": len(p.Rules), "config": merged})
}
