package server

import (
	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/l7"
	"net/http"

	"github.com/rkislov/gfw/internal/feed"
)

func (s *Server) publicNetworks(w http.ResponseWriter, r *http.Request) {
	lists, err := feed.NewClient().Networks(r.Context())
	if err != nil {
		fail(w, 502, err.Error())
		return
	}
	respond(w, 200, lists)
}
func (s *Server) ndpiCatalog(w http.ResponseWriter, r *http.Request) {
	var d l7.CatalogData
	if err := agentclient.Call(r.Context(), s.AgentSocket, "GET", "/v1/firewall/ndpi", nil, &d); err != nil {
		s.agentError(w, err)
		return
	}
	respond(w, 200, d)
}
func (s *Server) ndpiProfiles(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.feed == nil || s.feed.current().Key == "" {
		fail(w, 409, "Подключите подписку Security Feed для загрузки профилей nDPI")
		return
	}
	settings := s.feed.current()
	profiles, err := feed.NewClient().Profiles(r.Context(), settings.Key)
	if err != nil {
		fail(w, 502, err.Error())
		return
	}
	if s.feed.current().Revision != settings.Revision {
		fail(w, 409, "Подписка изменилась. Повторите загрузку.")
		return
	}
	respond(w, 200, profiles)
}
