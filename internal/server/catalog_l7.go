package server

import (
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
