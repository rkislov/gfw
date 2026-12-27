package feed

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/rkislov/gfw/internal/l7"
)

type Network struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}
type Profile struct {
	HostSuffixes []string `json:"host_suffixes,omitempty"`
	Network
	Apps       []string `json:"apps"`
	Categories []string `json:"categories"`
}

var catalogID = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,47}$")

func (n Network) valid(seen map[string]bool) bool {
	if !catalogID.MatchString(n.ID) || seen[n.ID] || strings.TrimSpace(n.Name) == "" || len(n.Name) > 100 || strings.ContainsAny(n.Name, "|\r\n\x00") {
		return false
	}
	seen[n.ID] = true
	return true
}

func (c *Client) Networks(ctx context.Context) ([]Network, error) {
	e, err := c.fetch(ctx, "", "networks/index.json", 128<<10)
	if err != nil {
		return nil, err
	}
	var v struct {
		Lists []Network `json:"lists"`
	}
	invalid := errors.New("Некорректный каталог сетей")
	if json.Unmarshal(e.Raw, &v) != nil || len(v.Lists) == 0 || len(v.Lists) > 256 {
		return nil, invalid
	}
	seen := map[string]bool{}
	for _, n := range v.Lists {
		if !n.valid(seen) {
			return nil, invalid
		}
	}
	return v.Lists, nil
}
func (c *Client) Profiles(ctx context.Context, key string) ([]Profile, error) {
	if strings.TrimSpace(key) == "" {
		return nil, errors.New("Для профилей nDPI нужна подписка Security Feed")
	}
	e, err := c.fetch(ctx, key, "ndpi/profiles.json", 512<<10)
	if err != nil {
		return nil, err
	}
	return ParseProfiles(e.Raw)
}

func ParseProfiles(raw []byte) ([]Profile, error) {
	var v struct {
		Profiles []Profile `json:"profiles"`
	}
	invalid := errors.New("Некорректный каталог профилей nDPI")
	if json.Unmarshal(raw, &v) != nil || len(v.Profiles) == 0 || len(v.Profiles) > 256 {
		return nil, invalid
	}
	seen := map[string]bool{}
	for _, p := range v.Profiles {
		if !p.valid(seen) || len(p.Apps)+len(p.Categories) == 0 || !l7.ValidNames(p.Apps) || !l7.ValidNames(p.Categories) || !l7.ValidHosts(p.HostSuffixes, p.Apps, p.Categories) {
			return nil, invalid
		}
	}
	return v.Profiles, nil
}
