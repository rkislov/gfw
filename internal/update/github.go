// Package update accepts only signed GFW releases for the installed package target.
package update

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

//go:embed release.pub
var publicPEM []byte

func publicKey() ed25519.PublicKey {
	block, _ := pem.Decode(publicPEM)
	k, e := x509.ParsePKIXPublicKey(block.Bytes)
	if e != nil {
		panic(e)
	}
	return k.(ed25519.PublicKey)
}

const repository = "https://github.com/rkislov/gfw/releases/"
const apiURL = "https://api.github.com/repos/rkislov/gfw/releases"
const packageLimit = 128 << 20

var versionRE = regexp.MustCompile(`^([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})(?:-(dev|rc)\.([0-9]{1,6})(?:\.([0-9]{1,6}))?)?$`)

// Numeric ordering, including dev.18.1 < dev.19 < rc.1 < stable.
func versionParts(v string) ([6]int, bool) {
	var parts [6]int
	match := versionRE.FindStringSubmatch(v)
	if match == nil {
		return parts, false
	}
	for i, s := range match[1:] {
		if i == 3 {
			parts[i] = map[string]int{"dev": 1, "rc": 2, "": 3}[s]
			continue
		}
		if len(s) > 1 && s[0] == '0' {
			return parts, false
		}
		parts[i], _ = strconv.Atoi(s)
	}
	return parts, true
}
func newer(a, b string) bool {
	x, ok := versionParts(a)
	y, valid := versionParts(b)
	if !ok || !valid {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return x[i] > y[i]
		}
	}
	return false
}

type Platform struct {
	Target  string `json:"target"`
	Arch    string `json:"arch"`
	Version string `json:"version"`
	Build   string `json:"build"`
}

func (p Platform) isDEB() bool {
	return p.Target == "ubuntu26.04" || p.Target == "debian13"
}

func (p Platform) name(v string) string {
	if p.isDEB() {
		return fmt.Sprintf("gfw_%s-%s.%s_%s.deb", v, p.Build, p.Target, p.Arch)
	}
	return fmt.Sprintf("gfw-%s-%s.%s.%s.rpm", v, p.Build, p.Target, p.Arch)
}

type Candidate struct {
	Version string `json:"version"`
	Name    string `json:"name"`
	SHA     string `json:"sha256"`
	Notes   string `json:"notes"`
	URL     string `json:"url"`
}
type release struct {
	Tag     string `json:"tag_name"`
	Draft   bool   `json:"draft"`
	Preview bool   `json:"prerelease"`
	Body    string `json:"body"`
}

type github struct {
	client *http.Client
	key    ed25519.PublicKey
	report func(progress)
}

func githubClient() github {
	return github{client: &http.Client{CheckRedirect: func(r *http.Request, via []*http.Request) error {
		u := r.URL
		if len(via) > 4 || u.Scheme != "https" || u.User != nil || (u.Host != "release-assets.githubusercontent.com" && u.Host != "objects.githubusercontent.com" && u.Host != "github.com") {
			return errors.New("redirect denied")
		}
		return nil
	}}, key: publicKey()}
}

func (g github) get(ctx context.Context, url string, limit int64) ([]byte, error) {
	var b []byte
	err := retry(ctx, 2, time.Second, func() (bool, error) {
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return false, err
		}
		req.Header.Set("User-Agent", "GFW-Update")
		res, err := g.client.Do(req)
		if err != nil {
			return true, errors.New("не удалось подключиться к GitHub")
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return transient(res.StatusCode), fmt.Errorf("GitHub вернул HTTP %d", res.StatusCode)
		}
		b, err = io.ReadAll(io.LimitReader(res.Body, limit+1))
		if int64(len(b)) > limit {
			return false, errors.New("превышен размер ответа GitHub")
		}
		if err != nil || len(b) == 0 {
			return true, errors.New("неполный ответ GitHub")
		}
		return false, nil
	})
	return b, err
}
func asset(v, name string) string { return repository + "download/v" + v + "/" + name }
func (g github) checksum(ctx context.Context, v, name string) (string, error) {
	if _, ok := versionParts(v); !ok {
		return "", errors.New("неизвестный формат версии")
	}
	sums, e := g.get(ctx, asset(v, "SHA256SUMS"), 64<<10)
	if e != nil {
		return "", fmt.Errorf("нет контрольных сумм %s: %w", v, e)
	}
	sig, e := g.get(ctx, asset(v, "SHA256SUMS.sig"), ed25519.SignatureSize)
	if e != nil {
		return "", fmt.Errorf("нет подписи %s: %w", v, e)
	}
	if !ed25519.Verify(g.key, sums, sig) {
		return "", errors.New("подпись SHA256SUMS недействительна")
	}
	var hash string
	for _, line := range strings.Split(string(sums), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[1] != name {
			continue
		}
		b, err := hex.DecodeString(fields[0])
		if err != nil || len(b) != 32 || hash != "" {
			return "", errors.New("ошибка в подписанном списке файлов")
		}
		hash = hex.EncodeToString(b)
	}
	if hash == "" {
		return "", errors.New("в подписанном списке нет пакета для этой платформы")
	}
	return hash, nil
}
func (g github) check(ctx context.Context, channel string, p Platform) (*Candidate, error) {
	if channel != "stable" && channel != "preview" {
		return nil, errors.New("выберите канал обновлений")
	}
	var best *Candidate
	// Stable uses the explicit latest endpoint, even after many development builds.
	url := apiURL + "?per_page=100"
	if channel == "stable" {
		url = apiURL + "/latest"
	}
	data, e := g.get(ctx, url, 8<<20)
	if e != nil {
		return nil, e
	}
	if channel == "stable" {
		data = append(append([]byte{'['}, data...), ']')
	}
	var releases []release
	if json.Unmarshal(data, &releases) != nil || len(releases) == 0 {
		return nil, errors.New("GitHub не вернул выпуски GFW")
	}
	for _, r := range releases {
		v, ok := strings.CutPrefix(r.Tag, "v")
		if !ok || r.Draft || r.Preview != strings.Contains(v, "-") || channel == "stable" && r.Preview || !newer(v, p.Version) || best != nil && !newer(v, best.Version) {
			continue
		}
		target := p
		target.Build = "1"
		notes := []rune(r.Body)
		if len(notes) > 4000 {
			notes = notes[:4000]
		}
		best = &Candidate{Version: v, Name: target.name(v), URL: repository + "tag/v" + v, Notes: string(notes)}
	}
	if best == nil {
		return nil, nil
	}
	best.SHA, e = g.checksum(ctx, best.Version, best.Name)
	if e != nil {
		return nil, e
	}
	return best, nil
}
