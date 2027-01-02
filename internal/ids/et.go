package ids

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxArchive  = 32 << 20
	maxExpanded = 160 << 20
	MaxRequest  = 24 << 20
)

type Subscription struct {
	Dependencies *int              `json:"dependencies,omitempty"` // nil on snapshots built before flowbit resolution
	Source       string            `json:"source"`
	Categories   map[string]string `json:"categories"`
	Digest       string            `json:"digest"`
	Count        int               `json:"count"`
	Packed       []byte            `json:"packed,omitempty"`
}
type etRule struct {
	sid  uint64
	line string
}

type Catalog struct {
	PTCount   int            `json:"pt_count,omitempty"`
	PTNeedsDC int            `json:"pt_needs_dc,omitempty"`
	Source    string         `json:"source"`
	Digest    string         `json:"digest"`
	Counts    map[string]int `json:"counts"`
	Skipped   int            `json:"skipped"`
	rules     map[string][]etRule
}

var categoryFile = regexp.MustCompile(`^(?:\./)?(?:rules/)?([a-zA-Z0-9][a-zA-Z0-9._-]{0,95})\.rules$`)

func ValidSource(source string) bool { return source == "et-open" || source == "et-pro" }

// Most signatures have no file or script keywords. Avoid a full regexp
// scan of several dozen megabytes on every activation.
func forbiddenET(line string) bool {
	lower := strings.ToLower(line)
	for _, token := range []string{"dataset", "datarep", "lua", "file", "tag", "bypass"} {
		if strings.Contains(lower, token) {
			return forbiddenOption.MatchString(line)
		}
	}
	return false
}
func etSID(line string) (uint64, bool) {
	if len(line) > 65536 || !strings.HasPrefix(line, "alert ") || !strings.HasSuffix(line, ")") || !utf8.ValidString(line) ||
		strings.ContainsFunc(line, func(r rune) bool { return r != '\t' && unicode.IsControl(r) }) || forbiddenET(line) {
		return 0, false
	}
	match := sidOption.FindAllStringSubmatch(line, 2)
	if len(match) != 1 {
		return 0, false
	}
	sid, e := strconv.ParseUint(match[0][1], 10, 32)
	return sid, e == nil && sid > 0 && (sid < 3980001 || sid > 3980003)
}

// Read only rule lines. Never unpack archive paths, links or configuration files.
func ParseET(source string, raw []byte) (*Catalog, error) {
	if !ValidSource(source) || len(raw) > MaxArchive {
		return nil, errors.New("ET: неверный источник или размер архива")
	}
	z, e := gzip.NewReader(bytes.NewReader(raw))
	if e != nil {
		return nil, e
	}
	defer z.Close()
	limited := &io.LimitedReader{R: z, N: maxExpanded + 1}
	archive := tar.NewReader(limited)
	c := &Catalog{Source: source, Digest: fmt.Sprintf("%x", sha256.Sum256(raw)), Counts: map[string]int{}, rules: map[string][]etRule{}}
	for i := 0; ; i++ {
		h, e := archive.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, e
		}
		if i >= 2048 {
			return nil, errors.New("ET: слишком много файлов")
		}
		m := categoryFile.FindStringSubmatch(h.Name)
		if h.Typeflag != tar.TypeReg || m == nil || strings.HasSuffix(m[1], "-all") {
			continue
		}
		name := m[1]
		scanner := bufio.NewScanner(archive)
		scanner.Buffer(nil, 1<<20)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || line[0] == '#' {
				continue
			}
			sid, ok := etSID(line)
			if !ok {
				c.Skipped++
				continue
			}
			c.rules[name] = append(c.rules[name], etRule{sid, line})
			c.Counts[name]++
		}
		if e = scanner.Err(); e != nil {
			return nil, e
		}
	}
	if _, e = io.Copy(io.Discard, limited); e != nil || limited.N == 0 || len(c.Counts) == 0 {
		return nil, errors.New("ET: архив повреждён, слишком велик или нет активных сигнатур")
	}
	return c, nil
}

func (c *Catalog) Pin(actions map[string]string) (*Subscription, error) {
	if len(actions) == 0 {
		return nil, errors.New("ET: выберите категории")
	}
	var out bytes.Buffer
	writer := gzip.NewWriter(&out)
	seen := map[uint64]bool{}
	for _, name := range slices.Sorted(maps.Keys(actions)) {
		action := actions[name]
		if len(c.rules[name]) == 0 || action != "alert" && action != "drop" {
			return nil, fmt.Errorf("ET: проверьте категорию %q и действие", name)
		}
		for _, rule := range c.rules[name] {
			sid, line := rule.sid, rule.line
			if seen[sid] {
				return nil, fmt.Errorf("ET: повтор SID %d", sid)
			}
			seen[sid] = true
			if _, e := io.WriteString(writer, action+line[5:]+"\n"); e != nil {
				return nil, e
			}
		}
	}
	deps, err := c.dependencies(actions, seen)
	if err != nil {
		return nil, err
	}
	for _, r := range deps {
		if _, err = io.WriteString(writer, r.line+"\n"); err != nil {
			return nil, err
		}
	}
	n := len(deps)
	if err := writer.Close(); err != nil {
		return nil, err
	}
	if out.Len() > 16<<20 {
		return nil, errors.New("ET: выберите меньше категорий, превышен лимит 16 МиБ после сжатия")
	}
	return &Subscription{Source: c.Source, Categories: maps.Clone(actions), Digest: c.Digest, Count: len(seen), Dependencies: &n, Packed: out.Bytes()}, nil
}

// Recheck the received snapshot on the agent, including after journal recovery.
func (s *Subscription) render(inline bool, local string) (string, error) {
	if s == nil {
		return "", nil
	}
	if !ValidSource(s.Source) || len(s.Categories) == 0 || len(s.Packed) > 16<<20 || s.Count < 1 {
		return "", errors.New("ET: некорректная подписка")
	}
	z, e := gzip.NewReader(bytes.NewReader(s.Packed))
	if e != nil {
		return "", e
	}
	defer z.Close()
	reader := &io.LimitedReader{R: z, N: maxExpanded + 1}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(nil, 65538)
	var out strings.Builder
	seen := map[uint64]bool{}
	for line := range strings.SplitSeq(local, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, m := range sidOption.FindAllStringSubmatch(line, -1) {
			id, _ := strconv.ParseUint(m[1], 10, 32)
			seen[id] = true
		}
	}
	count := 0
	for scanner.Scan() {
		line := scanner.Text()
		alert := line
		if strings.HasPrefix(line, "drop ") {
			alert = "alert" + line[4:]
		}
		id, ok := etSID(alert)
		if !ok || seen[id] {
			return "", fmt.Errorf("ET: недопустимое правило или повтор SID %d", id)
		}
		seen[id] = true
		if !inline {
			line = alert
		}
		out.WriteString(line)
		out.WriteByte('\n')
		count++
	}
	if scanner.Err() != nil || reader.N == 0 || count != s.Count {
		return "", errors.New("ET: повреждённый снимок")
	}
	if s.HasPT() {
		for line := range strings.SplitSeq(ptNotice, "\n") {
			out.WriteString("# " + line + "\n")
		}
	}
	return out.String(), nil
}
