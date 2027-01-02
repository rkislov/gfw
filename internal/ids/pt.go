package ids

import (
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"strings"
)

//go:embed pt-LICENSE.txt
var ptNotice string

// PT is an overlay. ET keeps its source, key, categories and actions.
func WithPT(source string, et, pt []byte) (*Catalog, error) {
	c, err := ParseET(source, et)
	if err != nil || len(pt) == 0 {
		return c, err
	}
	if len(et)+len(pt) > MaxArchive {
		return nil, errors.New("ET и PT Rules превышают лимит архива")
	}
	extra, err := ParseET(source, pt)
	if err != nil {
		return nil, fmt.Errorf("PT Rules: %w", err)
	}
	seen := map[uint64]bool{}
	for _, rules := range c.rules {
		for _, r := range rules {
			seen[r.sid] = true
		}
	}
	for name, rules := range extra.rules {
		if !strings.HasPrefix(name, "ptopen-") || c.Counts[name] != 0 {
			return nil, errors.New("PT Rules: неверная или повторяющаяся категория")
		}
		for _, r := range rules {
			if r.sid < 10000000 || r.sid > 11999999 || seen[r.sid] {
				return nil, fmt.Errorf("PT Rules: неверный или повторяющийся SID %d", r.sid)
			}
			seen[r.sid] = true
			// An undefined domain-controller group must never expand to HOME_NET.
			if strings.Contains(r.line, "$DC_SERVERS") {
				c.PTNeedsDC++
				continue
			}
			c.rules[name] = append(c.rules[name], r)
			c.Counts[name]++
			c.PTCount++
		}
	}
	if c.PTCount == 0 {
		return nil, errors.New("PT Rules: нет доступных сигнатур")
	}
	c.Skipped += extra.Skipped + c.PTNeedsDC
	c.Digest = fmt.Sprintf("%x", sha256.Sum256([]byte("et+pt-v1:"+c.Digest+":"+extra.Digest)))
	return c, nil
}

func (s *Subscription) HasPT() bool {
	if s == nil {
		return false
	}
	for k := range s.Categories {
		if strings.HasPrefix(k, "ptopen-") {
			return true
		}
	}
	return false
}
