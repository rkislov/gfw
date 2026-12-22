package ids

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

type flowOptions struct {
	checks, sets []string
	silent       bool
}

// Split options outside quoted msg, content and pcre strings. A search for
// "flowbits:" inside the whole line can turn payload text into a dependency.
func parseFlowOptions(line string) (f flowOptions) {
	_, body, ok := strings.Cut(line, "(")
	if !ok {
		return
	}
	quoted := false
	start := 0
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '\\':
			i++
		case '"':
			quoted = !quoted
		case ';':
			if quoted {
				continue
			}
			option := strings.TrimSpace(body[start:i])
			start = i + 1
			key, value, _ := strings.Cut(option, ":")
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "noalert":
				f.silent = true
			case "flowbits":
				op, names, _ := strings.Cut(value, ",")
				switch strings.ToLower(strings.TrimSpace(op)) {
				case "noalert":
					f.silent = true
				case "set", "toggle":
					if bit := strings.TrimSpace(names); bit != "" {
						f.sets = append(f.sets, bit)
					}
				case "isset", "isnotset":
					for _, bit := range strings.FieldsFunc(names, func(r rune) bool { return r == '|' || r == '&' }) {
						if bit = strings.TrimSpace(bit); bit != "" {
							f.checks = append(f.checks, bit)
						}
					}
				}
			}
		}
	}
	return
}

// Keep category policy intact. Only bring in setters for otherwise missing
// flowbits, including their prerequisites. Never import an alert or drop
// decision from a disabled category.
func (c *Catalog) dependencies(actions map[string]string, selected map[uint64]bool) ([]etRule, error) {
	type provider struct {
		rule etRule
		opts flowOptions
	}
	setters := map[string][]*provider{}
	provided := map[string]bool{}
	var queue []string
	for _, category := range slices.Sorted(maps.Keys(c.rules)) {
		for _, rule := range c.rules[category] {
			if !strings.Contains(strings.ToLower(rule.line), "flowbits") {
				continue
			}
			f := parseFlowOptions(rule.line)
			if actions[category] != "" {
				queue = append(queue, f.checks...)
				for _, bit := range f.sets {
					provided[bit] = true
				}
			} else if len(f.sets) > 0 {
				p := &provider{rule, f}
				for _, bit := range f.sets {
					setters[bit] = append(setters[bit], p)
				}
			}
		}
	}
	var deps []etRule
	used := map[*provider]bool{}
	for i := 0; i < len(queue); i++ {
		bit := queue[i]
		if provided[bit] {
			continue
		}
		provided[bit] = true
		if len(setters[bit]) == 0 {
			return nil, fmt.Errorf("ET: отсутствует правило для flowbit %.128q", bit)
		}
		for _, p := range setters[bit] {
			if used[p] {
				continue
			}
			used[p] = true
			r := p.rule
			if selected[r.sid] {
				return nil, fmt.Errorf("ET: повтор SID %d", r.sid)
			}
			selected[r.sid] = true
			if !p.opts.silent {
				r.line = strings.TrimSuffix(r.line, ")") + " flowbits:noalert;)"
				if len(r.line) > 65536 {
					return nil, fmt.Errorf("ET: слишком длинное вспомогательное правило SID %d", r.sid)
				}
			}
			deps = append(deps, r)
			queue = append(queue, p.opts.checks...)
		}
	}
	return deps, nil
}
