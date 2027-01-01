package shadowips

import (
	"encoding/binary"
	"regexp"
	"regexp/syntax"
	"strings"
)

// GFUB uses bit 7 of the term count to append an independent, finite
// URI suffix expression and its optional header exclusions. The DFA
// runs on the whole normalized URI (no relative or raw-buffer flags).
type uriCondition struct {
	pattern string
	within  uint16
	header  string
	hosts   []string
}

// Keep the PCRE / byte-DFA intersection small. In particular don't treat
// PCRE escapes as Go escapes or permit inline flags or unbounded repeats.
var suffixToken = regexp.MustCompile(`^(?:[a-zA-Z0-9_=-]|\\[/.?]|\[A-Z\]|\[a-z\]|\[0-9\]|\[a-z0-9A-Z\]|\(\?:|[)|?]|\{[1-9][0-9]?(?:,[1-9][0-9]?)?\})`)
var headerWord = regexp.MustCompile(`^[a-zA-Z0-9]{1,64}$`)
var hostTail = regexp.MustCompile(`^[.a-z0-9-]{1,253}$`)

func uriSuffix(v string) string {
	fold := strings.HasSuffix(v, `$/i"`)
	if fold {
		v = strings.TrimSuffix(v, `i"`) + `"`
	}
	if len(v) > 260 || !strings.HasPrefix(v, `"/\/`) || !strings.HasSuffix(v, `$/"`) {
		return ""
	}
	// Expand only ASCII letters. Unicode case folding can introduce
	// runes beyond the byte alphabet used by the VPP worker.
	var body strings.Builder
	for s := v[2 : len(v)-3]; len(s) > 0; {
		t := suffixToken.FindString(s)
		if t == "" {
			return ""
		}
		s = s[len(t):]
		if fold {
			switch {
			case t == "[a-z]" || t == "[A-Z]":
				t = "[a-zA-Z]"
			case len(t) == 1 && (t[0] >= 'a' && t[0] <= 'z' || t[0] >= 'A' && t[0] <= 'Z'):
				t = "[" + strings.ToLower(t) + strings.ToUpper(t) + "]"
			}
		}
		body.WriteString(t)
	}
	pattern := strings.ReplaceAll(body.String(), `\/`, "/") + "$"
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil || re.Op != syntax.OpConcat || re.Sub[0].Op != syntax.OpLiteral ||
		re.Sub[0].Rune[0] != '/' || re.Sub[len(re.Sub)-1].Op != syntax.OpEndText {
		return ""
	}
	return pattern
}

// Accept complete sticky-buffer clauses only, in the order header, host.
// An alphanumeric needle cannot cross the separators in http.header.
func (c *uriCondition) exclusions(rest *string) bool {
	take := func() string {
		t, tail, ok := strings.Cut(*rest, ";")
		if !ok {
			return ""
		}
		*rest = strings.TrimSpace(tail)
		return strings.TrimSpace(t)
	}
	for strings.HasPrefix(*rest, "http.") {
		switch take() {
		case "http.header":
			if c.header != "" || len(c.hosts) != 0 {
				return false
			}
			v := take()
			if !strings.HasPrefix(v, `content:!"`) || !strings.HasSuffix(v, `"`) || len(v) <= 11 {
				return false
			}
			c.header = v[10 : len(v)-1]
			if !headerWord.MatchString(c.header) {
				return false
			}
		case "http.host":
			if len(c.hosts) != 0 {
				return false
			}
			for strings.HasPrefix(*rest, `content:!"`) {
				v := take()
				if len(v) <= 11 || !strings.HasSuffix(v, `"`) || take() != "endswith" || len(c.hosts) >= 8 {
					return false
				}
				host := v[10 : len(v)-1]
				if !hostTail.MatchString(host) {
					return false
				}
				c.hosts = append(c.hosts, host)
			}
			if len(c.hosts) == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (c uriCondition) appendTo(rec []byte, sid uint32) []byte {
	dfa, err := CompileExpressions([]Expression{{SID: sid, Pattern: c.pattern}})
	if err != nil {
		return nil
	}
	rec[5] |= uriProgram
	rec = binary.BigEndian.AppendUint16(rec, c.within)
	rec = append(rec, byte(len(c.header)))
	rec = append(rec, c.header...)
	rec = append(rec, byte(len(c.hosts)))
	for _, host := range c.hosts {
		rec = append(rec, byte(len(host)))
		rec = append(rec, host...)
	}
	rec = binary.BigEndian.AppendUint32(rec, uint32(len(dfa)))
	return append(rec, dfa...)
}
