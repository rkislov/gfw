package shadowips

import "strings"

// Header names in libhtp are delimited by CRLF. Keep exact matches
// distinct from prefixes. Only a series of independent negative terms
// after to_lowercase can be represented by this absence mask.
func headerAbsence(options string) (string, byte, bool) {
	if !strings.Contains(options, "http.header_names") {
		return options, 0, true
	}
	var out strings.Builder
	var mask byte
	state := 0
	canFold := false
	for rest := strings.TrimSpace(options); rest != ""; {
		token, tail, end := strings.Cut(rest, ";")
		if !end {
			return "", 0, false
		}
		token = strings.TrimSpace(token)
		rest = strings.TrimSpace(tail)
		switch state {
		case 0:
			if token == "http.header_names" {
				state = 1
				continue
			}
		case 1:
			if token != "to_lowercase" {
				return "", 0, false
			}
			state = 2
			continue
		case 2:
			// A redundant nocase is safe only directly after one of
			// the lowercase literals in this transformed buffer.
			if token == "nocase" && canFold {
				canFold = false
				continue
			}
			var bit byte
			switch token {
			case `content:!"|0d 0a|referer|0d 0a|"`:
				bit = 1
			case `content:!"|0d 0a|user-agent|0d 0a|"`:
				bit = 2
			case `content:!"|0d 0a|accept"`:
				bit = 4
			case `content:!"|0d 0a|accept-"`:
				bit = 8
			case `content:!"|0d 0a|accept|0d 0a|"`:
				bit = 16
			case `content:!"|0d 0a|content-type|0d 0a|"`:
				bit = 32
			default:
				state = 3
			}
			if bit != 0 {
				if bit&mask != 0 {
					return "", 0, false
				}
				mask |= bit
				canFold = true
				continue
			}
		}
		if state == 3 {
			k, _, _ := strings.Cut(token, ":")
			switch k {
			case "sid", "rev", "metadata", "reference", "classtype", "target":
			default:
				return "", 0, false
			}
		}
		out.WriteString(token)
		out.WriteByte(';')
	}
	return out.String(), mask, mask != 0
}

// Only GFH8 accepts exclusions and finite alternatives. The positive content
// is the MPM anchor. Its offset is the cursor for a relative expression.
func httpLiteral(line string) (uint32, []byte) {
	h := httpHeader.FindStringSubmatch(line)
	if h == nil {
		return 0, nil
	}
	var flags byte
	if h[1] == "$EXTERNAL_NET" {
		flags = 16
	}
	options, absent, ok := headerAbsence(h[2])
	if !ok {
		return 0, nil
	}
	if absent != 0 {
		sid, rec := hostLiteral(options, "http.host", flags|128)
		if sid == 0 {
			return 0, nil
		}
		return sid, append(rec, absent)
	}
	if !strings.Contains(options, "pcre:") {
		return nameWithExclusions(options, "http.host", flags)
	}
	var base strings.Builder
	var choices []byte
	anchor := false
	for rest := strings.TrimSpace(options); rest != ""; {
		token, tail, end := strings.Cut(rest, ";")
		if !end {
			return 0, nil
		}
		rest = strings.TrimSpace(tail)
		token = strings.TrimSpace(token)
		k, v, _ := strings.Cut(token, ":")
		if k == "pcre" {
			if !anchor || choices != nil {
				return 0, nil
			}
			choices = hostAlternatives(strings.TrimSpace(v))
			if choices == nil {
				return 0, nil
			}
			continue
		}
		if choices != nil {
			switch k {
			case "sid", "rev", "metadata", "reference", "classtype", "target":
			default:
				return 0, nil
			}
		}
		if k == "content" && strings.HasPrefix(strings.TrimSpace(v), `"`) {
			anchor = true
		}
		base.WriteString(token)
		base.WriteByte(';')
	}
	if choices == nil {
		return 0, nil
	}
	sid, rec := nameWithExclusions(base.String(), "http.host", flags|64)
	// Dotprefix, size, anchored content and relative PCRE after a negative
	// term need independent cursor checks. Leave such rules unprojected.
	if sid == 0 || rec[5]&14 != 0 || rec[6] != 0 || rec[7] != 0 || (choices[0]&1 != 0 && rec[5]&32 != 0) {
		return 0, nil
	}
	return sid, append(rec, choices...)
}

// Compile exactly one literal choice with optional shared prefix and suffix.
// No PCRE evaluation, allocation or backtracking in the packet path.
// Encoded as mode (relative, end), count, then length-prefixed literals.
func hostAlternatives(v string) []byte {
	if len(v) > 8192 || !strings.HasPrefix(v, `"/`) {
		return nil
	}
	expr, mod, found := strings.Cut(v[2:], "/")
	if !found || (mod != `"` && mod != `R"`) {
		return nil
	}
	var mode byte
	if mod == `R"` {
		mode = 1
	}
	if strings.HasSuffix(expr, "$") {
		mode |= 2
		expr = strings.TrimSuffix(expr, "$")
	}
	left, tail, ok := strings.Cut(expr, "(")
	if !ok {
		return nil
	}
	alts, right, ok := strings.Cut(tail, ")")
	if !ok {
		return nil
	}
	words := strings.Split(strings.TrimPrefix(alts, "?:"), "|")
	if len(words) < 2 || len(words) > 16 {
		return nil
	}
	buf := []byte{mode, byte(len(words))}
	for _, word := range words {
		if word == "" || strings.HasSuffix(left, `\`) || strings.HasSuffix(word, `\`) {
			return nil
		}
		term := left + word + right
		if strings.Contains(strings.ReplaceAll(term, `\.`, ""), ".") {
			return nil
		}
		term = strings.ReplaceAll(term, `\.`, ".")
		if len(term) > 253 || !hostPattern.MatchString(term) || strings.ToLower(term) != term || strings.Contains(term, "..") {
			return nil
		}
		buf = append(buf, byte(len(term)))
		buf = append(buf, term...)
	}
	return buf
}
