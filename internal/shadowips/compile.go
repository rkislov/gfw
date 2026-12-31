// Package shadowips compiles a restricted set of UDP and TCP signatures for the
// qualification lab. The image is for observation only. It does not replace
// Suricata or express arbitrary IPS policy.
package shadowips

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxRules   = 64
	headerSize = 8
	recordSize = 80
	maxContent = 64
)

// A literal port is valid on at most one side. No address variables,
// directions other than ->, port lists, ranges, or header modifiers.
var header = regexp.MustCompile(`^(alert|drop)[ \t]+(udp|tcp)[ \t]+any[ \t]+(any|[1-9][0-9]*)[ \t]+->[ \t]+any[ \t]+(any|[1-9][0-9]*)[ \t]*\((.*)\)$`)

type rule struct {
	sid      uint32
	src, dst uint16
	action   byte
	tcp      bool
	content  string
}

// Compile accepts one rule per line. Blank lines and lines beginning with
// # are ignored. Each rule requires exactly one msg, content, sid and rev,
// in any order. TCP requires flow:only_stream and selects the GFS2 image.
// The returned image is nil on any error, including a late reader error.
func Compile(r io.Reader) ([]byte, error) {
	if r == nil {
		return nil, errors.New("no rule input")
	}
	image := make([]byte, headerSize, headerSize+maxRules*recordSize)
	copy(image, "GFS1")
	seen := make(map[uint32]int)
	scanner := bufio.NewScanner(r)
	line := 0
	for scanner.Scan() {
		line++
		text := strings.Trim(scanner.Text(), " \t")
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		if len(seen) == maxRules {
			return nil, fmt.Errorf("line %d: more than %d rules", line, maxRules)
		}
		v, err := parseRule(text)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		if first, ok := seen[v.sid]; ok {
			return nil, fmt.Errorf("line %d: duplicate sid %d (first on line %d)", line, v.sid, first)
		}
		seen[v.sid] = line

		var record [recordSize]byte
		binary.BigEndian.PutUint32(record[:4], v.sid)
		binary.BigEndian.PutUint16(record[4:6], v.src)
		binary.BigEndian.PutUint16(record[6:8], v.dst)
		record[8], record[9] = v.action, byte(len(v.content))
		if v.tcp {
			copy(image, "GFS2")
			record[10] = 6
		}
		copy(record[16:], v.content)
		image = append(image, record[:]...)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("input near line %d: %w", line+1, err)
	}
	if len(seen) == 0 {
		return nil, errors.New("no active rules")
	}
	binary.BigEndian.PutUint32(image[4:8], uint32(len(seen)))
	return image, nil
}

func parseRule(text string) (rule, error) {
	var v rule
	h := header.FindStringSubmatch(text)
	if h == nil {
		return v, errors.New("expected alert/drop udp|tcp any PORT -> any PORT (options)")
	}
	if h[3] != "any" && h[4] != "any" {
		return v, errors.New("one or both ports must be any")
	}
	v.tcp = h[2] == "tcp"
	v.action = 1
	if h[1] == "drop" {
		v.action = 2
	}
	for i, port := range []*uint16{&v.src, &v.dst} {
		if h[3+i] == "any" {
			continue
		}
		n, err := strconv.ParseUint(h[3+i], 10, 16)
		if err != nil {
			return v, errors.New("port outside 1..65535")
		}
		*port = uint16(n)
	}
	// Semicolons and escapes in quoted values are deliberately unsupported.
	// Every separator must terminate one complete, supported option.
	rest := strings.Trim(h[5], " \t")
	seen := make(map[string]bool, 4)
	for rest != "" {
		option, tail, terminated := strings.Cut(rest, ";")
		key, value, ok := strings.Cut(option, ":")
		if !terminated || !ok {
			return v, errors.New("malformed option or missing semicolon")
		}
		rest = strings.Trim(tail, " \t")
		key, value = strings.Trim(key, " \t"), strings.Trim(value, " \t")
		if seen[key] {
			return v, fmt.Errorf("multiple %s options", key)
		}
		switch key {
		case "flow":
			if !v.tcp || value != "only_stream" {
				return v, errors.New("only flow:only_stream on TCP is supported")
			}
		case "sid", "rev":
			n, err := strconv.ParseUint(value, 10, 32)
			if err != nil || n == 0 || value[0] == '0' {
				return v, fmt.Errorf("%s must be a positive decimal uint32", key)
			}
			if key == "sid" {
				v.sid = uint32(n)
			}
		case "msg", "content":
			if len(value) < 3 || value[0] != '"' || value[len(value)-1] != '"' {
				return v, fmt.Errorf("%s requires a nonempty quoted literal", key)
			}
			s := value[1 : len(value)-1]
			if !utf8.ValidString(s) || strings.ContainsAny(s, "\\\"") || strings.IndexFunc(s, func(r rune) bool { return r < ' ' || r == 127 }) >= 0 {
				return v, fmt.Errorf("invalid %s literal or unsupported escape", key)
			}
			if key == "content" {
				if len(s) > maxContent || strings.Contains(s, "|") {
					return v, errors.New("content requires 1..64 literal bytes without hex blocks")
				}
				v.content = s
			}
		default:
			return v, fmt.Errorf("unsupported rule option %.32q", key)
		}
		seen[key] = true
	}
	for _, key := range []string{"msg", "content", "sid", "rev"} {
		if !seen[key] {
			return v, fmt.Errorf("missing %s", key)
		}
	}
	if v.tcp && !seen["flow"] {
		return v, errors.New("TCP requires flow:only_stream")
	}
	return v, nil
}
