package shadowips

import (
	"encoding/binary"
	"errors"
	"fmt"
	"regexp/syntax"
	"slices"
)

// Expression uses Go regexp syntax on a byte alphabet (one rune 0..255
// per input octet). The qualification engine reports all matching SIDs.
type Expression struct {
	SID     uint32 `json:"sid"`
	Pattern string `json:"pattern"`
}

const (
	maxInstructions = 2048
	maxStates       = 4096
	maxWork         = 32000000
)

type regexNode struct {
	op       syntax.InstOp
	out, alt uint16
	mask     uint64
	accepts  [256]byte
}

type regexCompiler struct {
	nodes    []regexNode
	roots    []uint16
	classes  [256]byte
	alphabet []byte
	work     int
}

// Use the standard parser and Thompson program as input only. Convert
// to one multi-output DFA offline. No regexp library runs on a VPP worker.
func (c *regexCompiler) add(e Expression, mask uint64) error {
	if e.SID == 0 || len(e.Pattern) == 0 || len(e.Pattern) > 256 {
		return errors.New("invalid ID or expression length")
	}
	re, err := syntax.Parse(e.Pattern, syntax.Perl)
	if err != nil {
		return err
	}
	// Bound expansion before Simplify. Deeply nested counted repetitions
	// must not allocate an unbounded program.
	var cost func(*syntax.Regexp) int
	cost = func(x *syntax.Regexp) int {
		n := 1 + len(x.Rune)
		for _, s := range x.Sub {
			n += cost(s)
			if n > maxInstructions {
				return maxInstructions + 1
			}
		}
		if x.Op == syntax.OpRepeat {
			n *= max(x.Min, x.Max, 1)
		}
		return min(n, maxInstructions+1)
	}
	if cost(re) > maxInstructions {
		return errors.New("expression too large")
	}
	pr, err := syntax.Compile(re.Simplify())
	if err != nil {
		return err
	}
	if len(c.nodes)+len(pr.Inst) > maxInstructions {
		return errors.New("expression instruction limit")
	}
	base := uint16(len(c.nodes))
	c.roots = append(c.roots, base+uint16(pr.Start))
	for _, ins := range pr.Inst {
		x := regexNode{op: ins.Op, out: base + uint16(ins.Out)}
		switch ins.Op {
		case syntax.InstAlt, syntax.InstAltMatch:
			x.alt = base + uint16(ins.Arg)
		case syntax.InstMatch:
			x.mask = mask
		case syntax.InstEmptyWidth:
			if ins.Arg != uint32(syntax.EmptyBeginText) && ins.Arg != uint32(syntax.EmptyEndText) {
				return errors.New("only text anchors are supported")
			}
			x.alt = uint16(ins.Arg)
		case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
			for _, r := range ins.Rune {
				if r > 255 && r != 0x10ffff {
					return errors.New("expression outside byte alphabet")
				}
			}
			for j := range x.accepts {
				if ins.MatchRune(rune(j)) {
					x.accepts[j] = 1
				}
			}
		case syntax.InstNop, syntax.InstCapture, syntax.InstFail:
		default:
			return errors.New("unsupported expression instruction")
		}
		c.nodes = append(c.nodes, x)
	}
	return nil
}

// Two octets can share a transition column iff every predicate agrees.
func (c *regexCompiler) partition() {
	classes := map[string]byte{}
	column := make([]byte, len(c.nodes))
	for b := range c.classes {
		for i := range c.nodes {
			column[i] = c.nodes[i].accepts[b]
		}
		v, ok := classes[string(column)]
		if !ok {
			v = byte(len(classes))
			classes[string(column)] = v
			c.alphabet = append(c.alphabet, byte(b))
		}
		c.classes[b] = v
	}
}

func (c *regexCompiler) closure(seed []uint16, first, last bool) ([]uint16, uint64, error) {
	var seen [maxInstructions]bool
	var mask uint64
	stack := append(slices.Clone(seed), c.roots...)
	var next []uint16
	for len(stack) > 0 {
		c.work++
		if c.work > maxWork {
			return nil, 0, errors.New("DFA work limit")
		}
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[i] {
			continue
		}
		seen[i] = true
		inst := &c.nodes[i]
		switch inst.op {
		case syntax.InstAlt, syntax.InstAltMatch:
			stack = append(stack, inst.out, inst.alt)
		case syntax.InstCapture, syntax.InstNop:
			stack = append(stack, inst.out)
		case syntax.InstEmptyWidth:
			if first && inst.alt == uint16(syntax.EmptyBeginText) || last && inst.alt == uint16(syntax.EmptyEndText) {
				stack = append(stack, inst.out)
			}
		case syntax.InstMatch:
			mask |= inst.mask
		case syntax.InstFail:
		default:
			next = append(next, i)
		}
	}
	return next, mask, nil
}

func CompileExpressions(rules []Expression) ([]byte, error) {
	if len(rules) < 1 || len(rules) > 64 {
		return nil, errors.New("expected 1..64 expressions")
	}
	var c regexCompiler
	ids := map[uint32]bool{}
	for i, r := range rules {
		if ids[r.SID] {
			return nil, errors.New("duplicate expression ID")
		}
		ids[r.SID] = true
		if err := c.add(r, 1<<i); err != nil {
			return nil, fmt.Errorf("expression %d: %w", i, err)
		}
	}
	c.partition()
	image := make([]byte, 16)
	copy(image, "GFR1")
	binary.BigEndian.PutUint32(image[4:], uint32(len(rules)))
	binary.BigEndian.PutUint32(image[12:], uint32(len(c.alphabet)))
	for _, r := range rules {
		image = binary.BigEndian.AppendUint32(image, r.SID)
	}
	image = append(image, c.classes[:]...)
	states := [][]uint16{nil} // Only the initial state permits ^.
	visited := map[string]uint16{}
	for from := 0; from < len(states); from++ {
		inputs, accept, err := c.closure(states[from], from == 0, false)
		if err != nil {
			return nil, err
		}
		_, final, err := c.closure(states[from], from == 0, true)
		if err != nil {
			return nil, err
		}
		if from == 0 && (accept|final) != 0 {
			return nil, errors.New("expression matches empty input")
		}
		image = binary.BigEndian.AppendUint64(image, accept)
		image = binary.BigEndian.AppendUint64(image, final)
		for _, b := range c.alphabet {
			var seed []uint16
			c.work += len(inputs)
			if c.work > maxWork {
				return nil, errors.New("DFA work limit")
			}
			for _, i := range inputs {
				if inst := &c.nodes[i]; inst.accepts[b] != 0 {
					seed = append(seed, inst.out)
				}
			}
			slices.Sort(seed)
			seed = slices.Compact(seed)
			var key []byte
			for _, i := range seed {
				key = binary.BigEndian.AppendUint16(key, i)
			}
			to, ok := visited[string(key)]
			if !ok {
				if len(states) >= maxStates {
					return nil, errors.New("DFA state limit")
				}
				to = uint16(len(states))
				visited[string(key)] = to
				states = append(states, seed)
			}
			image = binary.BigEndian.AppendUint16(image, to)
		}
	}
	binary.BigEndian.PutUint32(image[8:], uint32(len(states)))
	return image, nil
}
