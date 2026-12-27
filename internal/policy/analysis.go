package policy

import (
	"net/netip"
	"reflect"
)

// Review is advisory. Absence of a finding does not prove reachability.
type Review struct {
	Findings []Finding `json:"findings"`
	Limited  bool      `json:"limited"`
}
type Finding struct {
	Kind    string `json:"kind"`
	ID      string `json:"id"`
	Earlier string `json:"earlier,omitempty"`
}

func Analyze(c Config) Review {
	var out Review
	out.Findings = []Finding{}
	used := map[string]bool{}
	for _, r := range c.Rules {
		used[r.SourceGroup], used[r.DestinationGroup], used[r.Service] = true, true, true
	}
	for _, g := range c.AddressGroups {
		if !used[g.ID] {
			out.Findings = append(out.Findings, Finding{"address", g.ID, ""})
		}
	}
	for _, g := range c.ServiceGroups {
		if !used[g.ID] {
			out.Findings = append(out.Findings, Finding{"service", g.ID, ""})
		}
	}
	// Compile selectors once. Different named sets may overlap, but are never
	// assumed equivalent. Skip uncertain pairs and report only proven matches.
	type selector struct {
		rule     Rule
		src, dst netip.Prefix
	}
	var prev []selector
	budget := 5000000
	for _, r := range c.Rules {
		if !r.Enabled {
			continue
		}
		r.Family, _ = groupFamily(c, r)
		src, _ := netip.ParsePrefix(r.Source)
		dst, _ := netip.ParsePrefix(r.Destination)
		var partial string
		for _, x := range prev {
			budget--
			if budget < 0 || len(out.Findings) >= 2000 {
				out.Limited = true
				return out
			}
			a := x.rule
			if a.Chain != r.Chain || a.Schedule != nil && !reflect.DeepEqual(a.Schedule, r.Schedule) {
				continue
			}
			contains, intersects := true, true
			for _, pair := range [][3]string{{a.AccessGroup, r.AccessGroup, ""}, {a.Family, r.Family, "any"}, {a.Protocol, r.Protocol, "any"}, {a.SourceZone, r.SourceZone, ""}, {a.DestinationZone, r.DestinationZone, ""}} {
				if pair[0] == pair[1] || pair[0] == pair[2] {
					continue
				}
				contains = false
				if pair[1] != pair[2] {
					intersects = false
				}
			}
			if !intersects || a.DestinationPort != 0 && r.DestinationPort != 0 && a.DestinationPort != r.DestinationPort {
				continue
			}
			if a.DestinationPort != 0 && r.DestinationPort == 0 {
				contains = false
			}
			if a.Service != r.Service {
				if a.Service != "" && r.Service != "" || a.Service != "" && r.Protocol != "any" || r.Service != "" && a.Protocol != "any" {
					continue
				}
				if a.Service != "" {
					contains = false
				}
			}
			srcContains, srcIntersects := addressRelation(x.src, src, a.SourceGroup, r.SourceGroup, a.SourceInvert, r.SourceInvert)
			dstContains, dstIntersects := addressRelation(x.dst, dst, a.DestinationGroup, r.DestinationGroup, a.DestinationInvert, r.DestinationInvert)
			contains = contains && srcContains && dstContains
			intersects = intersects && srcIntersects && dstIntersects
			if !intersects {
				continue
			}
			if !contains {
				if partial == "" {
					partial = a.ID
				}
				continue
			}
			kind := "shadow"
			first, second := a, r
			first.ID, first.Name, first.Groups, first.Separator = "", "", nil, ""
			second.ID, second.Name, second.Groups, second.Separator = "", "", nil, ""
			if reflect.DeepEqual(first, second) {
				kind = "duplicate"
			}
			out.Findings = append(out.Findings, Finding{kind, r.ID, a.ID})
			partial = ""
			break
		}
		if partial != "" {
			out.Findings = append(out.Findings, Finding{"overlap", r.ID, partial})
		}
		prev = append(prev, selector{r, src, dst})
	}
	return out
}

// addressRelation reports proven containment and overlap of two selectors
// within an already compatible family. Distinct named sets can change on
// refresh, so comparisons that depend on their contents are skipped.
func addressRelation(a, b netip.Prefix, groupA, groupB string, notA, notB bool) (bool, bool) {
	if groupA == "" && !a.IsValid() {
		return true, true
	}
	if groupB == "" && !b.IsValid() {
		return false, true
	}
	if groupA != "" || groupB != "" {
		same := groupA == groupB && notA == notB
		return same, same
	}
	overlap := a.Overlaps(b)
	covers := overlap && a.Bits() <= b.Bits()
	covered := overlap && b.Bits() <= a.Bits()
	// Opposite /1s partition the address family.
	partition := a.Bits() == 1 && b.Bits() == 1 && !overlap
	switch {
	case notA && notB:
		return covered, !partition
	case notA:
		return !overlap, !covers
	case notB:
		return partition || a.Bits() == 0, !covered
	default:
		return covers, overlap
	}
}
