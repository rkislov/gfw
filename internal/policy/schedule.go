package policy

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
)

// Schedule uses local wall-clock minutes. Overnight windows belong to the day
// on which they start. Bounds are absolute instants and end is exclusive.
type Schedule struct {
	ResetStates bool       `json:"reset_states,omitempty"`
	Timezone    string     `json:"timezone"`
	Days        []int      `json:"days,omitempty"`
	StartMinute int        `json:"start_minute"`
	EndMinute   int        `json:"end_minute"`
	NotBefore   *time.Time `json:"not_before,omitempty"`
	Expires     *time.Time `json:"expires,omitempty"`
}

func (s *Schedule) Validate() error {
	if s == nil {
		return nil
	}
	if _, err := time.LoadLocation(s.Timezone); err != nil {
		return errors.New("неизвестный часовой пояс расписания")
	}
	if s.StartMinute < 0 || s.StartMinute > 1439 || s.EndMinute < 0 || s.EndMinute > 1440 || s.StartMinute == s.EndMinute {
		return errors.New("укажите различное начало и окончание, минуты 0–1440")
	}
	seen := map[int]bool{}
	for _, day := range s.Days {
		if day < 0 || day > 6 || seen[day] {
			return errors.New("дни недели: уникальные числа 0–6")
		}
		seen[day] = true
	}
	if s.NotBefore != nil && s.Expires != nil && !s.NotBefore.Before(*s.Expires) {
		return errors.New("окончание доступа должно быть позже начала")
	}
	for _, bound := range []*time.Time{s.NotBefore, s.Expires} {
		if bound != nil && bound.Nanosecond() != 0 {
			return errors.New("даты доступа должны иметь точность до целой секунды")
		}
		if bound != nil && (bound.Year() < 1970 || bound.Year() > 2200) {
			return errors.New("даты доступа должны быть между 1970 и 2200 годами")
		}
	}
	return nil
}

type TimeWindow struct{ Start, End time.Time }

func (s *Schedule) Active(now time.Time) bool {
	if s == nil {
		return true
	}
	if s.NotBefore != nil && now.Before(*s.NotBefore) || s.Expires != nil && !now.Before(*s.Expires) {
		return false
	}
	loc, _ := time.LoadLocation(s.Timezone)
	local := now.In(loc)
	minute := local.Hour()*60 + local.Minute()
	selected := func(day int) bool {
		if len(s.Days) == 0 {
			return true
		}
		for _, d := range s.Days {
			if d == day {
				return true
			}
		}
		return false
	}
	day := int(local.Weekday())
	if s.EndMinute > s.StartMinute {
		return selected(day) && minute >= s.StartMinute && minute < s.EndMinute
	}
	return selected(day) && minute >= s.StartMinute || selected((day+6)%7) && minute < s.EndMinute
}

// Include both instances of repeated local boundaries and the DST transition
// itself. Missing wall-clock minutes create no access window.
func (s *Schedule) Windows(now time.Time) []TimeWindow {
	if s == nil {
		return nil
	}
	if s.NotBefore != nil && now.Before(*s.NotBefore) {
		now = *s.NotBefore
	}
	loc, _ := time.LoadLocation(s.Timezone)
	local := now.In(loc)
	first := time.Date(local.Year(), local.Month(), local.Day()-1, 0, 0, 0, 0, loc)
	last := first.AddDate(0, 0, 10)
	points := map[int64]bool{first.Unix(): true, last.Unix(): true}
	for _, bound := range []*time.Time{s.NotBefore, s.Expires} {
		if bound != nil && !bound.Before(first) && bound.Before(last) {
			points[bound.Unix()] = true
		}
	}
	for cursor := first; cursor.Before(last); {
		_, end := cursor.In(loc).ZoneBounds()
		if end.IsZero() || !end.Before(last) {
			break
		}
		points[end.Unix()] = true
		cursor = end
	}
	for i := 0; i <= 10; i++ {
		day := first.AddDate(0, 0, i)
		offsets := map[int]bool{}
		for _, shift := range []int{-48, 0, 48} {
			_, offset := day.Add(time.Duration(shift) * time.Hour).Zone()
			offsets[offset] = true
		}
		for _, minute := range []int{s.StartMinute, s.EndMinute} {
			wall := time.Date(day.Year(), day.Month(), day.Day(), minute/60, minute%60, 0, 0, time.UTC)
			for offset := range offsets {
				instant := wall.Add(-time.Duration(offset) * time.Second)
				clock := instant.In(loc)
				if clock.Year() == wall.Year() && clock.Month() == wall.Month() && clock.Day() == wall.Day() && clock.Hour() == wall.Hour() && clock.Minute() == wall.Minute() && !instant.Before(first) && !instant.After(last) {
					points[instant.Unix()] = true
				}
			}
		}
	}
	ordered := make([]int64, 0, len(points))
	for point := range points {
		ordered = append(ordered, point)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	result := []TimeWindow{}
	for i := 0; i+1 < len(ordered); i++ {
		start, end := time.Unix(ordered[i], 0).UTC(), time.Unix(ordered[i+1], 0).UTC()
		if !s.Active(start) {
			continue
		}
		if len(result) > 0 && result[len(result)-1].End.Equal(start) {
			result[len(result)-1].End = end
		} else {
			result = append(result, TimeWindow{start, end})
		}
	}
	return result
}
func (s *Schedule) Next(now time.Time) time.Time {
	if s == nil {
		return time.Time{}
	}
	for _, w := range s.Windows(now) {
		if now.Before(w.Start) {
			return w.Start
		}
		if now.Before(w.End) {
			return w.End
		}
	}
	return time.Time{}
}
func scheduleName(r Rule) string { return symbol("schedule", r.ID) }
func scheduleTag(tag string, r Rule) string {
	sum := sha256.Sum256([]byte(tag + "/" + r.ID))
	label := fmt.Sprintf("0x4746%x", sum[:6])
	if r.Inspection != nil {
		return inspectionTag(label, *r.Inspection)
	}
	return label
}
func emitScheduleSets(b *strings.Builder, c Config, now time.Time) {
	for _, r := range c.Rules {
		if !r.Enabled || r.Schedule == nil {
			continue
		}
		values := []string{}
		ends := []string{}
		for _, w := range r.Schedule.Windows(now) {
			values = append(values, fmt.Sprintf("%d-%d", w.Start.Unix(), w.End.Unix()))
			ends = append(ends, fmt.Sprintf("%d", w.End.Unix()))
		}
		fmt.Fprintf(b, "  set %s {\n    typeof meta time\n    flags interval\n", scheduleName(r))
		if len(values) > 0 {
			fmt.Fprintf(b, "    elements = { %s }\n", strings.Join(values, ", "))
		}
		b.WriteString("  }\n")
		fmt.Fprintf(b, "  set %s_end {\n    typeof meta time\n", scheduleName(r))
		if len(ends) > 0 {
			fmt.Fprintf(b, "    elements = { %s }\n", strings.Join(ends, ", "))
		}
		b.WriteString("  }\n")
	}
}
func HasSchedules(c Config) bool {
	for _, r := range c.Rules {
		if r.Enabled && r.Schedule != nil {
			return true
		}
	}
	return false
}

func scheduleGuard(r Rule) string {
	name := scheduleName(r)
	return "meta time @" + name + " meta time != @" + name + "_end"
}

func ScheduledLabel(c Config, safety Safety, rule Rule) uint64 {
	tag := scheduleTag(generation(Canonical(c), &safety), rule)
	value, _ := strconv.ParseUint(strings.TrimPrefix(tag, "0x"), 16, 64)
	return value
}
