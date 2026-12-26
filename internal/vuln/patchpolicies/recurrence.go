package patchpolicies

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

func parseHM(raw string) (int, int, bool) {
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) != 2 {
		return 0, 0, false
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, 0, false
	}
	return h, m, true
}

// resolveLocalTime maps a local wall clock to an instant using an explicit
// fixed DST policy:
//   - ambiguous fall-back local times resolve to the earlier (first) instant;
//   - nonexistent spring-forward local times move forward to the first valid
//     local minute at or after the nominal time (typically the gap end, e.g.
//     02:30 becomes 03:00 for a one-hour gap).
//
// It returns the resolved instant and whether the nonexistent-time adjustment
// changed the wall clock.
func resolveLocalTime(loc *time.Location, y int, m time.Month, d, h, min int) (time.Time, bool) {
	nominal := time.Date(y, m, d, h, min, 0, 0, time.UTC)
	base := time.Date(y, m, d, h, min, 0, 0, loc)
	matches := make([]time.Time, 0, 3)
	seen := map[int64]bool{}
	check := func(cand time.Time) {
		lc := cand.In(loc)
		if lc.Year() == y && lc.Month() == m && lc.Day() == d && lc.Hour() == h && lc.Minute() == min {
			if !seen[cand.Unix()] {
				seen[cand.Unix()] = true
				matches = append(matches, cand.UTC())
			}
		}
	}
	check(base)
	for _, delta := range []time.Duration{-2 * time.Hour, -90 * time.Minute, -time.Hour, -45 * time.Minute, -30 * time.Minute,
		30 * time.Minute, 45 * time.Minute, time.Hour, 90 * time.Minute, 2 * time.Hour} {
		check(base.Add(delta))
	}
	if len(matches) > 0 {
		sort.Slice(matches, func(i, j int) bool { return matches[i].Before(matches[j]) })
		return matches[0], false
	}
	// Nonexistent local time: advance minute-by-minute from Go's normalized
	// fallback until the wall clock reaches or passes the nominal time.
	deadline := nominal.Add(6 * time.Hour)
	cursor := base.UTC()
	for i := 0; i < 360; i++ {
		cursor = cursor.Add(time.Minute)
		lc := cursor.In(loc)
		if lc.Year() == y && lc.Month() == m && lc.Day() == d {
			curMin := lc.Hour()*60 + lc.Minute()
			nomMin := h*60 + min
			if curMin >= nomMin {
				return cursor.UTC(), !(lc.Hour() == h && lc.Minute() == min)
			}
		}
		if cursor.After(deadline) {
			break
		}
	}
	return base.UTC(), false
}

func daysInMonth(y int, m time.Month) int {
	return time.Date(y, m+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

func parseYMD(raw string) (int, time.Month, int, error) {
	t, err := time.ParseInLocation("2006-01-02", raw, time.UTC)
	if err != nil {
		return 0, 0, 0, err
	}
	return t.Year(), t.Month(), t.Day(), nil
}

func dateDiffsDays(aY int, aM time.Month, aD int, bY int, bM time.Month, bD int) int {
	a := time.Date(aY, aM, aD, 0, 0, 0, 0, time.UTC)
	b := time.Date(bY, bM, bD, 0, 0, 0, 0, time.UTC)
	return int(b.Sub(a).Hours() / 24)
}

func matchesRecurrenceDate(r Recurrence, y int, m time.Month, d int) bool {
	dateStr := fmt.Sprintf("%04d-%02d-%02d", y, int(m), d)
	if r.StartDate != "" && dateStr < r.StartDate {
		return false
	}
	weekday := int(time.Date(y, m, d, 0, 0, 0, 0, time.UTC).Weekday())
	switch r.Frequency {
	case FreqDaily:
		if r.Interval <= 1 || r.StartDate == "" {
			return true
		}
		sy, sm, sd, err := parseYMD(r.StartDate)
		if err != nil {
			return false
		}
		diff := dateDiffsDays(sy, sm, sd, y, m, d)
		return diff >= 0 && diff%r.Interval == 0
	case FreqWeekly:
		found := false
		for _, wd := range r.Weekdays {
			if wd == weekday {
				found = true
				break
			}
		}
		if !found {
			return false
		}
		if r.Interval <= 1 {
			return true
		}
		sy, sm, sd, err := parseYMD(r.StartDate)
		if err != nil {
			return false
		}
		// Anchor weeks on Sunday.
		anchor := time.Date(sy, sm, sd, 0, 0, 0, 0, time.UTC)
		anchorSunday := anchor.AddDate(0, 0, -int(anchor.Weekday()))
		cur := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
		curSunday := cur.AddDate(0, 0, -int(cur.Weekday()))
		weeks := int(curSunday.Sub(anchorSunday).Hours() / (24 * 7))
		return weeks >= 0 && weeks%r.Interval == 0
	case FreqMonthly:
		target := r.DayOfMonth
		dim := daysInMonth(y, m)
		if target > dim {
			target = dim
		}
		if d != target {
			return false
		}
		if r.Interval <= 1 {
			return true
		}
		sy, sm, _, err := parseYMD(r.StartDate)
		if err != nil {
			return false
		}
		months := (y-sy)*12 + int(m-sm)
		return months >= 0 && months%r.Interval == 0
	}
	return false
}

func nextOccurrenceDetail(cfg Config, after time.Time) (time.Time, bool, error) {
	loc, err := time.LoadLocation(cfg.Recurrence.Timezone)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("%w: invalid timezone", ErrInvalidPolicy)
	}
	h, min, ok := parseHM(cfg.Recurrence.TimeOfDay)
	if !ok {
		return time.Time{}, false, fmt.Errorf("%w: invalid time_of_day", ErrInvalidPolicy)
	}
	localAfter := after.UTC().In(loc)
	cursor := time.Date(localAfter.Year(), localAfter.Month(), localAfter.Day(), 0, 0, 0, 0, loc).AddDate(0, 0, -1)
	limit := localAfter.AddDate(0, 0, 800)
	for day := 0; day < 1100; day++ {
		y, m, d := cursor.Date()
		if matchesRecurrenceDate(cfg.Recurrence, y, m, d) {
			start, adjusted := resolveLocalTime(loc, y, m, d, h, min)
			if start.After(after.UTC()) {
				return start, adjusted, nil
			}
		}
		cursor = cursor.AddDate(0, 0, 1)
		if cursor.After(limit) {
			break
		}
	}
	return time.Time{}, false, fmt.Errorf("%w: no occurrence found within recurrence bound", ErrInvalidPolicy)
}

// NextOccurrenceAfter returns the first recurrence start strictly after the
// supplied instant, expressed in UTC.
func NextOccurrenceAfter(cfg Config, after time.Time) (time.Time, error) {
	start, _, err := nextOccurrenceDetail(cfg, after)
	return start, err
}

// OccurrencesBetween returns every occurrence start in (from, to], oldest first.
func OccurrencesBetween(cfg Config, from, to time.Time) ([]time.Time, error) {
	out := []time.Time{}
	prev := from.UTC()
	for i := 0; i < 1000; i++ {
		next, err := NextOccurrenceAfter(cfg, prev)
		if err != nil {
			return nil, err
		}
		if next.After(to.UTC()) {
			break
		}
		out = append(out, next)
		prev = next
	}
	return out, nil
}

// OccurrenceWindow returns the UTC maintenance window for an occurrence. The
// configured duration is elapsed minutes; across a DST transition the UTC end
// remains exactly N minutes after the start.
func OccurrenceWindow(cfg Config, start time.Time) (time.Time, time.Time) {
	s := start.UTC()
	return s, s.Add(time.Duration(cfg.MaintenanceWindowMinutes) * time.Minute)
}

func dateInLocation(t time.Time, loc *time.Location) string {
	l := t.In(loc)
	return fmt.Sprintf("%04d-%02d-%02d", l.Year(), int(l.Month()), l.Day())
}

func intervalsOverlap(aStart, aEnd, bStart, bEnd time.Time) bool {
	return aStart.Before(bEnd) && bStart.Before(aEnd)
}

func blackoutIntervals(b Blackout, occurrenceStart, occurrenceEnd time.Time) [][2]time.Time {
	loc, err := time.LoadLocation(b.Timezone)
	if err != nil || loc == nil {
		loc = time.UTC
	}
	out := [][2]time.Time{}
	if b.StartDate != "" && b.EndDate != "" {
		sy, sm, sd, err1 := parseYMD(b.StartDate)
		ey, em, ed, err2 := parseYMD(b.EndDate)
		if err1 != nil || err2 != nil {
			return out
		}
		start, _ := resolveLocalTime(loc, sy, sm, sd, 0, 0)
		endNext := time.Date(ey, em, ed, 0, 0, 0, 0, loc).AddDate(0, 0, 1)
		end, _ := resolveLocalTime(loc, endNext.Year(), endNext.Month(), endNext.Day(), 0, 0)
		if intervalsOverlap(occurrenceStart, occurrenceEnd, start, end) {
			out = append(out, [2]time.Time{start, end})
		}
		return out
	}
	sh, sm, ok1 := parseHM(b.StartTime)
	eh, em, ok2 := parseHM(b.EndTime)
	if !ok1 || !ok2 {
		return out
	}
	startLocal := occurrenceStart.In(loc)
	endLocal := occurrenceEnd.In(loc)
	cursor := time.Date(startLocal.Year(), startLocal.Month(), startLocal.Day(), 0, 0, 0, 0, loc).AddDate(0, 0, -1)
	last := time.Date(endLocal.Year(), endLocal.Month(), endLocal.Day(), 0, 0, 0, 0, loc).AddDate(0, 0, 1)
	for i := 0; i < 10 && !cursor.After(last); i++ {
		y, m, d := cursor.Date()
		weekday := int(cursor.Weekday())
		match := len(b.Weekdays) == 0
		for _, wd := range b.Weekdays {
			if wd == weekday {
				match = true
				break
			}
		}
		if match {
			start, _ := resolveLocalTime(loc, y, m, d, sh, sm)
			endDay := cursor
			if eh*60+em <= sh*60+sm {
				endDay = cursor.AddDate(0, 0, 1)
			}
			ey, emo, ed := endDay.Date()
			end, _ := resolveLocalTime(loc, ey, emo, ed, eh, em)
			if end.After(start) && intervalsOverlap(occurrenceStart, occurrenceEnd, start, end) {
				out = append(out, [2]time.Time{start, end})
			}
		}
		cursor = cursor.AddDate(0, 0, 1)
	}
	return out
}

// BlackoutReasons returns names of blackout ranges overlapping the occurrence
// window. Empty means the window is allowed.
func BlackoutReasons(cfg Config, start, end time.Time) []string {
	reasons := []string{}
	for _, b := range cfg.Blackouts {
		if len(blackoutIntervals(b, start.UTC(), end.UTC())) > 0 {
			reasons = append(reasons, b.Name)
		}
	}
	sort.Strings(reasons)
	return reasons
}

type OccurrencePreview struct {
	OccurrenceAt            time.Time `json:"occurrence_at"`
	LocalStart              string    `json:"local_start"`
	LocalEnd                string    `json:"local_end"`
	UTCStart                string    `json:"utc_start"`
	UTCEnd                  string    `json:"utc_end"`
	Timezone                string    `json:"timezone"`
	WindowMinutes           int       `json:"window_minutes"`
	Blackout                bool      `json:"blackout"`
	BlackoutReasons         []string  `json:"blackout_reasons,omitempty"`
	NonexistentTimeAdjusted bool      `json:"nonexistent_time_adjusted,omitempty"`
}

// PreviewOccurrences returns the next count recurrence windows after the
// supplied instant with local/UTC boundaries, duration and blackout reasons.
func PreviewOccurrences(cfg Config, after time.Time, count int) ([]OccurrencePreview, error) {
	if count <= 0 || count > 20 {
		count = 3
	}
	loc, err := time.LoadLocation(cfg.Recurrence.Timezone)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid timezone", ErrInvalidPolicy)
	}
	out := make([]OccurrencePreview, 0, count)
	prev := after.UTC()
	for i := 0; i < count; i++ {
		start, adjusted, err := nextOccurrenceDetail(cfg, prev)
		if err != nil {
			return nil, err
		}
		_, end := OccurrenceWindow(cfg, start)
		reasons := BlackoutReasons(cfg, start, end)
		if reasons == nil {
			reasons = []string{}
		}
		out = append(out, OccurrencePreview{
			OccurrenceAt:            start.UTC(),
			LocalStart:              start.In(loc).Format(time.RFC3339),
			LocalEnd:                end.In(loc).Format(time.RFC3339),
			UTCStart:                start.UTC().Format(time.RFC3339),
			UTCEnd:                  end.UTC().Format(time.RFC3339),
			Timezone:                cfg.Recurrence.Timezone,
			WindowMinutes:           cfg.MaintenanceWindowMinutes,
			Blackout:                len(reasons) > 0,
			BlackoutReasons:         reasons,
			NonexistentTimeAdjusted: adjusted,
		})
		prev = start
	}
	return out, nil
}

// NextDispatchableOccurrence skips blackout-overlapping occurrences within a
// bounded horizon. It is used to show an operational "next run" while the
// preview API shows every raw occurrence including skipped blackout windows.
func NextDispatchableOccurrence(cfg Config, after time.Time) (*time.Time, error) {
	prev := after.UTC()
	for i := 0; i < 60; i++ {
		start, err := NextOccurrenceAfter(cfg, prev)
		if err != nil {
			return nil, err
		}
		_, end := OccurrenceWindow(cfg, start)
		if len(BlackoutReasons(cfg, start, end)) == 0 {
			return &start, nil
		}
		prev = start
	}
	return nil, nil
}
