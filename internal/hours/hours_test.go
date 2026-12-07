// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package hours

import (
	"errors"
	"math/rand"
	"testing"
)

// day0 is a Monday 00:00 UTC.
const day0 = int64(1_767_571_200) // 2026-01-05

// roundState is what one round of the known day is.
type roundState int

const (
	stUp roundState = iota
	stDown
	stSkip    // recorded with no reading
	stError   // an attempt that could not read the service
	stStopped // the monitor was not running: not recorded at all
)

// knownDay builds a day of rounds with every kind of round in it, from a
// fixed seed: ups, downs, skips, errors, a whole hour the monitor was down,
// and stretches of rounds it missed inside hours it was running.
func knownDay(seed int64) []roundState {
	rng := rand.New(rand.NewSource(seed))
	day := make([]roundState, Rounds(Day))
	for i := range day {
		switch x := rng.Intn(100); {
		case x < 70:
			day[i] = stUp
		case x < 82:
			day[i] = stDown
		case x < 90:
			day[i] = stSkip
		case x < 95:
			day[i] = stError
		default:
			day[i] = stStopped
		}
	}
	// Hour 7 the monitor was not running at all: no row exists for it.
	for i := 7 * 12; i < 8*12; i++ {
		day[i] = stStopped
	}
	return day
}

// recordDay writes the known day as the round committer would: one hour row
// at a time, each round recorded or left out, each hour closed when it ends.
// An hour where every round was missed has no row.
func recordDay(t *testing.T, day []roundState) []*Row {
	t.Helper()
	var rows []*Row
	for h := 0; h < 24; h++ {
		hourStart := day0 + int64(h)*Hour
		row := NewHour("app-1", "check-1", "cmp", "svc", hourStart, 3)
		any := false
		for i := 0; i < 12; i++ {
			round := hourStart + int64(i)*Round
			var err error
			switch day[h*12+i] {
			case stUp:
				err = row.Record(round, []Attempt{{At: round + 7, Verdict: "up", LatencyMs: int64(100 + i)}}, "")
			case stDown:
				err = row.Record(round, []Attempt{{At: round + 7, Verdict: "down", LatencyMs: 900, Class: "timeout"}}, "")
			case stSkip:
				err = row.Record(round, nil, ReasonDisabled)
			case stError:
				err = row.Record(round, []Attempt{{At: round + 7, Verdict: "error", Class: "policy"}}, "")
			case stStopped:
				continue
			}
			if err != nil {
				t.Fatalf("record hour %d round %d: %v", h, i, err)
			}
			any = true
		}
		if !any {
			continue
		}
		if err := row.Close(Stopped); err != nil {
			t.Fatalf("close hour %d: %v", h, err)
		}
		rows = append(rows, row)
	}
	return rows
}

// checkBits compares every round of the known day with what a row says.
func checkBits(t *testing.T, step string, day []roundState, rows []*Row) {
	t.Helper()
	at := map[int64]*Row{}
	for _, r := range rows {
		for i := 0; i < Rounds(r.Width); i++ {
			at[r.Start+int64(i)*Round] = r
		}
	}
	for i, want := range day {
		round := day0 + int64(i)*Round
		r := at[round]
		if r == nil {
			if want == stStopped && i/12 == 7 {
				continue // hour 7 has no row until a merge explains it
			}
			t.Fatalf("%s: round %d has no row", step, i)
		}
		idx := int((round - r.Start) / Round)
		done, ok := r.Done.Get(idx), r.OK.Get(idx)
		switch want {
		case stUp:
			if !done || !ok {
				t.Fatalf("%s: round %d was up; the row says done=%v ok=%v", step, i, done, ok)
			}
		case stDown:
			if !done || ok {
				t.Fatalf("%s: round %d was down; the row says done=%v ok=%v", step, i, done, ok)
			}
		default:
			if done || ok {
				t.Fatalf("%s: round %d had no reading; the row says done=%v ok=%v", step, i, done, ok)
			}
		}
	}
}

func explainStopped(from, to int64) (map[string]int64, bool) {
	// The round record says the monitor did not commit hour 7.
	if from >= day0+7*Hour && to <= day0+8*Hour {
		return map[string]int64{ReasonMonitorStopped: (to - from) / Round}, true
	}
	return nil, false
}

// TestFoldKnownDayToTwelveMonths is the test Security asked for: a known day
// goes through every step of the ageing, and every one of its 288 rounds
// keeps its bit at each step until the day is deleted.
func TestFoldKnownDayToTwelveMonths(t *testing.T) {
	day := knownDay(20261207)
	rows := recordDay(t, day)
	if len(rows) != 23 {
		t.Fatalf("expected 23 hour rows (hour 7 was not run), got %d", len(rows))
	}
	checkBits(t, "hours", day, rows)
	totals := sum(rows)

	// A day later: the hours fold into four-hour rows.
	now := day0 + Day + HourRowsFor
	var fours []*Row
	for block := day0; block < day0+Day; block += FourHours {
		if !Due(block, FourHours, now) {
			t.Fatalf("the four hours at %d are not due a day later", block)
		}
		var src []*Row
		for _, r := range rows {
			if r.Start >= block && r.End() <= block+FourHours {
				src = append(src, r)
			}
		}
		merged, err := Merge(block, FourHours, src, explainStopped)
		if err != nil {
			t.Fatalf("merge the four hours at %d: %v", block, err)
		}
		fours = append(fours, merged)
	}
	checkBits(t, "four hours", day, fours)
	if got := sum(fours); got != totals {
		t.Fatalf("four hours changed the counts: %+v, was %+v", got, totals)
	}

	// Not yet a month: the day is not due.
	if Due(day0, Day, day0+Day+FourHourRowsFor-1) {
		t.Fatal("a day is due before it is a month old")
	}
	now = day0 + Day + FourHourRowsFor
	whole, err := Merge(day0, Day, fours, nil)
	if err != nil {
		t.Fatalf("merge the day: %v", err)
	}
	checkBits(t, "day", day, []*Row{whole})
	if got := sum([]*Row{whole}); got != totals {
		t.Fatalf("the day changed the counts: %+v, was %+v", got, totals)
	}
	if whole.Skipped[ReasonMonitorStopped] == 0 {
		t.Fatal("the hour the monitor did not run is not accounted for")
	}
	if Target(whole.Start, whole.Width, now) != Day {
		t.Fatal("a month-old day row should stay a day row")
	}

	// Every day up to a year later, the day row is still the day row.
	for at := now; at < day0+Day+DayRowsFor; at += 7 * Day {
		if Expired(whole.Start, whole.Width, at) {
			t.Fatalf("the day expired %d days early", (day0+Day+DayRowsFor-at)/Day)
		}
		checkBits(t, "a later day", day, []*Row{whole})
	}
	if !Expired(whole.Start, whole.Width, day0+Day+DayRowsFor) {
		t.Fatal("the day should go after twelve months")
	}
	if Target(whole.Start, whole.Width, day0+Day+DayRowsFor) != 0 {
		t.Fatal("Target should delete a year-old row")
	}

	// The round trip through the column encoding keeps every bit too.
	back, err := FromColumns(whole.Values())
	if err != nil {
		t.Fatal(err)
	}
	checkBits(t, "encoded day", day, []*Row{back})
	if back.Accounted() != Rounds(Day) {
		t.Fatalf("the decoded day accounts for %d rounds", back.Accounted())
	}
}

type counts struct{ attempts, up, down, errors, done, ok int64 }

func sum(rows []*Row) counts {
	var c counts
	for _, r := range rows {
		c.attempts += r.Attempts
		c.up += r.Up
		c.down += r.Down
		c.errors += r.Errors
		c.done += int64(r.Done.Count())
		c.ok += int64(r.OK.Count())
	}
	return c
}

func TestMergeRefusesAnUnexplainedGap(t *testing.T) {
	rows := recordDay(t, knownDay(7))
	var src []*Row
	for _, r := range rows {
		if r.Start >= day0+4*Hour && r.End() <= day0+8*Hour && r.Start != day0+5*Hour {
			src = append(src, r)
		}
	}
	// Hour 5 is missing and hour 7 has no row: only hour 7 is explained.
	_, err := Merge(day0+4*Hour, FourHours, src, explainStopped)
	if !errors.Is(err, ErrUnexplained) {
		t.Fatalf("a merge with a missing hour must be refused, got %v", err)
	}
	// With no explanation at all, even the hour the monitor did not run is
	// refused.
	var all []*Row
	for _, r := range rows {
		if r.Start >= day0+4*Hour && r.End() <= day0+8*Hour {
			all = append(all, r)
		}
	}
	if _, err := Merge(day0+4*Hour, FourHours, all, nil); !errors.Is(err, ErrUnexplained) {
		t.Fatalf("an unexplained hour must be refused, got %v", err)
	}
	if _, err := Merge(day0+4*Hour, FourHours, all, explainStopped); err != nil {
		t.Fatalf("an explained hour must merge: %v", err)
	}
	// An explanation that accounts for only part of the gap is refused.
	partial := func(from, to int64) (map[string]int64, bool) {
		return map[string]int64{ReasonMonitorStopped: (to-from)/Round - 1}, true
	}
	if _, err := Merge(day0+4*Hour, FourHours, all, partial); !errors.Is(err, ErrUnexplained) {
		t.Fatalf("a partial explanation must be refused, got %v", err)
	}
}

func TestMergeRefusesBadSources(t *testing.T) {
	rows := recordDay(t, knownDay(9))
	open := NewHour("app-1", "check-1", "cmp", "svc", day0, 1)
	if err := open.Record(day0, []Attempt{{At: day0, Verdict: "up"}}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := Merge(day0, FourHours, []*Row{open}, Because("x")); !errors.Is(err, ErrNotCompacted) {
		t.Fatalf("an open hour must not merge, got %v", err)
	}
	other := *rows[1]
	other.Check = "check-2"
	if _, err := Merge(day0, FourHours, []*Row{rows[0], &other}, explainStopped); !errors.Is(err, ErrSourceShape) {
		t.Fatalf("rows of two checks must not merge, got %v", err)
	}
	if _, err := Merge(day0, FourHours, []*Row{rows[0], rows[0]}, explainStopped); !errors.Is(err, ErrSourceShape) {
		t.Fatalf("overlapping rows must not merge, got %v", err)
	}
	if _, err := Merge(day0+Hour, FourHours, rows[:1], explainStopped); !errors.Is(err, ErrSourceShape) {
		t.Fatalf("a misaligned target must be refused, got %v", err)
	}
	broken := *rows[2]
	broken.Skipped = map[string]int64{}
	if _, err := Merge(day0, FourHours, rows[:2], Because("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := Merge(day0, FourHours, []*Row{rows[0], rows[1], &broken}, Because("x")); err == nil {
		t.Fatal("a row that does not account for its rounds must not merge")
	}
}

func TestRecordRules(t *testing.T) {
	r := NewHour("a", "c", "", "", day0+30, 1)
	if r.Start != day0 {
		t.Fatalf("start %d", r.Start)
	}
	// Three readings, one degraded: OK.
	if err := r.Record(day0, []Attempt{
		{At: day0 + 1, Verdict: "up", LatencyMs: 10},
		{At: day0 + 61, Verdict: "degraded", LatencyMs: 50, Class: "status"},
		{At: day0 + 121, Verdict: "up", LatencyMs: 30},
	}, ""); err != nil {
		t.Fatal(err)
	}
	if !r.Done.Get(0) || !r.OK.Get(0) || r.Entries[0].Verdict != "degraded" || r.Entries[0].Attempts != 3 {
		t.Fatalf("one degraded in three: %+v", r.Entries[0])
	}
	// Two readings, one down: down.
	if err := r.Record(day0+Round, []Attempt{{At: day0 + 301, Verdict: "up"}, {At: day0 + 361, Verdict: "down"}}, ""); err != nil {
		t.Fatal(err)
	}
	if !r.Done.Get(1) || r.OK.Get(1) {
		t.Fatal("one down reading makes a down round")
	}
	if err := r.Record(day0+Round, nil, ""); !errors.Is(err, ErrRecorded) {
		t.Fatalf("a round is recorded once, got %v", err)
	}
	if err := r.Record(day0+Hour, nil, ""); !errors.Is(err, ErrOutside) {
		t.Fatalf("a round outside the hour, got %v", err)
	}
	if err := r.Record(day0+2*Round, nil, ReasonNotDue); err != nil {
		t.Fatal(err)
	}
	if r.Done.Get(2) || r.Skipped[ReasonNotDue] != 1 {
		t.Fatal("a round not due is skipped with its reason")
	}
	if err := r.Close(nil); err != nil {
		t.Fatal(err)
	}
	if r.Skipped[ReasonMonitorStopped] != 9 || len(r.Entries) != 0 {
		t.Fatalf("closing counts the nine rounds not recorded: %+v", r.Skipped)
	}
	if err := r.Record(day0+3*Round, nil, ""); !errors.Is(err, ErrNotCurrent) {
		t.Fatalf("a closed hour takes no rounds, got %v", err)
	}
	ivs := r.Intervals()
	if len(ivs) != 2 || !ivs[0].OK || ivs[1].OK || ivs[0].Start != day0 || ivs[1].End != day0+2*Round {
		t.Fatalf("intervals %+v", ivs)
	}
	if !r.Covers(ivs[0]) || r.Covers(Interval{Start: day0, End: day0 + 2*Round, OK: true}) {
		t.Fatal("Covers must match the bitmaps exactly")
	}
}

func TestTargetSchedule(t *testing.T) {
	now := day0 + 400*Day
	cases := []struct {
		start, width, want int64
	}{
		{now - Hour, Hour, Hour},
		{now - Day + Hour, Hour, Hour},
		{now - Day - Hour, Hour, FourHours},
		{now - 29*Day, FourHours, FourHours},
		{now - 31*Day, FourHours, Day},
		{now - 300*Day, Day, Day},
		{now - 366*Day, Day, 0},
	}
	for _, c := range cases {
		if got := Target(Floor(c.start, c.width), c.width, now); got != c.want {
			t.Errorf("Target(%d ago, %d) = %d, want %d", (now-c.start)/Hour, c.width, got, c.want)
		}
	}
}

// A period merged from converted rows and recorded ones says it was
// converted in part, not as a whole.
func TestAMergeOfConvertedAndRecordedRowsSaysItIsConvertedInPart(t *testing.T) {
	rows := recordDay(t, knownDay(11))
	var src []*Row
	for _, r := range rows {
		if r.Start >= day0 && r.End() <= day0+FourHours {
			src = append(src, r)
		}
	}
	src[0].Source = SourceV040
	out, err := Merge(day0, FourHours, src, explainStopped)
	if err != nil {
		t.Fatal(err)
	}
	if out.Source != SourceV040+SourcePartSuffix {
		t.Fatalf("source %q", out.Source)
	}
}
