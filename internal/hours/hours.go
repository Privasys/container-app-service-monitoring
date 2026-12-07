// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package hours is the trace of every check: one row per app, per check,
// per period, with one bit per five-minute round.
//
// The monitor runs in rounds of five minutes. A row covers an hour, four
// hours or a day, and holds two bitmaps with one bit per round of its
// period: Done (a reading of the service was taken in the round) and OK
// (the round's reading says the service answered). The row also counts
// the attempts, their verdicts and failures by class, the rounds that did
// not run and why, and latency statistics. Only the row of the current
// hour keeps its individual entries, one per round, so the last hour is
// exact to the reading.
//
// Rows age. An hour row is merged into a four-hour row once it is a day
// old, four-hour rows into a day row once they are a month old, and a day
// row is deleted once it is a year old. A merge concatenates the bitmaps,
// so every round stays individually visible for twelve months; only the
// detail is thinned. A merge refuses sources that leave part of the target
// unaccounted for, unless the caller can explain the gap (the monitor was
// not running, or the check did not exist yet).
//
// The invariant every row keeps once its hour has closed: each round of its
// period is either done or counted in Skipped under a reason. Merges keep
// it, and check it.
//
// The package is pure: it knows nothing about the ledger. The round
// committer writes its rows, and the readers turn them back into the
// intervals the availability arithmetic uses.
package hours

import (
	"errors"
	"fmt"
	"math/bits"
	"sort"
)

// Period widths, in seconds.
const (
	Round     = int64(300)
	Hour      = int64(3600)
	FourHours = int64(4 * 3600)
	Day       = int64(86400)
)

// Ageing horizons: how long a row of each width is kept before it is
// merged into the next, or deleted.
const (
	// HourRowsFor is how long hour rows are kept: a day.
	HourRowsFor = Day
	// FourHourRowsFor is how long four-hour rows are kept: thirty days.
	FourHourRowsFor = 30 * Day
	// DayRowsFor is how long day rows are kept: a year.
	DayRowsFor = 365 * Day
)

// Rounds is how many rounds a period of a width holds.
func Rounds(width int64) int { return int(width / Round) }

// ValidWidth reports whether a width is one a row can have.
func ValidWidth(width int64) bool {
	return width == Hour || width == FourHours || width == Day
}

// Floor aligns a time to the start of the period of a width that holds it.
// Periods are aligned to UTC.
func Floor(t, width int64) int64 {
	if t < 0 {
		return -(((-t) + width - 1) / width) * width
	}
	return (t / width) * width
}

// Bitmap holds one bit per round, the first round in the lowest bit of the
// first byte.
type Bitmap []byte

// NewBitmap returns a cleared bitmap of n bits.
func NewBitmap(n int) Bitmap { return make(Bitmap, (n+7)/8) }

// Get reports bit i.
func (b Bitmap) Get(i int) bool {
	if i < 0 || i/8 >= len(b) {
		return false
	}
	return b[i/8]&(1<<(uint(i)%8)) != 0
}

// Set sets bit i.
func (b Bitmap) Set(i int) { b[i/8] |= 1 << (uint(i) % 8) }

// Count is the number of bits set.
func (b Bitmap) Count() int {
	n := 0
	for _, x := range b {
		n += bits.OnesCount8(x)
	}
	return n
}

// Clone copies a bitmap.
func (b Bitmap) Clone() Bitmap { return append(Bitmap(nil), b...) }

// Entry is one round of the current hour.
type Entry struct {
	// Round is the round's index in the hour, 0 to 11.
	Round int `json:"r"`
	// Offset is how many seconds into the round the first attempt started.
	Offset int64 `json:"o,omitempty"`
	// Verdict is the round's verdict: up, degraded, down, error, or skip
	// for a round with no attempt.
	Verdict string `json:"v"`
	// Attempts is how many attempts the round held, when more than one.
	Attempts int `json:"n,omitempty"`
	// LatencyMs is the slowest attempt's duration.
	LatencyMs int64 `json:"l,omitempty"`
	// Class is the failure class of a failed round.
	Class string `json:"c,omitempty"`
	// Reason says why a round has no reading.
	Reason string `json:"why,omitempty"`
}

// Verdicts an entry can hold besides the readings' own.
const VerdictSkip = "skip"

// Reasons a round has no reading. A reason is part of the row, so a round
// that was not run is never mistaken for a failure nobody recorded.
const (
	ReasonDisabled       = "skipped: the check is switched off"
	ReasonNotDue         = "not run: not due in this round (its interval is longer)"
	ReasonNoReading      = "not run: no reading arrived before the round was committed"
	ReasonError          = "not run: the monitor could not take a reading (error)"
	ReasonMonitorStopped = "not run: the monitor was not running"
	ReasonStopping       = "not run: the monitor was stopping"
	ReasonNotConfigured  = "not run: the check was not configured"
	ReasonConverted      = "not known: converted from a record that did not say"
)

// Source values. A row the monitor recorded has none; a row converted from
// an earlier version's record names that version, and says so wherever it
// is shown.
const (
	SourceRecorded = ""
	SourceV040     = "v0.1.40"
	SourceV043     = "v0.1.43"
	// SourcePartSuffix follows the version of a row only part of which was
	// converted from it.
	SourcePartSuffix = ", in part"
)

// Row is one check's trace over one period.
type Row struct {
	App       string `json:"app"`
	Check     string `json:"check"`
	Component string `json:"component"`
	Service   string `json:"service"`
	Start     int64  `json:"start"`
	Width     int64  `json:"width"`

	Done Bitmap `json:"done"`
	OK   Bitmap `json:"ok"`

	// Attempts counts every attempt, readings and errors alike.
	Attempts int64 `json:"attempts"`
	Up       int64 `json:"up"`
	Degraded int64 `json:"degraded"`
	Down     int64 `json:"down"`
	Errors   int64 `json:"errors"`
	// Maint counts attempts taken inside a declared maintenance window.
	Maint int64 `json:"maint"`

	// Classes counts failed attempts by class.
	Classes map[string]int64 `json:"classes,omitempty"`
	// Skipped counts the rounds with no reading, by reason.
	Skipped map[string]int64 `json:"skipped,omitempty"`

	LatencyP50 int64 `json:"latency_p50"`
	LatencyP95 int64 `json:"latency_p95"`
	LatencyMax int64 `json:"latency_max"`

	// Entries are the rounds of the current hour. A closed hour has none.
	Entries []Entry `json:"entries,omitempty"`

	// ConfigVersion is the newest version of the check in force during the
	// period: a reference to its monitor_versions row.
	ConfigVersion uint64 `json:"config_version"`
	// Source is empty for a row this monitor recorded, or the version whose
	// record it was converted from.
	Source string `json:"source,omitempty"`
}

// NewHour starts a check's row for the hour holding t.
func NewHour(app, check, component, service string, t int64, configVersion uint64) *Row {
	start := Floor(t, Hour)
	n := Rounds(Hour)
	return &Row{
		App: app, Check: check, Component: component, Service: service,
		Start: start, Width: Hour, Done: NewBitmap(n), OK: NewBitmap(n),
		ConfigVersion: configVersion,
	}
}

// End is the first second after the row's period.
func (r *Row) End() int64 { return r.Start + r.Width }

// Attempt is one run of a check.
type Attempt struct {
	At            int64  `json:"at"`
	Verdict       string `json:"verdict"`
	LatencyMs     int64  `json:"latency_ms"`
	Class         string `json:"class,omitempty"`
	InMaintenance bool   `json:"in_maintenance,omitempty"`
}

// Errors the package returns.
var (
	ErrNotCurrent   = errors.New("hours: only an hour row that is still open takes rounds")
	ErrRecorded     = errors.New("hours: the round is already recorded")
	ErrOutside      = errors.New("hours: the round is outside the row")
	ErrUnexplained  = errors.New("hours: a merge's sources leave a gap it cannot explain")
	ErrSourceShape  = errors.New("hours: a merge's sources do not fit the target")
	ErrNotCompacted = errors.New("hours: a row with entries is still open")
)

// Record adds one round to an open hour row: its attempts, or the reason it
// has none. A round is recorded once.
//
// A round is done when at least one attempt read the service (anything but
// an error), and OK when none of its readings was down. A check that runs
// more often than once a round therefore rounds a short outage up to the
// round, and never hides one: an outage of one minute is a down round.
func (r *Row) Record(round int64, attempts []Attempt, reason string) error {
	if r.Width != Hour || r.Entries == nil && r.compacted() {
		return ErrNotCurrent
	}
	if round < r.Start || round >= r.End() || round%Round != 0 {
		return ErrOutside
	}
	idx := int((round - r.Start) / Round)
	for _, e := range r.Entries {
		if e.Round == idx {
			return ErrRecorded
		}
	}
	e := Entry{Round: idx}
	var up, degraded, down int64
	first := int64(-1)
	for _, a := range attempts {
		r.Attempts++
		if a.InMaintenance {
			r.Maint++
		}
		if first < 0 || a.At < first {
			first = a.At
		}
		if a.LatencyMs > e.LatencyMs {
			e.LatencyMs = a.LatencyMs
		}
		switch a.Verdict {
		case "up":
			up++
		case "degraded":
			degraded++
		case "down":
			down++
		default:
			r.Errors++
		}
		if a.Verdict != "up" && a.Verdict != "degraded" {
			class := a.Class
			if class == "" {
				class = a.Verdict
			}
			r.addClass(class, 1)
			if e.Class == "" || a.Verdict == "down" {
				e.Class = class
			}
		}
	}
	r.Up += up
	r.Degraded += degraded
	r.Down += down
	if len(attempts) > 1 {
		e.Attempts = len(attempts)
	}
	if first >= 0 {
		e.Offset = max(0, first-round)
	}
	readings := up + degraded + down
	switch {
	case readings > 0:
		r.Done.Set(idx)
		if down == 0 {
			r.OK.Set(idx)
		}
		switch {
		case down > 0:
			e.Verdict = "down"
		case down > 0 || degraded > 0:
			e.Verdict = "degraded"
		default:
			e.Verdict = "up"
		}
	case len(attempts) > 0:
		// Only errors: the monitor could not read the service, which counts
		// against coverage and never as downtime.
		e.Verdict = "error"
		e.Reason = ReasonError
		r.addSkip(ReasonError, 1)
	default:
		if reason == "" {
			reason = ReasonNoReading
		}
		e.Verdict = VerdictSkip
		e.Reason = reason
		r.addSkip(reason, 1)
		e.Class = ""
	}
	if e.Verdict == "up" {
		e.Class = ""
	}
	r.Entries = append(r.Entries, e)
	sort.Slice(r.Entries, func(i, j int) bool { return r.Entries[i].Round < r.Entries[j].Round })
	r.latencyFromEntries()
	return nil
}

// Recorded reports whether a round of an open hour row is recorded.
func (r *Row) Recorded(round int64) bool {
	idx := int((round - r.Start) / Round)
	for _, e := range r.Entries {
		if e.Round == idx {
			return true
		}
	}
	return false
}

// compacted reports whether the row has been closed: it accounts for every
// round of its period.
func (r *Row) compacted() bool {
	return r.Accounted() == Rounds(r.Width) && len(r.Entries) == 0
}

// Accounted is the number of rounds the row accounts for: done, or skipped
// under a reason.
func (r *Row) Accounted() int {
	n := r.Done.Count()
	for _, c := range r.Skipped {
		n += int(c)
	}
	return n
}

// Close compacts an hour row once its hour is over: every round not
// recorded is counted under the reason missing gives for it (the monitor was
// not running, or the check did not exist yet), and the individual entries
// go. The bitmaps, counts and latency statistics stay. A nil missing counts
// every such round as a round the monitor did not run.
func (r *Row) Close(missing func(round int64) string) error {
	if r.Width != Hour {
		return ErrNotCurrent
	}
	if len(r.Entries) == 0 && r.Accounted() == Rounds(r.Width) {
		return nil
	}
	recorded := map[int]bool{}
	for _, e := range r.Entries {
		recorded[e.Round] = true
	}
	for i := 0; i < Rounds(r.Width); i++ {
		if recorded[i] || r.Done.Get(i) {
			continue
		}
		reason := ""
		if missing != nil {
			reason = missing(r.Start + int64(i)*Round)
		}
		if reason == "" {
			reason = ReasonMonitorStopped
		}
		r.addSkip(reason, 1)
	}
	r.latencyFromEntries()
	r.Entries = nil
	return r.Validate()
}

// Stopped is a Close reason for every missing round: the monitor was not
// running.
func Stopped(int64) string { return ReasonMonitorStopped }

// Validate verifies a closed row's invariant: the bitmaps have the width's
// length, OK is within Done, and every round is accounted for exactly once.
func (r *Row) Validate() error {
	n := Rounds(r.Width)
	if !ValidWidth(r.Width) || r.Start%r.Width != 0 {
		return fmt.Errorf("hours: a row of %s/%s starts at %d with width %d", r.App, r.Check, r.Start, r.Width)
	}
	if len(r.Done) != (n+7)/8 || len(r.OK) != (n+7)/8 {
		return fmt.Errorf("hours: the bitmaps of %s/%s at %d do not have %d bits", r.App, r.Check, r.Start, n)
	}
	for i := 0; i < len(r.OK)*8; i++ {
		if r.OK.Get(i) && !r.Done.Get(i) {
			return fmt.Errorf("hours: round %d of %s/%s at %d is OK and not done", i, r.App, r.Check, r.Start)
		}
		if i >= n && r.Done.Get(i) {
			return fmt.Errorf("hours: %s/%s at %d has a bit past its period", r.App, r.Check, r.Start)
		}
	}
	if len(r.Entries) == 0 {
		if got := r.Accounted(); got != n {
			return fmt.Errorf("hours: %s/%s at %d accounts for %d of its %d rounds", r.App, r.Check, r.Start, got, n)
		}
	}
	return nil
}

func (r *Row) addClass(class string, n int64) {
	if r.Classes == nil {
		r.Classes = map[string]int64{}
	}
	r.Classes[class] += n
}

func (r *Row) addSkip(reason string, n int64) {
	if r.Skipped == nil {
		r.Skipped = map[string]int64{}
	}
	r.Skipped[reason] += n
}

// latencyFromEntries computes the hour's statistics from its rounds, while
// it has them.
func (r *Row) latencyFromEntries() {
	var values []int64
	for _, e := range r.Entries {
		if e.Verdict == "up" || e.Verdict == "degraded" || e.Verdict == "down" {
			values = append(values, e.LatencyMs)
		}
	}
	if len(values) == 0 {
		return
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	pick := func(q float64) int64 { return values[int(q*float64(len(values)-1))] }
	r.LatencyP50, r.LatencyP95, r.LatencyMax = pick(0.5), pick(0.95), values[len(values)-1]
}

// Explain is asked about a stretch of a merge's target that no source
// covers. It answers with how many of the stretch's rounds each reason
// explains (the monitor was not running, the check did not exist yet), or
// false when it cannot account for every one of them, and the merge is
// refused.
type Explain func(from, to int64) (reasons map[string]int64, ok bool)

// Because is an Explain that gives one reason for any gap.
func Because(reason string) Explain {
	return func(from, to int64) (map[string]int64, bool) {
		return map[string]int64{reason: (to - from) / Round}, true
	}
}

// Merge folds closed rows into one row of a wider period. The sources must
// be rows of the same app and check, compacted, inside the target and not
// overlapping. Their bitmaps are copied bit for bit to their place in the
// target. A stretch of the target no source covers must be explained, and
// is counted under the explanation's reason; without one the merge is
// refused with ErrUnexplained.
//
// Counts add up. The latency statistics of a merged row are derived, not
// exact: the median is the attempt-weighted median of the sources' medians,
// the 95th percentile the attempt-weighted 95th percentile of theirs, and
// the maximum is exact.
func Merge(start, width int64, sources []*Row, explain Explain) (*Row, error) {
	if !ValidWidth(width) || start%width != 0 {
		return nil, fmt.Errorf("%w: %d is not the start of a %d-second period", ErrSourceShape, start, width)
	}
	if len(sources) == 0 {
		return nil, fmt.Errorf("%w: nothing to merge", ErrSourceShape)
	}
	ordered := append([]*Row(nil), sources...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Start < ordered[j].Start })
	first := ordered[0]
	n := Rounds(width)
	out := &Row{
		App: first.App, Check: first.Check, Start: start, Width: width,
		Done: NewBitmap(n), OK: NewBitmap(n),
	}
	cursor := start
	var p50s, p95s []weighted
	recorded, converted := false, ""
	for _, src := range ordered {
		if src.App != first.App || src.Check != first.Check {
			return nil, fmt.Errorf("%w: rows of %s/%s and %s/%s", ErrSourceShape, first.App, first.Check, src.App, src.Check)
		}
		if src.Width >= width || src.Start < start || src.End() > start+width {
			return nil, fmt.Errorf("%w: a %d-second row at %d is not inside the %d-second period at %d", ErrSourceShape, src.Width, src.Start, width, start)
		}
		if len(src.Entries) > 0 {
			return nil, ErrNotCompacted
		}
		if err := src.Validate(); err != nil {
			return nil, err
		}
		if src.Start < cursor {
			return nil, fmt.Errorf("%w: rows of %s/%s overlap at %d", ErrSourceShape, src.App, src.Check, src.Start)
		}
		if src.Start > cursor {
			if err := out.explainGap(cursor, src.Start, explain); err != nil {
				return nil, err
			}
		}
		offset := int((src.Start - start) / Round)
		for i := 0; i < Rounds(src.Width); i++ {
			if src.Done.Get(i) {
				out.Done.Set(offset + i)
			}
			if src.OK.Get(i) {
				out.OK.Set(offset + i)
			}
		}
		out.Attempts += src.Attempts
		out.Up += src.Up
		out.Degraded += src.Degraded
		out.Down += src.Down
		out.Errors += src.Errors
		out.Maint += src.Maint
		for k, v := range src.Classes {
			out.addClass(k, v)
		}
		for k, v := range src.Skipped {
			out.addSkip(k, v)
		}
		if src.LatencyMax > out.LatencyMax {
			out.LatencyMax = src.LatencyMax
		}
		readings := src.Up + src.Degraded + src.Down
		if readings > 0 {
			p50s = append(p50s, weighted{src.LatencyP50, readings})
			p95s = append(p95s, weighted{src.LatencyP95, readings})
		}
		if src.ConfigVersion > out.ConfigVersion {
			out.ConfigVersion = src.ConfigVersion
		}
		out.Component, out.Service = src.Component, src.Service
		switch {
		case src.Source == SourceRecorded:
			recorded = true
		case converted == "":
			converted = src.Source
		}
		cursor = src.End()
	}
	if cursor < start+width {
		if err := out.explainGap(cursor, start+width, explain); err != nil {
			return nil, err
		}
	}
	// A row converted in part says so: its source names the version, and
	// that only part of the period came from it.
	switch {
	case converted != "" && recorded:
		out.Source = converted + SourcePartSuffix
	case converted != "":
		out.Source = converted
	}
	out.LatencyP50 = weightedQuantile(p50s, 0.5)
	out.LatencyP95 = weightedQuantile(p95s, 0.95)
	if err := out.Validate(); err != nil {
		return nil, err
	}
	return out, nil
}

func (r *Row) explainGap(from, to int64, explain Explain) error {
	if explain == nil {
		return fmt.Errorf("%w: %s/%s has no rows from %d to %d", ErrUnexplained, r.App, r.Check, from, to)
	}
	reasons, ok := explain(from, to)
	var n int64
	for reason, c := range reasons {
		if reason == "" || c < 0 {
			ok = false
		}
		n += c
	}
	if !ok || n != (to-from)/Round {
		return fmt.Errorf("%w: %s/%s has no rows from %d to %d", ErrUnexplained, r.App, r.Check, from, to)
	}
	for reason, c := range reasons {
		if c > 0 {
			r.addSkip(reason, c)
		}
	}
	return nil
}

type weighted struct {
	value, weight int64
}

func weightedQuantile(in []weighted, q float64) int64 {
	if len(in) == 0 {
		return 0
	}
	sort.Slice(in, func(i, j int) bool { return in[i].value < in[j].value })
	var total int64
	for _, w := range in {
		total += w.weight
	}
	target := int64(q * float64(total-1))
	var seen int64
	for _, w := range in {
		seen += w.weight
		if seen > target {
			return w.value
		}
	}
	return in[len(in)-1].value
}

// Target is the width a row should have at a time, by its age: what the
// ageing does with it next. Width 0 means it is past its year and goes.
func Target(start, width, now int64) int64 {
	end := start + width
	switch {
	case end <= now-DayRowsFor:
		return 0
	case end <= now-FourHourRowsFor:
		return Day
	case end <= now-HourRowsFor:
		if width >= FourHours {
			return width
		}
		return FourHours
	default:
		return width
	}
}

// Due reports whether the period of a width starting at start is old enough
// to be merged into: every row it would take is past its own horizon.
func Due(start, width, now int64) bool {
	end := start + width
	switch width {
	case FourHours:
		return end <= now-HourRowsFor
	case Day:
		return end <= now-FourHourRowsFor
	}
	return false
}

// Expired reports whether a row is past the year it is kept.
func Expired(start, width, now int64) bool { return start+width <= now-DayRowsFor }

// Interval is one stretch of rounds in the same state: what the
// availability arithmetic reads.
type Interval struct {
	Start, End int64
	// OK is whether the service answered in every round of the stretch.
	OK bool
}

// Intervals turns a row's bitmaps into stretches of done rounds with the
// same state, in time order. Rounds with no reading are left out: they are
// gaps in what was observed, not time the service was up.
func (r *Row) Intervals() []Interval {
	var out []Interval
	n := Rounds(r.Width)
	for i := 0; i < n; i++ {
		if !r.Done.Get(i) {
			continue
		}
		at := r.Start + int64(i)*Round
		ok := r.OK.Get(i)
		if k := len(out); k > 0 && out[k-1].End == at && out[k-1].OK == ok {
			out[k-1].End = at + Round
			continue
		}
		out = append(out, Interval{Start: at, End: at + Round, OK: ok})
	}
	return out
}

// Covers reports whether a stretch of rounds is exactly what the row's
// bitmaps say: every round in it done, and OK as stated. A verifier uses it
// to check an interval a bundle claims against the row that proves it.
func (r *Row) Covers(iv Interval) bool {
	if r.Validate() != nil {
		return false
	}
	if iv.Start < r.Start || iv.End > r.End() || iv.End <= iv.Start ||
		(iv.Start-r.Start)%Round != 0 || (iv.End-r.Start)%Round != 0 {
		return false
	}
	for t := iv.Start; t < iv.End; t += Round {
		i := int((t - r.Start) / Round)
		if !r.Done.Get(i) || r.OK.Get(i) != iv.OK {
			return false
		}
	}
	return true
}
