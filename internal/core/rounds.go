// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/canon"
	"github.com/Privasys/container-app-service-monitoring/internal/hours"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

// Rounds commits, once every five minutes, what the round saw: for every app
// and every check at once, in one ledger commit.
//
// The commit updates each check's row for the current hour (its bits for the
// round, its entry, its counts), closes the rows of an hour that has ended,
// inserts the round's own row (when it was by the trusted clock, the
// platform clock's reading of every enclave, and what the commit wrote), and
// ages what is due: hour rows older than a day merged into four-hour rows,
// four-hour rows older than a month into day rows, day rows older than a
// year deleted. A merge inserts the merged row and deletes its sources in
// the same commit, so the ledger records the merge itself.
//
// The round's commit carries no transaction envelope: it is the monitor's
// own bookkeeping, its row in `rounds` says what it is, and every row it
// writes is the attested monitor's word, under the next signed checkpoint.
type Rounds struct {
	// lost counts, per check, the rounds in a row it took no reading in,
	// for CoverageLosses.
	lost map[rowKey]*coverageStreak

	st  *store.Store
	log *slog.Logger
	now func() time.Time

	// Lag is how long after a round ends it is committed, so the readings
	// of journeys still running at the end of the round land in it.
	Lag time.Duration
	// MaxMerges bounds the merges one commit does; the rest wait for the
	// next round. A catch-up after a long stop, or after a conversion, is
	// spread over rounds instead of holding the store for minutes.
	MaxMerges int
	// Trusted is the trusted clock's time in Unix milliseconds, or 0 when
	// the instance does not run the platform clock.
	Trusted func() int64
	// OnRefused is told, once per period and process, of a merge refused
	// because its rows leave a gap nothing explains, so someone is paged.
	// The rows stay as they are and the rows after them still age.
	OnRefused func(app, check string, start, width int64)

	mu       sync.Mutex
	sources  map[string]*Monitor
	pending  map[attemptKey][]RoundAttempt
	clock    map[int64]*clockRound
	last     int64
	loaded   bool
	stopping bool

	// commitMu makes commits one at a time; current is the rows of the
	// current hour, as last committed.
	commitMu sync.Mutex
	current  map[rowKey]*hours.Row
	stored   map[rowKey]bool
	refused  map[string]bool
	// started is when the committer was made, in Unix seconds: the rounds
	// before it were not run by this process.
	started int64
	// swept is set once the rows a stop left open have been looked for.
	swept bool
	// boundary is where the history converted from an earlier version
	// ends, or 0.
	boundary atomic.Int64
	// layout is, per check, the start and width of each of its rows in time
	// order, read once from the ledger and then kept in step: what the
	// ageing looks at to find what is due without an index.
	layout map[rowKey][]span
	// ageFrom is where the next commit's ageing starts in the list of
	// checks, so a budget that runs out is shared fairly.
	ageFrom int
}

type span struct{ start, width int64 }

type attemptKey struct {
	app, check string
	round      int64
}

type rowKey struct{ app, check string }

// clockRound is what the platform clock read in one round.
type clockRound struct {
	readings []model.ClockReading
	states   map[string]model.ClockEnclave
}

// DefaultMaxMerges is how many merges one round's commit does at most.
const DefaultMaxMerges = 200

// NewRounds returns the committer for the ledger st is (a view of).
func NewRounds(st *store.Store, now func() time.Time, log *slog.Logger) *Rounds {
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Rounds{
		st: st.Unscoped(), log: log, now: now, started: now().Unix(),
		Lag: DefaultCommitLag, MaxMerges: DefaultMaxMerges,
		sources: map[string]*Monitor{}, pending: map[attemptKey][]RoundAttempt{},
		clock: map[int64]*clockRound{}, current: map[rowKey]*hours.Row{}, layout: map[rowKey][]span{},
		stored: map[rowKey]bool{}, refused: map[string]bool{}, lost: map[rowKey]*coverageStreak{},
	}
}

// Register adds an app's monitor to the rounds: its checks get a row every
// round from now on.
func (r *Rounds) Register(m *Monitor) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sources[m.App()] = m
}

// Unregister takes an app out of the rounds.
func (r *Rounds) Unregister(app string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.sources, app)
	for k := range r.pending {
		if k.app == app {
			delete(r.pending, k)
		}
	}
	r.commitMu.Lock()
	for k := range r.current {
		if k.app == app {
			delete(r.current, k)
			delete(r.stored, k)
		}
	}
	for k := range r.layout {
		if k.app == app {
			delete(r.layout, k)
		}
	}
	r.commitMu.Unlock()
}

// Attempts implements RoundSink. An attempt whose round is already committed
// arrived too late for it: it moved detection, and is left out of the trace.
func (r *Rounds) Attempts(list []RoundAttempt) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range list {
		round := hours.Floor(a.At, hours.Round)
		if r.loaded && round <= r.last {
			r.log.Debug("a reading arrived after its round was committed", "app", a.App, "check", a.Check, "at", a.At)
			continue
		}
		k := attemptKey{app: a.App, check: a.Check, round: round}
		r.pending[k] = append(r.pending[k], a)
	}
}

// ClockReadings implements RoundSink: the platform clock's polls of one
// round, and the fleet positions they produced. Both are committed with the
// round they were taken in.
func (r *Rounds) ClockReadings(readings []model.ClockReading, states []model.ClockEnclave) {
	r.mu.Lock()
	defer r.mu.Unlock()
	round := hours.Floor(r.now().Unix(), hours.Round)
	if len(readings) > 0 && readings[0].MonitorMs > 0 {
		round = hours.Floor(readings[0].MonitorMs/1000, hours.Round)
	}
	if r.loaded && round <= r.last {
		round = r.last + hours.Round
	}
	c := r.clock[round]
	if c == nil {
		c = &clockRound{states: map[string]model.ClockEnclave{}}
		r.clock[round] = c
	}
	c.readings = append(c.readings, readings...)
	for _, st := range states {
		c.states[st.EnclaveID] = st
	}
}

// PendingClock implements RoundSink.
func (r *Rounds) PendingClock() (map[string]model.ClockEnclave, []model.ClockReading) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rounds := make([]int64, 0, len(r.clock))
	for at := range r.clock {
		rounds = append(rounds, at)
	}
	sort.Slice(rounds, func(i, j int) bool { return rounds[i] < rounds[j] })
	out := map[string]model.ClockEnclave{}
	var readings []model.ClockReading
	for _, at := range rounds {
		for id, st := range r.clock[at].states {
			out[id] = st
		}
		readings = append(readings, r.clock[at].readings...)
	}
	return out, readings
}

// SetClockState implements RoundSink.
func (r *Rounds) SetClockState(st model.ClockEnclave) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.clock {
		if _, ok := c.states[st.EnclaveID]; ok {
			c.states[st.EnclaveID] = st
		}
	}
}

// Run commits each round once it is due, until ctx ends.
func (r *Rounds) Run(ctx context.Context) {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if _, err := r.CommitDue(); err != nil {
				r.log.Error("could not commit the round", "error", err)
			}
		}
	}
}

// RoundResult says what one round's commit did.
type RoundResult struct {
	Round   int64  `json:"round"`
	Version uint64 `json:"version"`
	Written int    `json:"written"`
	Merged  int    `json:"merged"`
	Deleted int    `json:"deleted"`
}

// Due is the latest round whose commit is due at now.
func (r *Rounds) Due(now int64) int64 {
	return hours.Floor(now-int64(r.Lag/time.Second)-hours.Round, hours.Round)
}

// CommitDue commits every round that is due and not committed yet, oldest
// first. After a long stop only the latest is: the rounds in between were
// not run, and their rows say so when they close.
func (r *Rounds) CommitDue() ([]RoundResult, error) {
	if err := r.load(); err != nil {
		return nil, err
	}
	due := r.Due(r.now().Unix())
	r.mu.Lock()
	from := r.last + hours.Round
	r.mu.Unlock()
	if from <= 0 || due-from > hours.Hour {
		from = due
	}
	// A round that ended before this process started was not run by it:
	// it is not committed as a round with no reading, and its hour's row
	// says, when it closes, that the monitor was not running.
	if started := hours.Floor(r.started, hours.Round); from < started {
		from = started
	}
	var out []RoundResult
	for round := from; round <= due; round += hours.Round {
		res, err := r.Commit(round, false)
		if err != nil {
			return out, err
		}
		out = append(out, *res)
	}
	return out, nil
}

// CommitThrough commits every round that started before t and is not
// committed yet, oldest first, whatever the lag: for tests and the cost
// model, which drive the clock themselves. As with CommitDue, after a gap
// of more than an hour only the rounds of the last hour are committed.
func (r *Rounds) CommitThrough(t int64) ([]RoundResult, error) {
	if err := r.load(); err != nil {
		return nil, err
	}
	last := hours.Floor(t-1, hours.Round)
	r.mu.Lock()
	from := r.last + hours.Round
	r.mu.Unlock()
	if from <= hours.Round || last-from > hours.Hour {
		from = last - hours.Hour + hours.Round
	}
	var out []RoundResult
	for round := from; round <= last; round += hours.Round {
		res, err := r.Commit(round, false)
		if err != nil {
			return out, err
		}
		out = append(out, *res)
	}
	return out, nil
}

// Flush commits the round in progress as the monitor stops: the checks that
// have not run in it yet are recorded as not run because the monitor was
// stopping.
func (r *Rounds) Flush() (*RoundResult, error) {
	if err := r.load(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.stopping = true
	r.mu.Unlock()
	if _, err := r.CommitDue(); err != nil {
		return nil, err
	}
	round := hours.Floor(r.now().Unix(), hours.Round)
	r.mu.Lock()
	done := r.loaded && round <= r.last
	r.mu.Unlock()
	if done {
		return nil, nil
	}
	return r.Commit(round, true)
}

// LastCommitted is the start of the last round committed, or 0.
func (r *Rounds) LastCommitted() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}

// load reads where the rounds stopped, once.
func (r *Rounds) load() error {
	r.mu.Lock()
	loaded := r.loaded
	r.mu.Unlock()
	if loaded {
		return nil
	}
	var last, boundary int64
	err := r.st.Do(func(tx *store.Tx) error {
		if b, err := tx.QueryOne("SELECT v FROM `registry` WHERE app = '' AND k = 'conversion.boundary'"); err != nil {
			return err
		} else if b != nil {
			_ = json.Unmarshal(b.Bytes("v"), &boundary)
		}
		row, err := tx.QueryOne("SELECT period_start, width_seconds FROM `rounds` WHERE app = '' ORDER BY period_start DESC LIMIT 1")
		if err != nil || row == nil {
			return err
		}
		last = row.Int("period_start") + row.Int("width_seconds") - hours.Round
		return nil
	})
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.loaded {
		r.last, r.loaded = last, true
		r.boundary.Store(boundary)
		for k := range r.pending {
			if k.round <= last {
				delete(r.pending, k)
			}
		}
	}
	return nil
}

// traced is a check the round writes a row for.
type traced struct {
	app       string
	mon       model.Monitor
	createdAt int64
}

// Commit commits one round. stopping marks the checks with no attempt yet as
// not run because the monitor was stopping.
func (r *Rounds) Commit(round int64, stopping bool) (*RoundResult, error) {
	if round%hours.Round != 0 {
		return nil, fmt.Errorf("core: %d is not the start of a round", round)
	}
	r.commitMu.Lock()
	defer r.commitMu.Unlock()

	r.mu.Lock()
	if r.loaded && round <= r.last {
		r.mu.Unlock()
		return nil, fmt.Errorf("core: the round at %d is already committed", round)
	}
	apps := make([]string, 0, len(r.sources))
	for app := range r.sources {
		apps = append(apps, app)
	}
	attempts := map[rowKey][]hours.Attempt{}
	versions := map[rowKey]uint64{}
	for k, list := range r.pending {
		if k.round != round {
			continue
		}
		for _, a := range list {
			attempts[rowKey{k.app, k.check}] = append(attempts[rowKey{k.app, k.check}], a.Attempt)
			if a.ConfigVersion > versions[rowKey{k.app, k.check}] {
				versions[rowKey{k.app, k.check}] = a.ConfigVersion
			}
		}
	}
	clk := r.clock[round]
	stopping = stopping || r.stopping
	r.mu.Unlock()
	sort.Strings(apps)

	now := r.now()
	hourStart := hours.Floor(round, hours.Hour)
	res := &RoundResult{Round: round}
	var version uint64
	// Rows changed by this commit, applied to the cache only once it lands.
	changed := map[rowKey]*hours.Row{}
	// What each check's round says about its coverage, applied once the
	// commit lands.
	outcomes := map[rowKey]coverageOutcome{}
	closed := map[rowKey]bool{}

	err := r.st.Do(func(tx *store.Tx) error {
		checks, err := tracedChecks(tx, apps)
		if err != nil {
			return err
		}
		if err := tx.Begin(); err != nil {
			return err
		}
		committed := false
		defer func() {
			if !committed {
				_ = tx.Rollback()
			}
		}()

		// Rows of an hour that has ended are closed first, the ones in the
		// cache and the ones a restart left open.
		if err := r.closeEarlier(tx, checks, hourStart, closed, &res.Written); err != nil {
			return err
		}

		for _, c := range checks {
			k := rowKey{c.app, c.mon.ID}
			row, stored, err := r.currentRow(tx, k, hourStart)
			if err != nil {
				return err
			}
			if row == nil {
				row = hours.NewHour(c.app, c.mon.ID, c.mon.ComponentID, c.mon.ServiceID, round, c.mon.Version)
				stored = false
			}
			if row.Recorded(round) {
				continue
			}
			row = cloneRow(row)
			row.Component, row.Service = c.mon.ComponentID, c.mon.ServiceID
			if v := max(versions[k], c.mon.Version); v > row.ConfigVersion {
				row.ConfigVersion = v
			}
			list := attempts[k]
			reason := ""
			if len(list) == 0 {
				reason = skipReason(c.mon, round, stopping)
			}
			outcomes[k] = coverageOf(list, reason)
			if err := row.Record(round, list, reason); err != nil {
				return fmt.Errorf("core: record the round of %s/%s: %w", c.app, c.mon.ID, err)
			}
			if err := writeRow(tx, row, stored); err != nil {
				return err
			}
			if !stored {
				r.layoutAdd(k, row.Start, row.Width)
			}
			changed[k] = row
			res.Written++
		}
		merged, deleted, err := r.age(tx, now.Unix(), round)
		if err != nil {
			return err
		}
		res.Merged, res.Deleted = merged, deleted

		if err := insertRound(tx, round, r.trusted(), now.UnixMilli(), res, clk); err != nil {
			return err
		}
		if clk != nil {
			for _, st := range clk.states {
				if err := upsertClockEnclave(tx, st); err != nil {
					return err
				}
			}
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("core: commit the round: %w", err)
		}
		committed = true
		_, version = tx.Root()
		return nil
	})
	if err != nil {
		// What the cache says of the rows' layout may now be ahead of the
		// ledger: it is read again when next needed.
		r.layout = map[rowKey][]span{}
		return nil, err
	}
	res.Version = version

	for k := range closed {
		if _, still := changed[k]; !still {
			delete(r.current, k)
			delete(r.stored, k)
		}
	}
	for k, row := range changed {
		r.current[k] = row
		r.stored[k] = true
	}
	r.mu.Lock()
	r.last, r.loaded = round, true
	// A check the round no longer writes a row for (retired, or its app
	// gone) has no run left to count.
	for k := range r.lost {
		if _, still := outcomes[k]; !still {
			delete(r.lost, k)
		}
	}
	for k, o := range outcomes {
		switch {
		case o.neutral:
		case o.reason == "":
			delete(r.lost, k)
		default:
			s := r.lost[k]
			if s == nil {
				s = &coverageStreak{since: round}
				r.lost[k] = s
			}
			s.rounds++
			s.reason = o.reason
		}
	}
	for k := range r.pending {
		if k.round <= round {
			delete(r.pending, k)
		}
	}
	for at := range r.clock {
		if at <= round {
			delete(r.clock, at)
		}
	}
	r.mu.Unlock()
	return res, nil
}

func (r *Rounds) trusted() int64 {
	if r.Trusted == nil {
		return 0
	}
	return r.Trusted()
}

// skipReason says why a check has no reading in a round.
func skipReason(mon model.Monitor, round int64, stopping bool) string {
	switch {
	case !mon.Enabled:
		return hours.ReasonDisabled
	case mon.IntervalSeconds > int(hours.Round) && !model.DueIn(mon.ID, int64(mon.IntervalSeconds), round, round+hours.Round):
		return hours.ReasonNotDue
	case stopping:
		return hours.ReasonStopping
	default:
		return hours.ReasonNoReading
	}
}

// tracedChecks lists the checks of the apps in the rounds: every check that
// is not retired, switched on or not.
func tracedChecks(tx *store.Tx, apps []string) ([]traced, error) {
	want := map[string]bool{}
	for _, a := range apps {
		want[a] = true
	}
	rows, err := tx.Query("SELECT * FROM `monitors` WHERE retired = FALSE ORDER BY app, id")
	if err != nil {
		return nil, err
	}
	out := make([]traced, 0, len(rows))
	for _, row := range rows {
		app := row.Str("app")
		if !want[app] {
			continue
		}
		mon, err := monitorFromRow(row)
		if err != nil {
			return nil, err
		}
		out = append(out, traced{app: app, mon: *mon, createdAt: mon.CreatedAt})
	}
	return out, nil
}

// currentRow returns a check's row for the hour, from the cache or the
// ledger, and whether it is in the ledger.
func (r *Rounds) currentRow(tx *store.Tx, k rowKey, hourStart int64) (*hours.Row, bool, error) {
	if row := r.current[k]; row != nil && row.Start == hourStart {
		return row, r.stored[k], nil
	}
	row, err := readHourRow(tx, k.app, k.check, hourStart)
	if err != nil || row == nil {
		return nil, false, err
	}
	return row, true, nil
}

// closeEarlier closes the hour rows that are still open from an hour before
// hourStart: those the cache holds, and, once after a start, any the ledger
// holds from the last two days.
func (r *Rounds) closeEarlier(tx *store.Tx, checks []traced, hourStart int64, closed map[rowKey]bool, written *int) error {
	open := map[rowKey]*hours.Row{}
	for k, row := range r.current {
		if row.Start < hourStart && len(row.Entries) > 0 {
			open[k] = row
		}
	}
	var rows []store.Row
	if !r.swept {
		// Once after a start: each check's last two days, a range of the
		// key, for hours a stop left open.
		for _, c := range checks {
			found, err := tx.Query("SELECT * FROM `app_hours` WHERE app = " + store.Lit(c.app) +
				" AND check_id = " + store.Lit(c.mon.ID) +
				" AND period_start >= " + store.Lit(hourStart-2*hours.Day) +
				" AND period_start < " + store.Lit(hourStart))
			if err != nil {
				return err
			}
			for _, f := range found {
				if f.Int("width_seconds") == hours.Hour {
					rows = append(rows, f)
				}
			}
		}
		r.swept = true
	}
	for _, raw := range rows {
		if len(raw.Bytes("entries")) <= 2 {
			continue
		}
		row, err := hours.FromColumns(raw)
		if err != nil {
			return err
		}
		k := rowKey{row.App, row.Check}
		if cached := open[k]; cached == nil || cached.Start != row.Start {
			open[k] = row
		}
	}
	keys := make([]rowKey, 0, len(open))
	for k := range open {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].app != keys[j].app {
			return keys[i].app < keys[j].app
		}
		return keys[i].check < keys[j].check
	})
	for _, k := range keys {
		row := cloneRow(open[k])
		ran, err := roundsRan(tx, row.Start, row.End())
		if err != nil {
			return err
		}
		created, err := checkCreated(tx, row.App, row.Check)
		if err != nil {
			return err
		}
		if err := row.Close(missingReason(ran, created)); err != nil {
			return err
		}
		if err := writeRow(tx, row, true); err != nil {
			return err
		}
		closed[k] = true
		*written++
	}
	return nil
}

// missingReason says why a round of a closing hour has no entry: the
// monitor did not commit it; or it did, before the check was configured; or
// it did, after, and no reading arrived (an app whose monitor was not open,
// say).
func missingReason(ran map[int64]bool, created int64) func(int64) string {
	return func(t int64) string {
		switch {
		case !ran[t]:
			return hours.ReasonMonitorStopped
		case created > 0 && t < hours.Floor(created, hours.Round)+hours.Round:
			return hours.ReasonNotConfigured
		default:
			return hours.ReasonNoReading
		}
	}
}

func cloneRow(r *hours.Row) *hours.Row {
	c := *r
	c.Done, c.OK = r.Done.Clone(), r.OK.Clone()
	c.Entries = append([]hours.Entry(nil), r.Entries...)
	if r.Classes != nil {
		c.Classes = map[string]int64{}
		for k, v := range r.Classes {
			c.Classes[k] = v
		}
	}
	if r.Skipped != nil {
		c.Skipped = map[string]int64{}
		for k, v := range r.Skipped {
			c.Skipped[k] = v
		}
	}
	return &c
}

func readHourRow(tx *store.Tx, app, check string, start int64) (*hours.Row, error) {
	row, err := tx.QueryOne("SELECT * FROM `app_hours` WHERE app = " + store.Lit(app) +
		" AND check_id = " + store.Lit(check) + " AND period_start = " + store.Lit(start))
	if err != nil || row == nil {
		return nil, err
	}
	return hours.FromColumns(row)
}

func appHoursKey(row *hours.Row) string {
	return "app = " + store.Lit(row.App) + " AND check_id = " + store.Lit(row.Check) +
		" AND period_start = " + store.Lit(row.Start)
}

// writeRow writes a row: an update when it is in the ledger already.
func writeRow(tx *store.Tx, row *hours.Row, stored bool) error {
	values := row.Values()
	if stored {
		for _, k := range []string{"app", "check_id", "period_start"} {
			delete(values, k)
		}
		return tx.Exec(store.Update("app_hours", values, appHoursKey(row)))
	}
	return tx.Exec(store.Insert("app_hours", values))
}

// roundsRan reads which rounds of [from, to) the monitor committed, from the
// rounds' own rows at whatever width they have aged to.
func roundsRan(tx *store.Tx, from, to int64) (map[int64]bool, error) {
	rows, err := tx.Query("SELECT period_start, width_seconds, ran_bits FROM `rounds` WHERE app = ''" +
		" AND period_start >= " + store.Lit(from-hours.Day) + " AND period_start < " + store.Lit(to))
	if err != nil {
		return nil, err
	}
	out := map[int64]bool{}
	for _, row := range rows {
		start, width := row.Int("period_start"), row.Int("width_seconds")
		bits := hours.Bitmap(row.Bytes("ran_bits"))
		for i := 0; i < int(width/hours.Round); i++ {
			t := start + int64(i)*hours.Round
			if t >= from && t < to && bits.Get(i) {
				out[t] = true
			}
		}
	}
	return out, nil
}

// -- the round's own row ----------------------------------------------------

// RoundClock is the platform clock's part of a round's row. A round's own
// row holds every reading of the round; a merged row holds a summary per
// enclave.
type RoundClock struct {
	Readings []ClockEntry            `json:"readings,omitempty"`
	Enclaves map[string]*ClockTotals `json:"enclaves,omitempty"`
	// SeqMax and MonitorMsMax are the highest floor sequence number and
	// trusted time the clock signed by the end of the period.
	SeqMax       int64 `json:"seq_max,omitempty"`
	MonitorMsMax int64 `json:"monitor_ms_max,omitempty"`
}

// ClockEntry is one reading of an enclave or a vault in a round: what the
// monitor concluded, not what the runtime's report said.
type ClockEntry struct {
	Enclave   string `json:"enclave"`
	Name      string `json:"name,omitempty"`
	TeeType   string `json:"tee,omitempty"`
	Cause     string `json:"cause,omitempty"`
	Incident  string `json:"incident,omitempty"`
	Outcome   string `json:"outcome"`
	Verdict   string `json:"verdict,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Flagged   bool   `json:"flagged,omitempty"`
	DriftMs   int64  `json:"drift_ms"`
	Seq       int64  `json:"seq,omitempty"`
	MonitorMs int64  `json:"monitor_ms,omitempty"`
}

// ClockTotals sums an enclave's readings over a merged period.
type ClockTotals struct {
	Name          string           `json:"name,omitempty"`
	Readings      int64            `json:"readings"`
	Answered      int64            `json:"answered"`
	Flagged       int64            `json:"flagged"`
	MaxAbsDriftMs int64            `json:"max_abs_drift_ms"`
	Verdicts      map[string]int64 `json:"verdicts,omitempty"`
}

func clockEntryOf(r model.ClockReading) ClockEntry {
	return ClockEntry{
		Enclave: r.EnclaveID, Name: clip(r.EnclaveName, 160), TeeType: r.TeeType, Cause: r.Cause, Incident: r.IncidentID,
		Outcome: r.Outcome, Verdict: r.Verdict, Reason: r.Reason, Flagged: r.Flagged,
		DriftMs: r.DriftMs, Seq: r.Seq, MonitorMs: r.MonitorMs,
	}
}

func insertRound(tx *store.Tx, round, trustedMs, committedMs int64, res *RoundResult, clk *clockRound) error {
	rc := RoundClock{}
	if clk != nil {
		for _, rd := range clk.readings {
			rc.Readings = append(rc.Readings, clockEntryOf(rd))
			rc.SeqMax = max(rc.SeqMax, rd.Seq)
			rc.MonitorMsMax = max(rc.MonitorMsMax, rd.MonitorMs)
		}
	}
	ran := hours.NewBitmap(1)
	ran.Set(0)
	return tx.Exec(store.Insert("rounds", map[string]any{
		"app": "", "period_start": round, "width_seconds": hours.Round, "ran_bits": []byte(ran),
		"trusted_ms": trustedMs, "committed_ms": committedMs,
		"rows_written": int64(res.Written), "rows_merged": int64(res.Merged), "rows_deleted": int64(res.Deleted),
		"clock": canon.MustMarshal(rc),
	}))
}

func upsertClockEnclave(tx *store.Tx, st model.ClockEnclave) error {
	op := clockEnclaveOp(st)
	values := map[string]any{}
	for k, v := range op.Values {
		values[k] = v
	}
	where := "app = '' AND enclave_id = " + store.Lit(st.EnclaveID)
	n, err := tx.Count("SELECT COUNT(*) FROM `clock_enclaves` WHERE " + where)
	if err != nil {
		return err
	}
	if n > 0 {
		return tx.Exec(store.Update("clock_enclaves", values, where))
	}
	values["app"], values["enclave_id"] = "", st.EnclaveID
	return tx.Exec(store.Insert("clock_enclaves", values))
}

// -- ageing -----------------------------------------------------------------

// layoutOf returns a check's rows in time order, read from the ledger on
// first need. The table has no index besides its key: a check's rows are a
// range of the key, and what is due is always at the start of that range
// (day rows, then four-hour rows, then hour rows, oldest first).
func (r *Rounds) layoutOf(tx *store.Tx, k rowKey) ([]span, error) {
	if l, ok := r.layout[k]; ok {
		return l, nil
	}
	rows, err := tx.Query("SELECT period_start, width_seconds FROM `app_hours` WHERE app = " + store.Lit(k.app) +
		" AND check_id = " + store.Lit(k.check) + " ORDER BY period_start")
	if err != nil {
		return nil, err
	}
	l := make([]span, 0, len(rows))
	for _, row := range rows {
		l = append(l, span{row.Int("period_start"), row.Int("width_seconds")})
	}
	r.layout[k] = l
	return l, nil
}

func (r *Rounds) layoutAdd(k rowKey, start, width int64) {
	l, ok := r.layout[k]
	if !ok {
		return
	}
	i := sort.Search(len(l), func(i int) bool { return l[i].start >= start })
	if i < len(l) && l[i].start == start {
		l[i].width = width
		return
	}
	l = append(l, span{})
	copy(l[i+1:], l[i:])
	l[i] = span{start, width}
	r.layout[k] = l
}

func (r *Rounds) layoutRemove(k rowKey, from, to int64) {
	l, ok := r.layout[k]
	if !ok {
		return
	}
	out := l[:0]
	for _, sp := range l {
		if sp.start < from || sp.start >= to {
			out = append(out, sp)
		}
	}
	r.layout[k] = out
}

// age does the merges and deletions that are due, up to MaxMerges, oldest
// first within each check. A merge its sources refuse (a gap nobody can
// explain) is logged once and left: the rows stay as they are, and nothing
// is guessed.
func (r *Rounds) age(tx *store.Tx, now, round int64) (merged, deleted int, err error) {
	budget := r.MaxMerges
	if budget <= 0 {
		budget = DefaultMaxMerges
	}
	// Every check ages, a retired one too: its rows are history.
	rows, err := tx.Query("SELECT app, id FROM `monitors` ORDER BY app, id")
	if err != nil {
		return 0, 0, err
	}
	if r.ageFrom >= len(rows) {
		r.ageFrom = 0
	}
	for i := 0; i < len(rows) && budget > 0; i++ {
		row := rows[(r.ageFrom+i)%len(rows)]
		k := rowKey{row.Str("app"), row.Str("id")}
		n, d, err := r.ageCheck(tx, k, now, &budget)
		if err != nil {
			return merged, deleted, err
		}
		merged += n
		deleted += d
		if budget <= 0 {
			r.ageFrom = (r.ageFrom + i + 1) % len(rows)
		}
	}
	n, d, err := r.ageRounds(tx, now, round)
	return merged + n, deleted + d, err
}

// ageCheck does what is due for one check: merge its oldest hour rows into
// four hours, its oldest four-hour rows into a day, and delete a year-old
// day, as long as the budget lasts.
func (r *Rounds) ageCheck(tx *store.Tx, k rowKey, now int64, budget *int) (merged, deleted int, err error) {
	for *budget > 0 {
		l, err := r.layoutOf(tx, k)
		if err != nil || len(l) == 0 {
			return merged, deleted, err
		}
		did := false
		// A row a year old goes, whatever its width: a row whose merge was
		// refused ages out like the rest, and never holds back the rows after
		// it.
		if first := l[0]; hours.Expired(first.start, first.width, now) {
			if err := tx.Exec("DELETE FROM `app_hours` WHERE app = " + store.Lit(k.app) + " AND check_id = " + store.Lit(k.check) +
				" AND period_start = " + store.Lit(first.start)); err != nil {
				return merged, deleted, err
			}
			r.layoutRemove(k, first.start, first.start+1)
			deleted++
			*budget--
			continue
		}
		for _, step := range []struct{ from, to int64 }{{hours.FourHours, hours.Day}, {hours.Hour, hours.FourHours}} {
			// The oldest period of the width that is not refused already: a
			// refused one stays as it is, and the ones after it still age.
			target, key := int64(-1), ""
			for i := range l {
				if l[i].width != step.from {
					continue
				}
				t := hours.Floor(l[i].start, step.to)
				kk := fmt.Sprintf("%s/%s/%d/%d", k.app, k.check, t, step.to)
				if !r.refused[kk] {
					target, key = t, kk
					break
				}
			}
			if target < 0 || !hours.Due(target, step.to, now) {
				continue
			}
			n, d, err := r.mergeOne(tx, k, target, step.to)
			if err != nil {
				return merged, deleted, err
			}
			*budget--
			if n == 0 {
				r.refused[key] = true
				if r.OnRefused != nil {
					r.OnRefused(k.app, k.check, target, step.to)
				}
				continue
			}
			merged += n
			deleted += d
			did = true
			break
		}
		if !did {
			return merged, deleted, nil
		}
	}
	return merged, deleted, nil
}

// mergeOne merges a check's rows inside one target period. It returns no
// merge when the sources leave a gap nothing explains.
func (r *Rounds) mergeOne(tx *store.Tx, k rowKey, start, width int64) (merged, deleted int, err error) {
	srcRows, err := tx.Query("SELECT * FROM `app_hours` WHERE app = " + store.Lit(k.app) +
		" AND check_id = " + store.Lit(k.check) + " AND period_start >= " + store.Lit(start) +
		" AND period_start < " + store.Lit(start+width) + " ORDER BY period_start")
	if err != nil {
		return 0, 0, err
	}
	var sources []*hours.Row
	for _, raw := range srcRows {
		src, err := hours.FromColumns(raw)
		if err != nil {
			return 0, 0, err
		}
		if len(src.Entries) > 0 {
			// An hour a stop left open: closed now, before it is merged.
			ran, err := roundsRan(tx, src.Start, src.End())
			if err != nil {
				return 0, 0, err
			}
			created, err := checkCreated(tx, k.app, k.check)
			if err != nil {
				return 0, 0, err
			}
			if err := src.Close(missingReason(ran, created)); err != nil {
				return 0, 0, err
			}
		}
		sources = append(sources, src)
	}
	if len(sources) == 0 {
		return 0, 0, nil
	}
	created, err := checkCreated(tx, k.app, k.check)
	if err != nil {
		return 0, 0, err
	}
	out, err := hours.Merge(start, width, sources, r.explainer(tx, created))
	if err != nil {
		r.log.Error("REFUSED a merge of a check's trace: its rows leave a gap nothing explains, and they are kept as they are",
			"app", k.app, "check", k.check, "period_start", start, "width", width, "error", err)
		return 0, 0, nil
	}
	for _, src := range sources {
		if err := tx.Exec("DELETE FROM `app_hours` WHERE " + appHoursKey(src)); err != nil {
			return merged, deleted, err
		}
		deleted++
	}
	if err := writeRow(tx, out, false); err != nil {
		return merged, deleted, err
	}
	r.layoutRemove(k, start, start+width)
	r.layoutAdd(k, start, width)
	return 1, deleted, nil
}

// explainer accounts for the rounds of a gap in a check's trace: a round the
// monitor did not commit was not run, and a round before the check existed
// was not configured. Anything else is unexplained.
func (r *Rounds) explainer(tx *store.Tx, created int64) hours.Explain {
	return func(from, to int64) (map[string]int64, bool) {
		ran, err := roundsRan(tx, from, to)
		if err != nil {
			return nil, false
		}
		out := map[string]int64{}
		for t := from; t < to; t += hours.Round {
			configured := created > 0 && t >= hours.Floor(created, hours.Round)+hours.Round
			switch {
			case created > 0 && !configured:
				out[hours.ReasonNotConfigured]++
			case t < r.boundary.Load():
				// Before this version first ran there are no rounds to say the
				// monitor was stopped: a check's converted history is complete
				// from its first reading, so a gap in it is not explained.
				return nil, false
			case !ran[t]:
				out[hours.ReasonMonitorStopped]++
			default:
				return nil, false
			}
		}
		return out, true
	}
}

// checkCreated is when a check was first configured, from its first
// version, or 0 when the record has none.
func checkCreated(tx *store.Tx, app, check string) (int64, error) {
	row, err := tx.QueryOne("SELECT created_at FROM `monitor_versions` WHERE app = " + store.Lit(app) +
		" AND monitor_id = " + store.Lit(check) + " ORDER BY version LIMIT 1")
	if err != nil || row == nil {
		if err == nil {
			row, err = tx.QueryOne("SELECT created_at FROM `monitors` WHERE app = " + store.Lit(app) + " AND id = " + store.Lit(check))
			if err != nil || row == nil {
				return 0, err
			}
			return row.Int("created_at"), nil
		}
		return 0, err
	}
	return row.Int("created_at"), nil
}

// ageRounds merges the rounds' own rows as they age, like the trace: a
// closed hour's rounds into an hour row (never the hour of the round being
// committed, whose own row is not in yet), then four hours, then a day, and
// a year-old day goes.
func (r *Rounds) ageRounds(tx *store.Tx, now, round int64) (merged, deleted int, err error) {
	steps := []struct {
		from, to, cutoff int64
	}{
		{hours.Round, hours.Hour, min64(hours.Floor(now, hours.Hour), hours.Floor(round, hours.Hour))},
		{hours.Hour, hours.FourHours, hours.Floor(now-hours.HourRowsFor, hours.FourHours)},
		{hours.FourHours, hours.Day, hours.Floor(now-hours.FourHourRowsFor, hours.Day)},
	}
	for _, step := range steps {
		rows, err := tx.Query("SELECT period_start FROM `rounds` WHERE app = '' AND width_seconds = " + store.Lit(step.from) +
			" AND period_start < " + store.Lit(step.cutoff) + " ORDER BY period_start LIMIT 1000")
		if err != nil {
			return merged, deleted, err
		}
		seen := map[int64]bool{}
		var targets []int64
		for _, row := range rows {
			t := hours.Floor(row.Int("period_start"), step.to)
			if !seen[t] {
				seen[t] = true
				targets = append(targets, t)
			}
		}
		for _, t := range targets {
			sources, err := tx.Query("SELECT * FROM `rounds` WHERE app = '' AND period_start >= " + store.Lit(t) +
				" AND period_start < " + store.Lit(t+step.to) + " ORDER BY period_start")
			if err != nil {
				return merged, deleted, err
			}
			out, err := mergeRounds(t, step.to, sources)
			if err != nil {
				return merged, deleted, err
			}
			for _, src := range sources {
				if err := tx.Exec("DELETE FROM `rounds` WHERE app = '' AND period_start = " + store.Lit(src.Int("period_start"))); err != nil {
					return merged, deleted, err
				}
				deleted++
			}
			if err := tx.Exec(store.Insert("rounds", out)); err != nil {
				return merged, deleted, err
			}
			merged++
		}
	}
	rows, err := tx.Query("SELECT period_start FROM `rounds` WHERE app = '' AND width_seconds = " + store.Lit(hours.Day) +
		" AND period_start < " + store.Lit(now-hours.DayRowsFor-hours.Day+1) + " LIMIT 100")
	if err != nil {
		return merged, deleted, err
	}
	for _, row := range rows {
		if err := tx.Exec("DELETE FROM `rounds` WHERE app = '' AND period_start = " + store.Lit(row.Int("period_start"))); err != nil {
			return merged, deleted, err
		}
		deleted++
	}
	return merged, deleted, nil
}

// mergeRounds folds the rounds' rows of one period into one: the bits of
// the rounds that ran, the counts of what the commits wrote, and per enclave
// the totals of the clock's readings.
func mergeRounds(start, width int64, sources []store.Row) (map[string]any, error) {
	ran := hours.NewBitmap(hours.Rounds(width))
	out := RoundClock{Enclaves: map[string]*ClockTotals{}}
	var written, mergedN, deletedN, trusted, committed int64
	for _, src := range sources {
		s, w := src.Int("period_start"), src.Int("width_seconds")
		if s < start || s+w > start+width {
			return nil, fmt.Errorf("core: a round row at %d does not fit the period at %d", s, start)
		}
		bits := hours.Bitmap(src.Bytes("ran_bits"))
		offset := int((s - start) / hours.Round)
		for i := 0; i < int(w/hours.Round); i++ {
			if bits.Get(i) {
				ran.Set(offset + i)
			}
		}
		written += src.Int("rows_written")
		mergedN += src.Int("rows_merged")
		deletedN += src.Int("rows_deleted")
		trusted = max(trusted, src.Int("trusted_ms"))
		committed = max(committed, src.Int("committed_ms"))
		var rc RoundClock
		if raw := src.Bytes("clock"); len(raw) > 0 {
			if err := json.Unmarshal(raw, &rc); err != nil {
				return nil, fmt.Errorf("core: the clock of the round at %d: %w", s, err)
			}
		}
		out.SeqMax = max(out.SeqMax, rc.SeqMax)
		out.MonitorMsMax = max(out.MonitorMsMax, rc.MonitorMsMax)
		for _, e := range rc.Readings {
			t := out.Enclaves[e.Enclave]
			if t == nil {
				t = &ClockTotals{Name: e.Name, Verdicts: map[string]int64{}}
				out.Enclaves[e.Enclave] = t
			}
			t.Readings++
			if e.Outcome == "ok" || e.Outcome == "answered" {
				t.Answered++
			}
			if e.Flagged {
				t.Flagged++
			}
			if d := abs64(e.DriftMs); d > t.MaxAbsDriftMs {
				t.MaxAbsDriftMs = d
			}
			if e.Verdict != "" {
				t.Verdicts[e.Verdict]++
			}
		}
		for id, src := range rc.Enclaves {
			t := out.Enclaves[id]
			if t == nil {
				t = &ClockTotals{Name: src.Name, Verdicts: map[string]int64{}}
				out.Enclaves[id] = t
			}
			t.Readings += src.Readings
			t.Answered += src.Answered
			t.Flagged += src.Flagged
			t.MaxAbsDriftMs = max(t.MaxAbsDriftMs, src.MaxAbsDriftMs)
			for v, n := range src.Verdicts {
				t.Verdicts[v] += n
			}
		}
	}
	return map[string]any{
		"app": "", "period_start": start, "width_seconds": width, "ran_bits": []byte(ran),
		"trusted_ms": trusted, "committed_ms": committed,
		"rows_written": written, "rows_merged": mergedN, "rows_deleted": deletedN,
		"clock": canon.MustMarshal(out),
	}, nil
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

// Purge deletes every row of the monitor's app from the ledger, in one
// commit, and its detection counters: what happens when the app is deleted
// from the platform. The instance's own rows are never purged.
func (m *Monitor) Purge() (int64, error) {
	if m.App() == "" {
		return 0, fmt.Errorf("core: the instance's own rows are not purged")
	}
	var removed int64
	err := m.st.Do(func(tx *store.Tx) error {
		tables, err := tx.Tables()
		if err != nil {
			return err
		}
		names := make([]string, 0, len(tables))
		for t := range tables {
			names = append(names, t)
		}
		sort.Strings(names)
		if err := tx.Begin(); err != nil {
			return err
		}
		committed := false
		defer func() {
			if !committed {
				_ = tx.Rollback()
			}
		}()
		for _, t := range names {
			n, err := tx.Count("SELECT COUNT(*) FROM " + store.Ident(t) + " WHERE " + tx.Mine())
			if err != nil {
				return err
			}
			if n == 0 {
				continue
			}
			if err := tx.Exec("DELETE FROM " + store.Ident(t) + " WHERE " + tx.Mine()); err != nil {
				return err
			}
			removed += n
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		committed = true
		return dropWorking(tx, tx.App())
	})
	return removed, err
}

// coverageStreak is a check's run of rounds with no reading.
type coverageStreak struct {
	since  int64
	rounds int
	reason string
}

// coverageOutcome is what one round says of a check's coverage: a reading
// (reason empty), a loss with its reason, or neither (neutral: not due, or
// switched off, or the monitor stopping).
type coverageOutcome struct {
	reason  string
	neutral bool
}

func coverageOf(list []hours.Attempt, skip string) coverageOutcome {
	if len(list) == 0 {
		switch skip {
		case hours.ReasonNoReading:
			return coverageOutcome{reason: skip}
		case hours.ReasonDisabled:
			// A check switched off is not watching by choice: its run ends.
			return coverageOutcome{}
		}
		return coverageOutcome{neutral: true}
	}
	classes := map[string]bool{}
	for _, a := range list {
		switch a.Verdict {
		case model.VerdictUp, model.VerdictDegraded, model.VerdictDown:
			return coverageOutcome{}
		}
		c := a.Class
		if c == "" {
			c = a.Verdict
		}
		classes[c] = true
	}
	names := make([]string, 0, len(classes))
	for c := range classes {
		names = append(names, c)
	}
	sort.Strings(names)
	return coverageOutcome{reason: ErrorReason(names...)}
}

// ErrorReason is the coverage reason for rounds whose every reading was an
// error of these classes, sorted.
func ErrorReason(classes ...string) string {
	return "every reading was an error (" + strings.Join(classes, ", ") + ")"
}

// CoverageLoss is a check that has taken no reading for several rounds in a
// row: not downtime, which it never is, but the monitor not seeing.
type CoverageLoss struct {
	App    string
	Check  string
	Rounds int
	Since  int64
	Reason string
}

// CoverageLosses lists the checks with no reading in at least min rounds in
// a row, longest first.
func (r *Rounds) CoverageLosses(min int) []CoverageLoss {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []CoverageLoss
	for k, s := range r.lost {
		if s.rounds >= min {
			out = append(out, CoverageLoss{App: k.app, Check: k.check, Rounds: s.rounds, Since: s.since, Reason: s.reason})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Rounds != out[j].Rounds {
			return out[i].Rounds > out[j].Rounds
		}
		return out[i].App+"/"+out[i].Check < out[j].App+"/"+out[j].Check
	})
	return out
}
