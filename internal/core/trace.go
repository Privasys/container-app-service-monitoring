// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core

import (
	"fmt"
	"sort"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/auth"
	"github.com/Privasys/container-app-service-monitoring/internal/hours"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

// Reading the trace.
//
// Every figure the pages draw and every interval a report cites comes from
// the app's rows in app_hours: their bitmaps, turned into stretches of
// rounds in the same state (hours.Row.Intervals). A stretch is exact at
// every age, because the bits are never thinned, and it is proven by the
// row that holds it.

// traceRows reads an app's rows of one service overlapping [from, to).
func traceRows(tx *store.Tx, serviceID string, from, to int64) ([]*hours.Row, error) {
	stmt := "SELECT * FROM `app_hours` WHERE " + tx.Mine()
	if serviceID != "" {
		stmt += " AND service_id = " + store.Lit(serviceID)
	}
	rows, err := tx.Query(stmt + " AND period_start >= " + store.Lit(from-hours.Day) +
		" AND period_start < " + store.Lit(to) + " ORDER BY period_start")
	if err != nil {
		return nil, err
	}
	out := make([]*hours.Row, 0, len(rows))
	for _, raw := range rows {
		row, err := hours.FromColumns(raw)
		if err != nil {
			return nil, err
		}
		if row.End() <= from {
			continue
		}
		out = append(out, row)
	}
	return out, nil
}

// bucketsOf turns rows into the intervals the arithmetic reads: one bucket
// per stretch of rounds in the same state, clipped to [from, to). Rounds
// with no reading give no bucket, so they read as gaps in coverage.
func bucketsOf(rows []*hours.Row, from, to int64) []model.Bucket {
	var out []model.Bucket
	for _, row := range rows {
		for _, iv := range row.Intervals() {
			start, end := max(iv.Start, from), min64(iv.End, to)
			if end <= start {
				continue
			}
			out = append(out, intervalBucket(row, start, end, iv.OK))
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].MonitorID != out[j].MonitorID {
			return out[i].MonitorID < out[j].MonitorID
		}
		return out[i].Start < out[j].Start
	})
	return out
}

// intervalBucket is a stretch of rounds as a bucket: Up or Down counts its
// rounds.
func intervalBucket(row *hours.Row, start, end int64, ok bool) model.Bucket {
	b := model.Bucket{
		MonitorID: row.Check, ComponentID: row.Component, ServiceID: row.Service,
		Start: start, Width: end - start, Source: row.Source,
	}
	rounds := int((end - start + hours.Round - 1) / hours.Round)
	if ok {
		b.Up, b.Verdict = rounds, model.VerdictUp
	} else {
		b.Down, b.Verdict = rounds, model.VerdictDown
	}
	return b
}

// Buckets reads a service's intervals over a range. Since v0.2.0 every
// width asks for the same thing: the stretches of rounds in the same state,
// exact to the five minutes at every age.
func (m *Monitor) Buckets(serviceID string, width, from, to int64) ([]model.Bucket, error) {
	var out []model.Bucket
	err := m.st.Do(func(tx *store.Tx) error {
		rows, err := traceRows(tx, serviceID, from, to)
		if err != nil {
			return err
		}
		out = bucketsOf(rows, from, to)
		return nil
	})
	return out, err
}

// TraceRows returns an app's rows over a range, for the explorer and the
// conversion's check.
func (m *Monitor) TraceRows(serviceID string, from, to int64) ([]*hours.Row, error) {
	var out []*hours.Row
	err := m.st.Do(func(tx *store.Tx) error {
		var err error
		out, err = traceRows(tx, serviceID, from, to)
		return err
	})
	return out, err
}

// Samples lists the latest readings, newest first: the ones in memory with
// their detail, and the entries of the current hour's rows for any the
// memory does not have (after a restart).
func (m *Monitor) Samples(p *auth.Principal, monitorID string, from, to int64, limit int) ([]model.Sample, error) {
	if !p.Can(auth.PermExplorer) {
		return nil, fmt.Errorf("%s may not read the readings", p.Acting)
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	in := func(t int64) bool { return (from <= 0 || t >= from) && (to <= 0 || t < to) }
	var out []model.Sample
	seen := map[string]bool{}
	for _, s := range m.recentSamples(monitorID) {
		if in(s.StartedAt) {
			out = append(out, s)
			seen[fmt.Sprintf("%s/%d", s.MonitorID, hours.Floor(s.StartedAt, hours.Round))] = true
		}
	}
	err := m.st.Do(func(tx *store.Tx) error {
		stmt := "SELECT * FROM `app_hours` WHERE " + tx.Mine() + " AND width_seconds = " + store.Lit(hours.Hour) +
			" AND period_start >= " + store.Lit(hours.Floor(m.Now(), hours.Hour)-hours.Hour)
		if monitorID != "" {
			stmt += " AND check_id = " + store.Lit(monitorID)
		}
		rows, err := tx.Query(stmt)
		if err != nil {
			return err
		}
		for _, raw := range rows {
			row, err := hours.FromColumns(raw)
			if err != nil {
				return err
			}
			for _, e := range row.Entries {
				round := row.Start + int64(e.Round)*hours.Round
				if e.Verdict == hours.VerdictSkip || seen[fmt.Sprintf("%s/%d", row.Check, round)] || !in(round) {
					continue
				}
				out = append(out, model.Sample{
					MonitorID: row.Check, MonitorVersion: row.ConfigVersion,
					ComponentID: row.Component, ServiceID: row.Service,
					Vantage: m.opts.Vantage, StartedAt: round + e.Offset,
					DurationMs: int(e.LatencyMs), Verdict: e.Verdict, ErrorClass: e.Class,
					Detail: e.Reason,
				})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].StartedAt > out[j].StartedAt })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// -- proofs -----------------------------------------------------------------

// NotCommittedError is the answer for a figure that is not committed yet.
// At is when the round committer is due to commit it.
type NotCommittedError struct {
	What string
	At   int64
}

func (e *NotCommittedError) Error() string {
	return fmt.Sprintf("%s is not committed yet; it is committed with its round, by %s",
		e.What, time.Unix(e.At, 0).UTC().Format(time.RFC3339))
}

// commitsBy is when a figure taken at t is committed: once its round has
// closed, the lag has passed and the committer's next tick has run.
func (m *Monitor) commitsBy(t int64) int64 {
	return hours.Floor(t, hours.Round) + hours.Round + int64(m.opts.CommitLag/time.Second) + 15
}

// CommitsBy is when a figure taken at t is due to be committed.
func (m *Monitor) CommitsBy(t int64) int64 { return m.commitsBy(t) }

// WindowSeconds is the round: what one commit covers.
func (m *Monitor) WindowSeconds() int64 { return hours.Round }

// CommitLagSeconds is how long after its round closes a figure is due to be
// committed: the lag, and the committer's tick.
func (m *Monitor) CommitLagSeconds() int64 { return m.commitsBy(0) - hours.Round }

// CommittedUntil is the end of the last committed round: every figure
// before it is provable through its row. The rounds are the instance's, so
// this reads the ledger's own round rows, which hold no app's data.
func (m *Monitor) CommittedUntil() (int64, error) {
	var out int64
	err := m.st.Do(func(tx *store.Tx) error {
		row, err := tx.Unscoped().QueryOne("SELECT period_start, width_seconds FROM `rounds` WHERE app = '' ORDER BY period_start DESC LIMIT 1")
		if err != nil || row == nil {
			return err
		}
		out = row.Int("period_start") + row.Int("width_seconds")
		return nil
	})
	return out, err
}

// BucketEvidence proves one interval of a check: that every round of
// [start, start+width) was done, and up or down as the bundle's Bucket says.
// The proof is the row of app_hours that holds the interval; a verifier
// decodes its bitmaps and checks the interval against them. An interval in
// a round not committed yet gets a NotCommittedError that says when it will
// be; one with a round that took no reading is refused with the reason the
// row gives.
func (m *Monitor) BucketEvidence(p *auth.Principal, monitorID string, width, start int64) (*model.EvidenceBundle, error) {
	if !p.Can(auth.PermProofs) {
		return nil, fmt.Errorf("%s may not fetch proofs", p.Acting)
	}
	var out *model.EvidenceBundle
	err := m.st.Do(func(tx *store.Tx) error {
		var err error
		out, err = m.bucketEvidence(tx, monitorID, width, start, "")
		return err
	})
	return out, err
}

func (m *Monitor) bucketEvidence(tx *store.Tx, monitorID string, width, start int64, reportID string) (*model.EvidenceBundle, error) {
	if width <= 0 {
		return nil, fmt.Errorf("an interval needs a width")
	}
	if width < hours.Round {
		// A minute is proven by the round that holds it.
		start, width = hours.Floor(start, hours.Round), hours.Round
	}
	raw, err := tx.QueryOne("SELECT * FROM `app_hours` WHERE " + tx.Mine() + " AND check_id = " + store.Lit(monitorID) +
		" AND period_start <= " + store.Lit(start) + " AND period_start > " + store.Lit(start-hours.Day) +
		" ORDER BY period_start DESC LIMIT 1")
	if err != nil {
		return nil, err
	}
	var row *hours.Row
	if raw != nil {
		if row, err = hours.FromColumns(raw); err != nil {
			return nil, err
		}
		if start+width > row.End() {
			row = nil
		}
	}
	if row == nil {
		if id, cited, err := citingReport(tx, monitorID, start, width, reportID); err != nil {
			return nil, err
		} else if cited != nil {
			return m.evidenceOf(tx, "reports", []any{id},
				fmt.Sprintf("the report %s, whose evidence cites the interval of %s beginning %d", id, monitorID, start), cited)
		}
		committed, err := m.committedUntil(tx)
		if err != nil {
			return nil, err
		}
		if start+width > committed {
			return nil, &NotCommittedError{
				What: fmt.Sprintf("the interval of %s beginning %d", monitorID, start),
				At:   m.commitsBy(start + width - 1),
			}
		}
		return nil, fmt.Errorf("%s has no trace for the interval beginning %d: it is past the year the trace is kept, or the check did not exist", monitorID, start)
	}
	first := int((start - row.Start) / hours.Round)
	ok := row.OK.Get(first)
	iv := hours.Interval{Start: hours.Floor(start, hours.Round), End: start + width, OK: ok}
	if iv.End%hours.Round != 0 {
		iv.End = hours.Floor(iv.End, hours.Round) + hours.Round
	}
	if !row.Covers(iv) {
		committed, err := m.committedUntil(tx)
		if err != nil {
			return nil, err
		}
		if iv.End > committed {
			return nil, &NotCommittedError{
				What: fmt.Sprintf("the interval of %s beginning %d", monitorID, start),
				At:   m.commitsBy(iv.End - 1),
			}
		}
		return nil, fmt.Errorf("the rounds of %s from %d to %d are not all in one state with a reading; the row at %d says which", monitorID, iv.Start, iv.End, row.Start)
	}
	b := intervalBucket(row, iv.Start, iv.End, ok)
	return m.evidenceOf(tx, "app_hours", []any{monitorID, row.Start},
		fmt.Sprintf("the trace of %s over the %ds period beginning %d, whose rounds from %d to %d are %s",
			monitorID, row.Width, row.Start, iv.Start, iv.End, b.Verdict), &b)
}

func (m *Monitor) committedUntil(tx *store.Tx) (int64, error) {
	row, err := tx.Unscoped().QueryOne("SELECT period_start, width_seconds FROM `rounds` WHERE app = '' ORDER BY period_start DESC LIMIT 1")
	if err != nil || row == nil {
		return 0, err
	}
	return row.Int("period_start") + row.Int("width_seconds"), nil
}

// Converted is a stretch of an app's history converted from an earlier
// version's record: the monitor's computation from that version's data, not
// readings this version committed. The old record's final checkpoint is
// kept, so the conversion can be checked against the old ledger.
type Converted struct {
	Source       string `json:"source"`
	From         int64  `json:"from"`
	To           int64  `json:"to"`
	FinalVersion uint64 `json:"final_version"`
	FinalRoot    string `json:"final_root"`
}

// ConvertedHistory lists the app's converted stretches, from the records it
// was converted from.
func (m *Monitor) ConvertedHistory() ([]Converted, error) {
	var out []Converted
	err := m.st.Do(func(tx *store.Tx) error {
		rows, err := tx.Query("SELECT * FROM `predecessors` WHERE " + tx.Mine() + " ORDER BY converted_from")
		if err != nil {
			return err
		}
		for _, row := range rows {
			if row.Int("converted_from") == 0 {
				continue
			}
			out = append(out, Converted{
				Source: row.Str("source"), From: row.Int("converted_from"), To: row.Int("converted_to"),
				FinalVersion: row.Uint("final_version"), FinalRoot: row.Str("final_root"),
			})
		}
		return nil
	})
	return out, err
}

// SampleEvidence and ReadingEvidence proved one reading. Since v0.2.0 a
// reading is not kept on its own: a round is proven through its row.
func (m *Monitor) SampleEvidence(p *auth.Principal, id string) (*model.EvidenceBundle, error) {
	return nil, ErrReadingsNotKept
}

// ReadingEvidence: see SampleEvidence.
func (m *Monitor) ReadingEvidence(p *auth.Principal, id string) (*model.ReadingEvidence, error) {
	return nil, ErrReadingsNotKept
}

// ErrReadingsNotKept answers a proof of one reading.
var ErrReadingsNotKept = fmt.Errorf("readings are not kept one by one since v0.2.0; a round is proven through its row: ask for the interval (evidence/bucket)")
