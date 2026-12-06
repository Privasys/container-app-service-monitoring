// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/canon"
	"github.com/Privasys/container-app-service-monitoring/internal/merkle"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

// Readings, and the hours they are committed in.
//
// A tick of the scheduler produces every reading that was due in that
// second. They are appended to the raw log (readings.go) together with the
// detection counters they moved, in one atomic write, and they cost the
// ledger nothing. Only what they change does: a monitor or a component that
// changes state, an incident that opens or closes, an alert. Those are rare,
// they are what an audit asks about, and each is one ledger transaction
// carrying the change, the incident and the alert together.
//
// Once an hour closes, one transaction commits it: for every check, the
// hour's aggregate and the Merkle root over the hour's readings. A day of a
// check on a sixty second interval is therefore twenty four versions rather
// than two thousand eight hundred and eighty, and every one of its readings
// is still provable.

// Bucket widths.
const (
	WidthMinute = int64(60)
	WidthHour   = int64(3600)
)

// RecordSamples writes a tick's readings and runs detection over them.
//
// Detection runs under the same hold of the store. A reading that changes a
// state is followed, in the same hold, by the ledger transaction recording
// the change, and an alert names the root and version of that transaction.
// The transaction lists the readings that caused it, and each of them can be
// proven through its hour once the hour is committed.
//
// The transaction is nil when nothing changed, which is the common case.
func (m *Monitor) RecordSamples(samples []model.Sample) (*model.Transaction, []Alert, error) {
	if len(samples) == 0 {
		return nil, nil, nil
	}
	now := m.Now()
	var tr *model.Transaction
	var alerts []Alert

	err := m.st.Do(func(tx *store.Tx) error {
		ids := make([]string, 0, len(samples))
		for i := range samples {
			s := &samples[i]
			if s.ID == "" {
				id, err := NewID("smp")
				if err != nil {
					return err
				}
				s.ID = id
			}
			// The images go to the volume; the reading keeps their
			// measurements and their digests.
			s.Captures = m.storeCaptures(s.Captures)
			s.Detail = clip(s.Detail, 1024)
			ids = append(ids, s.ID)
		}

		detected, ops, working, err := m.detect(tx, samples, now)
		if err != nil {
			return err
		}
		// The readings first: a transition names them, so they exist
		// before it does. A crash between the two loses the transition
		// and keeps the counters, and the next reading makes it again.
		if err := m.appendReadings(tx, samples, working); err != nil {
			return err
		}
		if len(ops) == 0 {
			return nil
		}

		message := fmt.Sprintf("Record what %d readings changed", len(samples))
		if len(samples) == 1 {
			message = fmt.Sprintf("Record what a reading of %s changed", summarise(monitorName(tx, samples[0].MonitorID), 36))
		}
		tr, err = m.commit(tx, model.Envelope{
			Kind: model.KindStateChange, Service: samples[0].ServiceID, ObjectIDs: ids,
			Author: model.SystemAuthor(), Timestamp: now, Message: message,
		}, ops)
		if err != nil {
			return err
		}
		// The alerts carry the state the transaction produced, which is
		// only known once it has committed.
		for i := range detected {
			detected[i].LedgerRoot, detected[i].LedgerVersion = tx.Root()
		}
		alerts = detected
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	for _, a := range alerts {
		if m.hooks.OnAlert != nil {
			m.hooks.OnAlert(a)
		}
	}
	if m.hooks.OnFailing != nil {
		for _, s := range samples {
			if s.Verdict == model.VerdictDown && !s.Manual {
				m.hooks.OnFailing()
				break
			}
		}
	}
	return tr, alerts, nil
}

func monitorName(tx *store.Tx, id string) string {
	row, err := tx.QueryOne("SELECT name FROM `monitors` WHERE id = " + store.Lit(id))
	if err != nil || row == nil {
		return id
	}
	return row.Str("name")
}

// Fold commits every closed window that has readings, oldest first, one
// transaction a window, and in the same transaction every hour the
// committed windows have completed.
//
// It only commits windows that are closed, so a window is written once and
// never revised: an aggregate that could still change is not evidence. Each
// window is its own hold of the store, so a catch-up after a long stop does
// not keep the pages waiting for all of it.
func (m *Monitor) Fold(before int64) (*model.Transaction, error) {
	var last *model.Transaction
	for range foldWindowsPerCall {
		var tr *model.Transaction
		more := false
		err := m.st.Do(func(tx *store.Tx) error {
			var err error
			tr, more, err = m.foldNextWindow(tx, before)
			return err
		})
		if err != nil {
			return last, err
		}
		if tr != nil {
			last = tr
		}
		if !more {
			break
		}
	}
	return last, nil
}

// foldWindowsPerCall bounds a catch-up; the rest waits for the next call.
// maxSkippedWindows bounds how many empty windows before the log one call
// looks through, and maxHoursPerCommit how many hours one commit closes.
const (
	foldWindowsPerCall = 96
	maxSkippedWindows  = 12 * 24 * 31
	maxHoursPerCommit  = 48
)

// windowWidth is the commitment window in seconds.
func (m *Monitor) windowWidth() int64 { return int64(m.opts.ReadingWindow / time.Second) }

// windowEnd is where the window that starts at a time ends: the next
// multiple of the width. After the width is changed, the first window may
// be shorter, so windows stay aligned to the hour.
func windowEnd(start, width int64) int64 { return (start/width + 1) * width }

func floorHour(t int64) int64 { return (t / WidthHour) * WidthHour }

func ceilHour(t int64) int64 { return ((t + WidthHour - 1) / WidthHour) * WidthHour }

func (m *Monitor) foldNextWindow(tx *store.Tx, before int64) (*model.Transaction, bool, error) {
	width := m.windowWidth()
	committed, err := m.watermark(tx, "fold.window")
	if err != nil {
		return nil, false, err
	}
	hours, err := m.watermark(tx, "fold.hour")
	if err != nil {
		return nil, false, err
	}
	legacyEnd, err := m.foldLegacyEnd(tx)
	if err != nil {
		return nil, false, err
	}
	if committed == 0 {
		// A record from before v0.1.41 has folded its hours; the windows
		// carry on from there. Any other starts at its first reading.
		committed = hours
		if committed == 0 {
			first, ok, err := m.firstReadingHour(tx)
			if err != nil || !ok {
				return nil, false, err
			}
			committed = first
		}
	}
	if hours == 0 {
		hours = floorHour(committed)
	}

	// The next window with something to commit. Before the log began, the
	// ledger's own readings are looked at window by window; after, an
	// empty stretch is passed over in one step.
	start, to := committed, committed
	var ops []model.WriteOp
	var minutes []model.Bucket
	readings, checks := 0, 0
	for start < legacyEnd && windowEnd(start, width) <= before && start < committed+maxSkippedWindows*width {
		end := windowEnd(start, width)
		if ops, minutes, readings, checks, err = m.windowOps(tx, start, end, legacyEnd); err != nil {
			return nil, false, err
		}
		to = end
		if len(ops) > 0 {
			break
		}
		start = end
	}
	if len(ops) == 0 && start >= legacyEnd {
		next, ok, err := nextReadingAt(tx, start)
		if err != nil {
			return nil, false, err
		}
		if ok {
			ws := max(start, (next/width)*width)
			if end := windowEnd(ws, width); end <= before {
				start = ws
				if ops, minutes, readings, checks, err = m.windowOps(tx, ws, end, legacyEnd); err != nil {
					return nil, false, err
				}
				to = end
			}
		}
	}

	// The hours the committed windows complete: every hour before the
	// first reading still to commit, and never past the data there is.
	limit := floorHour(before)
	if pending, ok, err := nextReadingAt(tx, to); err != nil {
		return nil, false, err
	} else if ok {
		limit = min64(limit, floorHour(pending))
	} else {
		limit = min64(limit, ceilHour(max(to, min64(legacyEnd, before))))
	}
	limit = min64(limit, hours+maxHoursPerCommit*WidthHour)
	closed := hours
	for ; closed < limit; closed += WidthHour {
		hourOps, err := m.hourOps(tx, closed, minutes, legacyEnd)
		if err != nil {
			return nil, false, err
		}
		ops = append(ops, hourOps...)
	}

	if to == committed && closed == hours {
		return nil, false, nil
	}
	if to != committed {
		ops = append(ops, watermarkOp("fold.window", to))
	}
	if closed != hours {
		ops = append(ops, watermarkOp("fold.hour", closed))
	}
	var message string
	switch {
	case checks > 0:
		message = fmt.Sprintf("Commit the readings from %s to %s: %d of %d checks",
			time.Unix(start, 0).UTC().Format("2006-01-02 15:04"), time.Unix(to, 0).UTC().Format("15:04"),
			readings, checks)
	case closed != hours:
		message = fmt.Sprintf("Fold %d hours of readings", (closed-hours)/WidthHour)
	default:
		message = fmt.Sprintf("Pass %d minutes with no readings", (to-committed)/WidthMinute)
	}
	tr, err := m.commitInParts(tx, model.Envelope{
		Kind: model.KindRollup, Author: model.SystemAuthor(),
		Timestamp: m.Now(), Message: message,
	}, ops)
	return tr, true, err
}

// maxWriteSet keeps a transaction inside the 64 KiB the transaction log's
// write_set column holds, with room for the envelope.
const maxWriteSet = 48 << 10

// commitInParts commits ops as one transaction, or as several in order when
// they are more than one can hold: an app with a hundred checks has more to
// commit in an hour than fits in one. The last part carries the watermark,
// so an hour is only marked done once all of it is in.
func (m *Monitor) commitInParts(tx *store.Tx, env model.Envelope, ops []model.WriteOp) (*model.Transaction, error) {
	var parts [][]model.WriteOp
	var part []model.WriteOp
	size := 0
	for _, op := range ops {
		n := len(canon.MustMarshal(op))
		if len(part) > 0 && size+n > maxWriteSet {
			parts = append(parts, part)
			part, size = nil, 0
		}
		part = append(part, op)
		size += n
	}
	parts = append(parts, part)

	var last *model.Transaction
	summary := env.Message
	for i, p := range parts {
		if len(parts) > 1 {
			env.Message = summarise(clip(summary, model.MaxSummary-12), model.MaxSummary-12) +
				fmt.Sprintf(" (%d of %d)", i+1, len(parts))
		}
		tr, err := m.commit(tx, env, p)
		if err != nil {
			return last, err
		}
		last = tr
	}
	return last, nil
}

// windowOps builds the commitment of one window: per check, the Merkle root
// over its readings, their count, and the window's minutes. It also returns
// the minutes, for the hour the window may complete.
func (m *Monitor) windowOps(tx *store.Tx, start, end, legacyEnd int64) ([]model.WriteOp, []model.Bucket, int, int, error) {
	raws, err := readingsBetween(tx, start, end)
	if err != nil {
		return nil, nil, 0, 0, err
	}
	trees := map[string]*hourTree{}
	var obs []observation
	for _, r := range raws {
		s := r.sample
		t := trees[s.MonitorID]
		if t == nil {
			t = &hourTree{monitorID: s.MonitorID, componentID: s.ComponentID, serviceID: s.ServiceID}
			trees[s.MonitorID] = t
		}
		t.leaves = append(t.leaves, merkle.LeafHash(r.data))
		t.ids = append(t.ids, s.ID)
		if !s.Manual {
			obs = append(obs, observationOf(s))
		}
	}
	var legacy []model.Bucket
	if start < legacyEnd {
		if legacy, err = legacyMinuteBuckets(tx, "", start, end); err != nil {
			return nil, nil, 0, 0, err
		}
		older, err := legacyObservations(tx, "", start, end)
		if err != nil {
			return nil, nil, 0, 0, err
		}
		obs = append(older, obs...)
	}
	computed := minuteBucketsOf(obs)
	minutes := mergeMinutes(legacy, computed)
	byMonitor := map[string][]model.Bucket{}
	for _, b := range minutes {
		byMonitor[b.MonitorID] = append(byMonitor[b.MonitorID], b)
	}
	// Before the log, a minute that was never folded into a row of its own
	// (the last ones v0.1.40 recorded) is committed here too, by a row with
	// no readings of the log: those readings are rows, and proven as rows.
	isRow := map[foldKey]bool{}
	for _, b := range legacy {
		isRow[foldKey{monitor: b.MonitorID, start: b.Start}] = true
	}
	for _, b := range computed {
		if trees[b.MonitorID] == nil && !isRow[foldKey{monitor: b.MonitorID, start: b.Start}] {
			trees[b.MonitorID] = &hourTree{monitorID: b.MonitorID, componentID: b.ComponentID, serviceID: b.ServiceID}
		}
	}

	ids := make([]string, 0, len(trees))
	for id := range trees {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	now := m.Now()
	ops := make([]model.WriteOp, 0, len(ids))
	for _, id := range ids {
		t := trees[id]
		root := t.root()
		ops = append(ops, model.WriteOp{
			Table: "reading_windows",
			Key:   map[string]any{"monitor_id": id, "window_start": start},
			Values: map[string]any{
				"width_seconds": end - start,
				"component_id":  t.componentID, "service_id": t.serviceID,
				"reading_count": int64(len(t.leaves)), "merkle_root": hex.EncodeToString(root[:]),
				"scheme": ReadingScheme, "minutes": model.Binary(encodeMinutes(byMonitor[id])),
				"created_at": now, "txid": model.TxIDPlaceholder,
			},
		})
	}
	return ops, minutes, len(raws), len(ids), nil
}

// hourOps folds one hour from its minutes: the ledger's minute rows from
// before the log, the minutes of the windows already committed, and those of
// the window being committed now, whose rows are not written yet.
func (m *Monitor) hourOps(tx *store.Tx, hour int64, pending []model.Bucket, legacyEnd int64) ([]model.WriteOp, error) {
	end := hour + WidthHour
	var legacy []model.Bucket
	var obs []observation
	var err error
	if hour < legacyEnd {
		if legacy, err = legacyMinuteBuckets(tx, "", hour, end); err != nil {
			return nil, err
		}
		if obs, err = legacyObservations(tx, "", hour, end); err != nil {
			return nil, err
		}
	}
	kept, err := keptMinutes(tx, "", hour, end)
	if err != nil {
		return nil, err
	}
	var current []model.Bucket
	for _, b := range pending {
		if b.Start >= hour && b.Start < end {
			current = append(current, b)
		}
	}
	minutes := mergeMinutes(legacy, kept, current, minuteBucketsOf(obs))

	folds := map[string]*fold{}
	for _, b := range minutes {
		f := folds[b.MonitorID]
		if f == nil {
			f = &fold{
				monitorID: b.MonitorID, componentID: b.ComponentID,
				serviceID: b.ServiceID, start: hour, width: WidthHour,
			}
			folds[b.MonitorID] = f
		}
		f.addBucket(b)
	}
	ids := make([]string, 0, len(folds))
	for id := range folds {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	ops := make([]model.WriteOp, 0, len(ids))
	for _, id := range ids {
		ops = append(ops, bucketOp(folds[id].bucket()))
	}
	return ops, nil
}

// firstReadingHour is where folding starts on a record that never folded.
func (m *Monitor) firstReadingHour(tx *store.Tx) (int64, bool, error) {
	first := int64(math.MaxInt64)
	if at, ok, err := nextReadingAt(tx, 0); err != nil {
		return 0, false, err
	} else if ok {
		first = at
	}
	for _, stmt := range []string{
		"SELECT MIN(started_at) AS first FROM `samples`",
		"SELECT MIN(bucket_start) AS first FROM `buckets` WHERE width_seconds = " + store.Lit(WidthMinute),
	} {
		row, err := tx.QueryOne(stmt)
		if err != nil {
			return 0, false, err
		}
		if row != nil && row.Has("first") && row["first"] != nil {
			first = min64(first, row.Int("first"))
		}
	}
	if first == math.MaxInt64 {
		return 0, false, nil
	}
	return (first / WidthHour) * WidthHour, true, nil
}

// -- the readings recorded before the log ----------------------------------
//
// Up to v0.1.40 every reading was a `samples` row and every minute a
// `buckets` row. Those rows stay, and stay provable as rows. Everything that
// reads readings or minutes reads them as well as the log, for times before
// the log began, so the history does not start again at the upgrade.

// readLegacyEnd is the time before which ledger rows may hold readings.
func (m *Monitor) readLegacyEnd(tx *store.Tx) (int64, error) {
	since, err := m.logSince(tx)
	if err != nil || since > 0 {
		return since, err
	}
	return math.MaxInt64, nil
}

// foldLegacyEnd is the same bound for folding. Before the log has its first
// reading, only what the old minute fold reached is folded from the ledger:
// a record that stopped watching anything must not commit an empty hour
// every hour for ever.
func (m *Monitor) foldLegacyEnd(tx *store.Tx) (int64, error) {
	since, err := m.logSince(tx)
	if err != nil || since > 0 {
		return since, err
	}
	return m.watermark(tx, "fold.minute")
}

// legacyMinuteBuckets reads minute rows. An empty service reads them all.
func legacyMinuteBuckets(tx *store.Tx, serviceID string, from, to int64) ([]model.Bucket, error) {
	stmt := func(service string) string {
		return "SELECT * FROM `buckets` WHERE service_id = " + store.Lit(service) +
			" AND width_seconds = " + store.Lit(WidthMinute) +
			" AND bucket_start >= " + store.Lit(from) + " AND bucket_start < " + store.Lit(to) +
			" ORDER BY bucket_start"
	}
	var rows []store.Row
	var err error
	if serviceID == "" {
		rows, err = queryByService(tx, stmt)
	} else {
		rows, err = tx.Query(stmt(serviceID))
	}
	if err != nil {
		return nil, err
	}
	out := make([]model.Bucket, 0, len(rows))
	for _, row := range rows {
		out = append(out, bucketFromRow(row))
	}
	return out, nil
}

// legacyObservations reads the readings that are rows, manual runs left out.
func legacyObservations(tx *store.Tx, serviceID string, from, to int64) ([]observation, error) {
	stmt := func(service string) string {
		return "SELECT * FROM `samples` WHERE service_id = " + store.Lit(service) +
			" AND started_at >= " + store.Lit(from) +
			" AND started_at < " + store.Lit(to) + " AND manual = FALSE ORDER BY started_at"
	}
	var rows []store.Row
	var err error
	if serviceID == "" {
		rows, err = queryByService(tx, stmt)
	} else {
		rows, err = tx.Query(stmt(serviceID))
	}
	if err != nil {
		return nil, err
	}
	out := make([]observation, 0, len(rows))
	for _, row := range rows {
		out = append(out, observation{
			monitorID: row.Str("monitor_id"), componentID: row.Str("component_id"),
			serviceID: row.Str("service_id"), at: row.Int("started_at"),
			verdict: row.Str("verdict"), durationMs: int(row.Int("duration_ms")),
			inMaintenance: row.Bool("in_maintenance"),
		})
	}
	return out, nil
}

// queryByService runs one query per service and joins the rows. The indexes
// on readings and on buckets begin with the service, so a time range alone
// reads the whole table, with the store held. A service is never deleted,
// so every row belongs to one listed here.
func queryByService(tx *store.Tx, stmt func(service string) string) ([]store.Row, error) {
	services, err := tx.Query("SELECT id FROM `services` ORDER BY id")
	if err != nil {
		return nil, err
	}
	var out []store.Row
	for _, s := range services {
		rows, err := tx.Query(stmt(s.Str("id")))
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	return out, nil
}

// -- minutes ---------------------------------------------------------------

// observation is what folding needs of a reading.
type observation struct {
	monitorID, componentID, serviceID string
	at                                int64
	verdict                           string
	durationMs                        int
	inMaintenance                     bool
}

func observationOf(s model.Sample) observation {
	return observation{
		monitorID: s.MonitorID, componentID: s.ComponentID, serviceID: s.ServiceID,
		at: s.StartedAt, verdict: s.Verdict, durationMs: s.DurationMs,
		inMaintenance: s.InMaintenance,
	}
}

// minuteBucketsOf folds readings into minutes, in time order. Minutes are
// no longer committed one by one: they are computed when they are read, by
// the same arithmetic that used to write them.
func minuteBucketsOf(obs []observation) []model.Bucket {
	sort.SliceStable(obs, func(i, j int) bool { return obs[i].at < obs[j].at })
	folds := map[foldKey]*fold{}
	for _, o := range obs {
		k := foldKey{monitor: o.monitorID, start: (o.at / WidthMinute) * WidthMinute}
		f := folds[k]
		if f == nil {
			f = &fold{
				monitorID: o.monitorID, componentID: o.componentID,
				serviceID: o.serviceID, start: k.start, width: WidthMinute,
			}
			folds[k] = f
		}
		f.addSample(o.verdict, o.durationMs, o.inMaintenance)
	}
	out := make([]model.Bucket, 0, len(folds))
	for _, f := range sortedFolds(folds) {
		out = append(out, f.bucket())
	}
	return out
}

// mergeMinutes joins minutes from different sources. A minute that is a
// ledger row is the row; the others are computed from the same readings
// and agree with it.
func mergeMinutes(sources ...[]model.Bucket) []model.Bucket {
	seen := map[foldKey]bool{}
	var out []model.Bucket
	for _, src := range sources {
		for _, b := range src {
			k := foldKey{monitor: b.MonitorID, start: b.Start}
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, b)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Start != out[j].Start {
			return out[i].Start < out[j].Start
		}
		return out[i].MonitorID < out[j].MonitorID
	})
	return out
}

// minuteBuckets reads a service's minutes over [from, to): the ledger rows
// from before the log, the minutes committed windows keep, and for the
// windows not committed yet, the minutes of the log's readings.
func (m *Monitor) minuteBuckets(tx *store.Tx, serviceID string, from, to int64) ([]model.Bucket, error) {
	legacyEnd, err := m.readLegacyEnd(tx)
	if err != nil {
		return nil, err
	}
	var legacy []model.Bucket
	var obs []observation
	if from < legacyEnd {
		if legacy, err = legacyMinuteBuckets(tx, serviceID, from, to); err != nil {
			return nil, err
		}
		if obs, err = legacyObservations(tx, serviceID, from, min64(to, legacyEnd)); err != nil {
			return nil, err
		}
	}
	kept, err := keptMinutes(tx, serviceID, from, to)
	if err != nil {
		return nil, err
	}
	committed, err := m.watermark(tx, "fold.window")
	if err != nil {
		return nil, err
	}
	if err := scanReadings(tx, max(from, committed), to, func(r rawReading) error {
		if !r.sample.Manual && r.sample.ServiceID == serviceID {
			obs = append(obs, observationOf(r.sample))
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return mergeMinutes(legacy, kept, minuteBucketsOf(obs)), nil
}

// keptMinutes reads the minutes committed windows keep. An empty service
// reads them all.
func keptMinutes(tx *store.Tx, serviceID string, from, to int64) ([]model.Bucket, error) {
	stmt := func(service string) string {
		// A window that began before from can still hold minutes after it.
		return "SELECT monitor_id, component_id, service_id, minutes FROM `reading_windows` WHERE service_id = " +
			store.Lit(service) + " AND window_start >= " + store.Lit(floorHour(from)) +
			" AND window_start < " + store.Lit(to) + " ORDER BY window_start"
	}
	var rows []store.Row
	var err error
	if serviceID == "" {
		rows, err = queryByService(tx, stmt)
	} else {
		rows, err = tx.Query(stmt(serviceID))
	}
	if err != nil {
		return nil, err
	}
	var out []model.Bucket
	for _, row := range rows {
		for _, b := range decodeMinutes(row.Bytes("minutes"), row.Str("monitor_id"), row.Str("component_id"), row.Str("service_id")) {
			if b.Start >= from && b.Start < to {
				out = append(out, b)
			}
		}
	}
	return out, nil
}

// encodeMinutes writes minutes compactly, one array a minute:
// [start, up, degraded, down, errors, in maintenance, p50, p95, max, verdict].
func encodeMinutes(minutes []model.Bucket) []byte {
	rows := make([][]any, 0, len(minutes))
	for _, b := range minutes {
		rows = append(rows, []any{b.Start, b.Up, b.Degraded, b.Down, b.Errors, b.InMaintenance,
			b.LatencyP50, b.LatencyP95, b.LatencyMax, b.Verdict})
	}
	return canon.MustMarshal(rows)
}

func decodeMinutes(raw []byte, monitorID, componentID, serviceID string) []model.Bucket {
	return model.DecodeMinutes(raw, monitorID, componentID, serviceID)
}

// fold accumulates one interval.
type fold struct {
	monitorID, componentID, serviceID string
	start, width                      int64
	up, degraded, down, errors, maint int
	latencies                         []int
	// downIntervals counts finer intervals that were themselves down,
	// which is what decides an hour's verdict.
	downIntervals int
	seenIntervals int
}

func (f *fold) addSample(verdict string, durationMs int, inMaintenance bool) {
	switch verdict {
	case model.VerdictUp:
		f.up++
	case model.VerdictDegraded:
		f.degraded++
	case model.VerdictDown:
		f.down++
	default:
		f.errors++
	}
	if inMaintenance {
		f.maint++
	}
	if verdict != model.VerdictError {
		f.latencies = append(f.latencies, durationMs)
	}
}

func (f *fold) addBucket(b model.Bucket) {
	f.up += b.Up
	f.degraded += b.Degraded
	f.down += b.Down
	f.errors += b.Errors
	f.maint += b.InMaintenance
	f.seenIntervals++
	if b.Verdict == model.VerdictDown {
		f.downIntervals++
	}
	if b.LatencyP95 > 0 {
		f.latencies = append(f.latencies, b.LatencyP95)
	}
	if b.LatencyMax > f.latencyMax() {
		f.latencies = append(f.latencies, b.LatencyMax)
	}
}

func (f *fold) latencyMax() int {
	max := 0
	for _, l := range f.latencies {
		if l > max {
			max = l
		}
	}
	return max
}

// verdict decides what the interval says.
//
// At minute resolution the rule is that the interval is down when at
// least half of its readings failed. A single failure in a minute with
// one reading is therefore downtime, and one failure out of four
// readings is degraded rather than down: a request that succeeded on
// the retry is not the same fact as a service that was not there. An
// hour is down if any minute inside it was, which is deliberately
// pessimistic, and is why a report loads the minutes of any hour that
// was not uniformly up rather than resting on the hour.
func (f *fold) verdict() string {
	if f.width >= WidthHour && f.seenIntervals > 0 {
		if f.downIntervals > 0 {
			return model.VerdictDown
		}
		if f.degraded > 0 {
			return model.VerdictDegraded
		}
		if f.up > 0 {
			return model.VerdictUp
		}
		return model.VerdictError
	}
	readings := f.up + f.degraded + f.down
	if readings == 0 {
		return model.VerdictError
	}
	if f.down*2 >= readings {
		return model.VerdictDown
	}
	if f.down > 0 || f.degraded > 0 {
		return model.VerdictDegraded
	}
	return model.VerdictUp
}

func (f *fold) bucket() model.Bucket {
	p50, p95, max := percentiles(f.latencies)
	return model.Bucket{
		MonitorID: f.monitorID, ComponentID: f.componentID, ServiceID: f.serviceID,
		Start: f.start, Width: f.width,
		Up: f.up, Degraded: f.degraded, Down: f.down, Errors: f.errors, InMaintenance: f.maint,
		LatencyP50: p50, LatencyP95: p95, LatencyMax: max, Verdict: f.verdict(),
	}
}

func bucketOp(b model.Bucket) model.WriteOp {
	return model.WriteOp{
		Table: "buckets",
		Key: map[string]any{
			"monitor_id": b.MonitorID, "width_seconds": b.Width, "bucket_start": b.Start,
		},
		Values: map[string]any{
			"component_id": b.ComponentID, "service_id": b.ServiceID,
			"up_count": b.Up, "degraded_count": b.Degraded, "down_count": b.Down,
			"error_count": b.Errors, "maint_count": b.InMaintenance,
			"latency_p50": b.LatencyP50, "latency_p95": b.LatencyP95, "latency_max": b.LatencyMax,
			"verdict": b.Verdict,
		},
	}
}

// foldKey identifies one interval of one monitor.
type foldKey struct {
	monitor string
	start   int64
}

func sortedFolds(in map[foldKey]*fold) []*fold {
	out := make([]*fold, 0, len(in))
	for _, f := range in {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].start != out[j].start {
			return out[i].start < out[j].start
		}
		return out[i].monitorID < out[j].monitorID
	})
	return out
}

func percentiles(values []int) (p50, p95, max int) {
	if len(values) == 0 {
		return 0, 0, 0
	}
	sorted := append([]int(nil), values...)
	sort.Ints(sorted)
	pick := func(q float64) int {
		idx := int(q * float64(len(sorted)-1))
		if idx < 0 {
			idx = 0
		}
		if idx >= len(sorted) {
			idx = len(sorted) - 1
		}
		return sorted[idx]
	}
	return pick(0.5), pick(0.95), sorted[len(sorted)-1]
}

func bucketFromRow(row store.Row) model.Bucket {
	return model.Bucket{
		MonitorID: row.Str("monitor_id"), ComponentID: row.Str("component_id"),
		ServiceID: row.Str("service_id"),
		Start:     row.Int("bucket_start"), Width: row.Int("width_seconds"),
		Up: int(row.Int("up_count")), Degraded: int(row.Int("degraded_count")),
		Down: int(row.Int("down_count")), Errors: int(row.Int("error_count")),
		InMaintenance: int(row.Int("maint_count")),
		LatencyP50:    int(row.Int("latency_p50")), LatencyP95: int(row.Int("latency_p95")),
		LatencyMax: int(row.Int("latency_max")), Verdict: row.Str("verdict"),
	}
}

// -- the small registry of watermarks --------------------------------------

func (m *Monitor) watermark(tx *store.Tx, name string) (int64, error) {
	row, err := tx.QueryOne("SELECT v FROM `registry` WHERE k = " + store.Lit("watermark."+name))
	if err != nil || row == nil {
		return 0, err
	}
	var v int64
	if err := json.Unmarshal(row.Bytes("v"), &v); err != nil {
		return 0, nil
	}
	return v, nil
}

func watermarkOp(name string, value int64) model.WriteOp {
	raw, _ := json.Marshal(value)
	return model.WriteOp{
		Table: "registry", Key: map[string]any{"k": "watermark." + name},
		Values: map[string]any{"v": model.Binary(raw), "updated_at": value},
	}
}

// registryPut stores a small instance-level document.
func registryPut(name string, v any) (model.WriteOp, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return model.WriteOp{}, err
	}
	return model.WriteOp{
		Table: "registry", Key: map[string]any{"k": name},
		Values: map[string]any{"v": model.Binary(raw), "updated_at": int64(0)},
	}, nil
}

func registryGet(tx *store.Tx, name string, into any) (bool, error) {
	row, err := tx.QueryOne("SELECT v FROM `registry` WHERE k = " + store.Lit(name))
	if err != nil || row == nil {
		return false, err
	}
	raw := row.Bytes("v")
	if len(raw) == 0 {
		return false, nil
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return false, fmt.Errorf("core: registry %s: %w", name, err)
	}
	return true, nil
}

// refreshEgress rebuilds the outbound allowlist from the monitors and
// the declared callbacks. It runs after every change to either, so the
// set of hosts this instance may contact is always exactly the set
// somebody signed a transaction to declare.
func (m *Monitor) refreshEgress() {
	if m.egress == nil || m.egress.IsOpen() {
		return
	}
	entries := map[string]bool{}
	for _, h := range m.Config().CallbackHosts {
		entries[strings.ToLower(h)] = true
	}
	_ = m.st.Do(func(tx *store.Tx) error {
		rows, err := tx.Query("SELECT steps FROM `monitors` WHERE enabled = TRUE")
		if err != nil {
			return err
		}
		for _, row := range rows {
			var steps []model.Step
			if raw := row.Bytes("steps"); len(raw) > 0 {
				if err := json.Unmarshal(raw, &steps); err != nil {
					continue
				}
			}
			for _, s := range steps {
				if host := hostOfTemplate(s.URL); host != "" {
					entries[host] = true
				}
			}
		}
		rows, err = tx.Query("SELECT callback_url FROM `services`")
		if err != nil {
			return err
		}
		for _, row := range rows {
			if host := hostOfTemplate(row.Str("callback_url")); host != "" {
				entries[host] = true
			}
		}
		return nil
	})
	list := make([]string, 0, len(entries))
	for h := range entries {
		list = append(list, h)
	}
	sort.Strings(list)
	m.egress.Replace(list)
}

// hostOfTemplate extracts the host from a possibly templated URL. A URL
// whose host is itself a placeholder cannot be allowlisted, and is
// refused at request time rather than silently permitted.
func hostOfTemplate(raw string) string {
	if raw == "" {
		return ""
	}
	rest := raw
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if strings.Contains(rest, "{{") {
		return ""
	}
	if i := strings.LastIndex(rest, ":"); i > 0 {
		rest = rest[:i]
	}
	return strings.ToLower(rest)
}
