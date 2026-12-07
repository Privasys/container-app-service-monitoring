// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/auth"
	"github.com/Privasys/container-app-service-monitoring/internal/checkpoint"
	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/hours"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

func (h *harness) reader() *auth.Principal {
	p := auth.System(h.mon.Options().Tenant)
	p.Grant(auth.PermExplorer, auth.PermProofs, auth.PermReports, auth.PermRetention, auth.PermCheckpoints)
	return p
}

func (h *harness) version() uint64 {
	h.t.Helper()
	var v uint64
	if err := h.mon.Store().Do(func(tx *store.Tx) error {
		_, v = tx.Root()
		return nil
	}); err != nil {
		h.t.Fatal(err)
	}
	return v
}

// travelledBundle is a bundle as an auditor receives it: through JSON.
func travelledBundle(t *testing.T, b *model.EvidenceBundle) *model.EvidenceBundle {
	t.Helper()
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	var out model.EvidenceBundle
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

func verifyBundle(t *testing.T, h *harness, b *model.EvidenceBundle) {
	t.Helper()
	b = travelledBundle(t, b)
	if err := checkpoint.VerifyBundleProof(b); err != nil {
		t.Fatalf("the proof does not hold: %v", err)
	}
	if err := checkpoint.VerifyBundleSignature(h.mon.PublicKey(), b); err != nil {
		t.Fatalf("the bundle is not signed: %v", err)
	}
	if err := checkpoint.VerifyBundleBucket(b); err != nil {
		t.Fatalf("the row does not hold the interval: %v", err)
	}
	if b.Checkpoint == nil {
		t.Fatal("the bundle carries no checkpoint")
	}
	if err := checkpoint.VerifyBundleAgainstCheckpoint(b, &b.Checkpoint.Checkpoint); err != nil {
		t.Fatal(err)
	}
}

// Every interval a report rests on is proven by the row of the trace that
// holds it, offline, and an interval that says something else is refused.
func TestEveryIntervalAReportCitesIsProvable(t *testing.T) {
	h := newHarness(t)
	start := h.now
	h.record(45, model.VerdictUp)
	h.record(10, model.VerdictDown)
	h.record(65, model.VerdictUp)
	h.fold()

	report, err := h.mon.GenerateReport(h.owner, core.ReportRequest{ServiceID: h.service.ID, From: start, To: h.now})
	if err != nil {
		t.Fatal(err)
	}
	if report.Downtime.Seconds != 600 {
		t.Fatalf("downtime %d, want 600", report.Downtime.Seconds)
	}
	p := h.reader()
	for _, b := range report.Evidence.Buckets {
		bundle, err := h.mon.BucketEvidence(p, b.MonitorID, b.Width, b.Start)
		if err != nil {
			t.Fatalf("the interval at %d is not provable: %v", b.Start, err)
		}
		if bundle.Table != "app_hours" || *bundle.Bucket != b {
			t.Fatalf("the interval at %d is proven by %s as %+v, want %+v", b.Start, bundle.Table, bundle.Bucket, b)
		}
		verifyBundle(t, h, bundle)

		// The same row does not prove the opposite.
		forged := travelledBundle(t, bundle)
		if forged.Bucket.Verdict == model.VerdictUp {
			forged.Bucket.Verdict, forged.Bucket.Up, forged.Bucket.Down = model.VerdictDown, 0, forged.Bucket.Up
		} else {
			forged.Bucket.Verdict, forged.Bucket.Down, forged.Bucket.Up = model.VerdictUp, 0, forged.Bucket.Down
		}
		if err := checkpoint.VerifyBundleBucket(forged); err == nil {
			t.Fatalf("a row proves the opposite of its bits at %d", b.Start)
		}
	}
	// One round inside a stretch is provable on its own.
	one, err := h.mon.BucketEvidence(p, h.monitor.ID, hours.Round, start+50*60)
	if err != nil {
		t.Fatal(err)
	}
	if one.Bucket.Verdict != model.VerdictDown {
		t.Fatalf("the round at 50 minutes was down, the proof says %s", one.Bucket.Verdict)
	}
	verifyBundle(t, h, one)

	// A round still in progress is not committed yet, and says when it will be.
	h.record(2, model.VerdictUp)
	_, err = h.mon.BucketEvidence(p, h.monitor.ID, hours.Round, h.now-60)
	var nc *core.NotCommittedError
	if !errors.As(err, &nc) {
		t.Fatalf("a round in progress should not be provable yet, got %v", err)
	}
}

// The current hour keeps its entries, and they are what the explorer shows
// after a restart has emptied the memory.
func TestTheCurrentHourKeepsItsEntries(t *testing.T) {
	h := newHarness(t)
	h.record(20, model.VerdictUp)
	h.record(1, model.VerdictDown)
	h.record(4, model.VerdictUp)
	h.fold()
	rows, err := h.mon.TraceRows(h.service.ID, h.now-3600, h.now)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || len(rows[0].Entries) != 5 {
		t.Fatalf("want one open hour with five rounds, got %d rows", len(rows))
	}
	if rows[0].Entries[4].Verdict != "down" || rows[0].Entries[4].Attempts != 5 {
		t.Fatalf("the round with one failure in five is down: %+v", rows[0].Entries[4])
	}
}

// One commit a round, whatever the number of checks: the round's commit
// carries every row it changes, and nothing else moves the version while
// nothing changes state.
func TestOneCommitARound(t *testing.T) {
	h := newHarness(t)
	h.record(10, model.VerdictUp)
	before := h.version()
	h.record(60, model.VerdictUp)
	if got := h.version() - before; got != 12 {
		t.Fatalf("an hour of readings moved the ledger %d versions, want 12, one a round", got)
	}
}

// A day of readings, committed round by round, ages through every step to a
// year, and every round keeps its state in the ledger until its day goes.
func TestATraceAgesBitExactThroughTheLedger(t *testing.T) {
	h := newHarness(t)
	day := h.now
	pattern := func(minute int) string {
		switch {
		case minute%97 < 7:
			return model.VerdictDown
		case minute%131 < 5:
			return model.VerdictError
		}
		return model.VerdictUp
	}
	for m := 0; m < 24*60; m++ {
		h.record(1, pattern(m))
	}
	h.fold()
	want, err := h.mon.Buckets(h.service.ID, core.WidthHour, day, day+86400)
	if err != nil {
		t.Fatal(err)
	}
	if len(want) < 10 {
		t.Fatalf("expected a day with several stretches, got %d", len(want))
	}
	// Stretches that cross the end of an hour are one stretch once the hours
	// are merged, so what is compared is every round's state.
	rounds := func(list []model.Bucket) map[int64]string {
		out := map[int64]string{}
		for _, b := range list {
			for at := b.Start; at < b.Start+b.Width; at += hours.Round {
				out[at] = b.Verdict
			}
		}
		return out
	}
	check := func(step string) {
		t.Helper()
		got, err := h.mon.Buckets(h.service.ID, core.WidthHour, day, day+86400)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(rounds(got), rounds(want)) {
			t.Fatalf("%s: the day reads differently: %d rounds, was %d", step, len(rounds(got)), len(rounds(want)))
		}
	}
	widths := func() map[int64]int {
		out := map[int64]int{}
		rows, err := h.mon.TraceRows(h.service.ID, day, day+86400)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if r.Start >= day && r.Start < day+86400 {
				out[r.Width]++
			}
		}
		return out
	}
	if w := widths(); w[hours.Hour] != 24 {
		t.Fatalf("a fresh day is 24 hour rows, got %v", w)
	}
	// The monitor keeps running, with nothing to watch, for the ageing to
	// happen in its rounds.
	if _, err := h.mon.SetMonitorEnabled(h.owner, h.monitor.ID, false, "Stop watching"); err != nil {
		t.Fatal(err)
	}
	// A round a day is enough for the ageing to keep up with one check.
	advance := func(to int64) {
		for h.now < to {
			h.now = min(h.now+86400, to)
			if _, err := h.rounds.Commit(hours.Floor(h.now-1, hours.Round), false); err != nil {
				t.Fatal(err)
			}
		}
	}
	advance(day + 2*86400)
	check("a day later")
	if w := widths(); w[hours.FourHours] != 6 || w[hours.Hour] != 0 {
		t.Fatalf("a day later the day is six four-hour rows, got %v", w)
	}
	advance(day + 32*86400)
	check("a month later")
	if w := widths(); w[hours.Day] != 1 || w[hours.FourHours] != 0 {
		t.Fatalf("a month later the day is one row, got %v", w)
	}
	advance(day + 365*86400)
	check("a year less a day later")
	advance(day + 367*86400)
	got, err := h.mon.Buckets(h.service.ID, core.WidthHour, day, day+86400)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("a year on, the day should be gone, %d stretches remain", len(got))
	}
}

// A merge whose sources leave a gap nothing explains is refused, and the
// rows stay as they are.
func TestAMergeWithAnUnexplainedGapIsRefused(t *testing.T) {
	h := newHarness(t)
	day := h.now
	for m := 0; m < 8*60; m++ {
		h.record(1, model.VerdictUp)
	}
	h.fold()
	// An hour row disappears while the monitor was running: nothing can say
	// why.
	if err := h.st.Do(func(tx *store.Tx) error {
		return tx.Exec("DELETE FROM `app_hours` WHERE app = 'tenant' AND period_start = " + store.Lit(day+2*3600))
	}); err != nil {
		t.Fatal(err)
	}
	refused := 0
	h.rounds.OnRefused = func(app, check string, start, width int64) { refused++ }
	if _, err := h.mon.SetMonitorEnabled(h.owner, h.monitor.ID, false, "Stop watching"); err != nil {
		t.Fatal(err)
	}
	for h.now < day+3*86400 {
		h.now += 6 * 3600
		if _, err := h.rounds.Commit(hours.Floor(h.now-1, hours.Round), false); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := h.mon.TraceRows(h.service.ID, day, day+8*3600)
	if err != nil {
		t.Fatal(err)
	}
	var four, hour int
	for _, r := range rows {
		switch {
		case r.Start < day+4*3600 && r.Width == hours.Hour:
			hour++
		case r.Start >= day+4*3600 && r.Start < day+8*3600 && r.Width == hours.FourHours:
			four++
		}
	}
	if hour != 3 {
		t.Fatalf("the three hours around the gap should stay hour rows, %d did", hour)
	}
	if four != 1 {
		t.Fatalf("the next four hours, with no gap, should merge, got %d four-hour rows", four)
	}
	if refused != 1 {
		t.Fatalf("the refused merge was reported %d times, want once", refused)
	}
	// A year on, the stuck hour rows go like every other row, and the rows
	// after them are not held back.
	for h.now < day+370*86400 {
		h.now += 7 * 86400
		if _, err := h.rounds.Commit(hours.Floor(h.now-1, hours.Round), false); err != nil {
			t.Fatal(err)
		}
	}
	rows, err = h.mon.TraceRows(h.service.ID, day, day+8*3600)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("%d rows of the day are left a year on; a refused merge held back the expiry", len(rows))
	}
}

// Configuring the instance for a tenant name does not move its rows: what it
// records is still the instance's, and it still anchors the ledger.
func TestTheInstanceKeepsItsRowsWhenConfiguredForATenant(t *testing.T) {
	h := newInstanceHarness(t)
	if _, err := h.mon.Configure(auth.System("dev"), core.ConfigureRequest{Tenant: "dev"}, ""); err != nil {
		t.Fatal(err)
	}
	h.record(10, model.VerdictUp)
	h.fold()
	got, err := h.mon.Buckets(h.service.ID, core.WidthHour, h.now-3600, h.now)
	if err != nil || len(got) == 0 {
		t.Fatalf("the configured instance recorded nothing: %v %v", got, err)
	}
	cp, err := h.mon.IssueCheckpoint(core.ReasonManual)
	if err != nil {
		t.Fatal(err)
	}
	p := auth.System("dev")
	p.Grant(auth.PermRetention)
	if _, err := h.mon.ReclaimStorage(p, cp.Checkpoint.Version); err != nil {
		t.Fatalf("the configured instance may not reclaim its ledger: %v", err)
	}
}

// The platform clock's data is the instance's: an app's monitor reads none.
func TestAnAppReadsNoClockData(t *testing.T) {
	h := newHarness(t)
	if _, err := h.mon.ClockReadings("", 10); err == nil {
		t.Fatal("an app read the clock's readings")
	}
	if _, err := h.mon.ClockEnclaves(); err == nil {
		t.Fatal("an app read the fleet")
	}
}

// After a restart, the rounds the monitor missed while it was down are not
// committed as rounds with no reading: their hour says the monitor was not
// running.
func TestTheRoundsMissedWhileStoppedSayTheMonitorWasNotRunning(t *testing.T) {
	h := newHarness(t)
	h.record(10, model.VerdictUp)
	h.fold()
	// Down for twenty minutes, then a new process: a new committer.
	h.now += 1200
	restarted := core.NewRounds(h.st, func() time.Time { return time.Unix(h.now, 0) }, nil)
	restarted.Lag = 0
	restarted.Register(h.mon)
	h.rounds = restarted
	h.now += 600
	if _, err := restarted.CommitDue(); err != nil {
		t.Fatal(err)
	}
	h.now += 3600
	if _, err := restarted.CommitDue(); err != nil {
		t.Fatal(err)
	}
	rows, err := h.mon.TraceRows(h.service.ID, h.now-3*3600, h.now)
	if err != nil {
		t.Fatal(err)
	}
	var stopped, noReading int64
	for _, r := range rows {
		stopped += r.Skipped[hours.ReasonMonitorStopped]
		noReading += r.Skipped[hours.ReasonNoReading]
	}
	if stopped < 4 {
		t.Fatalf("the rounds missed while stopped say %d times that the monitor was not running (%d no reading)", stopped, noReading)
	}
}
