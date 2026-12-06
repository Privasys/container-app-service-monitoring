// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core_test

import (
	"testing"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/auth"
	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// recordMany writes a reading a minute and folds them, an hour at a time.
func (h *harness) recordMany(minutes int) {
	h.t.Helper()
	for minutes > 0 {
		n := min(minutes, 60)
		batch := make([]model.Sample, n)
		for i := range batch {
			batch[i] = model.Sample{
				MonitorID: h.monitor.ID, MonitorVersion: h.monitor.Version,
				ComponentID: h.api.ID, ServiceID: h.service.ID, Vantage: "test",
				StartedAt: h.now, DurationMs: 40, Verdict: model.VerdictUp,
			}
			h.now += 60
		}
		if _, _, err := h.mon.RecordSamples(batch); err != nil {
			h.t.Fatal(err)
		}
		h.fold()
		minutes -= n
	}
}

// foldTime is the quickest of three commits of one new hour each.
func (h *harness) foldTime() time.Duration {
	best := time.Hour
	for range 3 {
		h.record(60, model.VerdictUp)
		start := time.Now()
		tr, err := h.mon.Fold(h.now)
		best = min(best, time.Since(start))
		if err != nil || tr == nil {
			h.t.Fatalf("the new hour was not committed: %v", err)
		}
	}
	return best
}

// A fold holds the store, and every page waits for it. What it costs must
// depend on what is new, not on how long the app has been watched: in
// production it once read the whole history every minute, and the status
// pages froze for twenty seconds of each.
func TestCommittingANewHourDoesNotReadTheWholeHistory(t *testing.T) {
	h := newHarness(t)
	h.recordMany(600)
	short := h.foldTime()
	h.recordMany(6_000)
	long := h.foldTime()
	t.Logf("one hour committed in %v after 600 readings, %v after 6,600", short, long)
	if long > 5*short+50*time.Millisecond {
		t.Fatalf("committing one hour took %v after 6,600 readings and %v after 600", long, short)
	}
}

// A backlog of readings recorded as ledger rows, past their retention, is
// more than one transaction can hold, and is removed all the same.
func TestPruneRemovesMoreLedgerReadingsThanOneTransactionHolds(t *testing.T) {
	h := newHarness(t)
	h.owner.Grant(auth.PermRetention)
	for range 1_600 / 50 {
		batch := make([]model.Sample, 50)
		for i := range batch {
			batch[i] = model.Sample{
				MonitorID: h.monitor.ID, MonitorVersion: h.monitor.Version,
				ComponentID: h.api.ID, ServiceID: h.service.ID, Vantage: "test",
				StartedAt: h.now, DurationMs: 40, Verdict: model.VerdictUp,
			}
			h.now += 60
		}
		if err := h.mon.RecordLegacySamples(batch); err != nil {
			t.Fatal(err)
		}
		if err := h.mon.FoldLegacy(h.now); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.mon.FoldLegacy(h.now); err != nil {
		t.Fatal(err)
	}
	out, err := h.mon.PruneSamples(h.owner, h.now-100*60)
	if err != nil {
		t.Fatal(err)
	}
	if out.Rows != 1_500 {
		t.Fatalf("pruned %d readings, want 1500", out.Rows)
	}
}

// The list of apps says what each app's own page says.
func TestTheSummaryAgreesWithTheStatusPage(t *testing.T) {
	h := newHarness(t)
	check := func(want string) {
		t.Helper()
		page, err := h.mon.Status(h.service.ID, h.now)
		if err != nil {
			t.Fatal(err)
		}
		indicator, line, err := h.mon.Summary(h.service.ID, h.now)
		if err != nil {
			t.Fatal(err)
		}
		if indicator != page.Indicator || line != page.Headline || indicator != want {
			t.Fatalf("the list says %q (%s), the page %q (%s), want %q", indicator, line, page.Indicator, page.Headline, want)
		}
	}
	check(core.IndicatorNone)
	h.record(3, model.VerdictDown)
	check(core.IndicatorMajor)
	h.record(3, model.VerdictUp)
	check(core.IndicatorNone)
}

// A checkpoint holds the store too, at every stop and every six hours.
func TestACheckpointDoesNotCountTheWholeHistory(t *testing.T) {
	h := newHarness(t)
	cost := func() time.Duration {
		h.record(60, model.VerdictUp)
		h.fold()
		start := time.Now()
		cp, err := h.mon.IssueCheckpoint(core.ReasonScheduled)
		if err != nil || cp == nil {
			t.Fatalf("no checkpoint: %v", err)
		}
		return time.Since(start)
	}
	h.recordMany(600)
	short := cost()
	h.recordMany(6_000)
	long := cost()
	t.Logf("a checkpoint took %v after 600 readings, %v after 6,600", short, long)
	if long > 5*short+50*time.Millisecond {
		t.Fatalf("a checkpoint took %v after 6,600 readings and %v after 600", long, short)
	}
}
