// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core_test

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	pebblebackend "github.com/Privasys/immutable-ledger/backend/pebble"

	"github.com/Privasys/container-app-service-monitoring/internal/auth"
	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

// version is the record's current ledger version.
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

// walBytes is how many bytes the record has handed its storage engine: every
// write, ledger or not, goes through the write-ahead log once.
func (h *harness) walBytes() uint64 {
	h.t.Helper()
	var n uint64
	if err := h.mon.Store().Do(func(tx *store.Tx) error {
		b, ok := tx.Ledger().Backend().(*pebblebackend.Backend)
		if !ok {
			return fmt.Errorf("the record is not on pebble")
		}
		n = b.DB().Metrics().WAL.BytesIn
		return nil
	}); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// tickMinute records one reading the way the scheduler does, one tick at a
// time, and folds the way its thirty second timer does.
func (h *harness) tickMinute(verdict string, durationMs int, manual, inMaintenance bool) {
	h.t.Helper()
	_, _, err := h.mon.RecordSamples([]model.Sample{{
		MonitorID: h.monitor.ID, MonitorVersion: h.monitor.Version,
		ComponentID: h.api.ID, ServiceID: h.service.ID, Vantage: "test",
		StartedAt: h.now, DurationMs: durationMs, Verdict: verdict,
		Manual: manual, InMaintenance: inMaintenance,
	}})
	if err != nil {
		h.t.Fatal(err)
	}
	h.now += 30
	if _, err := h.mon.Fold(h.now - 90); err != nil {
		h.t.Fatal(err)
	}
	h.now += 30
	if _, err := h.mon.Fold(h.now - 90); err != nil {
		h.t.Fatal(err)
	}
}

// One check on the default sixty second interval: how many ledger versions,
// and how many bytes of storage writes, an hour of it costs. A window is one
// version, and the hour bucket goes in with the hour's last window, so the
// default five minute window costs twelve versions an hour.
func TestOneCheckCostsFewVersionsAnHour(t *testing.T) {
	for _, c := range []struct {
		window time.Duration
		most   float64
	}{
		{5 * time.Minute, 13},
		{time.Minute, 61},
		{time.Hour, 2},
	} {
		h := newHarnessWindow(t, c.window)
		// Settle: the first readings create the states, and the first
		// windows and hours are committed.
		for range 180 {
			h.tickMinute(model.VerdictUp, 40, false, false)
		}
		const hours = 6
		v0, b0 := h.version(), h.walBytes()
		for range hours * 60 {
			h.tickMinute(model.VerdictUp, 40, false, false)
		}
		v1, b1 := h.version(), h.walBytes()
		perHour := float64(v1-v0) / hours
		bytesPerHour := float64(b1-b0) / hours
		t.Logf("one 60 s check, %v window: %.1f ledger versions an hour, %.0f bytes written an hour (%.1f KiB), %.0f bytes a reading",
			c.window, perHour, bytesPerHour, bytesPerHour/1024, bytesPerHour/60)
		if os.Getenv("SCALE_BASELINE") == "" && perHour > c.most {
			t.Fatalf("one check with a %v window costs %.1f ledger versions an hour, want at most %.0f", c.window, perHour, c.most)
		}
	}
}

// A scripted run, and everything a reader or a consumer is told about it:
// the status page and its bars, the hours and the minutes, the states, the
// incidents, the alerts, the readings and a report.
//
// The expected text was produced by v0.1.40, which recorded every reading as
// a ledger row and folded minutes into the ledger, with two corrections this
// version makes on purpose:
//
//   - v0.1.40's fold read an hour's minutes before committing the last of
//     them, so every hour it wrote was short of its last minute. The
//     reference was taken with the minutes committed first.
//   - Where a report reads an hour's minutes, the hour bucket is left out.
//     Under the finest-wins rule it otherwise spoke for minutes nobody
//     watched: here, a minute with only a manual run counted as down.
//
// Apart from those, moving the readings out of the ledger changes not one
// figure. To produce the reference again, apply both to v0.1.40 and run this
// test there with SCALE_GOLDEN_WRITE=1.
func TestAScriptedRunReadsAsItDidBefore(t *testing.T) {
	h := newHarness(t)
	var events []string
	h.mon.SetHooks(core.Hooks{OnAlert: func(a core.Alert) {
		events = append(events, fmt.Sprintf("%s %s %s %d", a.Event, a.Subject, a.DedupKey, a.CreatedAt))
	}})
	start := h.now
	step := 0
	run := func(n int, verdict string, manual, maint bool) {
		for range n {
			step++
			h.tickMinute(verdict, 30+(step*37)%400, manual, maint)
		}
	}
	run(90, model.VerdictUp, false, false)
	run(1, model.VerdictError, false, false)
	run(5, model.VerdictDown, false, false)
	run(1, model.VerdictUp, false, false)
	run(1, model.VerdictDown, false, false)
	run(3, model.VerdictUp, false, false)
	run(20, model.VerdictDegraded, false, false)
	run(30, model.VerdictUp, false, false)
	run(1, model.VerdictDown, true, false)
	run(4, model.VerdictDown, false, true)
	run(3, model.VerdictUp, false, true)
	run(1500, model.VerdictUp, false, false)
	run(3, model.VerdictDown, false, false)
	run(17, model.VerdictUp, false, false)
	// v0.1.40 drew a minute once the fold, ninety seconds behind, reached
	// it; this version draws it as soon as it is read. Both agree once the
	// fold has caught up.
	h.now += 180
	if _, err := h.mon.Fold(h.now - 90); err != nil {
		t.Fatal(err)
	}

	got := h.describe(start, events)
	golden := filepath.Join("testdata", "scripted-run.txt")
	if os.Getenv("SCALE_GOLDEN_WRITE") != "" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		gotLines, wantLines := strings.Split(got, "\n"), strings.Split(string(want), "\n")
		for i := 0; i < len(gotLines) || i < len(wantLines); i++ {
			var g, w string
			if i < len(gotLines) {
				g = gotLines[i]
			}
			if i < len(wantLines) {
				w = wantLines[i]
			}
			if g != w {
				t.Fatalf("line %d differs from v0.1.40:\n got: %s\nwant: %s", i+1, g, w)
			}
		}
	}
}

// describe renders what the monitor says about the scripted run, with the
// random identifiers replaced by names.
func (h *harness) describe(start int64, events []string) string {
	h.t.Helper()
	names := strings.NewReplacer(h.api.ID, "API", h.monitor.ID, "MON", h.service.ID, "SVC")
	var b strings.Builder
	line := func(format string, args ...any) {
		b.WriteString(names.Replace(fmt.Sprintf(format, args...)))
		b.WriteByte('\n')
	}

	page, err := h.mon.Status(h.service.ID, h.now)
	if err != nil {
		h.t.Fatal(err)
	}
	line("page %s %q", page.Indicator, page.Headline)
	for _, c := range page.Components {
		line("component %s %s since %d uptime %d", c.Name, c.Status, c.Since, c.UptimePPM)
		for _, d := range c.Days {
			if d.UptimePPM >= 0 {
				line("  day %s %s uptime %d down %ds", d.Date, d.Status, d.UptimePPM, d.DowntimeSeconds)
			}
		}
	}
	for _, inc := range append(append([]model.Incident(nil), page.Incidents...), page.History...) {
		line("incident %q %s %s opened %d resolved %d components %v updates %d auto %v",
			inc.Title, inc.Status, inc.Impact, inc.OpenedAt, inc.ResolvedAt, inc.Components, len(inc.Updates), inc.Auto)
	}

	for _, width := range []int64{core.WidthHour, core.WidthMinute} {
		buckets, err := h.mon.Buckets(h.service.ID, width, start, h.now)
		if err != nil {
			h.t.Fatal(err)
		}
		line("buckets %d: %d", width, len(buckets))
		for _, bk := range buckets {
			if width == core.WidthMinute && bk.Verdict == model.VerdictUp && bk.Errors == 0 && bk.InMaintenance == 0 {
				continue
			}
			line("  %s %d up %d degraded %d down %d errors %d maint %d p50 %d p95 %d max %d %s",
				bk.MonitorID, bk.Start, bk.Up, bk.Degraded, bk.Down, bk.Errors, bk.InMaintenance,
				bk.LatencyP50, bk.LatencyP95, bk.LatencyMax, bk.Verdict)
		}
	}

	states, err := h.mon.States()
	if err != nil {
		h.t.Fatal(err)
	}
	subjects := make([]string, 0, len(states))
	for s := range states {
		subjects = append(subjects, s)
	}
	sort.Strings(subjects)
	for _, s := range subjects {
		st := states[s]
		line("state %s %s %s raw %s since %d consecutive %d flaps %d/%d incident %v updated %d",
			st.Subject, st.Kind, st.Verdict, st.Raw, st.Since, st.Consecutive, st.Flaps, st.FlapsSince,
			st.IncidentID != "", st.UpdatedAt)
	}

	for _, e := range events {
		line("notified %s", e)
	}
	reader := auth.System("tenant")
	reader.Grant(auth.PermExplorer, auth.PermReports, auth.PermProofs)
	alerts, err := h.mon.Alerts(reader, h.service.ID, 200)
	if err != nil {
		h.t.Fatal(err)
	}
	for i := len(alerts) - 1; i >= 0; i-- {
		a := alerts[i].Alert
		line("alert %s %s %s %d", a.Event, a.Subject, a.DedupKey, a.CreatedAt)
	}

	samples, err := h.mon.Samples(reader, h.monitor.ID, start, h.now, 5)
	if err != nil {
		h.t.Fatal(err)
	}
	for _, s := range samples {
		line("reading %d %s %dms manual %v", s.StartedAt, s.Verdict, s.DurationMs, s.Manual)
	}

	report, err := h.mon.GenerateReport(reader, core.ReportRequest{
		ServiceID: h.service.ID, From: start + 3600, To: start + 3*3600,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	line("report availability %d user %d coverage %d down %ds outages %d longest %d",
		report.Results.AvailabilityPPM, report.Results.UserAvailabilityPPM, report.Results.CoveragePPM,
		report.Downtime.Seconds, report.Downtime.Outages, report.Downtime.LongestSeconds)
	for _, o := range report.Outages {
		line("  outage %s %d-%d %ds", o.ComponentID, o.From, o.To, o.Seconds)
	}
	for _, g := range report.Gaps {
		line("  gap %d-%d %ds", g.From, g.To, g.Seconds)
	}
	return b.String()
}

// The continuity segment between two scheduled checkpoints, six hours
// apart, of one check on the default window: one root for each version
// between them.
func TestTheContinuityBetweenCheckpointsIsSmall(t *testing.T) {
	h := newHarness(t)
	for range 60 {
		h.tickMinute(model.VerdictUp, 40, false, false)
	}
	first, err := h.mon.IssueCheckpoint(core.ReasonScheduled)
	if err != nil {
		t.Fatal(err)
	}
	for range 6 * 60 {
		h.tickMinute(model.VerdictUp, 40, false, false)
	}
	second, err := h.mon.IssueCheckpoint(core.ReasonScheduled)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := h.mon.Continuity(h.reader(), first.Checkpoint.Version, second.Checkpoint.Version)
	if err != nil {
		t.Fatal(err)
	}
	roots := 0
	for _, s := range proof.Segments {
		roots += len(s.Roots)
	}
	t.Logf("six hours between checkpoints: %d versions, a segment of %d roots, %d bytes kept",
		second.Checkpoint.Version-first.Checkpoint.Version, roots, 8+32*roots)
	if roots > 80 {
		t.Fatalf("six hours of one check need %d roots of continuity, want about 72", roots)
	}
}
