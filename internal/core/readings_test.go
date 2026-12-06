// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Privasys/container-app-service-monitoring/internal/auth"
	"github.com/Privasys/container-app-service-monitoring/internal/checkpoint"
	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

func (h *harness) reader() *auth.Principal {
	p := auth.System("tenant")
	p.Grant(auth.PermExplorer, auth.PermProofs, auth.PermReports, auth.PermRetention, auth.PermCheckpoints)
	return p
}

// travelled is the evidence as an auditor receives it: through JSON.
func travelled(t *testing.T, ev *model.ReadingEvidence) *model.ReadingEvidence {
	t.Helper()
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	var out model.ReadingEvidence
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

// A reading is proven through its hour, offline, and nothing about it can be
// changed without the proof failing.
func TestAReadingIsProvenThroughItsWindow(t *testing.T) {
	h := newHarness(t)
	start := h.now
	for i := range 60 {
		verdict := model.VerdictUp
		if i == 17 {
			verdict = model.VerdictDown
		}
		h.tickMinute(verdict, 40+i, i == 30, false)
	}
	h.record(1, model.VerdictUp)
	h.fold()

	p := h.reader()
	readings, err := h.mon.Samples(p, h.monitor.ID, start, start+core.WidthHour, 500)
	if err != nil {
		t.Fatal(err)
	}
	if len(readings) != 60 {
		t.Fatalf("%d readings in the hour, want 60", len(readings))
	}
	pub := h.mon.PublicKey()
	for _, r := range readings {
		ev, err := h.mon.ReadingEvidence(p, r.ID)
		if err != nil {
			t.Fatal(err)
		}
		if ev.Count != 5 || ev.WindowWidth != 300 || ev.Window == nil || ev.LedgerRow != nil {
			t.Fatalf("the evidence of %s is not through its window: %+v", r.ID, ev)
		}
		if err := checkpoint.VerifyReading(pub, travelled(t, ev)); err != nil {
			t.Fatalf("the reading %s does not verify: %v", r.ID, err)
		}
	}

	ev, err := h.mon.ReadingEvidence(p, readings[42].ID)
	if err != nil {
		t.Fatal(err)
	}
	tampered := map[string]func(e *model.ReadingEvidence){
		"the reading shown": func(e *model.ReadingEvidence) { e.Reading.DurationMs++ },
		"the leaf": func(e *model.ReadingEvidence) {
			leaf, _ := base64.StdEncoding.DecodeString(e.Leaf)
			e.Leaf = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(leaf), `"duration_ms":`, `"duration_ms":1`, 1)))
			e.Reading = nil
		},
		"a sibling":    func(e *model.ReadingEvidence) { e.Path[2] = strings.Repeat("0", 64) },
		"the position": func(e *model.ReadingEvidence) { e.Index++ },
		"the count":    func(e *model.ReadingEvidence) { e.Count++ },
		"the root":     func(e *model.ReadingEvidence) { e.MerkleRoot = strings.Repeat("1", 64) },
		"the committed root": func(e *model.ReadingEvidence) {
			e.Window.Row["merkle_root"] = strings.Repeat("2", 64)
			e.MerkleRoot = strings.Repeat("2", 64)
		},
		"the window": func(e *model.ReadingEvidence) { e.WindowStart += 300 },
		"the width":  func(e *model.ReadingEvidence) { e.WindowWidth = 600 },
	}
	for name, edit := range tampered {
		e := travelled(t, ev)
		edit(e)
		if err := checkpoint.VerifyReading(pub, e); err == nil {
			t.Fatalf("evidence with %s changed still verifies", name)
		}
	}

	// The window in progress is not committed yet, and the answer says when.
	current, err := h.mon.Samples(p, h.monitor.ID, start+core.WidthHour, 0, 1)
	if err != nil || len(current) != 1 {
		t.Fatalf("no reading in the open hour: %v", err)
	}
	if _, err := h.mon.ReadingEvidence(p, current[0].ID); err == nil || !strings.Contains(err.Error(), "not committed yet") {
		t.Fatalf("a reading of the open window gave %v, want a refusal that says when", err)
	}
}

// Readings older than the retention window go in whole hours, under a
// signed mark, and what the arithmetic needs stays: the hours, and the
// minute of every committed window.
func TestTheRawLogKeepsNinetyDaysInWholeHours(t *testing.T) {
	h := newHarness(t)
	start := h.now
	for i := range 4 * 60 {
		verdict := model.VerdictUp
		if i >= 70 && i < 75 {
			verdict = model.VerdictDown
		}
		h.tickMinute(verdict, 40, false, false)
	}
	h.now += 180
	h.fold()
	first, err := h.mon.Samples(h.reader(), h.monitor.ID, start, start+60, 1)
	if err != nil || len(first) != 1 {
		t.Fatalf("no first reading: %v", err)
	}

	// Ninety days and two and a half hours later, the first two hours are
	// past the window and the half hour after them is not a whole hour.
	h.now = start + 90*86400 + 2*core.WidthHour + 1800
	out, err := h.mon.PruneSamples(h.reader(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if out.Readings != 120 || out.ReadingsBefore != start+2*core.WidthHour {
		t.Fatalf("pruned %d readings before %d, want 120 before %d", out.Readings, out.ReadingsBefore, start+2*core.WidthHour)
	}
	left, err := h.mon.Samples(h.reader(), h.monitor.ID, 0, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 120 || left[len(left)-1].StartedAt != start+2*core.WidthHour {
		t.Fatalf("%d readings left, the oldest at %d", len(left), left[len(left)-1].StartedAt)
	}
	if _, err := h.mon.ReadingEvidence(h.reader(), first[0].ID); err == nil {
		t.Fatal("a pruned reading still has evidence")
	}

	hours, err := h.mon.Buckets(h.service.ID, core.WidthHour, start, start+4*core.WidthHour)
	if err != nil || len(hours) != 4 {
		t.Fatalf("%d hours after the prune, want 4: %v", len(hours), err)
	}
	if hours[1].Verdict != model.VerdictDown || hours[1].Down != 5 {
		t.Fatalf("the second hour reads %+v", hours[1])
	}
	minutes, err := h.mon.Buckets(h.service.ID, core.WidthMinute, start+core.WidthHour, start+2*core.WidthHour)
	if err != nil {
		t.Fatal(err)
	}
	down := 0
	for _, b := range minutes {
		if b.Verdict == model.VerdictDown {
			down++
		}
	}
	if len(minutes) != 60 || down != 5 {
		t.Fatalf("the hour that was down keeps %d minutes, %d down; want 60 and 5", len(minutes), down)
	}
	kept, err := h.mon.Buckets(h.service.ID, core.WidthMinute, start, start+core.WidthHour)
	if err != nil || len(kept) != 60 {
		t.Fatalf("an hour that was all up keeps %d minutes, want 60: %v", len(kept), err)
	}

	log, err := h.mon.Log(h.reader(), model.KindRetentionPrune, 5)
	if err != nil || len(log) != 1 || !strings.Contains(log[0].Envelope.Message, "120 readings") {
		t.Fatalf("the prune is not recorded: %v %v", log, err)
	}
	again, err := h.mon.PruneSamples(h.reader(), 0)
	if err != nil || again.Readings != 0 {
		t.Fatalf("a second prune removed %d readings: %v", again.Readings, err)
	}
}

// A record written by v0.1.40 keeps reading as it did: its readings and
// minutes are ledger rows, its later ones are in the log, and every view
// joins the two.
func TestOldReadingsStayVisibleAfterTheUpgrade(t *testing.T) {
	h := newHarness(t)
	p := h.reader()
	start := h.now
	// Two and a half hours as v0.1.40 recorded them, with five minutes
	// down in the second hour, folded the way its scheduler did.
	for i := range 150 {
		verdict := model.VerdictUp
		if i >= 70 && i < 75 {
			verdict = model.VerdictDown
		}
		if err := h.mon.RecordLegacySamples([]model.Sample{{
			MonitorID: h.monitor.ID, MonitorVersion: h.monitor.Version,
			ComponentID: h.api.ID, ServiceID: h.service.ID, Vantage: "test",
			StartedAt: h.now, DurationMs: 40, Verdict: verdict,
		}}); err != nil {
			t.Fatal(err)
		}
		h.now += 60
		if err := h.mon.FoldLegacy(h.now - 90); err != nil {
			t.Fatal(err)
		}
	}
	legacy, err := h.mon.Samples(p, h.monitor.ID, 0, 0, 1)
	if err != nil || len(legacy) != 1 {
		t.Fatalf("no legacy reading: %v", err)
	}

	// The upgrade: the next hour and a half in the log.
	for range 90 {
		h.tickMinute(model.VerdictUp, 40, false, false)
	}
	h.now += 180
	h.fold()

	hours, err := h.mon.Buckets(h.service.ID, core.WidthHour, start, h.now)
	if err != nil {
		t.Fatal(err)
	}
	if len(hours) != 4 {
		t.Fatalf("%d hours, want 4", len(hours))
	}
	if hours[1].Verdict != model.VerdictDown || hours[2].Up != 60 || hours[3].Up != 60 {
		t.Fatalf("the hours read %+v", hours)
	}
	minutes, err := h.mon.Buckets(h.service.ID, core.WidthMinute, start, h.now)
	if err != nil {
		t.Fatal(err)
	}
	if len(minutes) != 240 {
		t.Fatalf("%d minutes across the upgrade, want 240", len(minutes))
	}
	for i := 1; i < len(minutes); i++ {
		if minutes[i].Start != minutes[i-1].Start+60 {
			t.Fatalf("the minutes jump from %d to %d", minutes[i-1].Start, minutes[i].Start)
		}
	}
	readings, err := h.mon.Samples(p, h.monitor.ID, 0, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	if len(readings) != 240 || readings[0].StartedAt != start+239*60 || readings[239].StartedAt != start {
		t.Fatalf("%d readings across the upgrade", len(readings))
	}

	for _, id := range []string{readings[239].ID, readings[0].ID, readings[100].ID} {
		ev, err := h.mon.ReadingEvidence(p, id)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkpoint.VerifyReading(h.mon.PublicKey(), travelled(t, ev)); err != nil {
			t.Fatalf("the reading %s does not verify: %v", id, err)
		}
	}
	old, err := h.mon.ReadingEvidence(p, readings[239].ID)
	if err != nil || old.LedgerRow == nil || old.MonitorID != h.monitor.ID {
		t.Fatalf("a reading from before the upgrade is not proven as its row: %v", err)
	}
	// The reading shown, the check named and the kind of proof are all bound
	// to the row.
	hourProof, err := h.mon.ReadingEvidence(p, readings[0].ID)
	if err != nil || hourProof.Window == nil {
		t.Fatalf("a later reading is not proven through its hour: %v", err)
	}
	for name, tamper := range map[string]func(*model.ReadingEvidence){
		"an edited reading": func(e *model.ReadingEvidence) { e.Reading.DurationMs++ },
		"another check":     func(e *model.ReadingEvidence) { e.MonitorID = "mon_another" },
		"both proofs": func(e *model.ReadingEvidence) {
			e.Leaf, e.Path, e.MerkleRoot, e.Window = hourProof.Leaf, hourProof.Path, hourProof.MerkleRoot, hourProof.Window
		},
	} {
		e := travelled(t, old)
		tamper(e)
		if err := checkpoint.VerifyReading(h.mon.PublicKey(), e); err == nil {
			t.Fatalf("%s with a genuine row verifies", name)
		}
	}

	page, err := h.mon.Status(h.service.ID, h.now)
	if err != nil {
		t.Fatal(err)
	}
	today := page.Components[0].Days[len(page.Components[0].Days)-1]
	if today.DowntimeSeconds != 300 {
		t.Fatalf("today's bar shows %ds down, want 300", today.DowntimeSeconds)
	}
	report, err := h.mon.GenerateReport(p, core.ReportRequest{
		ServiceID: h.service.ID, From: start + core.WidthHour, To: start + 3*core.WidthHour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Downtime.Seconds != 300 || len(report.Gaps) != 0 {
		t.Fatalf("the report across the upgrade says %ds down and gaps %v", report.Downtime.Seconds, report.Gaps)
	}

	bundle, err := h.mon.BucketEvidence(p, h.monitor.ID, core.WidthMinute, start+70*60)
	if err != nil || bundle.Table != "buckets" || !bundle.Present {
		t.Fatalf("an old minute is not proven as its row: %+v %v", bundle, err)
	}
	// A minute from before the log that was folded into a row is that row;
	// the last ones v0.1.40 recorded but never folded are committed by the
	// window they fall in, as is every minute after the log began.
	for _, at := range []int64{start + 148*60, start + 160*60, start + 200*60} {
		bundle, err = h.mon.BucketEvidence(p, h.monitor.ID, core.WidthMinute, at)
		if err != nil || bundle.Table != "reading_windows" || !bundle.Present || bundle.Bucket == nil ||
			bundle.Bucket.Start != at {
			t.Fatalf("the minute at %d is not proven by its window: %+v %v", at, bundle, err)
		}
		if err := checkpoint.VerifyBundleBucket(travelledBundle(t, bundle)); err != nil {
			t.Fatal(err)
		}
	}
}
