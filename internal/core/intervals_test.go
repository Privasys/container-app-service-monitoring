// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/Privasys/container-app-service-monitoring/internal/checkpoint"
	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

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

// verifyAll runs every check monitor-verify bundle runs.
func verifyAll(pub []byte, b *model.EvidenceBundle) error {
	if err := checkpoint.VerifyBundleProof(b); err != nil {
		return err
	}
	if err := checkpoint.VerifyBundleSignature(pub, b); err != nil {
		return err
	}
	if err := checkpoint.VerifyBundleBucket(b); err != nil {
		return err
	}
	if b.Checkpoint == nil {
		return errNoAnchor
	}
	if err := checkpoint.VerifyCheckpoint(pub, b.Checkpoint); err != nil {
		return err
	}
	return checkpoint.VerifyBundleAgainstCheckpoint(b, &b.Checkpoint.Checkpoint)
}

type anchorError struct{}

func (anchorError) Error() string { return "the bundle carries no checkpoint" }

var errNoAnchor = anchorError{}

// Every interval a report cites can be proven, whichever row holds it: a
// minute row from before v0.1.41, the minutes a committed window keeps, and
// the report's own evidence for a window still open. This is the smoke
// test's step, run on every kind of minute at once.
func TestEveryIntervalAReportCitesIsProvable(t *testing.T) {
	h := newHarness(t)
	p := h.reader()
	pub := h.mon.PublicKey()
	start := h.now

	// Hour 0, recorded as v0.1.40 did, with five minutes down.
	for i := range 60 {
		verdict := model.VerdictUp
		if i >= 20 && i < 25 {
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
	// Hour 1 down for five minutes, hour 2 all up, and hour 3 down for four
	// minutes in its last window, which is still open: the scheduler folds
	// ninety seconds behind.
	for i := range 2*60 + 30 {
		verdict := model.VerdictUp
		if (i >= 10 && i < 15) || (i >= 2*60+26 && i < 2*60+30) {
			verdict = model.VerdictDown
		}
		h.tickMinute(verdict, 40+i%9, false, false)
	}
	hour := func(n int64) int64 { return start + n*core.WidthHour }

	// In the open window, before any report cites it, nothing commits a
	// minute or the hour: the answer says when, never an absence proof.
	for _, ask := range []struct{ width, start int64 }{
		{core.WidthMinute, hour(3) + 27*60},
		{core.WidthHour, hour(3)},
	} {
		b, err := h.mon.BucketEvidence(p, h.monitor.ID, ask.width, ask.start)
		var pending *core.NotCommittedError
		if !errors.As(err, &pending) {
			t.Fatalf("the %ds interval at %d gave %+v, %v; want not committed yet", ask.width, ask.start, b, err)
		}
		if pending.At < hour(3)+30*60 || pending.At > hour(4)+120 {
			t.Fatalf("the %ds interval at %d is said to commit at %d", ask.width, ask.start, pending.At)
		}
	}
	// A committed window proves every minute it holds, up or down.
	for _, at := range []int64{hour(2) + 600, hour(3) + 600} {
		b, err := h.mon.BucketEvidence(p, h.monitor.ID, core.WidthMinute, at)
		if err != nil || b.Table != "reading_windows" || verifyAll(pub, travelledBundle(t, b)) != nil {
			t.Fatalf("the committed minute at %d gave %+v, %v", at, b, err)
		}
	}

	wantDown := []int64{600, 240}
	reports := []core.ReportRequest{
		{ServiceID: h.service.ID, From: start, To: hour(2), IncludeProofs: true},
		{ServiceID: h.service.ID, From: hour(2) + 600, To: h.now, IncludeProofs: true},
	}
	tables := map[string]int{}
	for n, req := range reports {
		report, err := h.mon.GenerateReport(p, req)
		if err != nil {
			t.Fatal(err)
		}
		if report.Downtime.Seconds != wantDown[n] {
			t.Fatalf("the report says %ds down, want %d", report.Downtime.Seconds, wantDown[n])
		}
		cited := map[model.Bucket]bool{}
		for _, b := range report.Evidence.Buckets {
			cited[b] = true
			bundle, err := h.mon.BucketEvidence(p, b.MonitorID, b.Width, b.Start)
			if err != nil {
				t.Fatalf("the %ds interval at %d the report cites has no proof: %v", b.Width, b.Start, err)
			}
			got := travelledBundle(t, bundle)
			if err := verifyAll(pub, got); err != nil {
				t.Fatalf("the %ds interval at %d does not verify: %v", b.Width, b.Start, err)
			}
			proven := checkpoint.BucketOf(got)
			if !got.Present || proven == nil || *proven != b {
				t.Fatalf("the proof of the %ds interval at %d proves %+v", b.Width, b.Start, proven)
			}
			tables[got.Table]++
		}
		// The proofs the report attaches for its outage minutes verify too,
		// and prove intervals its evidence holds.
		attached := 0
		for i := range report.Evidence.Proofs {
			b := travelledBundle(t, &report.Evidence.Proofs[i])
			if b.Table == "reports" && b.Bucket == nil {
				continue
			}
			attached++
			if err := verifyAll(pub, b); err != nil {
				t.Fatalf("an attached proof does not verify: %v", err)
			}
			if iv := checkpoint.BucketOf(b); iv == nil || !cited[*iv] || iv.Verdict != model.VerdictDown {
				t.Fatalf("an attached proof proves %+v", iv)
			}
		}
		if int64(attached)*60 != wantDown[n] {
			t.Fatalf("%d outage minutes proven, want %d", attached, wantDown[n]/60)
		}
	}
	for _, table := range []string{"buckets", "reading_windows", "reports"} {
		if tables[table] == 0 {
			t.Fatalf("no cited interval was proven by a %s row: %v", table, tables)
		}
	}

	// Each kind of minute proof refuses an edit to what it proves.
	for _, at := range []int64{hour(0) + 21*60, hour(1) + 11*60, hour(2) + 30*60, hour(3) + 27*60} {
		bundle, err := h.mon.BucketEvidence(p, h.monitor.ID, core.WidthMinute, at)
		if err != nil {
			t.Fatal(err)
		}
		edits := map[string]func(b *model.EvidenceBundle){
			"the present flag": func(b *model.EvidenceBundle) { b.Present = !b.Present },
		}
		if bundle.Bucket != nil {
			edits["the counts"] = func(b *model.EvidenceBundle) { b.Bucket.Down++; b.Bucket.Up-- }
			edits["the start"] = func(b *model.EvidenceBundle) { b.Bucket.Start += 60 }
			edits["the latency"] = func(b *model.EvidenceBundle) { b.Bucket.LatencyP95++ }
			edits["the row"] = func(b *model.EvidenceBundle) {
				b.Row["created_at"] = 1.0
				b.Row["generated_at"] = 1.0
			}
		} else {
			edits["the counts"] = func(b *model.EvidenceBundle) { b.Row["down_count"] = 0.0 }
			edits["the start"] = func(b *model.EvidenceBundle) { b.Row["bucket_start"] = float64(at + 60) }
		}
		for name, edit := range edits {
			b := travelledBundle(t, bundle)
			edit(b)
			if err := verifyAll(pub, b); err == nil {
				t.Fatalf("a %s proof of the minute at %d with %s edited still verifies", bundle.Table, at, name)
			}
			if bundle.Bucket != nil && (name == "the counts" || name == "the start" || name == "the latency") {
				if err := checkpoint.VerifyBundleBucket(b); err == nil {
					t.Fatalf("the interval check alone accepts a %s proof with %s edited", bundle.Table, name)
				}
			}
		}
	}

	// A minute recorded after every report, in the open hour, is in no row.
	h.tickMinute(model.VerdictUp, 40, false, false)
	if _, err := h.mon.BucketEvidence(p, h.monitor.ID, core.WidthMinute, h.now-60); err == nil {
		t.Fatal("a minute nothing commits was proven")
	}
}
