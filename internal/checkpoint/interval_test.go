// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package checkpoint

import (
	"encoding/json"
	"testing"

	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

var minute = model.Bucket{
	MonitorID: "mon_a", ComponentID: "cmp_a", ServiceID: "svc_a",
	Start: 7200 + 600, Width: 60, Down: 1, LatencyP50: 31, LatencyP95: 31, LatencyMax: 31, Verdict: "down",
}

// The row as the monitor builds it, and as it reads after travelling as
// JSON: the interval is found in both.
func rows(t *testing.T, row map[string]any) []map[string]any {
	t.Helper()
	raw, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	var travelled map[string]any
	if err := json.Unmarshal(raw, &travelled); err != nil {
		t.Fatal(err)
	}
	return []map[string]any{row, travelled}
}

func windowRow() map[string]any {
	return map[string]any{
		"monitor_id": "mon_a", "window_start": int64(7740), "width_seconds": int64(300), "component_id": "cmp_a", "service_id": "svc_a",
		"minutes": []byte(`[[7740,1,0,0,0,0,30,30,30,"up"],[7800,0,0,1,0,0,31,31,31,"down"]]`),
	}
}

func reportRow(t *testing.T) map[string]any {
	evidence := []model.Bucket{minute, {MonitorID: "mon_a", Start: 7200, Width: 3600, Up: 59, Down: 1, Verdict: "down"}}
	raw, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"id": "rep_a", "evidence": raw, "evidence_hash": EvidenceHash(evidence)}
}

func TestTheRowHoldsTheIntervalTheBundleNames(t *testing.T) {
	for table, row := range map[string]map[string]any{"reading_windows": windowRow(), "reports": reportRow(t)} {
		for _, r := range rows(t, row) {
			want := minute
			b := &model.EvidenceBundle{Table: table, Present: true, Row: r, Bucket: &want}
			if err := VerifyBundleBucket(b); err != nil {
				t.Fatalf("%s: %v", table, err)
			}
			if got := BucketOf(b); got == nil || *got != minute {
				t.Fatalf("%s: the bundle proves %+v", table, got)
			}
		}
	}
}

func TestAnEditedIntervalIsRefused(t *testing.T) {
	edits := map[string]func(b *model.EvidenceBundle){
		"counts":      func(b *model.EvidenceBundle) { b.Bucket.Up++ },
		"verdict":     func(b *model.EvidenceBundle) { b.Bucket.Verdict = "up" },
		"latency":     func(b *model.EvidenceBundle) { b.Bucket.LatencyMax++ },
		"start":       func(b *model.EvidenceBundle) { b.Bucket.Start += 60 },
		"window":      func(b *model.EvidenceBundle) { b.Bucket.Start += 600 },
		"width":       func(b *model.EvidenceBundle) { b.Bucket.Width = 3600 },
		"check":       func(b *model.EvidenceBundle) { b.Bucket.MonitorID = "mon_b" },
		"present":     func(b *model.EvidenceBundle) { b.Present = false },
		"row":         func(b *model.EvidenceBundle) { b.Row = nil },
		"wrong table": func(b *model.EvidenceBundle) { b.Table = "incidents" },
	}
	for table, row := range map[string]map[string]any{"reading_windows": windowRow(), "reports": reportRow(t)} {
		for name, edit := range edits {
			want := minute
			b := &model.EvidenceBundle{Table: table, Present: true, Row: rows(t, row)[1], Bucket: &want}
			edit(b)
			if err := VerifyBundleBucket(b); err == nil {
				t.Fatalf("%s: an interval with its %s edited is accepted", table, name)
			}
		}
	}
	// A report whose evidence no longer hashes to its commitment.
	row := reportRow(t)
	row["evidence_hash"] = "00"
	want := minute
	if err := VerifyBundleBucket(&model.EvidenceBundle{Table: "reports", Present: true, Row: row, Bucket: &want}); err == nil {
		t.Fatal("evidence that does not hash to the report's commitment is accepted")
	}
}

// A bundle whose row is the interval names none, and passes as it always did.
func TestARowThatIsTheIntervalNeedsNoName(t *testing.T) {
	b := &model.EvidenceBundle{Table: "buckets", Present: true, Row: map[string]any{
		"monitor_id": "mon_a", "width_seconds": 60.0, "bucket_start": 7800.0, "component_id": "cmp_a",
		"service_id": "svc_a", "up_count": 0.0, "degraded_count": 0.0, "down_count": 1.0, "error_count": 0.0,
		"maint_count": 0.0, "latency_p50": 31.0, "latency_p95": 31.0, "latency_max": 31.0, "verdict": "down",
	}}
	if err := VerifyBundleBucket(b); err != nil {
		t.Fatal(err)
	}
	if got := BucketOf(b); got == nil || *got != minute {
		t.Fatalf("the row proves %+v", got)
	}
}
