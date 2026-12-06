// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package checkpoint

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Privasys/container-app-service-monitoring/internal/canon"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// A folded interval, proven by the row that holds it.
//
// Since v0.1.41 a minute is not a ledger row of its own. A minute a report
// relies on is still committed, in one of two rows: its window's commitment
// (`reading_windows`), which keeps every minute of the window once the
// window is committed, or the report's own row, which commits to the exact evidence
// the report's arithmetic used. The bundle proves that row, and names the
// minute in its Bucket field; this check finds the minute in the row and
// requires every field to be equal. The bundle's signature covers the field,
// so it cannot be changed after the fact either.

// EvidenceHash is the commitment a report row holds to the folded intervals
// its arithmetic used.
func EvidenceHash(buckets []model.Bucket) string {
	body, err := canon.Marshal(buckets)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(append([]byte("privasys-monitor/report-evidence/v1"), body...))
	return hex.EncodeToString(sum[:])
}

// VerifyBundleBucket checks that the interval a bundle names is the one the
// proven row holds. A bundle that names none is about its row alone and
// passes.
func VerifyBundleBucket(b *model.EvidenceBundle) error {
	want := b.Bucket
	if want == nil {
		return nil
	}
	if !b.Present || b.Row == nil {
		return errors.New("interval: the row that should hold it is not present")
	}
	var held []model.Bucket
	switch b.Table {
	case "buckets":
		held = []model.Bucket{bucketFromRow(b.Row)}
	case "reading_windows":
		if want.Width != 60 {
			return errors.New("interval: a window's commitment holds minutes only")
		}
		start, ok := rowInt(b.Row["window_start"])
		width, okw := rowInt(b.Row["width_seconds"])
		if !ok || !okw || rowString(b.Row["monitor_id"]) != want.MonitorID ||
			want.Start < start || want.Start >= start+width {
			return errors.New("interval: the commitment is for another check or another window")
		}
		raw, err := rowBytes(b.Row["minutes"])
		if err != nil {
			return fmt.Errorf("interval: the commitment's minutes: %w", err)
		}
		held = model.DecodeMinutes(raw, rowString(b.Row["monitor_id"]),
			rowString(b.Row["component_id"]), rowString(b.Row["service_id"]))
	case "reports":
		raw, err := rowBytes(b.Row["evidence"])
		if err != nil {
			return fmt.Errorf("interval: the report's evidence: %w", err)
		}
		if err := json.Unmarshal(raw, &held); err != nil {
			return fmt.Errorf("interval: the report's evidence: %w", err)
		}
		if EvidenceHash(held) != rowString(b.Row["evidence_hash"]) {
			return errors.New("interval: the report's evidence does not hash to what the report committed to")
		}
	default:
		return fmt.Errorf("interval: a %s row does not hold folded intervals", b.Table)
	}
	for _, h := range held {
		if h.MonitorID != want.MonitorID || h.Width != want.Width || h.Start != want.Start {
			continue
		}
		if h != *want {
			return fmt.Errorf("interval: the row holds the %ds interval beginning %d with different figures", want.Width, want.Start)
		}
		return nil
	}
	return fmt.Errorf("interval: the row does not hold the %ds interval of %s beginning %d",
		want.Width, want.MonitorID, want.Start)
}

func bucketFromRow(row map[string]any) model.Bucket {
	n := func(col string) int64 { v, _ := rowInt(row[col]); return v }
	return model.Bucket{
		MonitorID: rowString(row["monitor_id"]), ComponentID: rowString(row["component_id"]),
		ServiceID: rowString(row["service_id"]), Start: n("bucket_start"), Width: n("width_seconds"),
		Up: int(n("up_count")), Degraded: int(n("degraded_count")), Down: int(n("down_count")),
		Errors: int(n("error_count")), InMaintenance: int(n("maint_count")),
		LatencyP50: int(n("latency_p50")), LatencyP95: int(n("latency_p95")),
		LatencyMax: int(n("latency_max")), Verdict: rowString(row["verdict"]),
	}
}

// rowBytes reads a BLOB column: bytes when the bundle was built, base64 once
// it has travelled as JSON.
func rowBytes(v any) ([]byte, error) {
	switch t := v.(type) {
	case []byte:
		return t, nil
	case string:
		return base64.StdEncoding.DecodeString(t)
	case nil:
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected %T", v)
}

// BucketOf is the interval a bundle proves: the one it names, or the row
// itself when the row is an interval.
func BucketOf(b *model.EvidenceBundle) *model.Bucket {
	if b.Bucket != nil {
		return b.Bucket
	}
	if b.Table == "buckets" && b.Present && b.Row != nil {
		out := bucketFromRow(b.Row)
		return &out
	}
	return nil
}
