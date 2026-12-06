// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package model

import "encoding/json"

// DecodeMinutes reads the minute buckets an hour's commitment row keeps
// (`reading_hours.minutes`): one array a minute,
//
//	[start, up, degraded, down, errors, in maintenance, p50, p95, max, verdict]
//
// with the check, component and service taken from the row. The monitor and
// the offline verifier both read it here, so they cannot read it differently.
func DecodeMinutes(raw []byte, monitorID, componentID, serviceID string) []Bucket {
	var rows [][]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &rows) != nil {
		return nil
	}
	out := make([]Bucket, 0, len(rows))
	for _, r := range rows {
		if len(r) != 10 {
			continue
		}
		var n [9]int64
		for i := range n {
			_ = json.Unmarshal(r[i], &n[i])
		}
		var verdict string
		_ = json.Unmarshal(r[9], &verdict)
		out = append(out, Bucket{
			MonitorID: monitorID, ComponentID: componentID, ServiceID: serviceID,
			Start: n[0], Width: 60, Up: int(n[1]), Degraded: int(n[2]), Down: int(n[3]),
			Errors: int(n[4]), InMaintenance: int(n[5]), LatencyP50: int(n[6]),
			LatencyP95: int(n[7]), LatencyMax: int(n[8]), Verdict: verdict,
		})
	}
	return out
}
