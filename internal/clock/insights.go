// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package clock

import "time"

// The usage-insights health of a runtime, as the control plane reports it.
//
// Each runtime counts, per insights-enabled app and per hour, its requests and
// how its own insights store fared. The control plane reads the last full
// hour from every runtime and carries it on each entry of the enclave list,
// with the same three states as key health. Counts are never null; an app
// absent from Apps is not insights-enabled on that runtime, never quiet.

// InsightsHealth is one runtime's last hour.
type InsightsHealth struct {
	State     string     `json:"state"`
	CheckedAt *time.Time `json:"checked_at,omitempty"`
	Error     string     `json:"error,omitempty"`
	// Runtime is "tdx" or "mini": which status classes Apps carry.
	Runtime   string        `json:"runtime,omitempty"`
	HourStart *time.Time    `json:"hour_start,omitempty"`
	Apps      []InsightsApp `json:"apps,omitempty"`
}

// InsightsApp is one app's hour on one runtime.
type InsightsApp struct {
	AppID             string `json:"app_id"`
	Requests          int64  `json:"requests"`
	AnonymousRequests int64  `json:"anonymous_requests"`
	// Status is 2xx/3xx/4xx/5xx on TDX, ok/app_error/refused on Mini.
	Status         map[string]int64 `json:"status"`
	LatencyMs      map[string]int64 `json:"latency_ms"`
	RefusedBeacons map[string]int64 `json:"refused_beacons"`
	RateLimited    int64            `json:"rate_limited"`
	OverflowRows   int64            `json:"overflow_rows"`
	// StoreUnreadable is the runtime finding its store unreadable this hour,
	// and StoreMovedAside how often it set an unreadable store aside to
	// start a fresh one.
	StoreUnreadable bool  `json:"store_unreadable"`
	StoreMovedAside int64 `json:"store_moved_aside"`
	// Complete is false when the runtime restarted during the hour: the
	// counts are then partial and say nothing either way.
	Complete bool `json:"complete"`
}
