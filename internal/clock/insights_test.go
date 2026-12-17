// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package clock

import (
	"encoding/json"
	"testing"
	"time"
)

func TestInsightsHourStartIsUnixSeconds(t *testing.T) {
	var e struct {
		InsightsHealth *InsightsHealth `json:"insights_health"`
	}
	in := `{"insights_health":{"state":"ok","checked_at":"2026-12-17T12:05:00Z","runtime":"tdx","hour_start":1797508800,"runtime_started_at":1797500000,"apps":[{"app_id":"a","requests":3,"latency_ms":{"p50":1,"p95":2,"p99":3},"latency_buckets":{"lt50":3},"complete":true}]}}`
	if err := json.Unmarshal([]byte(in), &e); err != nil {
		t.Fatal(err)
	}
	h := e.InsightsHealth
	if h.State != "ok" || h.HourStart == nil || !h.HourStart.Equal(time.Unix(1797508800, 0)) || len(h.Apps) != 1 || h.CheckedAt == nil {
		t.Fatalf("read %+v", h)
	}
}

func TestAnInsightsAnswerThatCannotBeReadIsUnknownNotAnError(t *testing.T) {
	var list struct {
		Enclaves []struct {
			ID             string          `json:"id"`
			InsightsHealth *InsightsHealth `json:"insights_health"`
		} `json:"enclaves"`
	}
	in := `{"enclaves":[{"id":"m1","insights_health":{"state":"ok","hour_start":{"x":1}}},{"id":"m2","insights_health":{"state":"ok","apps":"nonsense"}}]}`
	if err := json.Unmarshal([]byte(in), &list); err != nil {
		t.Fatalf("one runtime's insights broke the whole list: %v", err)
	}
	for _, e := range list.Enclaves {
		if e.InsightsHealth.State != KeyHealthUnknown || e.InsightsHealth.Error == "" {
			t.Fatalf("%s: %+v", e.ID, e.InsightsHealth)
		}
	}
	var old InsightsHealth
	if err := json.Unmarshal([]byte(`{"state":"ok","hour_start":"2026-12-17T12:00:00Z"}`), &old); err != nil || old.HourStart == nil {
		t.Fatalf("an RFC 3339 hour_start: %+v %v", old, err)
	}
}
