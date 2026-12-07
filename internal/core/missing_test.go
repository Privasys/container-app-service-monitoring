// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core

import (
	"testing"

	"github.com/Privasys/container-app-service-monitoring/internal/hours"
)

// A missing round is "not configured" only before the check existed.
func TestAMissingRoundIsExplainedByWhatHappened(t *testing.T) {
	const created = int64(10_000)
	ran := map[int64]bool{9_600: true, 10_200: true}
	why := missingReason(ran, created)
	for at, want := range map[int64]string{
		9_600:  hours.ReasonNotConfigured,
		9_900:  hours.ReasonMonitorStopped,
		10_200: hours.ReasonNoReading,
	} {
		if got := why(at); got != want {
			t.Errorf("round at %d: %q, want %q", at, got, want)
		}
	}
	if got := missingReason(ran, 0)(10_200); got != hours.ReasonNoReading {
		t.Errorf("with no creation time a missing round the monitor ran is %q", got)
	}
}
