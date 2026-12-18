// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package fleet

import (
	"strings"
	"testing"

	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// A round lost only because the monitor had no credentials of its own says
// so: it is the monitor's problem, and no app is called unwatched or down.
func TestLostRoundsFromTheMonitorsOwnCredentialsSayItIsTheMonitor(t *testing.T) {
	own := core.ErrorReason(model.ErrClassCredentials)
	p, ok := coverageProblem([]core.CoverageLoss{
		{App: "a1", Check: "mon-reachable", Rounds: 3, Reason: own},
		{App: "a2", Check: "mon-reachable", Rounds: 3, Reason: own},
	})
	if !ok || p.Title != "The monitor cannot verify builds" || !strings.Contains(p.Advice, "the monitor's problem") {
		t.Fatalf("page: %+v", p.Notice)
	}

	// Any other reason among them keeps the coverage page as it was.
	p, ok = coverageProblem([]core.CoverageLoss{
		{App: "a1", Check: "mon-reachable", Rounds: 3, Reason: own},
		{App: "a2", Check: "mon-reachable", Rounds: 3, Reason: core.ErrorReason(model.ErrClassPolicy)},
	})
	if !ok || p.Title != "Checks are not taking readings" {
		t.Fatalf("mixed page: %+v", p.Notice)
	}
}
