// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package journey

import (
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/tlsgroup"
)

// findingClassicalClient notes a classical key exchange from the monitor,
// as a client, to an app: post-quantum key exchange is preferred there
// (platform direction of 2026-12-12). It never fails the step.
const findingClassicalClient = "classical key exchange: post-quantum key exchange is preferred"

// noteGroup records the negotiated group on a step result. On a client
// connection a classical group also gets the finding. On an attested
// (enclave-to-enclave) connection the group is only recorded: whether a
// classical group there is a finding or a refusal is not decided yet.
func noteGroup(sr *model.StepResult, group string, attested bool) {
	sr.TLSGroup = group
	if !attested && tlsgroup.ClassicalName(group) {
		sr.Finding = findingClassicalClient
	}
}
