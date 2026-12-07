// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core

import (
	"github.com/Privasys/container-app-service-monitoring/internal/hours"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// RoundAttempt is one attempt of a check, for its round.
type RoundAttempt struct {
	App, Check, Component, Service string
	ConfigVersion                  uint64
	hours.Attempt
}

// RoundSink receives what a round commits: the checks' attempts, and the
// platform clock's readings. Rounds is the one the process runs.
type RoundSink interface {
	Attempts([]RoundAttempt)
	ClockReadings(readings []model.ClockReading, states []model.ClockEnclave)
	// PendingClock is what the clock handed to rounds not committed yet:
	// the newest fleet position of each enclave, and the readings, oldest
	// first.
	PendingClock() (map[string]model.ClockEnclave, []model.ClockReading)
	// SetClockState replaces an enclave's position wherever a round not
	// committed yet holds one, after a newer one was committed.
	SetClockState(st model.ClockEnclave)
}
