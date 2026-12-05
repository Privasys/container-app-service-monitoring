// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package clock

import (
	"context"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// Survey is what is known about the platform's runtimes: its own list, and
// what the polls of them showed.
type Survey struct {
	Listing
	// ListedAt is when the list was last read.
	ListedAt time.Time
	// States is the position on each runtime, and Standing the alert in force
	// on each one that is alerted on instead of quarantined, by id.
	States   map[string]model.ClockEnclave
	Standing map[string]model.ClockVaultAlert
}

// Survey reads the list again if the last reading is a minute old, and returns
// it with the record's position on every runtime in it. A list that cannot be
// read again is returned as it was; ListedAt says how old it is.
func (s *Service) Survey(ctx context.Context) (Survey, error) {
	if err := s.refreshList(ctx, false); err != nil {
		s.log.Warn("could not refresh the fleet's list", "error", err)
	}
	out := Survey{States: map[string]model.ClockEnclave{}, Standing: map[string]model.ClockVaultAlert{}}
	s.mu.Lock()
	for _, e := range s.enclaves {
		out.Enclaves = append(out.Enclaves, e)
	}
	out.Groups, out.ListedAt = s.groups, s.listedAt
	s.mu.Unlock()
	err := s.withStore(func() error {
		states, err := s.mon.ClockEnclaves()
		if err != nil {
			return err
		}
		for _, st := range states {
			out.States[st.EnclaveID] = st
		}
		alerts, err := s.mon.ClockVaultAlerts()
		if err != nil {
			return err
		}
		for _, a := range alerts {
			if a.Event != "" {
				out.Standing[a.EnclaveID] = a
			}
		}
		return nil
	})
	return out, err
}
