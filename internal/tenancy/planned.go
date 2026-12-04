// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package tenancy

import (
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/auth"
	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// Planned work.
//
// The platform says in its app list when it is working on an app or on the
// host the app runs on. An outage inside that time pages nobody; one that
// outlasts it pages as usual (internal/core/detect.go).
//
// The list is read every few minutes, and work can begin just after a
// reading. So the first failed check asks for a fresh one, before the
// threshold that would page is crossed, and an alert that would go out on a
// list older than plansFresh waits for it. It does not wait for long: a
// control plane that does not answer must never keep a real outage quiet.

// PlannedWork is work the platform announced before it began.
type PlannedWork struct {
	ID       string
	StartsAt time.Time
	EndsAt   time.Time
}

// valid reports whether the work is of a length the platform would plan: a
// list that names longer work is ignored, not believed.
func (w *PlannedWork) valid() bool {
	return w != nil && w.ID != "" && w.EndsAt.After(w.StartsAt) && w.EndsAt.Sub(w.StartsAt) <= core.PlannedMax
}

func (w *PlannedWork) covers(now time.Time) bool {
	return w.valid() && !now.Before(w.StartsAt) && now.Before(w.EndsAt)
}

const (
	// plansFresh is how old a listing may be and still decide an alert.
	plansFresh = 90 * time.Second
	// plansWait is how long alerts wait for a fresh listing.
	plansWait = 3 * time.Minute
	// plansWaitAtStart is the same just after the monitor started. An
	// upgrade of its own host restarts it together with the apps it
	// watches, and the control plane refuses it until it has been
	// recognised again.
	plansWaitAtStart = 10 * time.Minute
)

// plans is when the platform's list was read. The host's lock guards it.
type plans struct {
	started time.Time // zero: there is no control plane to ask
	readAt  time.Time
	// waiting is when alerts began to wait for a fresh listing.
	waiting time.Time
}

func (p *plans) start(now time.Time) { p.started = now }

func (p *plans) read(now time.Time) { p.readAt, p.waiting = now, time.Time{} }

func (p *plans) fresh(now time.Time) bool {
	return !p.readAt.IsZero() && now.Sub(p.readAt) <= plansFresh
}

// hold reports whether an alert waits for a fresh listing.
func (p *plans) hold(now time.Time) bool {
	if p.started.IsZero() || p.fresh(now) {
		return false
	}
	if p.readAt.IsZero() {
		return now.Sub(p.started) < plansWaitAtStart
	}
	if p.waiting.IsZero() {
		p.waiting = now
	}
	return now.Sub(p.waiting) < plansWait
}

func (h *Host) now() time.Time {
	if h.opts.Base.Now != nil {
		return h.opts.Base.Now()
	}
	return time.Now()
}

// checkPlans asks for a fresh listing when a check failed and the last one
// is not recent.
func (h *Host) checkPlans() {
	h.mu.Lock()
	ask := !h.plans.started.IsZero() && !h.plans.fresh(h.now())
	h.mu.Unlock()
	if ask {
		h.RequestSync()
	}
}

// holdAlerts reports whether an app's alerts wait for now. It answers from
// memory: it is asked inside the app's ledger transaction.
func (h *Host) holdAlerts(id string) bool {
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.apps[id].Planned.covers(now) {
		return true
	}
	return h.plans.hold(now)
}

// recordPlanned writes the work into the app's record, once, which is what
// its status page shows. It carries the notice it was given, so it is not
// excluded from the app's availability unless that was enough.
func (t *Tenant) recordPlanned(w *PlannedWork) error {
	if !w.valid() {
		return nil
	}
	svc, err := t.Mon.Service(StatusServiceID)
	if err != nil || svc == nil {
		return err
	}
	id := core.PlatformWindowPrefix + w.ID
	known, err := t.Mon.MaintenanceBetween(StatusServiceID, w.StartsAt.Unix(), w.EndsAt.Unix())
	if err != nil {
		return err
	}
	for _, k := range known {
		if k.ID == id {
			return nil
		}
	}
	p := auth.System(t.ID)
	p.Grant(auth.PermMaintenance)
	_, _, err = t.Mon.DeclareMaintenance(p, model.MaintenanceWindow{
		ID: id, ServiceID: StatusServiceID, Class: model.ClassPlannedMaintenance,
		Title:       "Planned update in progress",
		Description: "The platform is being updated. The app comes back on its own when it is done.",
		StartsAt:    w.StartsAt.Unix(), EndsAt: w.EndsAt.Unix(),
	}, "Planned work announced by the platform")
	return err
}
