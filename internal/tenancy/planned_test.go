// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package tenancy

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/keys"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

const plannedApp = "11111111-2222-3333-4444-555555555555"

func TestPlannedWorkHoldsAlertsUntilItEnds(t *testing.T) {
	now := time.Unix(1_790_000_000, 0)
	h := newHost(t, t.TempDir(), nil)
	h.opts.Base.Now = func() time.Time { return now }
	if h.holdAlerts(plannedApp) {
		t.Fatal("alerts held with no control plane to ask")
	}
	h.plans.start(now)
	app := App{ID: plannedApp, Name: "app", Hostname: "app.example.org",
		Planned: &PlannedWork{ID: "w1", StartsAt: now, EndsAt: now.Add(30 * time.Minute)}}
	h.Sync([]App{app}, true)
	if !h.holdAlerts(plannedApp) {
		t.Fatal("alerts not held during planned work")
	}
	now = now.Add(29 * time.Minute)
	h.Sync([]App{app}, true)
	if !h.holdAlerts(plannedApp) {
		t.Fatal("alerts not held before the work ends")
	}
	if other := "99999999-2222-3333-4444-555555555555"; h.holdAlerts(other) {
		t.Fatal("another app's alerts are held")
	}
	now = now.Add(time.Minute)
	if h.holdAlerts(plannedApp) {
		t.Fatal("alerts held after the work ended")
	}
	// A list naming work of days is not believed.
	app.Planned = &PlannedWork{ID: "w2", StartsAt: now, EndsAt: now.Add(48 * time.Hour)}
	h.Sync([]App{app}, true)
	if h.holdAlerts(plannedApp) {
		t.Fatal("alerts held for work longer than any the platform plans")
	}
}

func TestAnOldListingHoldsAnAlertOnlyBriefly(t *testing.T) {
	now := time.Unix(1_790_000_000, 0)
	h := newHost(t, t.TempDir(), nil)
	h.opts.Base.Now = func() time.Time { return now }
	h.plans.start(now)
	if !h.holdAlerts(plannedApp) {
		t.Fatal("alerts not held before the first listing")
	}
	now = now.Add(plansWaitAtStart)
	if h.holdAlerts(plannedApp) {
		t.Fatal("a control plane that never answered keeps alerts quiet")
	}
	h.Sync(nil, false)
	if h.holdAlerts(plannedApp) {
		t.Fatal("alerts held on a fresh listing with no planned work")
	}
	now = now.Add(4 * time.Minute)
	if !h.holdAlerts(plannedApp) {
		t.Fatal("an alert went out on an old listing")
	}
	h.checkPlans()
	if len(h.kick) != 1 {
		t.Fatal("no fresh listing was asked for")
	}
	now = now.Add(plansWait)
	if h.holdAlerts(plannedApp) {
		t.Fatal("a control plane that stopped answering keeps alerts quiet")
	}
}

func TestPlannedWorkIsOnTheAppsRecordOnce(t *testing.T) {
	dir := t.TempDir()
	mat, err := keys.Load(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	h := newHost(t, dir, mat)
	defer h.Close(time.Time{})
	tenant, err := h.Ensure(plannedApp)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	app := App{ID: plannedApp, Name: "app", Hostname: "app.example.org"}
	h.Sync([]App{app}, true)
	app.Planned = &PlannedWork{ID: "w1", StartsAt: now.Add(-time.Minute), EndsAt: now.Add(29 * time.Minute)}
	h.Sync([]App{app}, true)
	h.Sync([]App{app}, true)
	windows, err := tenant.Mon.ActiveMaintenance(now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	if len(windows) != 1 {
		t.Fatalf("%d windows on the record, want 1", len(windows))
	}
	if w := windows[0]; w.Excluded || !w.Published || w.Class != model.ClassPlannedMaintenance {
		t.Fatalf("window: %+v", w)
	}
}
