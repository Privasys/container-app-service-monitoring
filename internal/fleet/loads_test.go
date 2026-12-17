// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package fleet

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/clock"
)

func TestAnAppStuckLoadingPagesAfterAQuarterOfAnHour(t *testing.T) {
	x := newWorld(t)
	apps := []clock.App{{ID: "a1", Name: "harness", Deployed: true, ContainerState: "running"}}
	var readErr error
	x.w.Apps = func(context.Context) ([]clock.App, error) { return apps, readErr }
	x.check()
	apps[0].ContainerState = "pulling"
	x.check()
	x.now = x.now.Add(14 * time.Minute)
	x.check()
	x.now = x.now.Add(2 * time.Minute)
	x.check("fleet:app-load:a1")
	if n := x.pager.open["fleet:app-load:a1"]; n.Subject != "harness" || n.Title != "An app is not loaded" {
		t.Fatalf("page: %+v", n)
	}
	// A list that cannot be read leaves the page as it is.
	readErr = errors.New("timeout")
	x.now = x.now.Add(time.Minute)
	x.check("fleet:app-load:a1")
	readErr = nil
	// Planned work does not hold it.
	apps[0].PlannedWork = &clock.PlannedWork{ID: "w", StartsAt: x.now.Add(-time.Hour), EndsAt: x.now.Add(time.Hour)}
	x.check("fleet:app-load:a1")
	apps[0].ContainerState = "running"
	x.check()
}

func TestAChangeOfStateRestartsTheClock(t *testing.T) {
	x := newWorld(t)
	apps := []clock.App{{ID: "a1", Name: "a", Deployed: true, ContainerState: "pulling"}}
	x.w.Apps = func(context.Context) ([]clock.App, error) { return apps, nil }
	x.check()
	x.now = x.now.Add(10 * time.Minute)
	apps[0].ContainerState = "failed"
	x.check()
	x.now = x.now.Add(10 * time.Minute)
	x.check()
	x.now = x.now.Add(6 * time.Minute)
	x.check("fleet:app-load:a1")
	// An app that is not deployed is not loading.
	apps[0].Deployed = false
	x.check()
}

func TestAHostThatAnnouncesItsShutdownAndStaysDownPagesOnceForTheHost(t *testing.T) {
	x := newWorld(t)
	apps := []clock.App{
		{ID: "a1", Name: "one", Deployed: true, ContainerState: "running", EnclaveID: "m1"},
		{ID: "a2", Name: "two", Deployed: true, ContainerState: "running", EnclaveID: "m1"},
		{ID: "a3", Name: "three", Deployed: true, ContainerState: "running", EnclaveID: "m2"},
	}
	x.w.Apps = func(context.Context) ([]clock.App, error) { return apps, nil }
	x.check()
	apps[0].ContainerState, apps[1].ContainerState = "host_shutting_down", "host_shutting_down"
	x.check()
	x.now = x.now.Add(10 * time.Minute)
	apps[0].ContainerState, apps[1].ContainerState = "unreachable", "unreachable"
	x.check()
	x.now = x.now.Add(6 * time.Minute)
	// Timed from the announcement, not from "unreachable".
	x.check("fleet:host-load:m1")
	n := x.pager.open["fleet:host-load:m1"]
	if n.Subject != "m1" || !strings.Contains(n.Detail, "one, two") || !strings.Contains(n.Detail, "unreachable") {
		t.Fatalf("host page: %+v", n)
	}
	// One app comes back: the other is paged on its own.
	apps[0].ContainerState = "running"
	x.check("fleet:app-load:a2")
	apps[1].ContainerState = "running"
	x.check()
}

func TestAShutdownThatEndsInTimeIsQuiet(t *testing.T) {
	x := newWorld(t)
	apps := []clock.App{{ID: "a1", Name: "one", Deployed: true, ContainerState: "host_shutting_down", EnclaveID: "m1"}}
	x.w.Apps = func(context.Context) ([]clock.App, error) { return apps, nil }
	x.check()
	x.now = x.now.Add(5 * time.Minute)
	apps[0].ContainerState = "pulling"
	x.check()
	x.now = x.now.Add(5 * time.Minute)
	apps[0].ContainerState = "running"
	x.check()
	x.now = x.now.Add(30 * time.Minute)
	x.check()
}
