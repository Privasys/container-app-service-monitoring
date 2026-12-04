// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core_test

import (
	"reflect"
	"testing"

	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// listen collects the events the monitor notifies, and holds them while
// *hold is true.
func listen(h *harness, hold *bool) *[]string {
	events := &[]string{}
	h.mon.SetHooks(core.Hooks{
		OnAlert:    func(a core.Alert) { *events = append(*events, a.Event) },
		HoldAlerts: func() bool { return *hold },
	})
	return events
}

func expect(t *testing.T, got *[]string, want ...string) {
	t.Helper()
	if len(*got) != len(want) || (len(want) > 0 && !reflect.DeepEqual(*got, want)) {
		t.Fatalf("notified %v, want %v", *got, want)
	}
}

func TestPlannedWorkThatEndsInTimeNotifiesNobody(t *testing.T) {
	h, hold := newHarness(t), true
	events := listen(h, &hold)
	h.record(3, model.VerdictUp)
	h.record(10, model.VerdictDown)
	h.record(3, model.VerdictUp)
	hold = false
	h.record(5, model.VerdictUp)
	expect(t, events)
}

func TestAnOutageThatOutlastsPlannedWorkIsNotifiedOnce(t *testing.T) {
	h, hold := newHarness(t), true
	events := listen(h, &hold)
	h.record(3, model.VerdictUp)
	h.record(10, model.VerdictDown)
	expect(t, events)
	hold = false
	h.record(5, model.VerdictDown)
	expect(t, events, core.EventComponentDown)
	h.record(3, model.VerdictUp)
	expect(t, events, core.EventComponentDown, core.EventComponentUp)
}

func TestARecoveryDuringPlannedWorkClosesAnOutageAlreadyNotified(t *testing.T) {
	h, hold := newHarness(t), false
	events := listen(h, &hold)
	h.record(3, model.VerdictUp)
	h.record(3, model.VerdictDown)
	expect(t, events, core.EventComponentDown)
	hold = true
	h.record(3, model.VerdictUp)
	expect(t, events, core.EventComponentDown, core.EventComponentUp)
}

func TestAWindowDeclaredByHandIsHeldTheSameWay(t *testing.T) {
	h, hold := newHarness(t), false
	events := listen(h, &hold)
	inWindow := func(n int, verdict string, in bool) {
		t.Helper()
		for range n {
			if _, _, err := h.mon.RecordSamples([]model.Sample{{
				MonitorID: h.monitor.ID, MonitorVersion: h.monitor.Version, ComponentID: h.api.ID,
				ServiceID: h.service.ID, Vantage: "test", StartedAt: h.now, Verdict: verdict, InMaintenance: in,
			}}); err != nil {
				t.Fatal(err)
			}
			h.now += 60
		}
	}
	inWindow(3, model.VerdictUp, false)
	inWindow(5, model.VerdictDown, true)
	expect(t, events)
	inWindow(1, model.VerdictDown, false)
	expect(t, events, core.EventComponentDown)
}

func TestAComponentThatFlapsThenStaysDownIsNotified(t *testing.T) {
	h, hold := newHarness(t), false
	events := listen(h, &hold)
	h.record(2, model.VerdictUp)
	for range 4 {
		h.record(2, model.VerdictDown)
		h.record(2, model.VerdictUp)
	}
	h.record(2, model.VerdictDown)
	n := len(*events)
	h.record(70, model.VerdictDown)
	if len(*events) != n+1 || (*events)[n] != core.EventComponentDown {
		t.Fatalf("after settling down: %v", (*events)[n:])
	}
}

func TestAFailedReadingIsReportedBeforeTheThreshold(t *testing.T) {
	h := newHarness(t)
	failing, alerts := 0, 0
	h.mon.SetHooks(core.Hooks{OnFailing: func() { failing++ }, OnAlert: func(core.Alert) { alerts++ }})
	h.record(2, model.VerdictUp)
	h.record(1, model.VerdictDown)
	if failing != 1 || alerts != 0 {
		t.Fatalf("failing %d, alerts %d", failing, alerts)
	}
}
