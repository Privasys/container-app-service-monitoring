// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core_test

import (
	"fmt"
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

// windows declares windows back to back over the next hours, and returns a
// recorder of readings taken inside them.
func windows(h *harness, prefix string, n int, each int64) func(minutes int, verdict string) {
	for i := range n {
		at := h.now + int64(i)*each
		if _, _, err := h.mon.DeclareMaintenance(h.owner, model.MaintenanceWindow{
			ID: fmt.Sprintf("%s%d", prefix, i), ServiceID: h.service.ID, Title: "Work",
			StartsAt: at, EndsAt: at + each,
		}, "Announce work"); err != nil {
			h.t.Fatal(err)
		}
	}
	return func(minutes int, verdict string) {
		h.t.Helper()
		for range minutes {
			if _, _, err := h.mon.RecordSamples([]model.Sample{{
				MonitorID: h.monitor.ID, MonitorVersion: h.monitor.Version, ComponentID: h.api.ID,
				ServiceID: h.service.ID, Vantage: "test", StartedAt: h.now, Verdict: verdict, InMaintenance: true,
			}}); err != nil {
				h.t.Fatal(err)
			}
			h.now += 60
		}
	}
}

func TestWorkAnnouncedBackToBackIsNotifiedOnceAtTwoHours(t *testing.T) {
	h, hold := newHarness(t), true
	events := listen(h, &hold)
	record := windows(h, core.PlatformWindowPrefix, 12, 1800)
	record(2, model.VerdictUp)
	// Down from the second failure on: one reading short of two hours.
	record(2+119, model.VerdictDown)
	expect(t, events)
	record(1, model.VerdictDown)
	expect(t, events, core.EventComponentDown)
	record(120, model.VerdictDown)
	expect(t, events, core.EventComponentDown)
	record(3, model.VerdictUp)
	expect(t, events, core.EventComponentDown, core.EventComponentUp)
}

func TestALongWindowTheTeamDeclaredIsHeldToItsEnd(t *testing.T) {
	h, hold := newHarness(t), false
	events := listen(h, &hold)
	record := windows(h, "mw-team-", 1, 4*3600)
	record(2, model.VerdictUp)
	record(200, model.VerdictDown)
	expect(t, events)
}

// recordFailing records readings that fail with class and detail.
func (h *harness) recordFailing(minutes int, class, detail string) {
	h.t.Helper()
	for i := 0; i < minutes; i++ {
		_, _, err := h.mon.RecordSamples([]model.Sample{{
			MonitorID: h.monitor.ID, MonitorVersion: h.monitor.Version,
			ComponentID: h.api.ID, ServiceID: h.service.ID, Vantage: "test",
			StartedAt: h.now, DurationMs: 40, Verdict: model.VerdictDown,
			ErrorClass: class, Detail: detail,
		}})
		if err != nil {
			h.t.Fatal(err)
		}
		h.now += 60
		h.commitRounds((h.now / 300) * 300)
	}
}

func TestPlannedWorkHoldsAFailedAttestationForAQuarterOfAnHourOnly(t *testing.T) {
	h, hold := newHarness(t), true
	events := listen(h, &hold)
	h.record(3, model.VerdictUp)
	h.recordFailing(10, model.ErrClassAttestation, "the app's attestation did not verify")
	expect(t, events)
	h.recordFailing(10, model.ErrClassAttestation, "the app's attestation did not verify")
	expect(t, events, core.EventComponentDown)
}

func TestPlannedWorkStillHoldsAnAddressThatDoesNotAnswer(t *testing.T) {
	h, hold := newHarness(t), true
	events := listen(h, &hold)
	h.record(3, model.VerdictUp)
	h.recordFailing(40, model.ErrClassConnect, "dial tcp: connection refused")
	expect(t, events)
}
