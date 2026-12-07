// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Privasys/container-app-service-monitoring/internal/auth"
	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// After the anchor refuses a checkpoint as a fork, nothing is signed until
// an operator clears the halt by naming the refused version; the clearing is
// recorded.
func TestAForkHaltsSigningUntilAnOperatorClearsIt(t *testing.T) {
	h := newInstanceHarness(t)
	h.record(5, model.VerdictUp)
	cp, err := h.mon.IssueCheckpoint(core.ReasonManual)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.mon.HaltSigning(cp, "409 from the anchor"); err != nil {
		t.Fatal(err)
	}
	h.record(5, model.VerdictUp)
	if _, err := h.mon.IssueCheckpoint(core.ReasonManual); !errors.Is(err, core.ErrSigningHalted) {
		t.Fatalf("a checkpoint was signed while signing was halted: %v", err)
	}
	if err := h.mon.ClearHalt(cp.Checkpoint.Version + 1); err == nil {
		t.Fatal("the halt was cleared by naming another version")
	}
	if err := h.mon.ClearHalt(cp.Checkpoint.Version); err != nil {
		t.Fatal(err)
	}
	if _, err := h.mon.IssueCheckpoint(core.ReasonManual); err != nil {
		t.Fatalf("signing did not resume after the halt was cleared: %v", err)
	}
	events, _ := h.mon.RuntimeEvents(10)
	found := false
	for _, e := range events {
		found = found || e.Kind == "anchor_halt_cleared"
	}
	if !found {
		t.Fatal("clearing the halt is not recorded")
	}
}

func TestTheAnchorSeenIsRecordedOnce(t *testing.T) {
	h := newInstanceHarness(t)
	if seen, err := h.mon.AnchorSeen(); err != nil || seen != nil {
		t.Fatalf("seen before anything was published: %+v %v", seen, err)
	}
	if err := h.mon.RecordAnchorSeen(7); err != nil {
		t.Fatal(err)
	}
	v := h.version()
	if err := h.mon.RecordAnchorSeen(9); err != nil {
		t.Fatal(err)
	}
	seen, err := h.mon.AnchorSeen()
	if err != nil || seen == nil || seen.Version != 7 || h.version() != v {
		t.Fatalf("the anchor seen is not recorded once: %+v %v", seen, err)
	}
}

func TestTheManagementURLIsHTTPS(t *testing.T) {
	h := newInstanceHarness(t)
	_, err := h.mon.Configure(auth.System("dev"), core.ConfigureRequest{
		Tenant: "dev", PlatformClock: &core.PlatformClock{Enabled: true, ManagementURL: "http://api.example"},
	}, "")
	if err == nil {
		t.Fatal("a plain HTTP management_url was accepted")
	}
}

// Reports, like any evidence, sign at most one checkpoint a round; while
// signing is halted they are still served, against the latest checkpoint,
// with a note saying so.
func TestReportsSignAtMostOneCheckpointARoundAndSurviveAHalt(t *testing.T) {
	h := newHarness(t)
	start := h.now
	h.record(30, model.VerdictUp)
	h.fold()
	p := h.reader()
	count := func() int {
		list, err := h.mon.Checkpoints(p, 500)
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	before := count()
	for i := 0; i < 10; i++ {
		if _, err := h.mon.GenerateReport(h.owner, core.ReportRequest{ServiceID: h.service.ID, From: start, To: h.now}); err != nil {
			t.Fatal(err)
		}
	}
	if got := count() - before; got > 1 {
		t.Fatalf("ten reports in one round signed %d checkpoints", got)
	}
	latest, _ := h.mon.LatestCheckpoint()
	if err := h.mon.HaltSigning(latest, "409"); err != nil {
		t.Fatal(err)
	}
	h.now += 600
	r, err := h.mon.GenerateReport(h.owner, core.ReportRequest{ServiceID: h.service.ID, From: start, To: h.now - 600})
	if err != nil {
		t.Fatalf("a report was refused while signing was halted: %v", err)
	}
	if !strings.Contains(r.Evidence.Note, "signing is halted") {
		t.Fatalf("the report does not say signing is halted: %q", r.Evidence.Note)
	}
}
