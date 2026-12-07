// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core_test

import (
	"errors"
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
