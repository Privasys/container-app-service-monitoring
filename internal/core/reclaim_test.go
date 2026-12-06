// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core_test

import (
	"testing"

	"github.com/Privasys/container-app-service-monitoring/internal/checkpoint"
	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

// History is reclaimed only behind a checkpoint that has been published for
// a full checkpoint interval, and what is reclaimed is said in the record.
func TestReclaimRunsOnlyBehindACheckpointPublishedForAFullInterval(t *testing.T) {
	h := newHarness(t)
	p := h.reader()
	h.record(130, model.VerdictUp)
	h.fold()
	anchor, err := h.mon.IssueCheckpoint(core.ReasonScheduled)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.mon.RootsBetween(p, 0, anchor.Checkpoint.Version); err != nil {
		t.Fatalf("the roots before the anchor are not there to begin with: %v", err)
	}

	// Just issued: nobody has had the time to hold it.
	out, err := h.mon.ReclaimBehindPublished(p)
	if err != nil || out != nil {
		t.Fatalf("reclaimed behind a checkpoint issued now: %+v %v", out, err)
	}

	for range 7 {
		h.record(60, model.VerdictUp)
		h.fold()
	}
	if _, err := h.mon.IssueCheckpoint(core.ReasonScheduled); err != nil {
		t.Fatal(err)
	}
	out, err = h.mon.ReclaimBehindPublished(p)
	if err != nil {
		t.Fatal(err)
	}
	if out == nil || out.BeforeVersion != anchor.Checkpoint.Version || out.Records == 0 {
		t.Fatalf("reclaim gave %+v, want the history behind version %d", out, anchor.Checkpoint.Version)
	}

	if _, err := h.mon.RootsBetween(p, 0, anchor.Checkpoint.Version); err == nil {
		t.Fatal("the roots behind the anchor are still served")
	}
	if err := h.mon.Store().Do(func(tx *store.Tx) error {
		return tx.VerifyHistory(anchor.Checkpoint.Version, anchor.Checkpoint.Head)
	}); err != nil {
		t.Fatalf("the lineage from the anchor no longer folds: %v", err)
	}
	readings, err := h.mon.Samples(p, h.monitor.ID, 0, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := h.mon.ReadingEvidence(p, readings[len(readings)-1].ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkpoint.VerifyReading(h.mon.PublicKey(), ev); err != nil {
		t.Fatalf("a reading from before the anchor is no longer provable now: %v", err)
	}
	events, err := h.mon.RuntimeEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	recorded := false
	for _, e := range events {
		recorded = recorded || e.Kind == model.EventReclaim
	}
	if !recorded {
		t.Fatal("the reclaim is not recorded")
	}

	// Nothing more behind the same anchor, and nothing recorded for it.
	again, err := h.mon.ReclaimBehindPublished(p)
	if err != nil || again == nil || again.Records != 0 {
		t.Fatalf("a second reclaim gave %+v %v", again, err)
	}
	if _, err := h.mon.ReclaimStorage(p, anchor.Checkpoint.Version+1_000); err == nil {
		t.Fatal("history was reclaimed behind a version no checkpoint covers")
	}
}
