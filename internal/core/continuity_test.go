// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core_test

import (
	"context"
	"encoding/json"
	"testing"

	ledger "github.com/Privasys/immutable-ledger/ledger"

	"github.com/Privasys/container-app-service-monitoring/internal/checkpoint"
	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

func travelledContinuity(t *testing.T, c *model.Continuity) *model.Continuity {
	t.Helper()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var out model.Continuity
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

// An auditor who last saw an early checkpoint, and skipped every one since,
// still proves the current checkpoint extends theirs after several
// reclaims have removed the roots between them.
func TestContinuitySurvivesReclaims(t *testing.T) {
	h := newHarness(t)
	p := h.reader()
	h.record(90, model.VerdictUp)
	h.fold()
	held, err := h.mon.IssueCheckpoint(core.ReasonScheduled)
	if err != nil {
		t.Fatal(err)
	}

	var reclaimedBehind []uint64
	for round := 0; round < 5; round++ {
		for range 7 {
			h.record(60, model.VerdictUp)
			h.fold()
		}
		if _, err := h.mon.IssueCheckpoint(core.ReasonScheduled); err != nil {
			t.Fatal(err)
		}
		out, err := h.mon.ReclaimBehindPublished(context.Background(), p, nil)
		if err != nil {
			t.Fatal(err)
		}
		if out == nil || out.Records == 0 {
			t.Fatalf("round %d reclaimed nothing: %+v", round, out)
		}
		reclaimedBehind = append(reclaimedBehind, out.BeforeVersion)
	}
	if len(reclaimedBehind) < 3 || reclaimedBehind[len(reclaimedBehind)-1] <= reclaimedBehind[0] {
		t.Fatalf("the reclaims did not move on: %v", reclaimedBehind)
	}
	behind := reclaimedBehind[len(reclaimedBehind)-1]
	if _, err := h.mon.RootsBetween(p, held.Checkpoint.Version, behind); err == nil {
		t.Fatal("the roots behind the last reclaim are still there, so the test proves nothing")
	}

	latest, err := h.mon.LatestCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	c, err := h.mon.Continuity(p, held.Checkpoint.Version, 0)
	if err != nil {
		t.Fatal(err)
	}
	c = travelledContinuity(t, c)
	if len(c.Checkpoints) < 6 {
		t.Fatalf("the run holds %d checkpoints", len(c.Checkpoints))
	}
	if !checkpoint.SameCheckpoint(&c.Checkpoints[0].Checkpoint, &held.Checkpoint) {
		t.Fatal("the run does not start at the checkpoint the auditor holds")
	}
	last, err := checkpoint.VerifyContinuity(h.mon.PublicKey(), c)
	if err != nil {
		t.Fatalf("the honest run does not verify across the reclaims: %v", err)
	}
	for _, s := range c.Segments {
		t.Logf("versions %d to %d: %d roots, %d bytes kept", s.FromVersion, s.ToVersion, len(s.Roots), 8+32*len(s.Roots))
	}
	if !checkpoint.SameCheckpoint(&last.Checkpoint, &latest.Checkpoint) {
		t.Fatalf("the run reaches version %d, the latest checkpoint is %d", last.Checkpoint.Version, latest.Checkpoint.Version)
	}

	// Every pair up to the last reclaim is kept; the ones after it are
	// computed from the roots still there, and verify the same way.
	if err := h.mon.Store().Do(func(tx *store.Tx) error {
		for _, cp := range c.Checkpoints[1:] {
			_, ok, err := tx.Ledger().Backend().Get(core.ContinuityKey(cp.Checkpoint.Version))
			if err != nil {
				return err
			}
			if cp.Checkpoint.Version <= behind && !ok {
				t.Errorf("no continuity is kept for the checkpoint at %d, behind the reclaim at %d", cp.Checkpoint.Version, behind)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// From any checkpoint in the run to any later one.
	mid := c.Checkpoints[2].Checkpoint.Version
	part, err := h.mon.Continuity(p, mid, c.Checkpoints[4].Checkpoint.Version)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkpoint.VerifyContinuity(h.mon.PublicKey(), travelledContinuity(t, part)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.mon.Continuity(p, mid+1, 0); err == nil {
		t.Fatal("a continuity was served from a version no checkpoint is at")
	}
	if _, err := h.mon.Continuity(p, latest.Checkpoint.Version, held.Checkpoint.Version); err == nil {
		t.Fatal("a continuity was served backwards")
	}
}

// If the continuity cannot be kept, nothing is reclaimed.
func TestNothingIsReclaimedWithoutContinuity(t *testing.T) {
	h := newHarness(t)
	p := h.reader()
	h.record(90, model.VerdictUp)
	h.fold()
	first, err := h.mon.IssueCheckpoint(core.ReasonScheduled)
	if err != nil {
		t.Fatal(err)
	}
	h.record(60, model.VerdictUp)
	h.fold()
	anchor, err := h.mon.IssueCheckpoint(core.ReasonScheduled)
	if err != nil {
		t.Fatal(err)
	}
	for range 7 {
		h.record(60, model.VerdictUp)
		h.fold()
	}
	if _, err := h.mon.IssueCheckpoint(core.ReasonScheduled); err != nil {
		t.Fatal(err)
	}

	// The stored anchor no longer states the head its history reaches, so
	// the roots from the first checkpoint do not fold to it.
	damaged := *anchor
	damaged.Checkpoint.Head = first.Checkpoint.Head
	body, _ := json.Marshal(&damaged)
	if err := h.mon.Store().Do(func(tx *store.Tx) error {
		return tx.Ledger().Backend().WriteBatch([]ledger.BatchOp{{Key: core.CheckpointKey(anchor.Checkpoint.Version), Value: body}})
	}); err != nil {
		t.Fatal(err)
	}
	out, err := h.mon.ReclaimBehindPublished(context.Background(), p, nil)
	if err == nil {
		t.Fatalf("history was reclaimed without its continuity: %+v", out)
	}
	t.Log(err)
	if _, err := h.mon.RootsBetween(p, 0, anchor.Checkpoint.Version); err != nil {
		t.Fatalf("a refused reclaim removed history: %v", err)
	}
	if err := h.mon.Store().Do(func(tx *store.Tx) error {
		_, ok, err := tx.Ledger().Backend().Get(core.ContinuityKey(anchor.Checkpoint.Version))
		if ok {
			t.Error("a continuity that does not fold was kept")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
