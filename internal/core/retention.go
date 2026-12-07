// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core

import (
	"fmt"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/auth"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

// Retention.
//
// Since v0.2.0 the readings are not kept one by one, so there is nothing to
// prune: the trace ages instead (see Rounds and internal/hours), and a day
// row goes after a year, in the round's commit that deletes it.
//
// The ledger's own history is reclaimed separately, and only behind a
// checkpoint whose continuity from every earlier checkpoint is kept and
// that has been published for a full checkpoint interval: keep the proof
// that the checkpoint extends the ones before it, and only then let the
// bytes go. The ledger is the instance's, so only the instance reclaims it.

// PruneResult reports what a prune removed.
type PruneResult struct {
	Scope   string `json:"scope"`
	Before  int64  `json:"before"`
	Rows    int64  `json:"rows"`
	TxID    string `json:"txid,omitempty"`
	Version uint64 `json:"version,omitempty"`
	// Note says why nothing was removed.
	Note string `json:"note,omitempty"`
}

// PruneSamples is kept for the API: there are no readings to prune.
func (m *Monitor) PruneSamples(p *auth.Principal, before int64) (*PruneResult, error) {
	if !p.Can(auth.PermRetention) {
		return nil, fmt.Errorf("%s may not run a prune", p.Acting)
	}
	return &PruneResult{Scope: "samples", Before: before,
		Note: "readings are not kept one by one since v0.2.0; the trace ages by itself, and a day goes after a year"}, nil
}

// errNotTheInstance refuses a ledger-wide operation asked of an app.
var errNotTheInstance = fmt.Errorf("only the instance does this: the ledger's history, its anchor and the platform clock are the instance's, not an app's")

// ReclaimStorage removes the ledger history behind the checkpoint at
// beforeVersion.
//
// This is the second half of audit-then-prune, and it is irreversible.
// It refuses to run unless beforeVersion is a signed checkpoint's
// version, and before it removes anything it keeps a continuity segment
// for every pair of consecutive checkpoints up to that one (see
// keepContinuity). If any segment cannot be computed, does not fold, or
// cannot be written, nothing is reclaimed: the segments are what let an
// auditor show the checkpoint extends the ones before it once the roots
// behind it are gone.
func (m *Monitor) ReclaimStorage(p *auth.Principal, beforeVersion uint64) (int64, error) {
	if !p.Can(auth.PermRetention) {
		return 0, fmt.Errorf("%s may not reclaim storage", p.Acting)
	}
	if m.App() != "" {
		return 0, errNotTheInstance
	}
	var removed int64
	err := m.st.Do(func(tx *store.Tx) error {
		if _, err := keepContinuity(tx, beforeVersion); err != nil {
			return err
		}
		stats, err := tx.Ledger().Prune(beforeVersion)
		if err != nil {
			return err
		}
		removed = int64(stats.RecordsDeleted + stats.RootRecordsDeleted)
		return nil
	})
	return removed, err
}

// ReclaimResult reports what reclaiming behind a checkpoint removed.
type ReclaimResult struct {
	// BeforeVersion is the version of the checkpoint; history before it is
	// gone, and the state at it and after it is whole.
	BeforeVersion uint64 `json:"before_version"`
	// CheckpointIssuedAt is when that checkpoint was issued.
	CheckpointIssuedAt int64 `json:"checkpoint_issued_at"`
	// Records counts the storage records removed: superseded tree nodes,
	// superseded values and the roots of the versions before the checkpoint.
	Records int64 `json:"records"`
}

// ReclaimBehindPublished reclaims the ledger history behind the newest
// checkpoint that has been published for a full checkpoint interval, once
// the continuity up to that checkpoint is kept.
//
// Two conditions hold before anything goes. The first, which does not
// depend on anyone outside fetching anything, is that a continuity segment
// is kept for every pair of consecutive checkpoints up to this one
// (ReclaimStorage does that first, and reclaims nothing if it fails): with
// it, an auditor holding any earlier checkpoint can still prove the current
// one extends theirs after the roots are gone. The second is timing: the
// checkpoint has been published for a full checkpoint interval, so the
// next scheduled checkpoint has already followed it.
//
// What goes is the tree nodes and values that versions before the
// checkpoint superseded, and the roots of those versions. Proofs at those
// versions are no longer served; the current state, every proof at or
// after the checkpoint, the checkpoint chain and the continuity between
// its checkpoints are kept. Each reclaim that removes anything is recorded
// in the ledger as a runtime event.
func (m *Monitor) ReclaimBehindPublished(p *auth.Principal) (*ReclaimResult, error) {
	if !p.Can(auth.PermRetention) {
		return nil, fmt.Errorf("%s may not reclaim storage", p.Acting)
	}
	if m.App() != "" {
		return nil, errNotTheInstance
	}
	horizon := m.Now() - int64(m.opts.CheckpointInterval/time.Second)
	var anchor *model.SignedCheckpoint
	if err := m.st.Do(func(tx *store.Tx) error {
		list, err := readCheckpoints(tx, 0, true)
		if err != nil {
			return err
		}
		for _, cp := range list {
			if cp.Checkpoint.IssuedAt <= horizon {
				anchor = cp
				return nil
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if anchor == nil || anchor.Checkpoint.Version == 0 {
		return nil, nil
	}
	removed, err := m.ReclaimStorage(p, anchor.Checkpoint.Version)
	if err != nil {
		return nil, err
	}
	out := &ReclaimResult{
		BeforeVersion: anchor.Checkpoint.Version, CheckpointIssuedAt: anchor.Checkpoint.IssuedAt, Records: removed,
	}
	if removed == 0 {
		return out, nil
	}
	detail := fmt.Sprintf("Reclaimed %d records of ledger history behind version %d, the version of the checkpoint issued at %s (root %s), which had been published for a full checkpoint interval; the continuity from every earlier checkpoint to it is kept",
		removed, anchor.Checkpoint.Version, time.Unix(anchor.Checkpoint.IssuedAt, 0).UTC().Format(time.RFC3339),
		anchor.Checkpoint.Root)
	if err := m.RecordRuntimeEvent(model.EventReclaim, detail); err != nil {
		return out, err
	}
	return out, nil
}
