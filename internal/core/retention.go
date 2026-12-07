// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core

import (
	"context"
	"fmt"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/auth"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

// Retention.
//
// Individual readings are kept for as long as a dispute about a single
// minute might need them, and then they go. What stays is the folded
// interval, which is what the arithmetic used anyway, and the mark
// saying that readings were removed under a policy. A record that
// quietly loses its oldest entries and a record that says "these were
// pruned on this date under this policy" look identical from the
// outside unless the second one is written down, so it is written down.
//
// The physical removal from the ledger is deliberately separate. The
// rows go first, as a signed transaction. The ledger's own history is
// reclaimed separately, and only behind a checkpoint whose continuity from
// every earlier checkpoint is kept and that has been published for a full
// checkpoint interval: keep the proof that the checkpoint extends the ones
// before it, and only then let the bytes go.

// PruneResult reports what a prune removed.
type PruneResult struct {
	Scope   string `json:"scope"`
	Before  int64  `json:"before"`
	Rows    int64  `json:"rows"`
	TxID    string `json:"txid"`
	Version uint64 `json:"version"`
}

// PruneSamples removes readings older than the retention window.
func (m *Monitor) PruneSamples(p *auth.Principal, before int64) (*PruneResult, error) {
	if !p.Can(auth.PermRetention) {
		return nil, fmt.Errorf("%s may not run a prune", p.Acting)
	}
	if before <= 0 {
		days := m.Config().RawRetentionDays
		if days <= 0 {
			days = DefaultRawRetentionDays
		}
		before = m.Now() - int64(days)*86400
	}

	out := &PruneResult{Scope: "samples", Before: before}
	for range pruneBatches {
		n, err := m.pruneBatch(p, before, out)
		if err != nil || n < pruneBatch {
			return out, err
		}
	}
	return out, nil
}

// A prune removes readings in batches, each a transaction that fits the
// record's 64 KiB, and gives the store back between them.
const (
	pruneBatch   = 300
	pruneBatches = 20
)

func (m *Monitor) pruneBatch(p *auth.Principal, before int64, out *PruneResult) (int, error) {
	removed := 0
	err := m.st.Do(func(tx *store.Tx) error {
		// Only readings that have been folded are removed. A reading
		// whose interval was never folded is the only record of that
		// interval, and dropping it would turn evidence into a gap.
		watermark, err := m.watermark(tx, "fold.minute")
		if err != nil {
			return err
		}
		if watermark < before {
			before = watermark
			out.Before = before
		}
		if before <= 0 {
			return nil
		}
		rows, err := queryByService(tx, func(service string) string {
			return "SELECT id FROM `samples` WHERE service_id = " + store.Lit(service) +
				" AND started_at < " + store.Lit(before) +
				" AND pruned = FALSE ORDER BY started_at LIMIT " + store.Lit(int64(pruneBatch))
		})
		if err != nil {
			return err
		}
		rows = rows[:min(len(rows), pruneBatch)]
		if len(rows) == 0 {
			return nil
		}
		ops := make([]model.WriteOp, 0, len(rows)+1)
		for _, row := range rows {
			ops = append(ops, model.WriteOp{
				Table: "samples", Key: map[string]any{"id": row.Str("id")}, Delete: true,
			})
		}
		ops = append(ops, model.WriteOp{
			Table: "prune_marks", Key: map[string]any{"txid": model.TxIDPlaceholder, "idx": uint64(0)},
			Values: map[string]any{
				"scope": "samples", "from_time": int64(0), "to_time": before,
				"rows_removed": int64(len(rows)), "policy": "raw-retention",
				"created_at": m.Now(),
			},
		})
		tr, err := m.commit(tx, model.Envelope{
			Kind: model.KindRetentionPrune, Author: p.Author(), Timestamp: m.Now(),
			Message: fmt.Sprintf("Prune %d readings older than the retention window", len(rows)),
		}, ops)
		if err != nil {
			return err
		}
		removed = len(rows)
		out.Rows += int64(removed)
		out.TxID = tr.TxID
		out.Version = tr.VersionAfter
		return nil
	})
	return removed, err
}

// ReclaimStorage removes the ledger history behind the checkpoint at
// beforeVersion, and returns the number of records removed.
//
// This is the second half of audit-then-prune, and it is irreversible.
// It refuses to run unless beforeVersion is a signed checkpoint's
// version, and before it removes anything it keeps a continuity segment
// for every pair of consecutive checkpoints up to that one (see
// keepContinuity). If any segment cannot be computed, does not fold, or
// cannot be written, nothing is reclaimed: the segments are what let an
// auditor show the checkpoint extends the ones before it once the roots
// behind it are gone.
//
// The removal itself runs in bounded steps that give the store back
// between them (see store.ReclaimHistory), and may stop before it reaches
// beforeVersion when the volume is short of space; a later reclaim carries
// on from where it stopped.
func (m *Monitor) ReclaimStorage(p *auth.Principal, beforeVersion uint64) (int64, error) {
	out, err := m.reclaimBehind(context.Background(), p, beforeVersion, nil)
	if out == nil {
		return 0, err
	}
	return out.Records, err
}

// ReclaimResult reports what reclaiming behind a checkpoint removed.
type ReclaimResult struct {
	// BeforeVersion is the version of the checkpoint; once the reclaim is
	// done, history before it is gone, and the state at it and after it
	// is whole.
	BeforeVersion uint64 `json:"before_version"`
	// CheckpointIssuedAt is when that checkpoint was issued.
	CheckpointIssuedAt int64 `json:"checkpoint_issued_at"`
	// Records counts the storage records removed: superseded tree nodes,
	// superseded values and the roots of the versions before the checkpoint.
	Records int64 `json:"records"`
	// ReachedVersion is how far the reclaim got: history before it is
	// gone. It is BeforeVersion when Done.
	ReachedVersion uint64 `json:"reached_version"`
	Done           bool   `json:"done"`
	// Stopped says why the reclaim stopped short, when it did.
	Stopped string `json:"stopped,omitempty"`
	// ContinuityRoots counts the roots this reclaim kept as continuity
	// before it removed anything, 32 bytes each.
	ContinuityRoots int `json:"continuity_roots"`
	// StartBytes and EndBytes are the record's size on disk before and
	// after.
	StartBytes uint64 `json:"start_bytes"`
	EndBytes   uint64 `json:"end_bytes"`
}

// reclaimBehind keeps the continuity up to the checkpoint at before and
// then reclaims the history behind it, one reclaim at a time.
func (m *Monitor) reclaimBehind(ctx context.Context, p *auth.Principal, before uint64, progress func(store.ReclaimProgress)) (*ReclaimResult, error) {
	if !p.Can(auth.PermRetention) {
		return nil, fmt.Errorf("%s may not reclaim storage", p.Acting)
	}
	m.reclaimMu.Lock()
	defer m.reclaimMu.Unlock()
	_, roots, err := m.keepContinuity(before)
	if err != nil {
		return nil, err
	}
	r, err := m.st.ReclaimHistory(ctx, before, store.ReclaimOptions{Progress: progress})
	return &ReclaimResult{
		BeforeVersion: before, Records: r.Records, ReachedVersion: r.Reached, Done: r.Done,
		Stopped: r.Stopped, ContinuityRoots: roots, StartBytes: r.StartBytes, EndBytes: r.Bytes,
	}, err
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
// in the ledger as a runtime event, including one that stopped short.
//
// progress, when set, is told how the removal goes; ctx stops it between
// two steps.
func (m *Monitor) ReclaimBehindPublished(ctx context.Context, p *auth.Principal, progress func(store.ReclaimProgress)) (*ReclaimResult, error) {
	if !p.Can(auth.PermRetention) {
		return nil, fmt.Errorf("%s may not reclaim storage", p.Acting)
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
	out, err := m.reclaimBehind(ctx, p, anchor.Checkpoint.Version, progress)
	if out == nil {
		return nil, err
	}
	out.CheckpointIssuedAt = anchor.Checkpoint.IssuedAt
	if out.Records == 0 {
		return out, err
	}
	issued := time.Unix(anchor.Checkpoint.IssuedAt, 0).UTC().Format(time.RFC3339)
	var detail string
	if out.Done {
		detail = fmt.Sprintf("Reclaimed %d records of ledger history behind version %d, the version of the checkpoint issued at %s (root %s), which had been published for a full checkpoint interval; the continuity from every earlier checkpoint to it is kept",
			out.Records, anchor.Checkpoint.Version, issued, anchor.Checkpoint.Root)
	} else {
		reason := out.Stopped
		if err != nil {
			reason = err.Error()
		}
		detail = fmt.Sprintf("Reclaimed %d records of ledger history behind version %d, on the way to version %d, the version of the checkpoint issued at %s (root %s), which had been published for a full checkpoint interval; it stopped there (%s) and carries on after the next checkpoint; the continuity from every earlier checkpoint to version %d is kept",
			out.Records, out.ReachedVersion, anchor.Checkpoint.Version, issued, anchor.Checkpoint.Root, reason, anchor.Checkpoint.Version)
	}
	if rerr := m.RecordRuntimeEvent(model.EventReclaim, detail); rerr != nil && err == nil {
		err = rerr
	}
	return out, err
}
