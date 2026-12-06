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
// Individual readings are kept for as long as a dispute about a single
// minute might need them, and then they go. What stays is the hour's
// commitment and aggregate, which is what the arithmetic used anyway, the
// minutes of any hour that was not uniformly up, and the mark saying that
// readings were removed under a policy. A record that quietly loses its
// oldest entries and a record that says "these were pruned on this date
// under this policy" look identical from the outside unless the second one
// is written down, so it is written down.
//
// The ledger's own history is reclaimed separately, and only behind a
// checkpoint that has been published for a full checkpoint interval:
// verify the lineage, review what changed, publish the checkpoint and give
// it time to be fetched, and only then let the bytes go.

// PruneResult reports what a prune removed.
type PruneResult struct {
	Scope   string `json:"scope"`
	Before  int64  `json:"before"`
	Rows    int64  `json:"rows"`
	TxID    string `json:"txid"`
	Version uint64 `json:"version"`
	// Readings counts the readings removed from the raw log, whole hours
	// at a time.
	Readings int64 `json:"readings"`
	// ReadingsBefore is where the raw log now starts.
	ReadingsBefore int64 `json:"readings_before,omitempty"`
}

// PruneSamples removes readings older than the retention window: the raw
// log's, and the ledger rows of readings recorded before it.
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
	if err := m.pruneReadings(p, before, out); err != nil {
		return out, err
	}
	for range pruneBatches {
		n, err := m.pruneBatch(p, before, out)
		if err != nil || n < pruneBatch {
			return out, err
		}
	}
	return out, nil
}

// pruneReadings removes whole hours of the raw log. Only committed hours
// go: a reading whose hour was never committed is the only record of it.
// The mark is committed before the readings are removed, so a crash in
// between leaves readings the mark already covers, never a gap with no
// mark.
func (m *Monitor) pruneReadings(p *auth.Principal, before int64, out *PruneResult) error {
	return m.st.Do(func(tx *store.Tx) error {
		committed, err := m.watermark(tx, "fold.hour")
		if err != nil {
			return err
		}
		cut := min64((before/WidthHour)*WidthHour, committed)
		if cut <= 0 {
			return nil
		}
		n, oldest, err := countReadingsBefore(tx, cut)
		if err != nil || n == 0 {
			return err
		}
		tr, err := m.commit(tx, model.Envelope{
			Kind: model.KindRetentionPrune, Author: p.Author(), Timestamp: m.Now(),
			Message: fmt.Sprintf("Prune %d readings older than the retention window", n),
		}, []model.WriteOp{{
			Table: "prune_marks", Key: map[string]any{"txid": model.TxIDPlaceholder, "idx": uint64(0)},
			Values: map[string]any{
				"scope": "readings", "from_time": oldest, "to_time": cut,
				"rows_removed": n, "policy": "raw-retention", "created_at": m.Now(),
			},
		}})
		if err != nil {
			return err
		}
		removed, err := dropReadingsBefore(tx, cut)
		out.Readings += removed
		out.ReadingsBefore = cut
		out.TxID, out.Version = tr.TxID, tr.VersionAfter
		return err
	})
}

// A prune removes ledger readings in batches, each a transaction that fits
// the record's 64 KiB, and gives the store back between them.
const (
	pruneBatch   = 300
	pruneBatches = 20
)

func (m *Monitor) pruneBatch(p *auth.Principal, before int64, out *PruneResult) (int, error) {
	removed := 0
	err := m.st.Do(func(tx *store.Tx) error {
		// Only readings that have been folded are removed. A reading
		// whose interval was never folded is the only record of that
		// interval, and dropping it would turn evidence into a gap. Up to
		// v0.1.40 minutes were folded; since, hours are.
		minutes, err := m.watermark(tx, "fold.minute")
		if err != nil {
			return err
		}
		hours, err := m.watermark(tx, "fold.hour")
		if err != nil {
			return err
		}
		if folded := max(minutes, hours); folded < before {
			before = folded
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

// countReadingsBefore counts the readings taken before a time, late ones
// included, and says when the oldest was taken.
func countReadingsBefore(tx *store.Tx, before int64) (n, oldest int64, err error) {
	oldest = before
	for _, tag := range []byte{tagReading, tagLate} {
		start := []byte{readingsPrefix, tag}
		end := readingKey(tag, before, "")
		for {
			kvs, err := tx.Ledger().Backend().Scan(start, end, 512)
			if err != nil {
				return 0, 0, err
			}
			if len(kvs) > 0 {
				oldest = min64(oldest, keyTime(kvs[0].Key))
			}
			n += int64(len(kvs))
			if len(kvs) < 512 {
				break
			}
			start = append(append([]byte{}, kvs[len(kvs)-1].Key...), 0)
		}
	}
	return n, oldest, nil
}

// ReclaimStorage removes the ledger history behind a version a signed
// checkpoint covers.
//
// This is the second half of audit-then-prune, and it is irreversible.
// It refuses to run for a version no signed checkpoint covers, because
// the anchor is what lets an auditor verify the lineage up to that
// point after the detail behind it is gone.
func (m *Monitor) ReclaimStorage(p *auth.Principal, beforeVersion uint64) (int64, error) {
	if !p.Can(auth.PermRetention) {
		return 0, fmt.Errorf("%s may not reclaim storage", p.Acting)
	}
	var removed int64
	err := m.st.Do(func(tx *store.Tx) error {
		anchor, err := latestCheckpoint(tx)
		if err != nil {
			return err
		}
		if anchor == nil || anchor.Checkpoint.Version < beforeVersion {
			return fmt.Errorf("core: no signed checkpoint covers version %d; anchor the state first",
				beforeVersion)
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
// checkpoint that has been published for a full checkpoint interval.
//
// A checkpoint is signed and published the moment it is issued: on the
// public checkpoint chain, in every evidence bundle and every report. Once
// it has been published for a full checkpoint interval, the next scheduled
// checkpoint has already followed it and anyone who keeps the chain has had
// that interval to fetch it and the roots behind it. Nothing here shows that
// anyone outside did keep it: the rule is about how long the checkpoint has
// been published, not about a copy held elsewhere. History is never
// reclaimed behind a checkpoint published for less than that, so whoever
// keeps the chain can always fold the lineage from the last checkpoint they
// hold to the current state.
//
// What goes is what the checkpoint stands in for: the tree nodes and
// values that versions before it superseded, and the roots of those
// versions. Proofs at those versions, and the lineage fold from an earlier
// checkpoint, are no longer served; the current state, every proof at or
// after the checkpoint and the checkpoint chain itself are untouched. Each
// reclaim that removes anything is recorded in the ledger as a runtime
// event.
func (m *Monitor) ReclaimBehindPublished(p *auth.Principal) (*ReclaimResult, error) {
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
	detail := fmt.Sprintf("Reclaimed %d records of ledger history behind version %d, the version of the checkpoint issued at %s (root %s), which had been published for a full checkpoint interval",
		removed, anchor.Checkpoint.Version, time.Unix(anchor.Checkpoint.IssuedAt, 0).UTC().Format(time.RFC3339),
		anchor.Checkpoint.Root)
	if err := m.RecordRuntimeEvent(model.EventReclaim, detail); err != nil {
		return out, err
	}
	return out, nil
}
