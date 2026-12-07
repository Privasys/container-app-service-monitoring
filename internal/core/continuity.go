// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"

	ledger "github.com/Privasys/immutable-ledger/ledger"

	"github.com/Privasys/container-app-service-monitoring/internal/auth"
	"github.com/Privasys/container-app-service-monitoring/internal/checkpoint"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

// Continuity between checkpoints.
//
// Reclaiming the history behind a checkpoint removes the roots an auditor
// would fold to check that the checkpoint extends the ones before it. So
// before any history is reclaimed, the roots between each pair of
// consecutive checkpoints are kept as a continuity segment (see
// checkpoint.FoldSegment for why that is a consistency proof). Segments
// live beside the ledger, like the checkpoints, in a keyspace no reclaim
// touches, and each is checked to fold before it is written. They need no
// protection of their own: a segment either folds from one signed head to
// the next or it does not.
//
// A segment holds 32 bytes for each version strictly between its two
// checkpoints, and 8 for the version it starts from.

// continuityPrefix is the backend keyspace segments live in, keyed by the
// version of the newer checkpoint of each pair.
const continuityPrefix = 'L'

// maxContinuityRoots bounds the roots one answer carries; a longer run is
// asked for in parts, which chain at the checkpoints.
const maxContinuityRoots = 200_000

func continuityKey(to uint64) []byte {
	k := make([]byte, 0, 9)
	k = append(k, continuityPrefix)
	return binary.BigEndian.AppendUint64(k, to)
}

func encodeSegment(seg *model.ContinuitySegment) ([]byte, error) {
	out := make([]byte, 8, 8+32*len(seg.Roots))
	binary.BigEndian.PutUint64(out, seg.FromVersion)
	for _, r := range seg.Roots {
		raw, err := hex.DecodeString(r)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("core: a continuity root is not a 32-byte hash")
		}
		out = append(out, raw...)
	}
	return out, nil
}

func decodeSegment(to uint64, raw []byte) (*model.ContinuitySegment, error) {
	if len(raw) < 8 || (len(raw)-8)%32 != 0 {
		return nil, fmt.Errorf("core: the continuity segment to version %d is malformed", to)
	}
	seg := &model.ContinuitySegment{FromVersion: binary.BigEndian.Uint64(raw), ToVersion: to}
	seg.Roots = make([]string, 0, (len(raw)-8)/32)
	for i := 8; i < len(raw); i += 32 {
		seg.Roots = append(seg.Roots, hex.EncodeToString(raw[i:i+32]))
	}
	return seg, nil
}

// storedSegment returns the segment kept for the pair ending at version to,
// if there is one.
func storedSegment(tx *store.Tx, to uint64) (*model.ContinuitySegment, error) {
	raw, ok, err := tx.Ledger().Backend().Get(continuityKey(to))
	if err != nil || !ok {
		return nil, err
	}
	return decodeSegment(to, raw)
}

// computeSegment reads the roots between two checkpoints from the ledger
// and checks that they fold from one to the other.
func computeSegment(tx *store.Tx, from, to *model.Checkpoint) (*model.ContinuitySegment, error) {
	if to.Version <= from.Version {
		return nil, fmt.Errorf("core: checkpoints at %d and %d are out of order", from.Version, to.Version)
	}
	if to.Version-from.Version-1 > maxContinuityRoots {
		return nil, fmt.Errorf("core: %d versions between the checkpoints at %d and %d is more than one segment holds",
			to.Version-from.Version-1, from.Version, to.Version)
	}
	seg := &model.ContinuitySegment{FromVersion: from.Version, ToVersion: to.Version,
		Roots: make([]string, 0, to.Version-from.Version-1)}
	for v := from.Version + 1; v < to.Version; v++ {
		root, err := tx.RootAt(v)
		if err != nil {
			return nil, fmt.Errorf("core: the root at version %d, between the checkpoints at %d and %d: %w",
				v, from.Version, to.Version, err)
		}
		seg.Roots = append(seg.Roots, root)
	}
	if err := checkpoint.VerifyContinuitySegment(from, to, seg); err != nil {
		return nil, err
	}
	return seg, nil
}

// segmentFor returns the segment between two consecutive checkpoints: the
// one kept, or one computed from the roots still in the ledger.
func segmentFor(tx *store.Tx, from, to *model.Checkpoint) (*model.ContinuitySegment, error) {
	seg, err := storedSegment(tx, to.Version)
	if err != nil {
		return nil, err
	}
	if seg != nil {
		if seg.FromVersion != from.Version {
			return nil, fmt.Errorf("core: the continuity kept for version %d starts at %d, not at the checkpoint before it (%d)",
				to.Version, seg.FromVersion, from.Version)
		}
		return seg, nil
	}
	return computeSegment(tx, from, to)
}

// keepContinuity makes sure a segment is kept for every pair of
// consecutive checkpoints up to the one at version upTo, which must be a
// checkpoint. Missing segments are computed from the ledger, checked to
// fold, and written in one batch. Any failure returns an error and leaves
// the history as it is, so the caller reclaims nothing.
//
// The first reclaim of a record computes a segment for every pair since
// its first checkpoint: a root for every version of its history, 32 bytes
// each. Each pair is read under its own hold of the store, so checks and
// pages wait for one pair at a time rather than for the whole history.
// That is safe because the roots behind a checkpoint never change once
// written, and only a reclaim removes them; the caller holds reclaimMu, so
// no other reclaim runs between the holds. The batch is written under one
// more.
func (m *Monitor) keepContinuity(upTo uint64) (written, roots int, err error) {
	var list []*model.SignedCheckpoint
	if err := m.st.Do(func(tx *store.Tx) error {
		var err error
		list, err = readCheckpoints(tx, 0, false)
		return err
	}); err != nil {
		return 0, 0, err
	}
	end := -1
	for i, cp := range list {
		if cp.Checkpoint.Version == upTo {
			end = i
			break
		}
	}
	if end < 0 {
		return 0, 0, fmt.Errorf("core: no checkpoint is at version %d; history is only reclaimed behind a checkpoint", upTo)
	}
	var ops []ledger.BatchOp
	for i := 1; i <= end; i++ {
		from, to := &list[i-1].Checkpoint, &list[i].Checkpoint
		if err := m.st.Do(func(tx *store.Tx) error {
			seg, err := storedSegment(tx, to.Version)
			if err != nil {
				return err
			}
			if seg != nil {
				if seg.FromVersion != from.Version {
					return fmt.Errorf("core: the continuity kept for version %d starts at %d, not at %d", to.Version, seg.FromVersion, from.Version)
				}
				return nil
			}
			seg, err = computeSegment(tx, from, to)
			if err != nil {
				return fmt.Errorf("core: the continuity from the checkpoint at %d to the one at %d cannot be kept: %w", from.Version, to.Version, err)
			}
			raw, err := encodeSegment(seg)
			if err != nil {
				return err
			}
			ops = append(ops, ledger.BatchOp{Key: continuityKey(to.Version), Value: raw})
			roots += len(seg.Roots)
			return nil
		}); err != nil {
			return 0, 0, err
		}
	}
	if len(ops) == 0 {
		return 0, 0, nil
	}
	if err := m.st.Do(func(tx *store.Tx) error {
		return tx.Ledger().Backend().WriteBatch(ops)
	}); err != nil {
		return 0, 0, fmt.Errorf("core: keep the continuity between checkpoints: %w", err)
	}
	return len(ops), roots, nil
}

// Continuity returns the proof that the checkpoint at version to extends
// the one at version from, through every checkpoint between: the signed
// checkpoints and a segment for each consecutive pair. from and to are
// checkpoint versions; to 0 means the latest checkpoint. Segments for
// history already reclaimed are the ones kept; the rest are computed from
// the ledger.
func (m *Monitor) Continuity(p *auth.Principal, from, to uint64) (*model.Continuity, error) {
	if !p.Can(auth.PermCheckpoints) {
		return nil, fmt.Errorf("%s may not read the lineage", p.Acting)
	}
	out := &model.Continuity{Instance: m.opts.Name}
	err := m.st.Do(func(tx *store.Tx) error {
		list, err := readCheckpoints(tx, 0, false)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			return fmt.Errorf("no checkpoint has been issued yet")
		}
		if to == 0 {
			to = list[len(list)-1].Checkpoint.Version
		}
		start, end := -1, -1
		for i, cp := range list {
			switch cp.Checkpoint.Version {
			case from:
				start = i
			case to:
				end = i
			}
		}
		if from == to {
			end = start
		}
		if start < 0 {
			return fmt.Errorf("no checkpoint is at version %d", from)
		}
		if end < 0 {
			return fmt.Errorf("no checkpoint is at version %d", to)
		}
		if end < start {
			return fmt.Errorf("the checkpoint at version %d comes before the one at %d", to, from)
		}
		roots := 0
		out.Checkpoints = append(out.Checkpoints, list[start])
		for i := start + 1; i <= end; i++ {
			seg, err := segmentFor(tx, &list[i-1].Checkpoint, &list[i].Checkpoint)
			if err != nil {
				return err
			}
			roots += len(seg.Roots)
			if roots > maxContinuityRoots {
				return fmt.Errorf("the run holds more than %d roots; ask for it in parts, up to the checkpoint at version %d first",
					maxContinuityRoots, list[i-1].Checkpoint.Version)
			}
			out.Checkpoints = append(out.Checkpoints, list[i])
			out.Segments = append(out.Segments, *seg)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
