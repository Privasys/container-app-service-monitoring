// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package checkpoint

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"

	ledger "github.com/Privasys/immutable-ledger/ledger"

	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// Continuity: proof that a newer checkpoint extends an older one.
//
// Every commit to the ledger extends its history chain:
//
//	head_v = SHA-256("immutable-ledger:history:v1" ‖ head_{v-1} ‖ root_{v-1} ‖ v)
//
// and the head is a leaf of the tree, so root_v commits to head_v, which
// commits to every root before it. A checkpoint signs its version, root
// and head together.
//
// Given checkpoint A (version a, root_a, head_a) and checkpoint B (version
// b > a, head_b), the roots of the versions strictly between them are
// enough to recompute head_b from head_a: start from head_a and root_a,
// and link once per version up to b. If the result is head_b, then the
// history B signs is A's history (head_a, which commits to everything up
// to a, and root_a at version a) followed by exactly those roots. That is
// what a consistency proof in the sense of RFC 9162 establishes, for a
// hash chain rather than a Merkle tree: the older state is a prefix of the
// newer history. A B whose history differs from A's at or before version
// a, or a segment with any root changed, folds to a different head; making
// it fold to head_b anyway would need a SHA-256 preimage or collision.
//
// The fold needs no key and no trust in the segment. What ties each head
// to its checkpoint is the monitor's signature over the checkpoint; the
// binding of the head into the root is a keyed leaf, checkable only with
// the commitment key, which is why the signature carries the head.

// FoldSegment recomputes the lineage head at version to from the head and
// root at version from and the roots strictly between.
func FoldSegment(fromHead, fromRoot ledger.Hash, from, to uint64, between []ledger.Hash) (ledger.Hash, error) {
	if to <= from {
		return ledger.Hash{}, fmt.Errorf("continuity: the segment runs from version %d to %d, not forwards", from, to)
	}
	if to-from-1 != uint64(len(between)) {
		return ledger.Hash{}, fmt.Errorf("continuity: %d roots from version %d to %d, need %d", len(between), from, to, to-from-1)
	}
	head, prevRoot := fromHead, fromRoot
	for v := from + 1; v <= to; v++ {
		head = ledger.HistoryLink(head, prevRoot, v)
		if v < to {
			prevRoot = between[v-from-1]
		}
	}
	return head, nil
}

// VerifyContinuitySegment checks that seg proves to extends from: the
// segment names both checkpoints' versions, and folding its roots from
// from's head and root arrives at to's head. The checkpoints' signatures
// are checked separately (VerifyContinuity does both).
func VerifyContinuitySegment(from, to *model.Checkpoint, seg *model.ContinuitySegment) error {
	if seg.FromVersion != from.Version || seg.ToVersion != to.Version {
		return fmt.Errorf("continuity: the segment runs from version %d to %d, the checkpoints are at %d and %d",
			seg.FromVersion, seg.ToVersion, from.Version, to.Version)
	}
	if to.Version <= from.Version {
		return fmt.Errorf("continuity: the checkpoint at version %d comes after the one at %d", from.Version, to.Version)
	}
	fromHead, err := parseHash32(from.Head)
	if err != nil {
		return fmt.Errorf("continuity: the checkpoint at version %d carries no lineage head: %w", from.Version, err)
	}
	fromRoot, err := parseHash32(from.Root)
	if err != nil {
		return fmt.Errorf("continuity: the root of the checkpoint at version %d: %w", from.Version, err)
	}
	want, err := parseHash32(to.Head)
	if err != nil {
		return fmt.Errorf("continuity: the checkpoint at version %d carries no lineage head: %w", to.Version, err)
	}
	between := make([]ledger.Hash, len(seg.Roots))
	for i, r := range seg.Roots {
		h, err := parseHash32(r)
		if err != nil {
			return fmt.Errorf("continuity: the root of version %d: %w", from.Version+1+uint64(i), err)
		}
		between[i] = ledger.Hash(h)
	}
	got, err := FoldSegment(ledger.Hash(fromHead), ledger.Hash(fromRoot), from.Version, to.Version, between)
	if err != nil {
		return err
	}
	if got != ledger.Hash(want) {
		return fmt.Errorf("continuity: the history from version %d does not reach the head the checkpoint at version %d signs; it does not extend the earlier checkpoint",
			from.Version, to.Version)
	}
	return nil
}

// VerifyContinuity checks a run of checkpoints and the segments between
// them: every checkpoint is signed by pub, by the same instance, in
// strictly increasing version order, each names the one before it when it
// names one, and each segment proves the next checkpoint extends the one
// before. It returns the last checkpoint, the one the run reaches.
//
// An auditor who holds an earlier checkpoint also checks that the run
// starts at it (see SameCheckpoint).
func VerifyContinuity(pub ed25519.PublicKey, c *model.Continuity) (*model.SignedCheckpoint, error) {
	if c == nil || len(c.Checkpoints) == 0 {
		return nil, errors.New("continuity: no checkpoints")
	}
	if len(c.Segments) != len(c.Checkpoints)-1 {
		return nil, fmt.Errorf("continuity: %d checkpoints need %d segments, the proof has %d",
			len(c.Checkpoints), len(c.Checkpoints)-1, len(c.Segments))
	}
	for i, sc := range c.Checkpoints {
		if sc == nil {
			return nil, fmt.Errorf("continuity: checkpoint %d is missing", i)
		}
		if err := VerifyCheckpoint(pub, sc); err != nil {
			return nil, fmt.Errorf("continuity: the checkpoint at version %d: %w", sc.Checkpoint.Version, err)
		}
		if sc.Checkpoint.Instance != c.Checkpoints[0].Checkpoint.Instance {
			return nil, fmt.Errorf("continuity: the checkpoint at version %d is from another instance", sc.Checkpoint.Version)
		}
		if i == 0 {
			continue
		}
		prev, cur := &c.Checkpoints[i-1].Checkpoint, &sc.Checkpoint
		if cur.Version <= prev.Version {
			return nil, fmt.Errorf("continuity: the checkpoint at version %d follows the one at %d; they are out of order",
				cur.Version, prev.Version)
		}
		if cur.Previous != nil && (cur.Previous.Version != prev.Version || cur.Previous.Root != prev.Root) {
			return nil, fmt.Errorf("continuity: the checkpoint at version %d names version %d as its predecessor, not %d",
				cur.Version, cur.Previous.Version, prev.Version)
		}
		if err := VerifyContinuitySegment(prev, cur, &c.Segments[i-1]); err != nil {
			return nil, err
		}
	}
	return c.Checkpoints[len(c.Checkpoints)-1], nil
}

// SameCheckpoint reports whether two signed checkpoints state the same
// thing: the same instance, version, root and head.
func SameCheckpoint(a, b *model.Checkpoint) bool {
	return a.Instance == b.Instance && a.Version == b.Version && a.Root == b.Root && a.Head == b.Head
}

// parseHash32 decodes a hex-encoded 32-byte hash.
func parseHash32(s string) (ledger.Hash, error) {
	var out ledger.Hash
	raw, err := hex.DecodeString(s)
	if err != nil {
		return out, err
	}
	if len(raw) != 32 {
		return out, fmt.Errorf("expected 32 bytes, got %d", len(raw))
	}
	copy(out[:], raw)
	return out, nil
}
