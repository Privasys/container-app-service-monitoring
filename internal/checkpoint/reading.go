// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package checkpoint

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"github.com/Privasys/container-app-service-monitoring/internal/canon"
	"github.com/Privasys/container-app-service-monitoring/internal/merkle"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// One reading's proof, verified from nothing but its bytes and a public key.
//
// The path is arithmetic: the leaf hashes to the claimed root or it does
// not. What ties that root to the monitor's record is the hour's commitment
// row, which is verified like any other row: its inclusion proof, the
// monitor's signature over the bundle, and the checkpoint that anchors the
// state.

// VerifyReadingPath checks that the reading is the leaf the path folds into
// the root the evidence names.
func VerifyReadingPath(ev *model.ReadingEvidence) error {
	if ev.Scheme != model.ReadingScheme {
		return fmt.Errorf("reading: unknown commitment scheme %q", ev.Scheme)
	}
	leaf, err := base64.StdEncoding.DecodeString(ev.Leaf)
	if err != nil {
		return fmt.Errorf("reading: leaf: %w", err)
	}
	var s model.Sample
	if err := json.Unmarshal(leaf, &s); err != nil {
		return fmt.Errorf("reading: the leaf is not a reading: %w", err)
	}
	if canonical, err := canon.Marshal(s); err != nil || !bytes.Equal(canonical, leaf) {
		return errors.New("reading: the leaf is not in canonical form")
	}
	if s.ID != ev.ReadingID || s.MonitorID != ev.MonitorID {
		return errors.New("reading: the leaf is a different reading from the one claimed")
	}
	if s.StartedAt < ev.HourStart || s.StartedAt >= ev.HourStart+3600 || ev.HourStart%3600 != 0 {
		return errors.New("reading: the reading was not taken in the hour claimed")
	}
	if ev.Reading != nil {
		shown, err := canon.Marshal(*ev.Reading)
		if err != nil || !bytes.Equal(shown, leaf) {
			return errors.New("reading: the reading shown is not the leaf committed")
		}
	}
	root, err := parseHash32(ev.MerkleRoot)
	if err != nil {
		return fmt.Errorf("reading: root: %w", err)
	}
	path := make([]merkle.Hash, 0, len(ev.Path))
	for _, p := range ev.Path {
		h, err := parseHash32(p)
		if err != nil {
			return fmt.Errorf("reading: path: %w", err)
		}
		path = append(path, h)
	}
	if !merkle.Verify(merkle.LeafHash(leaf), ev.Index, ev.Count, path, root) {
		return errors.New("reading: the path does not fold the reading into the root")
	}
	return nil
}

// VerifyReadingCommitment checks that the root and the count are the ones
// the hour's commitment row holds.
func VerifyReadingCommitment(ev *model.ReadingEvidence) error {
	b := ev.Hour
	if b == nil {
		return errors.New("reading: the evidence carries no commitment for the hour")
	}
	if b.Table != "reading_hours" || !b.Present || b.Row == nil {
		return errors.New("reading: the bundle is not a present commitment row")
	}
	if rowString(b.Row["monitor_id"]) != ev.MonitorID {
		return errors.New("reading: the commitment is for another check")
	}
	if n, ok := rowInt(b.Row["hour_start"]); !ok || n != ev.HourStart {
		return errors.New("reading: the commitment is for another hour")
	}
	if rowString(b.Row["merkle_root"]) != ev.MerkleRoot {
		return errors.New("reading: the commitment holds a different root")
	}
	if n, ok := rowInt(b.Row["reading_count"]); !ok || n < 0 || uint64(n) != ev.Count {
		return errors.New("reading: the commitment holds a different count")
	}
	if rowString(b.Row["scheme"]) != ev.Scheme {
		return errors.New("reading: the commitment uses a different scheme")
	}
	return nil
}

// VerifyReading runs every check a reading's evidence admits, including the
// bundle behind it and its anchor.
func VerifyReading(pub ed25519.PublicKey, ev *model.ReadingEvidence) error {
	bundle := ev.Hour
	if ev.LedgerRow != nil {
		bundle = ev.LedgerRow
		if bundle.Table != "samples" || !bundle.Present || rowString(bundle.Row["id"]) != ev.ReadingID {
			return errors.New("reading: the row is not the reading claimed")
		}
	} else {
		if err := VerifyReadingPath(ev); err != nil {
			return err
		}
		if err := VerifyReadingCommitment(ev); err != nil {
			return err
		}
	}
	if err := VerifyBundleProof(bundle); err != nil {
		return err
	}
	if err := VerifyBundleSignature(pub, bundle); err != nil {
		return err
	}
	if bundle.Checkpoint == nil {
		return errors.New("reading: the bundle carries no checkpoint")
	}
	if err := VerifyCheckpoint(pub, bundle.Checkpoint); err != nil {
		return err
	}
	return VerifyBundleAgainstCheckpoint(bundle, &bundle.Checkpoint.Checkpoint)
}

func parseHash32(s string) (merkle.Hash, error) {
	var out merkle.Hash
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

// A bundle's row holds Go values when it is built and JSON values when it
// has travelled; both read the same here.
func rowString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []byte:
		return string(t)
	}
	return ""
}

func rowInt(v any) (int64, bool) {
	switch t := v.(type) {
	case int64:
		return t, true
	case int:
		return int64(t), true
	case uint64:
		if t > math.MaxInt64 {
			return 0, false
		}
		return int64(t), true
	case float64:
		if t != math.Trunc(t) {
			return 0, false
		}
		return int64(t), true
	case json.Number:
		n, err := t.Int64()
		return n, err == nil
	}
	return 0, false
}
