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
	"strconv"

	"github.com/Privasys/container-app-service-monitoring/internal/canon"
	"github.com/Privasys/container-app-service-monitoring/internal/merkle"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// One reading's proof, verified from nothing but its bytes and a public key.
//
// The path is arithmetic: the leaf hashes to the claimed root or it does
// not. What ties that root to the monitor's record is the window's commitment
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
	if ev.WindowWidth < 60 || ev.WindowWidth > 3600 || 3600%ev.WindowWidth != 0 || ev.WindowStart%60 != 0 ||
		s.StartedAt < ev.WindowStart || s.StartedAt >= ev.WindowStart+ev.WindowWidth {
		return errors.New("reading: the reading was not taken in the window claimed")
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
// the window's commitment row holds.
func VerifyReadingCommitment(ev *model.ReadingEvidence) error {
	b := ev.Window
	if b == nil {
		return errors.New("reading: the evidence carries no commitment for the window")
	}
	if b.Table != "reading_windows" || !b.Present || b.Row == nil {
		return errors.New("reading: the bundle is not a present commitment row")
	}
	if rowString(b.Row["monitor_id"]) != ev.MonitorID {
		return errors.New("reading: the commitment is for another check")
	}
	if n, ok := rowInt(b.Row["window_start"]); !ok || n != ev.WindowStart {
		return errors.New("reading: the commitment is for another window")
	}
	if n, ok := rowInt(b.Row["width_seconds"]); !ok || n != ev.WindowWidth {
		return errors.New("reading: the commitment is for a window of another width")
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

// VerifyReadingRow checks the evidence of a reading recorded up to v0.1.40,
// which is proven as its `samples` row: the row is that reading, of the
// check claimed, and the reading shown, when there is one, is exactly what
// the row holds. Evidence that carries a row and the fields of a window's
// commitment as well is refused, so a file cannot pair a genuine row with
// a reading proven some other way. The row's bundle is checked separately.
func VerifyReadingRow(ev *model.ReadingEvidence) error {
	b := ev.LedgerRow
	if b == nil {
		return errors.New("reading: the evidence carries no row")
	}
	if ev.Leaf != "" || ev.Scheme != "" || ev.WindowStart != 0 || ev.WindowWidth != 0 || ev.Index != 0 || ev.Count != 0 ||
		len(ev.Path) != 0 || ev.MerkleRoot != "" || ev.Window != nil {
		return errors.New("reading: the evidence carries both a row and a window's commitment; a reading is proven one way only")
	}
	if b.Table != "samples" || !b.Present || b.Row == nil {
		return errors.New("reading: the bundle is not a present reading row")
	}
	row, err := travelledRow(b.Row)
	if err != nil {
		return err
	}
	derived := model.SampleFromRow(row)
	if derived.ID == "" || derived.ID != ev.ReadingID {
		return errors.New("reading: the row is not the reading claimed")
	}
	if derived.MonitorID != ev.MonitorID {
		return errors.New("reading: the row is a reading of another check")
	}
	if ev.Reading != nil {
		shown, err := canon.Marshal(*ev.Reading)
		if err != nil {
			return fmt.Errorf("reading: the reading shown: %w", err)
		}
		held, err := canon.Marshal(derived)
		if err != nil {
			return fmt.Errorf("reading: the row: %w", err)
		}
		if !bytes.Equal(shown, held) {
			return errors.New("reading: the reading shown is not the row proven")
		}
	}
	return nil
}

// VerifyReading runs every check a reading's evidence admits, including the
// bundle behind it and its anchor.
func VerifyReading(pub ed25519.PublicKey, ev *model.ReadingEvidence) error {
	bundle := ev.Window
	if ev.LedgerRow != nil {
		bundle = ev.LedgerRow
		if err := VerifyReadingRow(ev); err != nil {
			return err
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

// bundleRow reads a row in the form it has after travelling as JSON:
// numbers as json.Number, and byte columns as base64 strings, which is how
// JSON carries them.
type bundleRow map[string]any

// travelledRow puts a bundle's row in its travelled form, whether it has
// travelled or was just built (when its byte columns are still bytes), so
// both read the same.
func travelledRow(row map[string]any) (bundleRow, error) {
	raw, err := json.Marshal(row)
	if err != nil {
		return nil, fmt.Errorf("reading: the row: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out bundleRow
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("reading: the row: %w", err)
	}
	return out, nil
}

func (r bundleRow) Str(col string) string {
	switch v := r[col].(type) {
	case string:
		return v
	case nil:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

func (r bundleRow) Int(col string) int64 {
	n, _ := rowInt(r[col])
	return n
}

func (r bundleRow) Uint(col string) uint64 {
	if v, ok := r[col].(json.Number); ok {
		if n, err := strconv.ParseUint(v.String(), 10, 64); err == nil {
			return n
		}
	}
	return 0
}

func (r bundleRow) Bool(col string) bool {
	if v, ok := r[col].(bool); ok {
		return v
	}
	return r.Int(col) != 0
}

func (r bundleRow) Bytes(col string) []byte {
	v, ok := r[col].(string)
	if !ok {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return nil
	}
	return raw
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
