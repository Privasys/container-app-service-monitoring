// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	ledger "github.com/Privasys/immutable-ledger/ledger"

	"github.com/Privasys/container-app-service-monitoring/internal/auth"
	"github.com/Privasys/container-app-service-monitoring/internal/checkpoint"
	"github.com/Privasys/container-app-service-monitoring/internal/hours"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

// Anchors: signed checkpoints, evidence bundles and the lineage an
// auditor folds.
//
// Everything else in this service is verifiable from the inside. A
// checkpoint is what a customer holds on the outside, so a monitor
// restored from an old copy of its own storage cannot pass that state
// off as the current one. It is also what bounds the clock: the
// enclave's timestamps are its own assertion, but a checkpoint received
// and timestamped by the customer's own systems bounds them from
// outside, and that receipt costs nothing to keep.
//
// # Why checkpoints are not ledger rows
//
// The obvious design stores each checkpoint as a row like everything
// else. It cannot work: a checkpoint states the root at a version, and
// writing it would advance the version past the one it states, so every
// checkpoint would attest a state the monitor had already left. They
// therefore live beside the ledger, and the chain carries its own
// integrity: each names the version and root of the one before it, and
// all of them are signed. A monitor that served two histories has to
// have signed both, which is exactly what the chain check looks for.

// Checkpoint reasons.
const (
	ReasonScheduled = "scheduled"
	ReasonEvent     = "event"
	ReasonManual    = "manual"
	ReasonBootstrap = "bootstrap"
	ReasonReport    = "report"
)

// checkpointPrefix is the backend keyspace checkpoints live in, outside
// every prefix the ledger and its SQL layer use.
const checkpointPrefix = 'K'

func checkpointKey(version uint64) []byte {
	k := make([]byte, 0, 9)
	k = append(k, checkpointPrefix)
	return binary.BigEndian.AppendUint64(k, version)
}

// IssueCheckpoint signs the current state and records it.
func (m *Monitor) IssueCheckpoint(reason string) (*model.SignedCheckpoint, error) {
	var signed *model.SignedCheckpoint
	err := m.st.Do(func(tx *store.Tx) error {
		var err error
		signed, err = m.issueCheckpoint(tx, reason)
		return err
	})
	if err != nil {
		return nil, err
	}
	if signed == nil {
		return m.LatestCheckpoint()
	}
	return signed, nil
}

func (m *Monitor) issueCheckpoint(tx *store.Tx, reason string) (*model.SignedCheckpoint, error) {
	if halt, err := readHalt(tx); err != nil {
		return nil, err
	} else if halt != nil {
		return nil, ErrSigningHalted
	}
	root, version := tx.Root()
	previous, err := latestCheckpoint(tx)
	if err != nil {
		return nil, err
	}
	if previous != nil && previous.Checkpoint.Version == version {
		// The state has not moved. A checkpoint that repeats the previous
		// one is not more evidence.
		return nil, nil
	}

	summary, txSeq, err := m.checkpointSummary(tx)
	if err != nil {
		return nil, err
	}
	head, _, err := tx.HistoryHead()
	if err != nil {
		return nil, err
	}
	cp := model.Checkpoint{
		Instance: m.opts.Name, Version: version, Root: root, Head: head,
		IssuedAt: m.Now(), Reason: reason, ImageDigest: m.opts.ImageDigest,
		TxSeq: txSeq, Summary: summary,
	}
	if previous != nil {
		cp.Previous = &model.CheckpointRef{
			Version: previous.Checkpoint.Version, Root: previous.Checkpoint.Root,
		}
	}
	signed, err := checkpoint.Sign(m.mat.Signer, m.mat.KeyID, cp)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(signed)
	if err != nil {
		return nil, err
	}
	if err := tx.Ledger().Backend().WriteBatch([]ledger.BatchOp{
		{Key: checkpointKey(version), Value: body},
	}); err != nil {
		return nil, fmt.Errorf("core: record checkpoint: %w", err)
	}
	if m.opts.Published != nil {
		m.opts.Published(signed)
	}
	return signed, nil
}

// CheckpointAt returns the checkpoint signed at a version, or nil.
func (m *Monitor) CheckpointAt(version uint64) (*model.SignedCheckpoint, error) {
	var out *model.SignedCheckpoint
	err := m.st.Do(func(tx *store.Tx) error {
		raw, ok, err := tx.Ledger().Backend().Get(checkpointKey(version))
		if err != nil || !ok {
			return err
		}
		var sc model.SignedCheckpoint
		if err := json.Unmarshal(raw, &sc); err != nil {
			return err
		}
		out = &sc
		return nil
	})
	return out, err
}

// Version is the ledger's live version.
func (m *Monitor) Version() (uint64, error) {
	var v uint64
	err := m.st.Do(func(tx *store.Tx) error {
		_, v = tx.Root()
		return nil
	})
	return v, err
}

// evidenceCheckpointEvery bounds how often evidence asked for, by anyone,
// anonymous readers of a status page included, makes the monitor sign a
// checkpoint: at most once a round, ledger-wide.
const evidenceCheckpointEvery = int64(300)

// anchorForEvidence is the checkpoint a bundle carries: the latest one when
// it covers the current state or is less than a round old, and otherwise a
// new one. A bundle read at a later version than its checkpoint says so, and
// its reader compares it with a checkpoint they hold. While signing is
// halted, the latest one is used.
func (m *Monitor) anchorForEvidence(tx *store.Tx) (*model.SignedCheckpoint, error) {
	cp, _, err := m.anchorWithNote(tx)
	return cp, err
}

// anchorWithNote is anchorForEvidence, with a note saying why the
// checkpoint is not of the current state when it is not.
func (m *Monitor) anchorWithNote(tx *store.Tx) (*model.SignedCheckpoint, string, error) {
	latest, err := latestCheckpoint(tx)
	if err != nil {
		return nil, "", err
	}
	_, version := tx.Root()
	stale := func(why string) string {
		if latest == nil || latest.Checkpoint.Version == version {
			return ""
		}
		return fmt.Sprintf("%s: read at version %d, the latest checkpoint is version %d; compare it with a checkpoint you hold for version %d", why, version, latest.Checkpoint.Version, version)
	}
	if latest != nil && (latest.Checkpoint.Version == version || m.Now()-latest.Checkpoint.IssuedAt < evidenceCheckpointEvery) {
		return latest, stale("a checkpoint is signed at most once a round"), nil
	}
	signed, err := m.issueCheckpoint(tx, ReasonEvent)
	if errors.Is(err, ErrSigningHalted) {
		return latest, stale("signing is halted: the anchor refused a checkpoint as a fork"), nil
	}
	if err != nil {
		return nil, "", err
	}
	if signed != nil {
		return signed, "", nil
	}
	return latest, "", nil
}

// checkpointSummary describes the state a checkpoint covers. The ledger
// holds every app, and a checkpoint is the instance's, so the summary says
// nothing about any app: the last transaction's number across the ledger,
// the last round committed, the vantage and where the commitment key came
// from. It holds the store while every page waits, so it reads two rows.
func (m *Monitor) checkpointSummary(tx *store.Tx) (map[string]any, uint64, error) {
	all := tx.Unscoped()
	var seq uint64
	if row, err := all.QueryOne("SELECT seq FROM `transactions` ORDER BY seq DESC LIMIT 1"); err != nil {
		return nil, 0, err
	} else if row != nil {
		seq = row.Uint("seq")
	}
	var round int64
	if row, err := all.QueryOne("SELECT period_start, width_seconds FROM `rounds` WHERE app = '' ORDER BY period_start DESC LIMIT 1"); err != nil {
		return nil, 0, err
	} else if row != nil {
		round = row.Int("period_start") + row.Int("width_seconds") - hours.Round
	}
	return map[string]any{
		"transactions":        int64(seq),
		"last_round":          round,
		"vantage":             m.opts.Vantage,
		"commitment_key_from": m.opts.CommitmentSource,
	}, seq, nil
}

// LatestCheckpoint returns the most recent signed checkpoint.
func (m *Monitor) LatestCheckpoint() (*model.SignedCheckpoint, error) {
	var out *model.SignedCheckpoint
	err := m.st.Do(func(tx *store.Tx) error {
		var err error
		out, err = latestCheckpoint(tx)
		return err
	})
	return out, err
}

func latestCheckpoint(tx *store.Tx) (*model.SignedCheckpoint, error) {
	list, err := readCheckpoints(tx, 1, true)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return list[0], nil
}

// readCheckpoints scans the checkpoint keyspace. Versions are stored
// big-endian, so the scan is already in chain order.
func readCheckpoints(tx *store.Tx, limit int, newestFirst bool) ([]*model.SignedCheckpoint, error) {
	start := []byte{checkpointPrefix}
	end := []byte{checkpointPrefix + 1}
	var out []*model.SignedCheckpoint
	for {
		kvs, err := tx.Ledger().Backend().Scan(start, end, 256)
		if err != nil {
			return nil, fmt.Errorf("core: read checkpoints: %w", err)
		}
		if len(kvs) == 0 {
			break
		}
		for _, kv := range kvs {
			var sc model.SignedCheckpoint
			if err := json.Unmarshal(kv.Value, &sc); err != nil {
				return nil, fmt.Errorf("core: checkpoint record: %w", err)
			}
			out = append(out, &sc)
		}
		last := kvs[len(kvs)-1].Key
		start = append(append([]byte{}, last...), 0)
	}
	if newestFirst {
		for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
			out[i], out[j] = out[j], out[i]
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// Checkpoints returns the chain, newest first.
func (m *Monitor) Checkpoints(p *auth.Principal, limit int) ([]*model.SignedCheckpoint, error) {
	if !p.Can(auth.PermCheckpoints) {
		return nil, fmt.Errorf("%s may not read checkpoints", p.Acting)
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var out []*model.SignedCheckpoint
	err := m.st.Do(func(tx *store.Tx) error {
		var err error
		out, err = readCheckpoints(tx, limit, true)
		return err
	})
	return out, err
}

// VerificationKey is the public half of the signing key, published so a
// customer can verify what the monitor signs without asking the monitor.
func (m *Monitor) VerificationKey() (keyID, publicKey string) {
	return m.mat.KeyID, base64.StdEncoding.EncodeToString(m.mat.PublicKey())
}

// Evidence returns a row with the proof that it is part of the
// monitor's authenticated state, signed, and anchored to a checkpoint.
func (m *Monitor) Evidence(p *auth.Principal, table string, pk []any, statement string) (*model.EvidenceBundle, error) {
	if !p.Can(auth.PermProofs) {
		return nil, fmt.Errorf("%s may not fetch proofs", p.Acting)
	}
	var out *model.EvidenceBundle
	err := m.st.Do(func(tx *store.Tx) error {
		bundle, err := m.evidence(tx, table, pk, statement)
		out = bundle
		return err
	})
	return out, err
}

func (m *Monitor) evidence(tx *store.Tx, table string, pk []any, statement string) (*model.EvidenceBundle, error) {
	return m.evidenceOf(tx, table, pk, statement, nil)
}

// evidenceOf is evidence for a row that holds the interval named, which the
// bundle carries and its signature covers.
func (m *Monitor) evidenceOf(tx *store.Tx, table string, pk []any, statement string, interval *model.Bucket) (*model.EvidenceBundle, error) {
	// Anchor first. Issuing a checkpoint moves no version, so when one is
	// issued the state the row is read at is exactly the state it attests.
	// A request signs at most one checkpoint a round (anchorForEvidence), so
	// an anonymous reader cannot make the monitor sign at will.
	anchor, err := m.anchorForEvidence(tx)
	if err != nil {
		return nil, err
	}
	// Every table's key starts with the app: the row proven is this app's.
	key := append([]any{tx.App()}, pk...)
	verified, err := tx.SQL().VerifiedGet(table, key...)
	if err != nil {
		return nil, err
	}
	path, proof, err := tx.Prove(verified.Key)
	if err != nil {
		return nil, err
	}
	root, version := tx.Root()
	bundle := &model.EvidenceBundle{
		Instance: m.opts.Name, Statement: statement, Table: table, PrimaryKey: key,
		Present:   verified.Row != nil,
		LedgerKey: hex.EncodeToString(verified.Key),
		Path:      hex.EncodeToString(path[:]),
		Proof:     hex.EncodeToString(proof.Encode()),
		Root:      root, Version: version, IssuedAt: m.Now(),
	}
	if verified.Value != nil {
		bundle.LedgerValue = hex.EncodeToString(verified.Value)
	}
	if verified.Row != nil {
		bundle.Row = map[string]any{}
		for i, col := range columnsOf(table, len(verified.Row)) {
			bundle.Row[col] = verified.Row[i]
		}
	}
	bundle.Checkpoint = anchor
	bundle.Bucket = interval
	if err := checkpoint.SignBundle(m.mat.Signer, m.mat.KeyID, bundle); err != nil {
		return nil, err
	}
	return bundle, nil
}

func columnsOf(table string, n int) []string {
	if cols, ok := store.VerifiedColumns[table]; ok && len(cols) == n {
		return cols
	}
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("column_%d", i)
	}
	return out
}

// citingReport finds the newest report whose evidence holds an interval,
// or the named report. A report keeps the intervals it rests on in its own
// row, so they stay provable after the trace has aged past them.
func citingReport(tx *store.Tx, monitorID string, start, width int64, reportID string) (string, *model.Bucket, error) {
	where := ""
	if reportID != "" {
		where = "id = " + store.Lit(reportID)
	} else {
		mon, err := readMonitor(tx, monitorID)
		if err != nil || mon == nil {
			return "", nil, err
		}
		where = "service_id = " + store.Lit(mon.ServiceID) + " AND period_from < " + store.Lit(start+width) +
			" AND period_to > " + store.Lit(start-hours.Hour)
	}
	rows, err := tx.Query("SELECT id, evidence FROM `reports` WHERE " + tx.Mine() + " AND " + where + " ORDER BY generated_at DESC LIMIT 50")
	if err != nil {
		return "", nil, err
	}
	for _, row := range rows {
		var held []model.Bucket
		if err := json.Unmarshal(row.Bytes("evidence"), &held); err != nil {
			continue
		}
		for _, b := range held {
			if b.MonitorID == monitorID && b.Start <= start && start+width <= b.Start+b.Width {
				out := b
				if b.Start != start || b.Width != width {
					// The part of a cited stretch asked about.
					rounds := int((width + hours.Round - 1) / hours.Round)
					out.Start, out.Width = start, width
					if b.Verdict == model.VerdictDown {
						out.Up, out.Down = 0, rounds
					} else {
						out.Up, out.Down = rounds, 0
					}
				}
				return row.Str("id"), &out, nil
			}
		}
	}
	return "", nil, nil
}

// Lineage returns the current chain head with the proof that binds it
// to the live root.
func (m *Monitor) Lineage(p *auth.Principal) (*LineageStatus, error) {
	if !p.Can(auth.PermCheckpoints) {
		return nil, fmt.Errorf("%s may not read the lineage", p.Acting)
	}
	out := &LineageStatus{}
	err := m.st.Do(func(tx *store.Tx) error {
		out.Enabled = tx.HistoryEnabled()
		root, version := tx.Root()
		out.Root, out.Version = root, version
		if !out.Enabled {
			return nil
		}
		head, headVersion, err := tx.HistoryHead()
		if err != nil {
			return err
		}
		out.Head, out.HeadVersion = head, headVersion
		path, proof, err := tx.HistoryKeyProof()
		if err != nil {
			return err
		}
		out.Path = hex.EncodeToString(path[:])
		out.Proof = hex.EncodeToString(proof.Encode())
		return nil
	})
	return out, err
}

// LineageStatus is the chain head and its binding to the live root.
type LineageStatus struct {
	Enabled     bool   `json:"enabled"`
	Root        string `json:"root"`
	Version     uint64 `json:"version"`
	Head        string `json:"head,omitempty"`
	HeadVersion uint64 `json:"head_version,omitempty"`
	Path        string `json:"path,omitempty"`
	Proof       string `json:"proof,omitempty"`
}

// RootsBetween publishes the roots an auditor folds. Roots are not
// secret: folding them needs no key at all, which is why this is the
// check an auditor actually runs.
func (m *Monitor) RootsBetween(p *auth.Principal, from, to uint64) ([]model.RootAt, error) {
	if !p.Can(auth.PermCheckpoints) {
		return nil, fmt.Errorf("%s may not read the lineage", p.Acting)
	}
	if to < from {
		return nil, fmt.Errorf("the range ends before it starts")
	}
	if to-from > 100_000 {
		return nil, fmt.Errorf("the range is too wide; ask for it in parts")
	}
	var out []model.RootAt
	err := m.st.Do(func(tx *store.Tx) error {
		for v := from + 1; v <= to; v++ {
			root, err := tx.RootAt(v)
			if err != nil {
				return fmt.Errorf("core: root at version %d: %w", v, err)
			}
			out = append(out, model.RootAt{Version: v, Root: root})
		}
		return nil
	})
	return out, err
}
