// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package model

import "encoding/json"

// Checkpoint is the monitor's external anchor: a signed statement that
// at this version the authenticated state had this root and this
// lineage head.
//
// A checkpoint is what a customer holds outside the system that
// produced it. The ledger's freshness guarantee is strong while the
// process runs, but a backend replayed from an old copy is a consistent
// history, just not the current one. A monitor that rolled its record
// back cannot produce a chain that reaches the version the customer
// already holds, and a customer's receipt of a checkpoint also bounds
// the enclave's clock claim against their own.
type Checkpoint struct {
	Instance string `json:"instance"`
	Version  uint64 `json:"version"`
	Root     string `json:"root"`
	// Head is the lineage-chain head at this version. The head commits
	// to every root before it, so a checkpoint carrying one anchors the
	// whole history rather than a single state.
	Head        string         `json:"head,omitempty"`
	IssuedAt    int64          `json:"issued_at"`
	Reason      string         `json:"reason"`
	ImageDigest string         `json:"image_digest,omitempty"`
	TxSeq       uint64         `json:"tx_seq"`
	Summary     map[string]any `json:"summary,omitempty"`
	// Previous names the checkpoint before this one, so the chain links
	// itself. A monitor that served two histories has to have signed two
	// chains, and the fork is visible in the links.
	Previous *CheckpointRef `json:"previous,omitempty"`
}

// CheckpointRef identifies one checkpoint by the state it attests.
type CheckpointRef struct {
	Version uint64 `json:"version"`
	Root    string `json:"root"`
}

// SignedCheckpoint is a checkpoint with its detached signature and the
// key that produced it.
type SignedCheckpoint struct {
	Checkpoint Checkpoint `json:"checkpoint"`
	KeyID      string     `json:"key_id"`
	Algorithm  string     `json:"alg"`
	Signature  string     `json:"signature"`
}

// EvidenceBundle is the exportable proof package for one row: the
// ledger entry, its inclusion (or absence) proof, the state it was read
// at, and the signed checkpoint that anchors that state.
//
// The signature covers every field except the signature itself, which
// is blanked rather than removed before hashing. A verifier that
// removes the field instead computes different bytes and rejects every
// bundle, which is why the browser verifier is exercised against a real
// bundle in CI.
type EvidenceBundle struct {
	Instance    string         `json:"instance"`
	Statement   string         `json:"statement"`
	Table       string         `json:"table"`
	PrimaryKey  []any          `json:"primary_key"`
	Present     bool           `json:"present"`
	Row         map[string]any `json:"row,omitempty"`
	LedgerKey   string         `json:"ledger_key"`
	LedgerValue string         `json:"ledger_value,omitempty"`
	// Path is the leaf position the proof is about: the keyed hash of
	// the ledger key. An offline verifier needs it because the mapping
	// from key to path is under the commitment key, which stays in the
	// enclave.
	Path       string            `json:"path"`
	Proof      string            `json:"proof"`
	Root       string            `json:"root"`
	Version    uint64            `json:"version"`
	IssuedAt   int64             `json:"issued_at"`
	Checkpoint *SignedCheckpoint `json:"checkpoint,omitempty"`
	// Bucket is the folded interval the bundle proves when it is held
	// inside the row rather than being the row: a minute kept in its
	// window's commitment (`reading_windows`), or a minute a report cites and
	// committed in its evidence (`reports`). A verifier finds it in the row
	// and requires it to be equal there. Absent for a bundle whose row is
	// the interval itself, which is every bundle before v0.1.41.
	Bucket    *Bucket `json:"bucket,omitempty"`
	KeyID     string  `json:"key_id"`
	Algorithm string  `json:"alg"`
	Signature string  `json:"signature"`
}

// Lineage is the audit artefact that needs no key at all: two anchors
// and the public roots between them. An auditor folds the earlier head
// forward with a pure function and requires it to arrive at the later
// one. A monitor that rewrote a root in between cannot reach the
// anchored head; doing so would be a preimage attack.
type Lineage struct {
	From  *SignedCheckpoint `json:"from"`
	To    *SignedCheckpoint `json:"to"`
	Roots []RootAt          `json:"roots"`
}

// RootAt is one version's root, as published for auditing.
type RootAt struct {
	Version uint64 `json:"version"`
	Root    string `json:"root"`
}

// Continuity proves that each checkpoint in a run extends the one before
// it: that the newer checkpoint's history contains the older checkpoint's
// state, unrewritten.
//
// Checkpoints are the signed checkpoints in version order, and Segments
// holds one segment for each consecutive pair. A segment is what lets a
// verifier recompute the newer checkpoint's lineage head from the older
// one's: the roots of every version strictly between the two. The older
// checkpoint supplies its own root and head, so nothing else is needed.
// The monitor keeps a segment for every pair of checkpoints before it
// reclaims the history behind the newer one, and serves it after.
type Continuity struct {
	Instance    string              `json:"instance"`
	Checkpoints []*SignedCheckpoint `json:"checkpoints"`
	Segments    []ContinuitySegment `json:"segments"`
}

// ContinuitySegment links the checkpoint at FromVersion to the one at
// ToVersion. Roots are the roots of versions FromVersion+1 to ToVersion-1,
// in order, hex-encoded.
type ContinuitySegment struct {
	FromVersion uint64   `json:"from_version"`
	ToVersion   uint64   `json:"to_version"`
	Roots       []string `json:"roots"`
}

// ReadingEvidence proves one raw reading.
//
// A reading is not a ledger row of its own. It is a leaf of its window's
// tree: the canonical JSON of the reading, hashed as an RFC 9162 leaf, with
// the path of sibling hashes up to the root. The root and the number of
// leaves are a row of the ledger (`reading_windows`), and Window is that row's
// evidence bundle: its inclusion proof, the monitor's signature and the
// checkpoint that anchors the state it was read at. So a reading is proven in
// two steps, both of which an auditor runs offline: the path folds the leaf to
// the root, and the bundle shows the root is in the anchored state.
//
// A reading recorded before v0.1.41 is a ledger row, and LedgerRow is that
// row's bundle instead.
type ReadingEvidence struct {
	Instance  string  `json:"instance"`
	ReadingID string  `json:"reading_id"`
	Reading   *Sample `json:"reading,omitempty"`
	// Leaf is the canonical encoding the tree commits to, base64.
	Leaf        string   `json:"leaf,omitempty"`
	Scheme      string   `json:"scheme,omitempty"`
	MonitorID   string   `json:"monitor_id,omitempty"`
	WindowStart int64    `json:"window_start,omitempty"`
	WindowWidth int64    `json:"window_width,omitempty"`
	Index       uint64   `json:"index"`
	Count       uint64   `json:"count"`
	Path        []string `json:"path,omitempty"`
	MerkleRoot  string   `json:"merkle_root,omitempty"`
	// Window is the evidence bundle of the window's commitment row.
	Window *EvidenceBundle `json:"window,omitempty"`
	// LedgerRow is the evidence bundle of a reading that is a row.
	LedgerRow *EvidenceBundle `json:"ledger_row,omitempty"`
}

// ReadingScheme names how a window commits to its readings: an RFC 9162
// tree over SHA-256 whose leaves are the canonical JSON of each reading, in
// the order the readings were taken (then by id).
const ReadingScheme = "rfc9162-sha256/canonical-json/v1"

// RowReader reads the typed columns of one row. The store's rows satisfy it
// as read from SQL; a verifier implements it over a row that has travelled
// in an evidence bundle.
type RowReader interface {
	Str(col string) string
	Int(col string) int64
	Uint(col string) uint64
	Bool(col string) bool
	Bytes(col string) []byte
}

// SampleFromRow derives the reading a `samples` row holds. It is the one
// derivation: the monitor uses it to show a reading recorded up to v0.1.40,
// and a verifier uses it to check that the reading shown is the row proven.
func SampleFromRow(row RowReader) Sample {
	s := Sample{
		ID: row.Str("id"), MonitorID: row.Str("monitor_id"),
		MonitorVersion: row.Uint("monitor_version"), ComponentID: row.Str("component_id"),
		ServiceID: row.Str("service_id"), Vantage: row.Str("vantage"),
		StartedAt: row.Int("started_at"), DurationMs: int(row.Int("duration_ms")),
		Verdict: row.Str("verdict"), FailedStep: row.Str("failed_step"),
		ErrorClass: row.Str("error_class"), Detail: row.Str("detail"),
		Manual: row.Bool("manual"), InMaintenance: row.Bool("in_maintenance"),
	}
	if raw := row.Bytes("steps"); len(raw) > 0 {
		_ = json.Unmarshal(raw, &s.Steps)
	}
	if raw := row.Bytes("captures"); len(raw) > 0 {
		_ = json.Unmarshal(raw, &s.Captures)
	}
	return s
}
