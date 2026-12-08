// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core

import (
	"encoding/json"
	"fmt"
	"sort"

	"github.com/Privasys/container-app-service-monitoring/internal/auth"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

// MaxPredecessorSpan bounds the versions one answer about a converted record
// spans.
const MaxPredecessorSpan = 200_000

// Predecessor is what is kept of a record converted from an earlier version:
// its last signed checkpoint, the checkpoint signed at the conversion over its
// final state, and, from a checkpoint the reader holds, the continuity to the
// last one, as the old record kept it. A reader holding any checkpoint of the
// old record checks, with monitor-verify continuity --from, that the record
// converted is the history that checkpoint belongs to.
type Predecessor struct {
	Record       string            `json:"record"`
	Source       string            `json:"source"`
	FinalVersion uint64            `json:"final_version"`
	FinalRoot    string            `json:"final_root"`
	ConvertedAt  int64             `json:"converted_at"`
	Last         json.RawMessage   `json:"last_checkpoint,omitempty"`
	AtConversion json.RawMessage   `json:"conversion_checkpoint,omitempty"`
	Continuity   *model.Continuity `json:"continuity,omitempty"`
}

// Predecessors lists what is kept of the records converted into this app's
// part of the ledger, each with its continuity from the checkpoint at version
// from (0: from its last checkpoint only).
func (m *Monitor) Predecessors(p *auth.Principal, from uint64, maxSpan uint64) ([]Predecessor, error) {
	if !p.Can(auth.PermCheckpoints) {
		return nil, fmt.Errorf("%s may not read the lineage", p.Acting)
	}
	var out []Predecessor
	err := m.st.Do(func(tx *store.Tx) error {
		rows, err := tx.Query("SELECT * FROM `predecessors` WHERE " + tx.Mine() + " ORDER BY record")
		if err != nil {
			return err
		}
		for _, row := range rows {
			pr := Predecessor{
				Record: row.Str("record"), Source: row.Str("source"),
				FinalVersion: row.Uint("final_version"), FinalRoot: row.Str("final_root"),
				ConvertedAt: row.Int("converted_at"),
			}
			if b := row.Bytes("checkpoint"); len(b) > 0 {
				pr.Last = json.RawMessage(b)
			}
			if b := row.Bytes("conversion_checkpoint"); len(b) > 0 {
				pr.AtConversion = json.RawMessage(b)
			}
			if from > 0 {
				c, err := predecessorContinuity(tx, pr.Record, from, maxSpan)
				if err != nil {
					return fmt.Errorf("%s: %w", pr.Record, err)
				}
				pr.Continuity = c
			}
			out = append(out, pr)
		}
		return nil
	})
	return out, err
}

// predecessorContinuity rebuilds, from predecessor_history, the continuity
// the old record kept from its checkpoint at version from to its last one:
// the form monitor-verify continuity reads.
func predecessorContinuity(tx *store.Tx, record string, from, maxSpan uint64) (*model.Continuity, error) {
	rows, err := tx.Query("SELECT kind, version, part, data FROM `predecessor_history` WHERE " + tx.Mine() +
		" AND record = " + store.Lit(record) + " AND version >= " + store.Lit(from) + " ORDER BY kind, version, part")
	if err != nil {
		return nil, err
	}
	type key struct {
		kind    string
		version uint64
	}
	values := map[key][]byte{}
	var order []key
	for _, row := range rows {
		k := key{row.Str("kind"), row.Uint("version")}
		if _, ok := values[k]; !ok {
			order = append(order, k)
		}
		values[k] = append(values[k], row.Bytes("data")...)
	}
	out := &model.Continuity{}
	var last uint64
	for _, k := range order {
		if k.kind != "K" {
			continue
		}
		var sc model.SignedCheckpoint
		if err := json.Unmarshal(values[k], &sc); err != nil {
			return nil, fmt.Errorf("the kept checkpoint at version %d: %w", k.version, err)
		}
		out.Checkpoints = append(out.Checkpoints, &sc)
		out.Instance = sc.Checkpoint.Instance
		last = max(last, sc.Checkpoint.Version)
	}
	if len(out.Checkpoints) == 0 || out.Checkpoints[0].Checkpoint.Version != from {
		return nil, fmt.Errorf("the old record kept no checkpoint at version %d", from)
	}
	if maxSpan == 0 || maxSpan > MaxPredecessorSpan {
		maxSpan = MaxPredecessorSpan
	}
	if last-from > maxSpan {
		return nil, fmt.Errorf("ask for a narrower range: one answer covers at most %d versions", maxSpan)
	}
	sort.Slice(out.Checkpoints, func(i, j int) bool {
		return out.Checkpoints[i].Checkpoint.Version < out.Checkpoints[j].Checkpoint.Version
	})
	for _, k := range order {
		if k.kind != "L" || k.version <= from {
			continue
		}
		seg, err := decodeSegment(k.version, values[k])
		if err != nil {
			return nil, err
		}
		if seg.FromVersion < from {
			continue
		}
		out.Segments = append(out.Segments, *seg)
	}
	return out, nil
}
