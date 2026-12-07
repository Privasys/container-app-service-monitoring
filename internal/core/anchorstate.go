// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	ledger "github.com/Privasys/immutable-ledger/ledger"

	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

// The anchor's state, as the ledger keeps it.
//
// "Anchor seen" is a row of the instance's registry, written in a commit of
// its own the first time the control plane accepts a checkpoint. From then
// on the monitor refuses to start without reading the anchor back: an
// attacker who could make the anchor unreachable must not thereby switch
// the rollback check off.
//
// A signing halt is kept beside the ledger, like the checkpoints: when the
// anchor refuses a checkpoint as a fork, the monitor signs nothing more until
// an operator clears the halt (MONITOR_ANCHOR_CLEAR_HALT, see
// docs/operations.md). It is ledger-wide: no app's monitor signs either.

const anchorSeenKey = "anchor.seen"

// AnchorSeen is when the control plane first accepted a checkpoint.
type AnchorSeen struct {
	Version uint64 `json:"version"`
	At      int64  `json:"at"`
}

// AnchorSeen reads whether the control plane ever accepted a checkpoint.
func (m *Monitor) AnchorSeen() (*AnchorSeen, error) {
	if m.App() != "" {
		return nil, errNotTheInstance
	}
	var out *AnchorSeen
	err := m.st.Do(func(tx *store.Tx) error {
		var seen AnchorSeen
		ok, err := registryGet(tx, anchorSeenKey, &seen)
		if err != nil || !ok {
			return err
		}
		out = &seen
		return nil
	})
	return out, err
}

// RecordAnchorSeen writes, once, that the control plane holds the monitor's
// checkpoints, with a runtime event saying so. Only the instance does.
func (m *Monitor) RecordAnchorSeen(version uint64) error {
	if m.App() != "" {
		return errNotTheInstance
	}
	if seen, err := m.AnchorSeen(); err != nil || seen != nil {
		return err
	}
	id, err := NewID("evt")
	if err != nil {
		return err
	}
	now := m.Now()
	put, err := registryPut(anchorSeenKey, AnchorSeen{Version: version, At: now})
	if err != nil {
		return err
	}
	return m.st.Do(func(tx *store.Tx) error {
		_, err := m.commit(tx, model.Envelope{
			Kind: model.KindRuntimeEvent, ObjectIDs: []string{id},
			Author: model.SystemAuthor(), Timestamp: now,
			Message: "Record that the control plane anchors the checkpoints",
		}, []model.WriteOp{put, {
			Table: "runtime_events", Key: map[string]any{"id": id},
			Values: map[string]any{
				"kind": "anchor", "at_time": now, "image_digest": clip(m.opts.ImageDigest, 160),
				"detail": fmt.Sprintf("The control plane accepted the checkpoint at version %d: from now on the monitor does not start without reading its anchor back", version),
			},
		}})
		return err
	})
}

// haltKey is where a signing halt is kept, outside every prefix the ledger,
// its SQL layer and the checkpoints use.
var haltKey = []byte{'A', 'h'}

// SigningHalt says why the monitor stopped signing checkpoints.
type SigningHalt struct {
	Version uint64 `json:"version"`
	Root    string `json:"root"`
	Reason  string `json:"reason"`
	At      int64  `json:"at"`
}

// ErrSigningHalted is returned for a checkpoint asked for while signing is
// halted.
var ErrSigningHalted = errors.New("core: signing is halted: the anchor refused a checkpoint as a fork, and an operator has to clear it")

// HaltSigning stops all signing of checkpoints, ledger-wide, until an
// operator clears it.
func (m *Monitor) HaltSigning(sc *model.SignedCheckpoint, reason string) error {
	h := SigningHalt{Reason: reason, At: m.Now()}
	if sc != nil {
		h.Version, h.Root = sc.Checkpoint.Version, sc.Checkpoint.Root
	}
	raw, _ := json.Marshal(h)
	return m.st.Do(func(tx *store.Tx) error {
		return tx.Ledger().Backend().WriteBatch([]ledger.BatchOp{{Key: haltKey, Value: raw}})
	})
}

// Halt returns the signing halt in force, or nil.
func (m *Monitor) Halt() (*SigningHalt, error) {
	var out *SigningHalt
	err := m.st.Do(func(tx *store.Tx) error {
		var err error
		out, err = readHalt(tx)
		return err
	})
	return out, err
}

func readHalt(tx *store.Tx) (*SigningHalt, error) {
	raw, ok, err := tx.Ledger().Backend().Get(haltKey)
	if err != nil || !ok {
		return nil, err
	}
	var h SigningHalt
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, err
	}
	return &h, nil
}

// ClearHalt lifts a signing halt, when the operator names the version of the
// checkpoint that was refused, and records that it was done.
func (m *Monitor) ClearHalt(version uint64) error {
	h, err := m.Halt()
	if err != nil || h == nil {
		return err
	}
	if h.Version != version {
		return fmt.Errorf("core: the halt is for the checkpoint at version %d, not %d", h.Version, version)
	}
	if err := m.st.Do(func(tx *store.Tx) error {
		return tx.Ledger().Backend().WriteBatch([]ledger.BatchOp{{Key: haltKey, Delete: true}})
	}); err != nil {
		return err
	}
	return m.RecordRuntimeEvent("anchor_halt_cleared", fmt.Sprintf(
		"An operator cleared the signing halt the anchor's refusal of the checkpoint at version %d (root %s) caused at %s",
		h.Version, h.Root, time.Unix(h.At, 0).UTC().Format(time.RFC3339)))
}
