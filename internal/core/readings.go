// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core

import (
	"encoding/json"
	"fmt"

	ledger "github.com/Privasys/immutable-ledger/ledger"

	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

// The detection counters.
//
// A check's run of identical readings moves with every reading, and only
// a change of what its state says is a ledger write (see detect). The run
// itself is working state, not evidence: it lives in a keyspace of the
// backend beside the ledger, outside every prefix the ledger, its SQL layer
// and the checkpoints use, keyed by app so one app's counters are never
// another's.
//
//	'R' 0x03 ‖ app ‖ 0x00 ‖ subject   the counters, JSON
//
// Nothing else is kept there since v0.2.0: readings are not stored one by
// one any more, and the round commits what they add up to.
const readingsPrefix = 'R'

const tagWorking = 0x03

func workingPrefix(app string) []byte {
	k := []byte{readingsPrefix, tagWorking}
	k = append(k, app...)
	return append(k, 0)
}

func workingKey(app, subject string) []byte {
	return append(workingPrefix(app), subject...)
}

// workingState is what detection counts between transitions. The verdict,
// its start and the incident are ledger state and change rarely; the run of
// identical readings changes with every reading, so it lives here.
type workingState struct {
	Raw         string `json:"raw"`
	Consecutive int    `json:"consecutive"`
	UpdatedAt   int64  `json:"updated_at"`
}

// writeWorking writes the counters a tick moved, in one batch.
func writeWorking(tx *store.Tx, working map[string]workingState) error {
	if len(working) == 0 {
		return nil
	}
	ops := make([]ledger.BatchOp, 0, len(working))
	for subject, w := range working {
		raw, err := json.Marshal(w)
		if err != nil {
			return err
		}
		ops = append(ops, ledger.BatchOp{Key: workingKey(tx.App(), subject), Value: raw})
	}
	if err := tx.Ledger().Backend().WriteBatch(ops); err != nil {
		return fmt.Errorf("core: record the detection counters: %w", err)
	}
	return nil
}

// readWorking reads the detection counters of one subject.
func readWorking(tx *store.Tx, subject string) (*workingState, error) {
	raw, ok, err := tx.Ledger().Backend().Get(workingKey(tx.App(), subject))
	if err != nil || !ok {
		return nil, err
	}
	var w workingState
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, fmt.Errorf("core: counters of %s: %w", subject, err)
	}
	return &w, nil
}

// allWorking reads every subject's counters, of the transaction's app.
func allWorking(tx *store.Tx) (map[string]workingState, error) {
	out := map[string]workingState{}
	prefix := workingPrefix(tx.App())
	start := prefix
	end := append(append([]byte(nil), prefix[:len(prefix)-1]...), 1)
	for {
		kvs, err := tx.Ledger().Backend().Scan(start, end, 512)
		if err != nil {
			return nil, err
		}
		for _, kv := range kvs {
			var w workingState
			if err := json.Unmarshal(kv.Value, &w); err == nil {
				out[string(kv.Key[len(prefix):])] = w
			}
		}
		if len(kvs) < 512 {
			return out, nil
		}
		start = append(append([]byte{}, kvs[len(kvs)-1].Key...), 0)
	}
}

// dropWorking removes every counter of an app, when the app goes.
func dropWorking(tx *store.Tx, app string) error {
	prefix := workingPrefix(app)
	end := append(append([]byte(nil), prefix[:len(prefix)-1]...), 1)
	for {
		kvs, err := tx.Ledger().Backend().Scan(prefix, end, 512)
		if err != nil || len(kvs) == 0 {
			return err
		}
		ops := make([]ledger.BatchOp, 0, len(kvs))
		for _, kv := range kvs {
			ops = append(ops, ledger.BatchOp{Key: kv.Key, Delete: true})
		}
		if err := tx.Ledger().Backend().WriteBatch(ops); err != nil {
			return err
		}
	}
}
