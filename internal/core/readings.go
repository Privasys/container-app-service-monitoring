// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"

	ledger "github.com/Privasys/immutable-ledger/ledger"

	"github.com/Privasys/container-app-service-monitoring/internal/canon"
	"github.com/Privasys/container-app-service-monitoring/internal/merkle"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

// The raw readings.
//
// A reading is about twenty useful bytes, and writing each one as a ledger
// row cost a version, a transaction row and some nine kilobytes of Merkle
// nodes. So readings are appended to a plain log beside the ledger instead,
// in the same storage engine and therefore on the same sealed volume, and
// once an hour one ledger transaction commits what they add up to: the
// hour's aggregate for each check and the Merkle root over the hour's
// readings. A single reading is then proven through its hour: a path of a
// dozen hashes to a root that is a row in the authenticated state.
//
// The log is a keyspace of the backend the ledger already uses, outside
// every prefix the ledger, its SQL layer and the checkpoints use. It adds no
// file and no descriptor: thousands of apps cost what the storage engine
// already costs them. A reading and the working state it moves are one
// atomic batch, so a crash leaves both or neither.
//
//	'R' 0x01 ‖ started_at u64 BE ‖ id   canonical JSON of the reading
//	'R' 0x02 ‖ id                       started_at u64 BE ‖ tag
//	'R' 0x03 ‖ subject                  the detection counters, JSON
//	'R' 0x04                            when the log began, u64 BE
//	'R' 0x05 ‖ started_at u64 BE ‖ id   a reading that arrived after its hour was committed
//
// Readings sort by time and then by id, which is also the order of the
// leaves of an hour's tree.
const readingsPrefix = 'R'

const (
	tagReading   = 0x01
	tagReadingID = 0x02
	tagWorking   = 0x03
	tagLogSince  = 0x04
	tagLate      = 0x05
)

// ReadingScheme names the commitment: an RFC 9162 tree over SHA-256 whose
// leaves are the canonical JSON of each reading, in log order.
const ReadingScheme = model.ReadingScheme

func readingKey(tag byte, startedAt int64, id string) []byte {
	k := make([]byte, 0, 10+len(id))
	k = append(k, readingsPrefix, tag)
	k = binary.BigEndian.AppendUint64(k, uint64(max(startedAt, 0)))
	return append(k, id...)
}

func readingIDKey(id string) []byte {
	return append([]byte{readingsPrefix, tagReadingID}, id...)
}

func workingKey(subject string) []byte {
	return append([]byte{readingsPrefix, tagWorking}, subject...)
}

var logSinceKey = []byte{readingsPrefix, tagLogSince}

// rawReading is one reading as the log holds it.
type rawReading struct {
	key    []byte
	late   bool
	data   []byte
	sample model.Sample
}

// encodeReading is the canonical encoding the hour's tree commits to.
func encodeReading(s model.Sample) ([]byte, error) { return canon.Marshal(s) }

// workingState is what detection counts between transitions. The verdict,
// its start and the incident are ledger state and change rarely; the run of
// identical readings changes with every reading, so it lives here.
type workingState struct {
	Raw         string `json:"raw"`
	Consecutive int    `json:"consecutive"`
	UpdatedAt   int64  `json:"updated_at"`
}

// appendReadings writes readings and the counters they moved in one batch.
//
// A reading whose window was already committed (a journey whose timeout runs
// past the fold's lag) is kept, under its own tag: adding it to the window
// would change a tree whose root is already in the ledger, and every other
// reading of that window would stop being provable.
func (m *Monitor) appendReadings(tx *store.Tx, samples []model.Sample, working map[string]workingState) error {
	committed, err := m.watermark(tx, "fold.window")
	if err != nil {
		return err
	}
	ops := make([]ledger.BatchOp, 0, len(samples)*2+len(working)+1)
	first := int64(math.MaxInt64)
	for _, s := range samples {
		data, err := encodeReading(s)
		if err != nil {
			return err
		}
		tag := byte(tagReading)
		if s.StartedAt < committed {
			tag = tagLate
		}
		at := binary.BigEndian.AppendUint64(nil, uint64(max(s.StartedAt, 0)))
		ops = append(ops,
			ledger.BatchOp{Key: readingKey(tag, s.StartedAt, s.ID), Value: data},
			ledger.BatchOp{Key: readingIDKey(s.ID), Value: append(at, tag)},
		)
		first = min64(first, s.StartedAt)
	}
	for subject, w := range working {
		raw, err := json.Marshal(w)
		if err != nil {
			return err
		}
		ops = append(ops, ledger.BatchOp{Key: workingKey(subject), Value: raw})
	}
	since := int64(0)
	if len(samples) > 0 {
		if since, err = m.logSince(tx); err != nil {
			return err
		}
		if since == 0 {
			since = max(first, 1)
			ops = append(ops, ledger.BatchOp{Key: logSinceKey, Value: binary.BigEndian.AppendUint64(nil, uint64(since))})
		}
	}
	if len(ops) == 0 {
		return nil
	}
	if err := tx.Ledger().Backend().WriteBatch(ops); err != nil {
		return fmt.Errorf("core: record readings: %w", err)
	}
	m.rawSince = since
	return nil
}

// logSince is when the log received its first reading, or 0. Every reading
// before it is a ledger row, written by a version before the log existed.
func (m *Monitor) logSince(tx *store.Tx) (int64, error) {
	if m.rawSince > 0 {
		return m.rawSince, nil
	}
	v, ok, err := tx.Ledger().Backend().Get(logSinceKey)
	if err != nil || !ok || len(v) != 8 {
		return 0, err
	}
	m.rawSince = int64(binary.BigEndian.Uint64(v))
	return m.rawSince, nil
}

// scanReadings visits the readings taken in [from, to), in log order.
func scanReadings(tx *store.Tx, from, to int64, visit func(rawReading) error) error {
	start := readingKey(tagReading, from, "")
	end := readingKey(tagReading, to, "")
	for {
		kvs, err := tx.Ledger().Backend().Scan(start, end, 512)
		if err != nil {
			return fmt.Errorf("core: read readings: %w", err)
		}
		for _, kv := range kvs {
			var s model.Sample
			if err := json.Unmarshal(kv.Value, &s); err != nil {
				return fmt.Errorf("core: reading %x: %w", kv.Key, err)
			}
			if err := visit(rawReading{key: kv.Key, data: kv.Value, sample: s}); err != nil {
				return err
			}
		}
		if len(kvs) < 512 {
			return nil
		}
		start = append(append([]byte{}, kvs[len(kvs)-1].Key...), 0)
	}
}

// readingsBetween collects the readings taken in [from, to).
func readingsBetween(tx *store.Tx, from, to int64) ([]rawReading, error) {
	var out []rawReading
	err := scanReadings(tx, from, to, func(r rawReading) error {
		out = append(out, r)
		return nil
	})
	return out, err
}

// nextReadingAt is when the first reading at or after from was taken.
func nextReadingAt(tx *store.Tx, from int64) (int64, bool, error) {
	kvs, err := tx.Ledger().Backend().Scan(readingKey(tagReading, from, ""), []byte{readingsPrefix, tagReading + 1}, 1)
	if err != nil || len(kvs) == 0 {
		return 0, false, err
	}
	return int64(binary.BigEndian.Uint64(kvs[0].Key[2:10])), true, nil
}

// readingByID finds one reading in the log.
func readingByID(tx *store.Tx, id string) (*rawReading, error) {
	b := tx.Ledger().Backend()
	at, ok, err := b.Get(readingIDKey(id))
	if err != nil || !ok || len(at) != 9 {
		return nil, err
	}
	key := readingKey(at[8], int64(binary.BigEndian.Uint64(at[:8])), id)
	data, ok, err := b.Get(key)
	if err != nil || !ok {
		return nil, err
	}
	var s model.Sample
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("core: reading %s: %w", id, err)
	}
	return &rawReading{key: key, late: at[8] == tagLate, data: data, sample: s}, nil
}

// readWorking reads the detection counters of one subject.
func readWorking(tx *store.Tx, subject string) (*workingState, error) {
	raw, ok, err := tx.Ledger().Backend().Get(workingKey(subject))
	if err != nil || !ok {
		return nil, err
	}
	var w workingState
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, fmt.Errorf("core: counters of %s: %w", subject, err)
	}
	return &w, nil
}

// allWorking reads every subject's counters.
func allWorking(tx *store.Tx) (map[string]workingState, error) {
	out := map[string]workingState{}
	start := []byte{readingsPrefix, tagWorking}
	end := []byte{readingsPrefix, tagWorking + 1}
	for {
		kvs, err := tx.Ledger().Backend().Scan(start, end, 512)
		if err != nil {
			return nil, err
		}
		for _, kv := range kvs {
			var w workingState
			if err := json.Unmarshal(kv.Value, &w); err == nil {
				out[string(kv.Key[2:])] = w
			}
		}
		if len(kvs) < 512 {
			return out, nil
		}
		start = append(append([]byte{}, kvs[len(kvs)-1].Key...), 0)
	}
}

// dropReadingsBefore removes the readings taken before a time, late ones
// included, and reports how many went.
func dropReadingsBefore(tx *store.Tx, before int64) (int64, error) {
	b := tx.Ledger().Backend()
	var removed int64
	for _, tag := range []byte{tagReading, tagLate} {
		end := readingKey(tag, before, "")
		for {
			kvs, err := b.Scan([]byte{readingsPrefix, tag}, end, 512)
			if err != nil {
				return removed, err
			}
			if len(kvs) == 0 {
				break
			}
			ops := make([]ledger.BatchOp, 0, len(kvs)*2)
			for _, kv := range kvs {
				ops = append(ops,
					ledger.BatchOp{Key: kv.Key, Delete: true},
					ledger.BatchOp{Key: readingIDKey(string(kv.Key[10:])), Delete: true},
				)
			}
			if err := b.WriteBatch(ops); err != nil {
				return removed, err
			}
			removed += int64(len(kvs))
		}
	}
	return removed, nil
}

// hourTree is the commitment to one check's readings over one hour.
type hourTree struct {
	monitorID, componentID, serviceID string
	leaves                            []merkle.Hash
	ids                               []string
}

func (t *hourTree) root() merkle.Hash { return merkle.Root(t.leaves) }

// min64 is min for times: the package's own min takes ints.
func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

// keyTime reads the time out of a reading's key.
func keyTime(key []byte) int64 { return int64(binary.BigEndian.Uint64(key[2:10])) }
