// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/cockroachdb/pebble/v2"

	pebblebackend "github.com/Privasys/immutable-ledger/backend/pebble"
	ledger "github.com/Privasys/immutable-ledger/ledger"
)

// The records of every app, and the instance's own, live in one Pebble
// database per process, each under a key prefix of its own.
//
// A database per record cost 8 descriptors, a memtable of up to 4 MiB, an
// 8 MiB block cache and 6 goroutines each, so a monitor ran out of
// descriptors at about 93 apps. One database costs those once, whatever
// the number of apps.
//
// Each record keeps everything that made it a record of its own: its
// ledger, its commitment key, its history chain, its SQL layer and its
// root. The ledger only sees a backend confined to its prefix, so its
// keys, and therefore its roots, proofs and audits, are byte for byte
// what they were in a database of its own.

// Pebble sizing for the shared database.
const (
	// sharedBlockCache is the one block cache all the records share. It
	// replaces the 8 MiB each record had: eight apps used 64 MiB between
	// them, and now a thousand do.
	sharedBlockCache = 64 << 20
	// sharedMemTable is the steady-state memtable. The records write small
	// rows, so a larger one would mostly hold memory; two of them may be
	// queued while one flushes.
	sharedMemTable = 32 << 20
	// copyBatchBytes and copyBatchKeys bound one batch of a record being
	// moved into the shared database.
	copyBatchBytes = 4 << 20
	copyBatchKeys  = 8192
)

// Space is where one record lives in the shared database.
type Space struct {
	prefix []byte
	name   string
}

// spacePrefixLen is the length of every space's prefix: a kind, a slash,
// 16 bytes of id, a slash. A fixed length means no prefix is a prefix of
// another.
const spacePrefixLen = 2 + 16 + 1

// AppSpace returns the space of an app's record. The app id is a UUID,
// with or without dashes, in either case.
func AppSpace(appID string) (Space, error) {
	raw, err := hex.DecodeString(strings.ReplaceAll(strings.ToLower(appID), "-", ""))
	if err != nil || len(raw) != 16 {
		return Space{}, fmt.Errorf("store: %q is not an app id", appID)
	}
	return newSpace('t', raw, "app "+appID), nil
}

// InstanceSpace returns the space of the instance's own record, the one
// that keeps the platform clock and its history.
func InstanceSpace() Space { return newSpace('i', make([]byte, 16), "the instance") }

func newSpace(kind byte, id []byte, name string) Space {
	p := make([]byte, 0, spacePrefixLen)
	p = append(p, kind, '/')
	p = append(p, id...)
	p = append(p, '/')
	return Space{prefix: p, name: name}
}

func (sp Space) String() string { return sp.name }

// upper is the first key after every key of the space. The prefix ends
// in '/', so incrementing that byte never carries into the id.
func (sp Space) upper() []byte {
	u := append([]byte(nil), sp.prefix...)
	u[len(u)-1]++
	return u
}

// marker is where the record of a completed move into the space is kept.
// It is outside every space, so no record can read or overwrite it.
func (sp Space) marker() []byte { return append([]byte("m:"), sp.prefix...) }

// Shared is the process's one database of records.
type Shared struct {
	db  *pebble.DB
	log *slog.Logger

	mu     sync.Mutex
	open   map[string]*Store
	closed bool
}

// OpenShared opens (or creates) the shared database at dir. log receives
// what the moves of records into it do; nil discards it.
func OpenShared(dir string, log *slog.Logger) (*Shared, error) {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("store: shared database directory: %w", err)
	}
	cache := pebble.NewCache(sharedBlockCache)
	// The database takes its own reference to the cache.
	defer cache.Unref()
	db, err := pebble.Open(dir, &pebble.Options{
		Logger: quietLogger{},
		Cache:  cache,
		// The process-wide file cache bounds the table files every
		// database in the process keeps open, this one and any record
		// being moved from its old database, at fileCacheSize.
		FileCache:                   sharedFileCache(),
		MaxOpenFiles:                fileCacheSize,
		MemTableSize:                sharedMemTable,
		MemTableStopWritesThreshold: 2,
	})
	if err != nil {
		return nil, fmt.Errorf("store: open the shared database: %w", err)
	}
	return &Shared{db: db, log: log, open: map[string]*Store{}}, nil
}

// Open opens (or creates) the record of a space. dir is the directory
// the record had before the shared database: when dir/ledger still holds
// it, it is moved in first (see migrate), and Dir returns dir.
func (sh *Shared) Open(sp Space, dir string, ck [32]byte) (*Store, error) {
	if len(sp.prefix) != spacePrefixLen {
		return nil, errors.New("store: a space must come from AppSpace or InstanceSpace")
	}
	sh.mu.Lock()
	if sh.closed {
		sh.mu.Unlock()
		return nil, ErrClosed
	}
	if sh.open[string(sp.prefix)] != nil {
		sh.mu.Unlock()
		return nil, fmt.Errorf("store: the record of %s is already open", sp)
	}
	// Held while the record opens, so the space cannot be opened twice or
	// removed meanwhile. Opening is rare and quick next to the records'
	// own work, which does not take this lock.
	defer sh.mu.Unlock()

	if err := sh.migrate(sp, dir, ck); err != nil {
		return nil, err
	}
	var s *Store
	release := func() error {
		sh.mu.Lock()
		defer sh.mu.Unlock()
		if sh.open[string(sp.prefix)] == s {
			delete(sh.open, string(sp.prefix))
		}
		return nil
	}
	s, err := openOn(sh.backend(sp), dir, ck, release)
	if err != nil {
		return nil, fmt.Errorf("%w (%s)", err, sp)
	}
	sh.open[string(sp.prefix)] = s
	return s, nil
}

// Remove deletes everything a space holds. Its record must be closed.
func (sh *Shared) Remove(sp Space) error {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sh.closed {
		return ErrClosed
	}
	if sh.open[string(sp.prefix)] != nil {
		return fmt.Errorf("store: the record of %s is open", sp)
	}
	b := sh.db.NewBatch()
	defer b.Close()
	if err := b.DeleteRange(sp.prefix, sp.upper(), nil); err != nil {
		return err
	}
	if err := b.Delete(sp.marker(), nil); err != nil {
		return err
	}
	return b.Commit(pebble.Sync)
}

// Holds reports whether a space holds anything.
func (sh *Shared) Holds(sp Space) (bool, error) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sh.closed {
		return false, ErrClosed
	}
	kvs, err := sh.backend(sp).Scan(nil, nil, 1)
	return len(kvs) > 0, err
}

// Close closes every record still open, then the database, once. It
// returns by the deadline whatever happens (a zero deadline waits): a
// compaction in progress may keep the database from closing sooner, and
// every committed batch is already in the write-ahead log.
func (sh *Shared) Close(by time.Time) error {
	sh.mu.Lock()
	if sh.closed {
		sh.mu.Unlock()
		return nil
	}
	sh.closed = true
	left := make([]*Store, 0, len(sh.open))
	for _, s := range sh.open {
		left = append(left, s)
	}
	sh.mu.Unlock()
	// A record still open is closed first: Close waits for the work it is
	// doing, and nothing reaches the database after it.
	for _, s := range left {
		_ = s.Close()
	}
	done := make(chan error, 1)
	go func() { done <- sh.db.Close() }()
	if by.IsZero() {
		return <-done
	}
	timer := time.NewTimer(time.Until(by))
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		return errors.New("store: the shared database did not close in time; its write-ahead log holds every committed change")
	}
}

func (sh *Shared) backend(sp Space) *spaceBackend {
	return &spaceBackend{db: sh.db, prefix: sp.prefix, upper: sp.upper()}
}

// spaceBackend is a ledger.Backend confined to one space. Every key it
// is given is put under the prefix, every scan stops at the end of the
// space, and every key it returns has the prefix taken off, so the
// ledger above it sees exactly what it saw in a database of its own.
type spaceBackend struct {
	db     *pebble.DB
	prefix []byte
	upper  []byte
}

var _ ledger.Backend = (*spaceBackend)(nil)

func (b *spaceBackend) key(k []byte) []byte {
	out := make([]byte, 0, len(b.prefix)+len(k))
	return append(append(out, b.prefix...), k...)
}

// Get implements ledger.Backend.
func (b *spaceBackend) Get(key []byte) ([]byte, bool, error) {
	v, closer, err := b.db.Get(b.key(key))
	if errors.Is(err, pebble.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	out := append([]byte(nil), v...)
	if err := closer.Close(); err != nil {
		return nil, false, err
	}
	return out, true, nil
}

// WriteBatch implements ledger.Backend: every op lands atomically, and
// durably, as in a database of the record's own.
func (b *spaceBackend) WriteBatch(ops []ledger.BatchOp) error {
	batch := b.db.NewBatch()
	defer batch.Close()
	for _, op := range ops {
		var err error
		if op.Delete {
			err = batch.Delete(b.key(op.Key), nil)
		} else {
			err = batch.Set(b.key(op.Key), op.Value, nil)
		}
		if err != nil {
			return err
		}
	}
	return batch.Commit(pebble.Sync)
}

// Scan implements ledger.Backend: ascending over [start, end) within the
// space, at most limit entries (0 = unlimited). An empty end is the end
// of the space, never the end of the database.
func (b *spaceBackend) Scan(start, end []byte, limit uint32) ([]ledger.KV, error) {
	lower, upper := b.key(start), b.upper
	if len(end) > 0 {
		if bytes.Compare(start, end) >= 0 {
			return nil, nil
		}
		upper = b.key(end)
	}
	it, err := b.db.NewIter(&pebble.IterOptions{LowerBound: lower, UpperBound: upper})
	if err != nil {
		return nil, err
	}
	defer it.Close()
	var out []ledger.KV
	for valid := it.First(); valid; valid = it.Next() {
		v, err := it.ValueAndErr()
		if err != nil {
			return nil, err
		}
		k := it.Key()
		if !bytes.HasPrefix(k, b.prefix) {
			// The bounds make this unreachable; a key of another record is
			// never returned whatever happens.
			return nil, fmt.Errorf("store: a scan left its record at %x", k)
		}
		out = append(out, ledger.KV{
			Key:   append([]byte(nil), k[len(b.prefix):]...),
			Value: append([]byte(nil), v...),
		})
		if limit > 0 && len(out) >= int(limit) {
			break
		}
	}
	return out, it.Error()
}

// -- moving a record in ------------------------------------------------------

// moved is what the marker of a completed move records.
type moved struct {
	From    string `json:"from"`
	Keys    int64  `json:"keys"`
	Bytes   int64  `json:"bytes"`
	Digest  string `json:"digest"`
	Root    string `json:"root,omitempty"`
	Version uint64 `json:"version"`
	At      string `json:"at"`
}

// migrate moves a record from the database of its own at dir/ledger into
// its space, when that database is still there.
//
// The copy is crash-safe. The marker is written last, after the copy is
// durable and checked, and the old directory is renamed (never deleted)
// only after the marker. So at start:
//
//   - no old database: nothing to move;
//   - an old database and no marker: any data in the space is a copy that
//     did not finish, so it is wiped and the copy redone;
//   - an old database and a marker: the copy finished but the rename did
//     not. The old database is compared with the space again, and renamed
//     only if they still match; otherwise the record refuses to open and
//     neither is changed.
func (sh *Shared) migrate(sp Space, dir string, ck [32]byte) error {
	if dir == "" {
		return nil
	}
	old := filepath.Join(dir, "ledger")
	if info, err := os.Stat(old); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("store: %s: %w", old, err)
	} else if !info.IsDir() {
		return fmt.Errorf("store: %s is not a directory", old)
	}

	started := time.Now()
	src, err := pebble.Open(old, &pebble.Options{Logger: quietLogger{}, FileCache: sharedFileCache(), ReadOnly: true})
	if err != nil {
		return fmt.Errorf("store: open the record of %s to move it: %w", sp, err)
	}
	srcOpen := true
	closeSrc := func() error {
		if !srcOpen {
			return nil
		}
		srcOpen = false
		return src.Close()
	}
	defer closeSrc()

	var done moved
	if raw, closer, err := sh.db.Get(sp.marker()); err == nil {
		err = json.Unmarshal(raw, &done)
		closer.Close()
		if err != nil {
			return fmt.Errorf("store: the move marker of %s: %w", sp, err)
		}
		// The copy finished earlier. Rename only what still matches it.
		keys, size, digest, err := digestOf(src, nil, nil, 0)
		if err != nil {
			return err
		}
		if digest != done.Digest || keys != done.Keys {
			return fmt.Errorf("store: %s holds a record of %s that differs from the one moved on %s; neither was changed", old, sp, done.At)
		}
		if err := sh.verify(sp, src, ck, keys, size, digest); err != nil {
			return err
		}
	} else if !errors.Is(err, pebble.ErrNotFound) {
		return err
	} else {
		if found, err := sh.backend(sp).Scan(nil, nil, 1); err != nil {
			return err
		} else if len(found) > 0 {
			sh.log.Warn("wiping a move into the shared record database that did not finish", "record", sp.String())
			if err := sh.db.DeleteRange(sp.prefix, sp.upper(), pebble.Sync); err != nil {
				return err
			}
		}
		keys, size, digest, err := sh.copy(sp, src)
		if err != nil {
			return fmt.Errorf("store: move the record of %s: %w", sp, err)
		}
		if err := sh.verify(sp, src, ck, keys, size, digest); err != nil {
			return err
		}
		root, version, _ := rootOf(pebblebackend.Wrap(src), ck)
		done = moved{
			From: old, Keys: keys, Bytes: size, Digest: digest, Root: root, Version: version,
			At: time.Now().UTC().Format(time.RFC3339),
		}
		body, _ := json.Marshal(done)
		if err := sh.db.Set(sp.marker(), body, pebble.Sync); err != nil {
			return err
		}
	}
	if err := closeSrc(); err != nil {
		return err
	}
	renamed := old + ".migrated-" + time.Now().UTC().Format("20060102T150405Z")
	if err := os.Rename(old, renamed); err != nil {
		return fmt.Errorf("store: the record of %s was moved, but its old directory was not renamed: %w", sp, err)
	}
	sh.log.Info("moved a record into the shared record database",
		"record", sp.String(), "keys", done.Keys, "bytes", done.Bytes, "version", done.Version,
		"root", done.Root, "old", renamed, "took_ms", time.Since(started).Milliseconds())
	return nil
}

// copy writes every key of src into the space, in bounded batches, and
// returns what it copied. Only the last batch is synced: the write-ahead
// log is sequential, so syncing it makes every batch before durable too.
func (sh *Shared) copy(sp Space, src *pebble.DB) (keys, size int64, digest string, err error) {
	it, err := src.NewIter(nil)
	if err != nil {
		return 0, 0, "", err
	}
	defer it.Close()
	h := sha256.New()
	batch := sh.db.NewBatch()
	defer func() { batch.Close() }()
	pending, pendingBytes := 0, 0
	for valid := it.First(); valid; valid = it.Next() {
		v, err := it.ValueAndErr()
		if err != nil {
			return 0, 0, "", err
		}
		k := it.Key()
		hashKV(h, k, v)
		keys++
		size += int64(len(k) + len(v))
		if err := batch.Set(append(append([]byte(nil), sp.prefix...), k...), v, nil); err != nil {
			return 0, 0, "", err
		}
		pending++
		pendingBytes += len(k) + len(v)
		if pending >= copyBatchKeys || pendingBytes >= copyBatchBytes {
			if err := batch.Commit(pebble.NoSync); err != nil {
				return 0, 0, "", err
			}
			batch.Close()
			batch = sh.db.NewBatch()
			pending, pendingBytes = 0, 0
		}
	}
	if err := it.Error(); err != nil {
		return 0, 0, "", err
	}
	if err := batch.Commit(pebble.Sync); err != nil {
		return 0, 0, "", err
	}
	return keys, size, hex.EncodeToString(h.Sum(nil)), nil
}

// verify checks that the space holds exactly what src holds: the same
// keys and values, and so the same latest root and version.
func (sh *Shared) verify(sp Space, src *pebble.DB, ck [32]byte, keys, size int64, digest string) error {
	gotKeys, gotSize, gotDigest, err := digestOf(sh.db, sp.prefix, sp.upper(), len(sp.prefix))
	if err != nil {
		return err
	}
	if gotKeys != keys || gotSize != size || gotDigest != digest {
		return fmt.Errorf("store: the copy of the record of %s does not match it (%d keys, %d expected)", sp, gotKeys, keys)
	}
	if keys == 0 {
		return nil
	}
	wantRoot, wantVersion, err := rootOf(pebblebackend.Wrap(src), ck)
	if err != nil {
		return fmt.Errorf("store: the record of %s before its move: %w", sp, err)
	}
	gotRoot, gotVersion, err := rootOf(sh.backend(sp), ck)
	if err != nil {
		return fmt.Errorf("store: the record of %s after its move: %w", sp, err)
	}
	if gotRoot != wantRoot || gotVersion != wantVersion {
		return fmt.Errorf("store: the record of %s moved with root %s at %d, not %s at %d", sp, gotRoot, gotVersion, wantRoot, wantVersion)
	}
	return nil
}

// rootOf opens a ledger read-only at its latest checkpoint.
func rootOf(b ledger.Backend, ck [32]byte) (string, uint64, error) {
	led, err := ledger.OpenLatest(b, ck)
	if err != nil {
		return "", 0, err
	}
	root, version := led.Root()
	return hex.EncodeToString(root[:]), version, nil
}

// digestOf hashes every key and value in [lower, upper), with the first
// strip bytes of each key taken off.
func digestOf(db *pebble.DB, lower, upper []byte, strip int) (keys, size int64, digest string, err error) {
	it, err := db.NewIter(&pebble.IterOptions{LowerBound: lower, UpperBound: upper})
	if err != nil {
		return 0, 0, "", err
	}
	defer it.Close()
	h := sha256.New()
	for valid := it.First(); valid; valid = it.Next() {
		v, err := it.ValueAndErr()
		if err != nil {
			return 0, 0, "", err
		}
		k := it.Key()[strip:]
		hashKV(h, k, v)
		keys++
		size += int64(len(k) + len(v))
	}
	if err := it.Error(); err != nil {
		return 0, 0, "", err
	}
	return keys, size, hex.EncodeToString(h.Sum(nil)), nil
}

func hashKV(h io.Writer, k, v []byte) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(k)))
	h.Write(n[:])
	h.Write(k)
	binary.BigEndian.PutUint64(n[:], uint64(len(v)))
	h.Write(n[:])
	h.Write(v)
}
