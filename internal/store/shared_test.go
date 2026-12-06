// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package store

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/pebble/v2"

	pebblebackend "github.com/Privasys/immutable-ledger/backend/pebble"
	ledger "github.com/Privasys/immutable-ledger/ledger"
)

func openShared(t *testing.T) *Shared {
	t.Helper()
	sh, err := OpenShared(filepath.Join(t.TempDir(), "records"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sh.Close(time.Time{}) })
	return sh
}

func mustSpace(t *testing.T, id string) Space {
	t.Helper()
	sp, err := AppSpace(id)
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func testKey(n byte) [32]byte {
	var ck [32]byte
	for i := range ck {
		ck[i] = n + byte(i)
	}
	return ck
}

func keysOf(kvs []ledger.KV) []string {
	out := make([]string, len(kvs))
	for i, kv := range kvs {
		out[i] = string(kv.Key)
	}
	return out
}

// Two apps writing the very same keys never see each other's: not by
// point reads, not by scans bounded or unbounded, not with a limit, and
// not by deletes. The last app id is all 0xff bytes, so the end of its
// space is where an increment would carry if the bound were computed
// wrongly, and the instance's space sits beside both.
func TestSpacesAreIsolated(t *testing.T) {
	sh := openShared(t)
	a := sh.backend(mustSpace(t, "0f2c1d9e-3b4a-4c5d-8e6f-7a8b9c0d1e2f"))
	b := sh.backend(mustSpace(t, "ffffffff-ffff-ffff-ffff-ffffffffffff"))
	c := sh.backend(InstanceSpace())

	keys := [][]byte{{}, {0x00}, []byte("a"), []byte("b"), []byte("c"), {0xff}, {0xff, 0xff, 0xff}}
	for name, be := range map[string]*spaceBackend{"a": a, "b": b, "c": c} {
		var ops []ledger.BatchOp
		for _, k := range keys {
			ops = append(ops, ledger.BatchOp{Key: k, Value: []byte(name + ":" + string(k))})
		}
		if err := be.WriteBatch(ops); err != nil {
			t.Fatal(err)
		}
	}
	// Something outside every space, just after and just before them.
	if err := sh.db.Set([]byte("u"), []byte("outside"), pebble.Sync); err != nil {
		t.Fatal(err)
	}
	if err := sh.db.Set([]byte("h"), []byte("outside"), pebble.Sync); err != nil {
		t.Fatal(err)
	}

	for name, be := range map[string]*spaceBackend{"a": a, "b": b, "c": c} {
		for _, k := range keys {
			v, ok, err := be.Get(k)
			if err != nil || !ok || string(v) != name+":"+string(k) {
				t.Fatalf("%s: Get(%x) = %q %v %v", name, k, v, ok, err)
			}
		}
		all, err := be.Scan(nil, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(all) != len(keys) {
			t.Fatalf("%s: an unbounded scan returned %d keys, not %d: %q", name, len(all), len(keys), keysOf(all))
		}
		for i, kv := range all {
			if !bytes.Equal(kv.Key, keys[i]) || string(kv.Value) != name+":"+string(keys[i]) {
				t.Fatalf("%s: scan entry %d is %x=%q", name, i, kv.Key, kv.Value)
			}
		}
		// A start past every key of the space, with no end, returns
		// nothing rather than the next space.
		if kvs, err := be.Scan([]byte{0xff, 0xff, 0xff, 0x00}, nil, 0); err != nil || len(kvs) != 0 {
			t.Fatalf("%s: a scan past the end of the space returned %q %v", name, keysOf(kvs), err)
		}
		// Bounded, and limited.
		if kvs, _ := be.Scan([]byte("a"), []byte("c"), 0); !reflect.DeepEqual(keysOf(kvs), []string{"a", "b"}) {
			t.Fatalf("%s: bounded scan %q", name, keysOf(kvs))
		}
		if kvs, _ := be.Scan([]byte("a"), nil, 2); !reflect.DeepEqual(keysOf(kvs), []string{"a", "b"}) {
			t.Fatalf("%s: limited scan %q", name, keysOf(kvs))
		}
		if kvs, _ := be.Scan([]byte{0xff}, nil, 10); !reflect.DeepEqual(keysOf(kvs), []string{"\xff", "\xff\xff\xff"}) {
			t.Fatalf("%s: a limit past the end of the space ran over it: %q", name, keysOf(kvs))
		}
		if kvs, err := be.Scan([]byte("c"), []byte("a"), 0); err != nil || len(kvs) != 0 {
			t.Fatalf("%s: an empty range returned %q %v", name, keysOf(kvs), err)
		}
	}

	// A delete in one space leaves the same key in the others.
	if err := a.WriteBatch([]ledger.BatchOp{{Key: []byte("b"), Delete: true}}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := a.Get([]byte("b")); ok {
		t.Fatal("a deleted key is still there")
	}
	for _, be := range []*spaceBackend{b, c} {
		if _, ok, _ := be.Get([]byte("b")); !ok {
			t.Fatal("a delete in one space removed a key of another")
		}
	}

	// Removing a space removes it alone.
	if err := sh.Remove(mustSpace(t, "ffffffff-ffff-ffff-ffff-ffffffffffff")); err != nil {
		t.Fatal(err)
	}
	if kvs, _ := b.Scan(nil, nil, 0); len(kvs) != 0 {
		t.Fatalf("a removed space still holds %q", keysOf(kvs))
	}
	if kvs, _ := a.Scan(nil, nil, 0); len(kvs) != len(keys)-1 {
		t.Fatalf("removing one space changed another: %q", keysOf(kvs))
	}
	if kvs, _ := c.Scan(nil, nil, 0); len(kvs) != len(keys) {
		t.Fatalf("removing an app's space changed the instance's: %q", keysOf(kvs))
	}
	for _, k := range []string{"u", "h"} {
		if _, closer, err := sh.db.Get([]byte(k)); err != nil {
			t.Fatalf("removing a space removed a key outside it: %v", err)
		} else {
			closer.Close()
		}
	}
}

// replay runs the same work against a record: tables, rows, an update, a
// delete, a transaction of several statements, and a record written
// beside the ledger the way checkpoints are.
func replay(t *testing.T, s *Store) {
	t.Helper()
	if err := s.Migrate(); err != nil {
		t.Fatal(err)
	}
	err := s.Do(func(tx *Tx) error {
		if err := tx.Exec("CREATE TABLE things (id BIGINT PRIMARY KEY, name VARCHAR(64), n BIGINT)"); err != nil {
			return err
		}
		for i := 0; i < 30; i++ {
			if err := tx.Exec(Insert("things", map[string]any{"id": i, "name": fmt.Sprintf("thing %d", i), "n": i * i})); err != nil {
				return err
			}
		}
		if err := tx.Exec(Update("things", map[string]any{"name": "renamed"}, "id = 7")); err != nil {
			return err
		}
		if err := tx.Exec("DELETE FROM things WHERE id = 3"); err != nil {
			return err
		}
		if err := tx.Begin(); err != nil {
			return err
		}
		for i := 100; i < 110; i++ {
			if err := tx.Exec(Insert("things", map[string]any{"id": i, "name": "batch", "n": i})); err != nil {
				return err
			}
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		return tx.Ledger().Backend().WriteBatch([]ledger.BatchOp{{Key: []byte("K\x00\x00\x00\x00\x00\x00\x00\x01"), Value: []byte("signed")}})
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A record in the shared database has the roots, lineage and proofs it
// would have in a database of its own, byte for byte.
func TestASharedRecordMatchesARecordOfItsOwn(t *testing.T) {
	ck := testKey(7)
	own, err := Open(filepath.Join(t.TempDir(), "record"), ck)
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	sh := openShared(t)
	// A neighbour doing other work in the same database changes nothing.
	other, err := sh.Open(mustSpace(t, "11111111-2222-4333-8444-555555555555"), "", testKey(9))
	if err != nil {
		t.Fatal(err)
	}
	replay(t, other)
	shared, err := sh.Open(mustSpace(t, "0f2c1d9e-3b4a-4c5d-8e6f-7a8b9c0d1e2f"), "", ck)
	if err != nil {
		t.Fatal(err)
	}
	replay(t, own)
	replay(t, shared)

	compare(t, own, shared)
}

// compare checks that two records are the same record: the same root at
// every version, the same lineage head, the same rows and the same
// proofs.
func compare(t *testing.T, want, got *Store) {
	t.Helper()
	var wantRoot, gotRoot, wantHead, gotHead string
	var wantVersion, gotVersion uint64
	var wantRoots, gotRoots []string
	var wantProof, gotProof *ledger.Proof
	var wantRows, gotRows []Row
	read := func(s *Store, root, head *string, version *uint64, roots *[]string, proof **ledger.Proof, rows *[]Row) {
		err := s.Do(func(tx *Tx) error {
			*root, *version = tx.Root()
			var err error
			if *head, _, err = tx.HistoryHead(); err != nil {
				return err
			}
			for v := uint64(1); v <= *version; v++ {
				r, err := tx.RootAt(v)
				if err != nil {
					return err
				}
				*roots = append(*roots, r)
			}
			if err := tx.VerifyHistory(0, ""); err != nil {
				return err
			}
			if _, *proof, err = tx.HistoryKeyProof(); err != nil {
				return err
			}
			*rows, err = tx.Query("SELECT id, name, n FROM things ORDER BY id")
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	read(want, &wantRoot, &wantHead, &wantVersion, &wantRoots, &wantProof, &wantRows)
	read(got, &gotRoot, &gotHead, &gotVersion, &gotRoots, &gotProof, &gotRows)
	if wantVersion == 0 || wantRoot != gotRoot || wantVersion != gotVersion {
		t.Fatalf("roots differ: %s at %d, %s at %d", wantRoot, wantVersion, gotRoot, gotVersion)
	}
	if wantHead == "" || wantHead != gotHead {
		t.Fatalf("lineage heads differ: %q, %q", wantHead, gotHead)
	}
	if !reflect.DeepEqual(wantRoots, gotRoots) {
		t.Fatal("the roots of earlier versions differ")
	}
	if !reflect.DeepEqual(wantProof, gotProof) {
		t.Fatal("proofs differ")
	}
	if len(wantRows) == 0 || !reflect.DeepEqual(wantRows, gotRows) {
		t.Fatalf("rows differ: %d, %d", len(wantRows), len(gotRows))
	}
	t.Logf("same root %s at version %d", gotRoot, gotVersion)
}

// legacyRecord makes a record the way every record was kept before the
// shared database, and a copy of the same record to compare against
// after the move.
func legacyRecord(t *testing.T, ck [32]byte) (dir string, twin *Store) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "record")
	old, err := Open(dir, ck)
	if err != nil {
		t.Fatal(err)
	}
	replay(t, old)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	twin, err = Open(filepath.Join(t.TempDir(), "twin"), ck)
	if err != nil {
		t.Fatal(err)
	}
	replay(t, twin)
	t.Cleanup(func() { twin.Close() })
	return dir, twin
}

func migratedDirs(t *testing.T, dir string) []string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(dir, "ledger.migrated-*"))
	return m
}

func TestARecordIsMovedIntoTheSharedDatabase(t *testing.T) {
	ck := testKey(3)
	dir, twin := legacyRecord(t, ck)
	sh := openShared(t)
	sp := mustSpace(t, "0f2c1d9e-3b4a-4c5d-8e6f-7a8b9c0d1e2f")

	s, err := sh.Open(sp, dir, ck)
	if err != nil {
		t.Fatal(err)
	}
	compare(t, twin, s)
	if _, err := os.Stat(filepath.Join(dir, "ledger")); !os.IsNotExist(err) {
		t.Fatalf("the old database is still where it was: %v", err)
	}
	if m := migratedDirs(t, dir); len(m) != 1 {
		t.Fatalf("the old database was not kept aside: %v", m)
	}
	// It keeps working, and it is not moved again.
	if err := s.Do(func(tx *Tx) error { return tx.Exec("DELETE FROM things WHERE id = 1") }); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = sh.Open(sp, dir, ck)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if n, _ := s.Query("SELECT COUNT(*) AS c FROM things"); n[0].Int("c") != 38 {
		t.Fatalf("expected 38 rows after the delete, got %v", n)
	}
	// The old database is still readable at the version it was moved at.
	old, err := pebble.Open(migratedDirs(t, dir)[0], &pebble.Options{Logger: quietLogger{}, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if _, _, err := rootOf(pebblebackend.Wrap(old), ck); err != nil {
		t.Fatal(err)
	}
}

// A copy that stopped part way, whatever it left in the space, is wiped
// and done again.
func TestAHalfDoneMoveIsRedone(t *testing.T) {
	ck := testKey(4)
	dir, twin := legacyRecord(t, ck)
	sh := openShared(t)
	sp := mustSpace(t, "0f2c1d9e-3b4a-4c5d-8e6f-7a8b9c0d1e2f")

	// Half a copy: some of the real keys, and one the record never had.
	src, err := pebble.Open(filepath.Join(dir, "ledger"), &pebble.Options{Logger: quietLogger{}, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	some, err := pebblebackend.Wrap(src).Scan(nil, nil, 20)
	if err != nil {
		t.Fatal(err)
	}
	src.Close()
	var ops []ledger.BatchOp
	for _, kv := range some {
		ops = append(ops, ledger.BatchOp{Key: kv.Key, Value: kv.Value})
	}
	ops = append(ops, ledger.BatchOp{Key: []byte("zz-not-in-the-record"), Value: []byte("x")})
	if err := sh.backend(sp).WriteBatch(ops); err != nil {
		t.Fatal(err)
	}

	s, err := sh.Open(sp, dir, ck)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	compare(t, twin, s)
	if _, ok, _ := sh.backend(sp).Get([]byte("zz-not-in-the-record")); ok {
		t.Fatal("what a half-done copy left was not wiped")
	}
}

// A move that finished but whose old directory was not renamed is only
// renamed, after checking the old database still matches; one that no
// longer matches is refused and neither copy is changed.
func TestAMoveThatWasNotRenamed(t *testing.T) {
	ck := testKey(5)
	dir, twin := legacyRecord(t, ck)
	sh := openShared(t)
	sp := mustSpace(t, "0f2c1d9e-3b4a-4c5d-8e6f-7a8b9c0d1e2f")
	s, err := sh.Open(sp, dir, ck)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	// As if the process stopped between the marker and the rename.
	if err := os.Rename(migratedDirs(t, dir)[0], filepath.Join(dir, "ledger")); err != nil {
		t.Fatal(err)
	}
	s, err = sh.Open(sp, dir, ck)
	if err != nil {
		t.Fatal(err)
	}
	compare(t, twin, s)
	if err := s.Do(func(tx *Tx) error { return tx.Exec("DELETE FROM things WHERE id = 2") }); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// Now an old database that differs from what was moved appears.
	if err := os.Rename(migratedDirs(t, dir)[0], filepath.Join(dir, "ledger")); err != nil {
		t.Fatal(err)
	}
	changed, err := Open(dir, ck)
	if err != nil {
		t.Fatal(err)
	}
	if err := changed.Do(func(tx *Tx) error { return tx.Exec("DELETE FROM things WHERE id = 4") }); err != nil {
		t.Fatal(err)
	}
	changed.Close()
	if _, err := sh.Open(sp, dir, ck); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("a record that differs from the one moved was accepted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ledger")); err != nil {
		t.Fatalf("the old database was touched: %v", err)
	}
}

func TestTheSharedDatabaseClosesAfterItsRecords(t *testing.T) {
	sh, err := OpenShared(filepath.Join(t.TempDir(), "records"), nil)
	if err != nil {
		t.Fatal(err)
	}
	sp := mustSpace(t, "0f2c1d9e-3b4a-4c5d-8e6f-7a8b9c0d1e2f")
	s, err := sh.Open(sp, "", testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sh.Open(sp, "", testKey(1)); err == nil {
		t.Fatal("a record was opened twice")
	}
	if err := sh.Remove(sp); err == nil {
		t.Fatal("an open record was removed")
	}
	if err := sh.Close(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(); !errors.Is(err, ErrClosed) {
		t.Fatalf("a record was used after the database closed: %v", err)
	}
	if _, err := sh.Open(sp, "", testKey(1)); !errors.Is(err, ErrClosed) {
		t.Fatalf("a record opened after the database closed: %v", err)
	}
	if err := sh.Close(time.Time{}); err != nil {
		t.Fatalf("a second close failed: %v", err)
	}
}

// openFDs counts the descriptors this process has open.
func openFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip("needs /proc")
	}
	return len(entries)
}

// Three hundred records cost the process no more descriptors than one.
func TestThreeHundredRecordsStayUnderAHundredDescriptors(t *testing.T) {
	before := openFDs(t)
	sh := openShared(t)
	var all []*Store
	for i := 0; i < 300; i++ {
		s, err := sh.Open(mustSpace(t, fmt.Sprintf("%08x-0000-4000-8000-%012x", i, i)), "", testKey(byte(i)))
		if err != nil {
			t.Fatal(err)
		}
		// One commit each: the full schema of every record would make the
		// test minutes long for nothing (the tenancy test does that).
		if err := s.Do(func(tx *Tx) error {
			_, _, err := tx.Ledger().PutBatch([]ledger.Op{ledger.Put([]byte("k"), []byte{byte(i)})})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		all = append(all, s)
	}
	n := openFDs(t)
	for _, s := range all {
		s.Close()
	}
	if n >= 100 {
		t.Fatalf("%d descriptors open with 300 records (%d before)", n, before)
	}
	t.Logf("%d descriptors open with 300 records (%d before)", n, before)
}

// How long a move takes, for a record the size of production's largest.
// MONITOR_MOVE_VERSIONS sets the number of versions (default 2000);
// 45000 makes a record of about 30 MiB.
func TestMoveTiming(t *testing.T) {
	versions := 2000
	if v, err := strconv.Atoi(os.Getenv("MONITOR_MOVE_VERSIONS")); err == nil && v > 0 {
		versions = v
	}
	ck := testKey(6)
	dir := filepath.Join(t.TempDir(), "record")
	be, err := pebblebackend.Open(filepath.Join(dir, "ledger"), &pebblebackend.Options{NoSync: true, Pebble: &pebble.Options{Logger: quietLogger{}}})
	if err != nil {
		t.Fatal(err)
	}
	led, err := ledger.Create(be, ck, ledger.WithHistoryChain())
	if err != nil {
		t.Fatal(err)
	}
	value := bytes.Repeat([]byte("r"), 300)
	for i := 0; i < versions; i++ {
		var k [8]byte
		binary.BigEndian.PutUint64(k[:], uint64(i%5000))
		binary.BigEndian.PutUint64(value, uint64(i))
		if _, _, err := led.PutBatch([]ledger.Op{ledger.Put(k[:], value)}); err != nil {
			t.Fatal(err)
		}
	}
	root, version := led.Root()
	be.Close()

	sh := openShared(t)
	started := time.Now()
	s, err := sh.Open(mustSpace(t, "0f2c1d9e-3b4a-4c5d-8e6f-7a8b9c0d1e2f"), dir, ck)
	if err != nil {
		t.Fatal(err)
	}
	took := time.Since(started)
	defer s.Close()
	var gotRoot string
	var gotVersion uint64
	s.Do(func(tx *Tx) error { gotRoot, gotVersion = tx.Root(); return nil })
	if gotRoot != fmt.Sprintf("%x", root[:]) || gotVersion != version {
		t.Fatalf("moved with root %s at %d, not %x at %d", gotRoot, gotVersion, root, version)
	}
	_, size, _, _ := digestOf(sh.db, nil, nil, 0)
	t.Logf("moved %d versions, %.1f MiB, in %v (open included)", version, float64(size)/(1<<20), took)
}
