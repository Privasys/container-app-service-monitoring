// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package store

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cockroachdb/pebble/v2"
)

// openTables counts the table files this process has open.
func openTables(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip("needs /proc")
	}
	n := 0
	for _, e := range entries {
		if target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name())); err == nil && strings.HasSuffix(target, ".sst") {
			n++
		}
	}
	return n
}

// The stores of every app share one cache of open table files, so however
// many apps a monitor hosts, and however many tables each has, the process
// keeps at most fileCacheSize of them open. Each store with its own cache
// kept up to 64 tables open, and a monitor with many apps ran out.
func TestManyStoresShareTheOpenTableLimit(t *testing.T) {
	if _, err := os.Stat("/proc/self/fd"); err != nil {
		t.Skip("needs /proc")
	}
	const stores, tables = 12, 40
	var dbs []*pebble.DB
	for i := 0; i < stores; i++ {
		opts := &pebble.Options{Logger: quietLogger{}, FileCache: sharedFileCache(), DisableAutomaticCompactions: true}
		db, err := pebble.Open(filepath.Join(t.TempDir(), "ledger"), opts)
		if err != nil {
			t.Fatal(err)
		}
		dbs = append(dbs, db)
		for j := 0; j < tables; j++ {
			if err := db.Set([]byte(fmt.Sprintf("k%04d", j)), []byte("v"), pebble.NoSync); err != nil {
				t.Fatal(err)
			}
			if err := db.Flush(); err != nil {
				t.Fatal(err)
			}
		}
	}
	defer func() {
		for _, db := range dbs {
			db.Close()
		}
	}()
	// Read every key of every store, so every table is opened at least once.
	for _, db := range dbs {
		for j := 0; j < tables; j++ {
			_, closer, err := db.Get([]byte(fmt.Sprintf("k%04d", j)))
			if err != nil {
				t.Fatal(err)
			}
			closer.Close()
		}
	}
	if n := openTables(t); n > fileCacheSize {
		t.Fatalf("%d table files open across %d stores, more than the shared %d", n, stores, fileCacheSize)
	} else if n == 0 {
		t.Fatal("no table file was open: the test did not exercise the cache")
	} else {
		t.Logf("%d table files open for %d stores of %d tables", n, stores, tables)
	}
}
