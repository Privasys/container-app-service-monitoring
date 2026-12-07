// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package store

import (
	"errors"
	"path/filepath"
	"testing"
)

// An app's view of the ledger refuses any statement that does not name the
// app, so a query that forgot its filter fails instead of reading every
// app's rows.
func TestAScopedViewRefusesAStatementThatDoesNotNameItsApp(t *testing.T) {
	var ck [32]byte
	st, err := Open(filepath.Join(t.TempDir(), "ledger"), ck)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	put := func(view *Store, k string) error {
		return view.Do(func(tx *Tx) error {
			return tx.Exec(Insert("registry", map[string]any{"app": tx.App(), "k": k, "v": []byte("x"), "updated_at": int64(0)}))
		})
	}
	a, b := st.Scoped("app-a"), st.Scoped("app-b")
	if err := put(a, "one"); err != nil {
		t.Fatal(err)
	}
	if err := put(b, "two"); err != nil {
		t.Fatal(err)
	}
	if err := a.Do(func(tx *Tx) error {
		_, err := tx.Query("SELECT * FROM `registry`")
		return err
	}); !errors.Is(err, ErrUnscopedStatement) {
		t.Fatalf("a query with no app was run: %v", err)
	}
	if err := a.Do(func(tx *Tx) error {
		return tx.Exec(Insert("registry", map[string]any{"app": "app-b", "k": "three", "v": []byte("x"), "updated_at": int64(0)}))
	}); !errors.Is(err, ErrUnscopedStatement) {
		t.Fatalf("app A wrote a row of app B's: %v", err)
	}
	var n int64
	if err := a.Do(func(tx *Tx) error {
		var err error
		n, err = tx.Count("SELECT COUNT(*) FROM `registry` WHERE " + tx.Mine())
		return err
	}); err != nil || n != 1 {
		t.Fatalf("app A sees %d rows (%v), want its one", n, err)
	}
	// Closing a view leaves the ledger open for the others.
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := put(b, "four"); err != nil {
		t.Fatalf("closing a view closed the ledger: %v", err)
	}
}
