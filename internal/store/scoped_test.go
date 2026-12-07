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

func TestTheGuardReadsTheStatementNotItsText(t *testing.T) {
	app := "app-a"
	ok := []string{
		"SELECT * FROM `registry` WHERE `app` = 'app-a'",
		"SELECT * FROM `registry` WHERE `app` = 'app-a' AND k = 'x OR 1=1' ORDER BY k LIMIT 3",
		"SELECT * FROM `registry` WHERE k = 'x' AND (`app` = 'app-a' AND k <> 'y')",
		"SELECT COUNT(*) FROM `registry` WHERE `app` = 'app-a'",
		"DELETE FROM `registry` WHERE `app` = 'app-a' AND k = 'x'",
		"UPDATE `registry` SET `v` = X'00' WHERE `app` = 'app-a' AND k = 'x'",
		Insert("registry", map[string]any{"app": app, "k": "x", "v": []byte("1"), "updated_at": int64(0)}),
		"BEGIN", "COMMIT", "ROLLBACK", "SHOW TABLES",
	}
	for _, s := range ok {
		if why := scopedStatement(s, app); why != "" {
			t.Errorf("refused %q: %s", s, why)
		}
	}
	refused := []string{
		// Security's second review: each passed the token guard.
		"SELECT * FROM `registry` WHERE `app`='app-a' AND 1=1 /* ' */ OR 1=1 -- '",
		"SELECT * FROM `registry` WHERE `app`='app-a' AND 1=1 # '\nOR 1=1",
		"SELECT * FROM `registry` WHERE `app`='app-a' AND `k`=\"'\" OR 1=1 AND `v`=\"'\"",
		"UPDATE `registry` SET `app`='app-b' WHERE `app`='app-a'",
		"SELECT * FROM `registry` AS x, `registry` AS y WHERE `app`='app-a'",
		"BEGIN; DELETE FROM `registry`",
		"SHOW TABLES; DELETE FROM `registry`",
		// And the first review's.
		"SELECT * FROM `registry` WHERE `app` = 'app-a' OR 1 = 1",
		"SELECT * FROM `registry` WHERE `app` = 'app-a' UNION SELECT * FROM `registry`",
		"SELECT * FROM `registry` WHERE `app` = 'app-a' AND k IN (SELECT k FROM `registry`)",
		"SELECT * FROM `registry` r JOIN `services` s WHERE `app` = 'app-a'",
		"SELECT * FROM `registry` WHERE NOT `app` = 'app-a'",
		"SELECT * FROM `registry` WHERE `app` = 'app-a'; DELETE FROM `registry`",
		"SELECT * FROM `registry` WHERE `app` = 'app-b'",
		"SELECT * FROM `registry` WHERE k = '`app` = ''app-a'''",
		"SELECT * FROM (SELECT * FROM `registry`) AS r WHERE `app` = 'app-a'",
		"SELECT * FROM `registry` WHERE `app` = 'app-a' XOR 1 = 1",
		"SELECT * FROM `registry`",
		Insert("registry", map[string]any{"app": "app-b", "k": "app-a", "v": []byte("1"), "updated_at": int64(0)}),
		"INSERT INTO `registry` (`app`, `k`) VALUES ('app-a', 'x'), ('app-b', 'y')",
		"INSERT INTO `registry` (`app`, `k`) VALUES ('app-a', 'x') ON DUPLICATE KEY UPDATE `app` = 'app-b'",
		"INSERT INTO `registry` (`app`, `k`) SELECT `app`, `k` FROM `registry`",
		"REPLACE INTO `registry` (`app`, `k`) VALUES ('app-a', 'x')",
		"DROP TABLE `registry`",
		"SHOW CREATE TABLE `registry`",
	}
	for _, s := range refused {
		if why := scopedStatement(s, app); why == "" {
			t.Errorf("ran %q", s)
		}
	}
	// The instance's own app is the empty one: an empty value elsewhere is
	// not its app.
	if why := scopedStatement(Insert("registry", map[string]any{"app": "app-b", "k": "", "v": []byte{}, "updated_at": int64(0)}), ""); why == "" {
		t.Error("an insert of another app's row passed as the instance's because some other value was empty")
	}
}
