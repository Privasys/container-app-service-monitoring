// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package tenancy

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/auth"
	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/journey"
	"github.com/Privasys/container-app-service-monitoring/internal/keys"
	"github.com/Privasys/container-app-service-monitoring/internal/secrets"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

// An app whose record is still in a database of its own, as every app's
// was before the shared database, is moved into it when the host starts,
// with its history intact, and its old database is left as it was.
func TestAnAppsOwnRecordIsMovedOnStart(t *testing.T) {
	dir := t.TempDir()
	mat, err := keys.Load(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := Canonical(appA)
	tenantDir := filepath.Join(dir, "tenants", id)

	// The old layout: tenants/<app>/record/ledger.
	tk, err := mat.TenantKeys(id, tenantDir)
	if err != nil {
		t.Fatal(err)
	}
	old, err := store.Open(filepath.Join(tenantDir, "record"), tk.Commitment)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.Migrate(); err != nil {
		t.Fatal(err)
	}
	vault, err := secrets.Open(filepath.Join(tenantDir, "secrets"), tk.Vault)
	if err != nil {
		t.Fatal(err)
	}
	mon := core.New(old, mat, vault, journey.NewAllowlist(), core.Options{Name: "test", Vantage: "test", Tenant: id, DataDir: tenantDir})
	if _, err := mon.Configure(auth.System(id), core.ConfigureRequest{Tenant: id}, ""); err != nil {
		t.Fatal(err)
	}
	before, err := mon.Lineage(auth.System(id))
	if err != nil || before == nil {
		t.Fatal(err)
	}
	old.Close()

	h := newHost(t, dir, mat)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer h.Close(time.Time{})
	a, err := h.Get(appA)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Mon.Configured() || a.Mon.Config().Tenant != id {
		t.Fatal("the app's configuration did not come with its record")
	}
	var rootThen string
	if err := a.Mon.Store().Do(func(tx *store.Tx) error {
		var err error
		rootThen, err = tx.RootAt(before.Version)
		if err != nil {
			return err
		}
		return tx.VerifyHistory(0, "")
	}); err != nil {
		t.Fatal(err)
	}
	if rootThen != before.Root {
		t.Fatalf("the moved record has root %s at version %d, not %s", rootThen, before.Version, before.Root)
	}
	// The old database stays where it was, as it was at the move, for a
	// rollback.
	h.Close(time.Time{})
	rolledBack, err := store.Open(filepath.Join(tenantDir, "record"), tk.Commitment)
	if err != nil {
		t.Fatal(err)
	}
	defer rolledBack.Close()
	if err := rolledBack.Do(func(tx *store.Tx) error {
		root, version := tx.Root()
		if root != before.Root || version != before.Version {
			return fmt.Errorf("the old record is at %s %d, not %s %d", root, version, before.Root, before.Version)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Three hundred apps, each with its own monitor and record, keep the
// process under a hundred descriptors. A database per record needed 8
// each, and the monitor stopped at about 93 apps.
func TestThreeHundredAppsStayUnderAHundredDescriptors(t *testing.T) {
	if _, err := os.ReadDir("/proc/self/fd"); err != nil {
		t.Skip("needs /proc")
	}
	dir := t.TempDir()
	mat, err := keys.Load(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	h := newHost(t, dir, mat)
	defer h.Close(time.Time{})
	for i := 0; i < 300; i++ {
		if _, err := h.Ensure(fmt.Sprintf("%08x-0000-4000-8000-%012x", i+1, i+1)); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(h.List()); n != 300 {
		t.Fatalf("%d apps open", n)
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) >= 100 {
		t.Fatalf("%d descriptors open with 300 apps", len(entries))
	}
	t.Logf("%d descriptors open with 300 apps", len(entries))
}
