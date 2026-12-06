// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package tenancy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/auth"
	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/journey"
	"github.com/Privasys/container-app-service-monitoring/internal/keys"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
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

// An app whose old database a rollback wrote to after the move is refused
// and left unopened, loudly, while the other apps on the host open and
// work.
func TestAnAppRefusedAfterARollbackLeavesTheOthersRunning(t *testing.T) {
	dir := t.TempDir()
	mat, err := keys.Load(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	idA, _ := Canonical(appA)
	tenantDir := filepath.Join(dir, "tenants", idA)
	tk, err := mat.TenantKeys(idA, tenantDir)
	if err != nil {
		t.Fatal(err)
	}
	// App A in the old layout, app B new.
	old, err := store.Open(filepath.Join(tenantDir, "record"), tk.Commitment)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.Migrate(); err != nil {
		t.Fatal(err)
	}
	old.Close()
	h := newHost(t, dir, mat)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Get(appA); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Ensure(appB); err != nil {
		t.Fatal(err)
	}
	h.Close(time.Time{})

	// The rollback writes to A's old database.
	old, err = store.Open(filepath.Join(tenantDir, "record"), tk.Commitment)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.Do(func(tx *store.Tx) error {
		return tx.Exec("CREATE TABLE written_by_the_rollback (id BIGINT PRIMARY KEY)")
	}); err != nil {
		t.Fatal(err)
	}
	old.Close()

	// The roll forward.
	var logged lockedBuffer
	h = New(Options{
		Dir: filepath.Join(dir, "tenants"), Records: recordsFor(t, dir), Material: mat,
		Base: core.Options{Name: "test", Vantage: "test"},
	}, slog.New(slog.NewTextHandler(&logged, nil)))
	if err := h.Start(ctx); err != nil {
		t.Fatalf("one refused app stopped the host: %v", err)
	}
	defer h.Close(time.Time{})
	if !strings.Contains(logged.String(), "REFUSED") || !strings.Contains(logged.String(), idA) {
		t.Fatalf("the refusal was not logged loudly:\n%s", logged.String())
	}
	if _, err := h.Get(appA); !errors.Is(err, store.ErrDiverged) {
		t.Fatalf("the refused app opened: %v", err)
	}
	list := h.List()
	if len(list) != 1 || list[0].ID != mustCanonical(t, appB) {
		t.Fatalf("expected only app B open, got %d apps", len(list))
	}
	if err := list[0].Mon.RecordRuntimeEvent(model.EventBoot, "still working"); err != nil {
		t.Fatalf("app B does not work beside the refused app: %v", err)
	}
}

// lockedBuffer is a log destination the tenants' goroutines can write to
// while the test reads it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func mustCanonical(t *testing.T, id string) string {
	t.Helper()
	c, err := Canonical(id)
	if err != nil {
		t.Fatal(err)
	}
	return c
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
