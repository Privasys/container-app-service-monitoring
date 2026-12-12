// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package tenancy

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/auth"
	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/journey"
	"github.com/Privasys/container-app-service-monitoring/internal/keys"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

const (
	appA = "0F2C1D9E-3B4A-4C5D-8E6F-7A8B9C0D1E2F"
	appB = "11111111-2222-4333-8444-555555555555"
)

func newHost(t *testing.T, dir string, mat *keys.Material) *Host {
	t.Helper()
	led := ledgerFor(t, dir)
	h := New(Options{
		Dir: filepath.Join(dir, "tenants"), Ledger: led, Rounds: core.NewRounds(led, nil, nil), Material: mat,
		Base: core.Options{Name: "test", Vantage: "test"},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return h
}

var (
	ledgersMu sync.Mutex
	ledgers   = map[string]*store.Store{}
)

// ledgerFor returns the ledger of a test's data directory, opened once and
// kept across the hosts the test opens on it, the way the process keeps it
// across its tenants.
func ledgerFor(t *testing.T, dir string) *store.Store {
	t.Helper()
	ledgersMu.Lock()
	defer ledgersMu.Unlock()
	if l := ledgers[dir]; l != nil {
		return l
	}
	r, err := store.OpenShared(filepath.Join(dir, "records"), nil)
	if err != nil {
		t.Fatal(err)
	}
	mat, err := keys.Load(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	ck, _, err := mat.CommitmentKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	l, err := r.Open(store.LedgerSpace(), "", ck)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Migrate(); err != nil {
		t.Fatal(err)
	}
	ledgers[dir] = l
	t.Cleanup(func() {
		ledgersMu.Lock()
		delete(ledgers, dir)
		ledgersMu.Unlock()
		r.Close(time.Time{})
	})
	return l
}

func TestTenantsAreSeparateAndSurviveARestart(t *testing.T) {
	dir := t.TempDir()
	mat, err := keys.Load(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	h := newHost(t, dir, mat)
	ctx, cancel := context.WithCancel(context.Background())
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}

	if _, err := h.Get(appA); err != ErrUnknownTenant {
		t.Fatalf("an app nobody created was opened: %v", err)
	}
	if _, err := h.Ensure("../../etc"); err == nil {
		t.Fatal("a path was accepted as an app id")
	}

	a, err := h.Ensure(appA)
	if err != nil {
		t.Fatal(err)
	}
	if a.ID != "0f2c1d9e-3b4a-4c5d-8e6f-7a8b9c0d1e2f" {
		t.Fatalf("app id not canonical: %q", a.ID)
	}
	if !a.Mon.Configured() || a.Mon.Config().Tenant != a.ID {
		t.Fatalf("a new app should start configured for itself: %+v", a.Mon.Config())
	}
	b, err := h.Ensure(appB)
	if err != nil {
		t.Fatal(err)
	}

	// A credential given to one app is not in the other's vault.
	admin := &auth.Identity{Sub: "ada", Roles: []string{auth.OIDCPlatformAdmin}}
	roles, _ := auth.NewAppModel()
	pa, err := roles.Resolve(admin, a.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Mon.PutSecret(pa, "db_password", "s3cret", []string{"db.example.com"}, "", "Add the probe account"); err != nil {
		t.Fatal(err)
	}
	if names := a.Mon.Vault().Names(); len(names) != 1 {
		t.Fatalf("app A should hold one credential, holds %v", names)
	}
	if names := b.Mon.Vault().Names(); len(names) != 0 {
		t.Fatalf("app B sees app A's credentials: %v", names)
	}

	// Every app is in the one ledger: one root.
	la, _ := a.Mon.Lineage(auth.System(a.ID))
	lb, _ := b.Mon.Lineage(auth.System(b.ID))
	if la == nil || lb == nil || la.Root != lb.Root {
		t.Fatalf("two apps should share the ledger: %+v %+v", la, lb)
	}
	// Each app's rows are its own: B does not see A's service.
	if svcs, err := b.Mon.Services(); err != nil || len(svcs) != 0 {
		t.Fatalf("app B sees services that are not its own: %v %v", svcs, err)
	}
	if _, _, err := a.Mon.UpsertService(pa, model.Service{Name: "A's", Timezone: "UTC"}, "A service of A's"); err != nil {
		t.Fatal(err)
	}
	if svcs, _ := b.Mon.Services(); len(svcs) != 0 {
		t.Fatalf("app B sees app A's service: %v", svcs)
	}
	rootsBefore, _, err := h.Root()
	if err != nil {
		t.Fatal(err)
	}

	cancel()
	h.Close(time.Time{})

	// After a restart both apps come back with their configuration and
	// their credentials, without anything being delivered again.
	h2 := newHost(t, dir, mat)
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	if err := h2.Start(ctx2); err != nil {
		t.Fatal(err)
	}
	if n := len(h2.List()); n != 2 {
		t.Fatalf("expected both apps back, got %d", n)
	}
	a2, err := h2.Get(appA)
	if err != nil {
		t.Fatal(err)
	}
	if names := a2.Mon.Vault().Names(); len(names) != 1 {
		t.Fatalf("app A lost its credential across a restart: %v", names)
	}
	rootsAfter, _, _ := h2.Root()
	if rootsAfter == rootsBefore {
		t.Fatal("the summary did not move although the shutdown and the boot were recorded")
	}

	// Removing an app removes everything it held.
	if err := h2.Remove(appA); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tenants", a.ID)); !os.IsNotExist(err) {
		t.Fatalf("app A's directory survived its removal: %v", err)
	}
	count := func(app string) int64 {
		var n int64
		if err := ledgerFor(t, dir).Do(func(tx *store.Tx) error {
			var err error
			n, err = tx.Count("SELECT COUNT(*) FROM `registry` WHERE app = " + store.Lit(app))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(a.ID); n != 0 {
		t.Fatalf("app A's rows survived its removal: %d registry rows", n)
	}
	if n := count(b.ID); n == 0 {
		t.Fatal("removing app A removed app B's rows")
	}
	if _, err := h2.Get(appA); err != ErrUnknownTenant {
		t.Fatalf("a removed app was reopened: %v", err)
	}
	h2.Close(time.Time{})
}

type countingAttester struct{ calls int }

func (c *countingAttester) Attest(context.Context, string, string, string, time.Duration) (journey.Attested, error) {
	c.calls++
	return journey.Attested{Status: 200}, nil
}

// An app's attested check checks that app and no other.
func TestAnAppsAttestedCheckIsItsOwn(t *testing.T) {
	inner := &countingAttester{}
	own := ownApp{app: "0f2c1d9e-3b4a-4c5d-8e6f-7a8b9c0d1e2f", inner: inner}
	if _, err := own.Attest(context.Background(), appB, "x.example", "/", time.Second); err == nil || inner.calls != 0 {
		t.Fatal("an app's check reached another app")
	}
	if _, err := own.Attest(context.Background(), appA, "x.example", "/", time.Second); err != nil || inner.calls != 1 {
		t.Fatalf("an app's check of itself was refused: %v", err)
	}
}

// Two apps by one name: an address by name picks neither.
func TestANameTwoAppsShareResolvesToNeither(t *testing.T) {
	h := New(Options{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.apps = map[string]App{appA: {ID: appA, Name: "shop"}, appB: {ID: appB, Name: "shop"}}
	if id, ok := h.Resolve("shop"); ok {
		t.Fatalf("an ambiguous name resolved to %s", id)
	}
	h.apps = map[string]App{appA: {ID: appA, Name: "shop"}}
	if id, ok := h.Resolve("shop"); !ok || id != appA {
		t.Fatal("a name one app has did not resolve to it")
	}
}
