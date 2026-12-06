// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

// The verifier checks, offline, that the latest checkpoint extends one an
// auditor held, across history the monitor has reclaimed.
func TestTheVerifierChecksContinuityOffline(t *testing.T) {
	dir := t.TempDir()
	material, err := keys.Load(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	vault, err := secrets.Open(filepath.Join(dir, "secrets"), material.Master)
	if err != nil {
		t.Fatal(err)
	}
	ck, _, err := material.CommitmentKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "record"), ck)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC).Unix()
	mon := core.New(st, material, vault, journey.NewAllowlist(), core.Options{
		Name: "test", Vantage: "test", Tenant: "tenant",
		Now: func() time.Time { return time.Unix(now, 0) },
	})
	p := auth.System("tenant")
	p.Grant(auth.PermModel, auth.PermCheckpoints, auth.PermRetention)

	var cps []*model.SignedCheckpoint
	for i := 0; i < 5; i++ {
		for j := 0; j < 3; j++ {
			if _, _, err := mon.UpsertService(p, model.Service{Name: fmt.Sprintf("Service %d-%d", i, j), Timezone: "UTC"}, "Add a service"); err != nil {
				t.Fatal(err)
			}
		}
		now += 3600
		cp, err := mon.IssueCheckpoint(core.ReasonScheduled)
		if err != nil {
			t.Fatal(err)
		}
		cps = append(cps, cp)
	}
	if _, err := mon.ReclaimStorage(p, cps[3].Checkpoint.Version); err != nil {
		t.Fatal(err)
	}
	if _, err := mon.RootsBetween(p, cps[0].Checkpoint.Version, cps[3].Checkpoint.Version); err == nil {
		t.Fatal("the history was not reclaimed")
	}
	c, err := mon.Continuity(p, cps[0].Checkpoint.Version, 0)
	if err != nil {
		t.Fatal(err)
	}

	pubPath := filepath.Join(dir, "key.json")
	_, pubKey := mon.VerificationKey()
	writeJSON(t, pubPath, map[string]string{"public_key": pubKey})
	pub, err := loadKey(pubPath, "")
	if err != nil {
		t.Fatal(err)
	}
	heldPath := filepath.Join(dir, "held.json")
	writeJSON(t, heldPath, cps[0])
	file := filepath.Join(dir, "continuity.json")
	failures := func(held string) []string {
		checks, err := verifyContinuity(file, held, pub)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range checks {
			if !c.ok {
				out = append(out, c.name+": "+c.detail)
			}
		}
		return out
	}

	writeJSON(t, file, c)
	if f := failures(heldPath); len(f) != 0 {
		t.Fatalf("the honest continuity fails: %v", f)
	}

	// The run must start where the auditor is.
	otherHeld := filepath.Join(dir, "other.json")
	writeJSON(t, otherHeld, cps[1])
	if f := failures(otherHeld); len(f) == 0 || !strings.Contains(f[0], "does not start") {
		t.Fatalf("a run from another checkpoint was accepted: %v", f)
	}

	tampered := func(change func(*model.Continuity)) {
		var doc model.Continuity
		raw, _ := json.Marshal(c)
		_ = json.Unmarshal(raw, &doc)
		change(&doc)
		writeJSON(t, file, &doc)
	}
	for name, change := range map[string]func(*model.Continuity){
		"a changed root": func(d *model.Continuity) {
			for i := range d.Segments {
				if len(d.Segments[i].Roots) > 0 {
					d.Segments[i].Roots[0] = hex.EncodeToString(make([]byte, 32))
					return
				}
			}
			t.Fatal("no segment has roots")
		},
		"checkpoints out of order": func(d *model.Continuity) {
			d.Checkpoints[2], d.Checkpoints[3] = d.Checkpoints[3], d.Checkpoints[2]
		},
	} {
		tampered(change)
		if f := failures(heldPath); len(f) == 0 {
			t.Fatalf("%s is not caught", name)
		}
	}
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}
