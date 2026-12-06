// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package main

import (
	"encoding/json"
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

// The verifier checks a reading's evidence from a file and a public key, as
// an auditor runs it, and fails on a file that was edited.
func TestTheVerifierChecksAReadingOffline(t *testing.T) {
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
	egress := journey.NewAllowlist()
	egress.Open()
	mon := core.New(st, material, vault, egress, core.Options{
		Name: "test", Vantage: "test", Tenant: "tenant",
		Now: func() time.Time { return time.Unix(now, 0) },
	})
	p := auth.System("tenant")
	p.Grant(auth.PermModel)
	svc, _, err := mon.UpsertService(p, model.Service{Name: "Example", Timezone: "UTC"}, "Create the service")
	if err != nil {
		t.Fatal(err)
	}
	component, _, err := mon.UpsertComponent(p, model.Component{ServiceID: svc.ID, Name: "API"}, "Add the API")
	if err != nil {
		t.Fatal(err)
	}
	check, _, err := mon.UpsertMonitor(p, model.Monitor{
		ComponentID: component.ID, Name: "health", IntervalSeconds: 60,
		Steps: []model.Step{{Name: "call", Kind: model.StepHTTP, Method: "GET", URL: "https://api.example.com/"}},
	}, "Add the health check")
	if err != nil {
		t.Fatal(err)
	}
	var id string
	for i := range 61 {
		s := model.Sample{
			MonitorID: check.ID, ComponentID: component.ID, ServiceID: svc.ID,
			StartedAt: now, DurationMs: 30 + i, Verdict: model.VerdictUp,
		}
		if _, _, err := mon.RecordSamples([]model.Sample{s}); err != nil {
			t.Fatal(err)
		}
		now += 60
	}
	if _, err := mon.Fold(now); err != nil {
		t.Fatal(err)
	}
	readings, err := mon.Samples(p, check.ID, 0, now-3600, 1)
	if err != nil || len(readings) != 1 {
		t.Fatalf("no reading: %v", err)
	}
	id = readings[0].ID
	ev, err := mon.ReadingEvidence(p, id)
	if err != nil {
		t.Fatal(err)
	}

	file := filepath.Join(dir, "reading.json")
	write := func(v any) {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	minChecks := 5
	failures := func() []string {
		checks, err := verifyReading(file, mon.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range checks {
			if !c.ok {
				out = append(out, c.name+": "+c.detail)
			}
		}
		if len(checks) < minChecks {
			out = append(out, "too few checks ran")
		}
		return out
	}

	write(ev)
	if f := failures(); len(f) != 0 {
		t.Fatalf("genuine evidence fails: %v", f)
	}
	hourProof := *ev
	ev.Reading.Verdict = model.VerdictDown
	write(ev)
	if f := failures(); len(f) == 0 || !strings.Contains(strings.Join(f, " "), "reading path") {
		t.Fatalf("an edited reading is not caught: %v", f)
	}

	// A reading recorded up to v0.1.40 is a `samples` row, written here the
	// way v0.1.40 wrote it.
	steps, _ := json.Marshal([]model.StepResult{{Name: "call", Kind: model.StepHTTP, DurationMs: 41, OK: false, Status: 503}})
	legacyID := "smp_0123456789abcdef"
	if err := st.Do(func(tx *store.Tx) error {
		return tx.Exec(store.Insert("samples", map[string]any{
			"id": legacyID, "monitor_id": check.ID, "monitor_version": check.Version,
			"component_id": component.ID, "service_id": svc.ID, "vantage": "test",
			"started_at": now - 7200, "duration_ms": 41, "verdict": model.VerdictDown,
			"failed_step": "call", "error_class": "http", "detail": "503 from the API",
			"steps": steps, "captures": []byte("null"), "manual": false, "in_maintenance": false, "pruned": false,
		}))
	}); err != nil {
		t.Fatal(err)
	}
	legacy, err := mon.ReadingEvidence(p, legacyID)
	if err != nil || legacy.LedgerRow == nil || legacy.Reading == nil {
		t.Fatalf("the old reading is not proven as its row: %v", err)
	}
	fresh := func() *model.ReadingEvidence {
		raw, _ := json.Marshal(legacy)
		var out model.ReadingEvidence
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return &out
	}
	// A row is proven in four checks: the reading, then its bundle's three.
	minChecks = 4
	write(fresh())
	if f := failures(); len(f) != 0 {
		t.Fatalf("a genuine old reading fails: %v", f)
	}
	for name, tamper := range map[string]func(*model.ReadingEvidence){
		"an edited reading with a genuine row": func(e *model.ReadingEvidence) { e.Reading.Verdict = model.VerdictUp },
		"an edited step with a genuine row":    func(e *model.ReadingEvidence) { e.Reading.Steps[0].Status = 200 },
		"a reading of another check": func(e *model.ReadingEvidence) {
			e.MonitorID = "mon_another"
			e.Reading.MonitorID = "mon_another"
		},
		"no check named": func(e *model.ReadingEvidence) { e.MonitorID = "" },
		"both kinds of proof in one file": func(e *model.ReadingEvidence) {
			e.Leaf, e.Scheme, e.WindowStart = hourProof.Leaf, hourProof.Scheme, hourProof.WindowStart
			e.Index, e.Count, e.Path = hourProof.Index, hourProof.Count, hourProof.Path
			e.MerkleRoot, e.Window = hourProof.MerkleRoot, hourProof.Window
		},
		"a row with an hour bundle beside it": func(e *model.ReadingEvidence) { e.Window = hourProof.Window },
	} {
		e := fresh()
		tamper(e)
		write(e)
		if f := failures(); len(f) == 0 || !strings.Contains(strings.Join(f, " "), "reading: ") {
			t.Fatalf("%s is not caught: %v", name, f)
		}
	}
}
