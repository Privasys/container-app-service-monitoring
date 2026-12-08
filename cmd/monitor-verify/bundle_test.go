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

// The smoke test's evidence step, offline: a report issued just after an
// outage, in an hour still open; the first interval it cites, proven by its
// row of the trace and checked by monitor-verify bundle; and edits to what
// that proof proves, each refused.
func TestTheVerifierProvesAMinuteAReportCites(t *testing.T) {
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
	now := time.Date(2026, 3, 1, 10, 5, 0, 0, time.UTC).Unix()
	egress := journey.NewAllowlist()
	egress.Open()
	clock := func() time.Time { return time.Unix(now, 0) }
	rounds := core.NewRounds(st, clock, nil)
	mon := core.New(st, material, vault, egress, core.Options{
		Name: "test", Vantage: "test", Tenant: "tenant", Now: clock, Rounds: rounds,
	})
	rounds.Register(mon)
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
	probe, _, err := mon.UpsertMonitor(p, model.Monitor{
		ComponentID: component.ID, Name: "health", IntervalSeconds: 60,
		Steps: []model.Step{{Name: "call", Kind: model.StepHTTP, Method: "GET", URL: "https://api.example.com/"}},
	}, "Add the health check")
	if err != nil {
		t.Fatal(err)
	}
	start := now
	for i := range 20 {
		verdict := model.VerdictUp
		if i >= 8 && i < 12 {
			verdict = model.VerdictDown
		}
		if _, _, err := mon.RecordSamples([]model.Sample{{
			MonitorID: probe.ID, ComponentID: component.ID, ServiceID: svc.ID,
			StartedAt: now, DurationMs: 30 + i, Verdict: verdict,
		}}); err != nil {
			t.Fatal(err)
		}
		now += 60
	}
	// The rounds are committed, the one in progress too, as the process
	// does once each is over.
	if _, err := rounds.CommitThrough(now + 299); err != nil {
		t.Fatal(err)
	}
	report, err := mon.GenerateReport(p, core.ReportRequest{
		ServiceID: svc.ID, From: start, To: now, IncludeProofs: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	write := func(name string, v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	failures := func(checks []check, err error) []string {
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range checks {
			if c.failed() {
				out = append(out, c.name+": "+c.detail)
			}
		}
		return out
	}

	if f := failures(verifyReport(write("report.json", report), mon.PublicKey())); len(f) != 0 {
		t.Fatalf("the report fails: %v", f)
	}

	// A period that starts and ends inside rounds cuts the outage it
	// cites; the proof is of the whole rounds, which hold it.
	cut, err := mon.GenerateReport(p, core.ReportRequest{
		ServiceID: svc.ID, From: start + 390, To: start + 720, IncludeProofs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(cut.Evidence.Proofs) < 2 {
		t.Fatalf("the cut report attaches no outage proof: %d proofs", len(cut.Evidence.Proofs))
	}
	if f := failures(verifyReport(write("report-cut.json", cut), mon.PublicKey())); len(f) != 0 {
		t.Fatalf("a report whose period cuts its outage fails: %v", f)
	}
	// The proof of other rounds than the ones cited still fails, also when
	// it is of the same stretch's state.
	shifted := *cut
	shifted.Evidence = &model.ReportEvidence{}
	*shifted.Evidence = *cut.Evidence
	shifted.Evidence.Proofs = append([]model.EvidenceBundle(nil), cut.Evidence.Proofs...)
	lastCut := &shifted.Evidence.Proofs[len(shifted.Evidence.Proofs)-1]
	if lastCut.Bucket == nil {
		t.Fatal("the cut report's outage proof names no interval")
	}
	away := *lastCut.Bucket
	away.Start += 600
	lastCut.Bucket = &away
	if f := failures(verifyReport(write("report-cut-shifted.json", &shifted), mon.PublicKey())); len(f) == 0 {
		t.Fatal("a cut report whose outage proof was moved verifies")
	}

	tampered := *report
	tampered.Evidence = &model.ReportEvidence{}
	*tampered.Evidence = *report.Evidence
	tampered.Evidence.Proofs = append([]model.EvidenceBundle(nil), report.Evidence.Proofs...)
	last := &tampered.Evidence.Proofs[len(tampered.Evidence.Proofs)-1]
	moved := *last.Bucket
	moved.Start += 3600
	last.Bucket = &moved
	if f := failures(verifyReport(write("report-edited.json", &tampered), mon.PublicKey())); len(f) == 0 {
		t.Fatal("a report whose outage proof was edited verifies")
	}

	var first model.Bucket
	for _, b := range report.Evidence.Buckets {
		first = b
		break
	}
	bundle, err := mon.BucketEvidence(p, first.MonitorID, first.Width, first.Start)
	if err != nil {
		t.Fatal(err)
	}
	checks, err := verifyBundle(write("bundle.json", bundle), mon.PublicKey())
	if f := failures(checks, err); len(f) != 0 {
		t.Fatalf("the proof of a cited minute fails: %v", f)
	}
	names := []string{}
	for _, c := range checks {
		names = append(names, c.name)
	}
	if !bundle.Present || bundle.Bucket == nil || !strings.Contains(strings.Join(names, ","), "interval") {
		t.Fatalf("the proof of a cited minute is not of the row that holds it: %v", names)
	}

	for name, edit := range map[string]string{
		"the counts":       `.bucket.up += 1`,
		"the start":        `.bucket.start += 60`,
		"the present flag": `.present = false`,
	} {
		var edited map[string]any
		raw, _ := json.Marshal(bundle)
		_ = json.Unmarshal(raw, &edited)
		b := edited["bucket"].(map[string]any)
		switch name {
		case "the counts":
			b["up"] = b["up"].(float64) + 1
		case "the start":
			b["start"] = b["start"].(float64) + 60
		case "the present flag":
			edited["present"] = false
		}
		if f := failures(verifyBundle(write("bundle-edited.json", edited), mon.PublicKey())); len(f) == 0 {
			t.Fatalf("a bundle with %s edited (%s) verifies", name, edit)
		}
	}
}

func TestAProofHoldsOnlyTheIntervalsInsideIt(t *testing.T) {
	proven := model.Bucket{MonitorID: "m", ComponentID: "c", ServiceID: "s", Start: 600, Width: 600, Down: 2, Verdict: model.VerdictDown}
	inside := proven
	inside.Start, inside.Width, inside.Down = 690, 330, 2
	if !provesACited(proven, []model.Bucket{inside}) {
		t.Fatal("whole rounds proven down do not hold the cut interval inside them")
	}
	for name, edit := range map[string]func(*model.Bucket){
		"starts before":   func(b *model.Bucket) { b.Start = 590 },
		"ends after":      func(b *model.Bucket) { b.Width = 520 },
		"another check":   func(b *model.Bucket) { b.MonitorID = "n" },
		"another state":   func(b *model.Bucket) { b.Verdict = model.VerdictUp },
		"another source":  func(b *model.Bucket) { b.Source = "v0.1.40" },
		"another service": func(b *model.Bucket) { b.ServiceID = "t" },
		"no width":        func(b *model.Bucket) { b.Width = 0 },
	} {
		c := inside
		edit(&c)
		if provesACited(proven, []model.Bucket{c}) {
			t.Fatalf("a proof holds a cited interval that %s", name)
		}
	}
}
