// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package convert

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ledger "github.com/Privasys/immutable-ledger/ledger"

	"github.com/Privasys/container-app-service-monitoring/internal/checkpoint"
	"github.com/Privasys/container-app-service-monitoring/internal/hours"
	"github.com/Privasys/container-app-service-monitoring/internal/keys"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

const app = "0f2c1d9e-3b4a-4c5d-8e6f-7a8b9c0d1e2f"

// now is the upgrade: 2026-03-10 12:20 UTC.
var now = time.Date(2026, 3, 10, 12, 20, 0, 0, time.UTC)

// oldSchema creates the tables as v0.1.40 to v0.1.43 had them.
func oldSchema(t *testing.T, st *store.Store) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "schema_v043.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Do(func(tx *store.Tx) error {
		for _, ddl := range strings.Split(string(raw), "\n;\n") {
			if strings.TrimSpace(ddl) == "" {
				continue
			}
			if err := tx.Exec(ddl); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func exec(t *testing.T, st *store.Store, stmts ...string) {
	t.Helper()
	if err := st.Do(func(tx *store.Tx) error {
		for _, s := range stmts {
			if err := tx.Exec(s); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func bucket(monitor string, start, width int64, up, down int, verdict string) string {
	return store.Insert("buckets", map[string]any{
		"monitor_id": monitor, "width_seconds": width, "bucket_start": start, "component_id": "cmp-app",
		"service_id": "svc-app", "up_count": up, "degraded_count": 0, "down_count": down, "error_count": 0,
		"maint_count": 0, "latency_p50": 40, "latency_p95": 60, "latency_max": 80, "verdict": verdict,
	})
}

// fillApp writes an app's record as the old versions did: its check, a day
// of minutes three days ago with a ten minute outage, an hour kept only as
// an hour row, readings of the last minutes, an incident, and transactions.
func fillApp(t *testing.T, st *store.Store) {
	t.Helper()
	day := now.Add(-3 * 24 * time.Hour).Truncate(24 * time.Hour).Unix()
	stmts := []string{
		store.Insert("monitors", map[string]any{
			"id": "mon-reachable", "service_id": "svc-app", "component_id": "cmp-app", "name": "Reachable",
			"version": uint64(2), "enabled": true, "interval_seconds": 60, "timeout_seconds": 10,
			"failure_threshold": 2, "recovery_threshold": 2, "latency_budget_ms": 0, "steps": []byte("[]"),
			"engine": "", "viewport": []byte("{}"), "retired": false, "created_at": day - 86400, "updated_at": day,
		}),
		store.Insert("incidents", map[string]any{
			"id": "inc_1", "service_id": "svc-app", "title": "Down", "impact": "major", "status": "resolved",
			"components": "cmp-app", "opened_at": day + 3600, "resolved_at": day + 4200, "auto": true,
			"trigger_samples": "", "txid": "t1",
		}),
		store.Insert("registry", map[string]any{"k": "config", "v": []byte(`{"tenant":"` + app + `"}`), "updated_at": int64(0)}),
		store.Insert("registry", map[string]any{"k": "watermark.fold.hour", "v": []byte("1"), "updated_at": int64(0)}),
	}
	for m := int64(0); m < 24*60; m++ {
		down := m >= 60 && m < 70
		v := "up"
		up, dn := 1, 0
		if down {
			v, up, dn = "down", 0, 1
		}
		stmts = append(stmts, bucket("mon-reachable", day+m*60, 60, up, dn, v))
	}
	// The hour before the upgrade's day: only its hour row is left.
	hourOnly := now.Truncate(time.Hour).Add(-5 * time.Hour).Unix()
	stmts = append(stmts, bucket("mon-reachable", hourOnly, 3600, 60, 0, "up"))
	// The hour before it had an outage, and is kept only as its hour row too.
	stmts = append(stmts, bucket("mon-reachable", hourOnly-3600, 3600, 50, 10, "down"))
	for i, kind := range []string{model.KindServiceUpsert, model.KindSamples, model.KindIncidentOpen, model.KindRollup} {
		stmts = append(stmts, store.Insert("transactions", map[string]any{
			"txid": strings.Repeat(string(rune('a'+i)), 64), "tenant": app, "kind": kind, "service_id": "svc-app",
			"object_id": "", "author_sub": "system", "author_display": "", "author_role": "", "summary": kind,
			"created_at": day, "root_before": strings.Repeat("0", 64), "version_before": uint64(i),
			"version_after": uint64(i + 1), "envelope": []byte("{}"), "write_set": []byte("[]"),
		}))
	}
	exec(t, st, stmts...)
	// Readings of the last minutes, as v0.1.40 kept them.
	var samples []string
	for m := int64(1); m <= 10; m++ {
		at := now.Add(-time.Hour).Truncate(time.Hour).Unix() + m*60
		samples = append(samples, store.Insert("samples", map[string]any{
			"id": "smp_" + string(rune('a'+m)), "monitor_id": "mon-reachable", "monitor_version": uint64(2),
			"component_id": "cmp-app", "service_id": "svc-app", "vantage": "v", "started_at": at,
			"duration_ms": 50, "verdict": "up", "failed_step": "", "error_class": "", "detail": "",
			"steps": []byte("[]"), "captures": []byte("[]"), "manual": false, "in_maintenance": false, "pruned": false,
		}))
	}
	exec(t, st, samples...)
}

type volume struct {
	dir     string
	mat     *keys.Material
	records *store.Shared
	led     *store.Store
}

func newVolume(t *testing.T) *volume {
	t.Helper()
	dir := t.TempDir()
	mat, err := keys.Load(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	return &volume{dir: dir, mat: mat}
}

// openLedger opens the shared database and the new ledger, as v0.2.0 does.
func (v *volume) openLedger(t *testing.T) {
	t.Helper()
	var err error
	if v.records, err = store.OpenShared(filepath.Join(v.dir, "records"), nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { v.records.Close(time.Time{}) })
	ck, _, err := v.mat.CommitmentKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if v.led, err = v.records.Open(store.LedgerSpace(), "", ck); err != nil {
		t.Fatal(err)
	}
	if err := v.led.Migrate(); err != nil {
		t.Fatal(err)
	}
}

func (v *volume) run(free uint64) error {
	opts := Options{
		DataDir: v.dir, Records: v.records, Ledger: v.led, Material: v.mat, Instance: "test",
		Now: func() time.Time { return now },
	}
	if free > 0 {
		opts.Free = func(string) (uint64, error) { return free, nil }
	} else {
		opts.Free = func(string) (uint64, error) { return 1 << 40, nil }
	}
	return Run(opts)
}

// oldRoot is an old record's root, read before the conversion.
func oldRoot(t *testing.T, st *store.Store) string {
	var root string
	_ = st.Do(func(tx *store.Tx) error { root, _ = tx.Root(); return nil })
	return root
}

func (v *volume) appRows(t *testing.T) []*hours.Row {
	t.Helper()
	var out []*hours.Row
	if err := v.led.Do(func(tx *store.Tx) error {
		rows, err := tx.Query("SELECT * FROM `app_hours` WHERE app = " + store.Lit(app) + " ORDER BY period_start")
		if err != nil {
			return err
		}
		for _, raw := range rows {
			row, err := hours.FromColumns(raw)
			if err != nil {
				return err
			}
			out = append(out, row)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func (v *volume) count(t *testing.T, table, appID string) int64 {
	t.Helper()
	var n int64
	if err := v.led.Do(func(tx *store.Tx) error {
		var err error
		n, err = tx.Count("SELECT COUNT(*) FROM " + store.Ident(table) + " WHERE app = " + store.Lit(appID))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// checkConverted checks what a conversion of fillApp's record left.
func (v *volume) checkConverted(t *testing.T, source, finalRoot string) {
	t.Helper()
	rows := v.appRows(t)
	if len(rows) == 0 {
		t.Fatal("nothing was converted")
	}
	day := now.Add(-3 * 24 * time.Hour).Truncate(24 * time.Hour).Unix()
	at := map[int64]*hours.Row{}
	for _, r := range rows {
		if r.Source != source {
			t.Fatalf("a converted row says it came from %q, want %q", r.Source, source)
		}
		if err := r.Validate(); err != nil && len(r.Entries) == 0 {
			t.Fatal(err)
		}
		for i := 0; i < hours.Rounds(r.Width); i++ {
			at[r.Start+int64(i)*hours.Round] = r
		}
		if r.End() > hours.Floor(now.Unix(), hours.Hour) {
			t.Fatalf("a converted row runs past the boundary: %d", r.Start)
		}
	}
	state := func(t0 int64) (bool, bool) {
		r := at[t0]
		if r == nil {
			return false, false
		}
		i := int((t0 - r.Start) / hours.Round)
		return r.Done.Get(i), r.OK.Get(i)
	}
	// Three days ago is past a day: four-hour rows, every round of the day
	// done, the two rounds of the outage down.
	if r := at[day]; r == nil || r.Width != hours.FourHours {
		t.Fatalf("three days ago should be four-hour rows, got %+v", r)
	}
	for m := int64(0); m < 24*60; m += 5 {
		done, ok := state(day + m*60)
		wantOK := m < 60 || m >= 70
		if !done || ok != wantOK {
			t.Fatalf("the round at minute %d: done=%v ok=%v, want ok=%v", m, done, ok, wantOK)
		}
	}
	hourOnly := now.Truncate(time.Hour).Add(-5 * time.Hour).Unix()
	if r := at[hourOnly]; r == nil || r.Width != hours.Hour || r.Done.Count() != 12 || r.OK.Count() != 12 {
		t.Fatalf("an hour kept only as an up hour row is up in every round: %+v", r)
	}
	// The outage hour keeps its downtime: ten readings down in sixty is two
	// rounds of twelve, rounded up, never fewer.
	if r := at[hourOnly-3600]; r == nil || r.Done.Count() != 12 || r.OK.Count() != 10 {
		t.Fatalf("an outage hour kept only as an hour row lost its downtime: %+v", r)
	}
	lastHour := now.Add(-time.Hour).Truncate(time.Hour).Unix()
	if done, ok := state(lastHour); !done || !ok {
		t.Fatal("the readings of the last hour were not converted")
	}
	if r := at[lastHour]; r.Skipped[hours.ReasonConverted] == 0 {
		t.Fatal("the rounds of the last hour with no readings should say they are not known")
	}

	if n := v.count(t, "incidents", app); n != 1 {
		t.Fatalf("incidents copied: %d", n)
	}
	if n := v.count(t, "transactions", app); n != 2 {
		t.Fatalf("transactions copied: %d, want the two that are not readings or folds", n)
	}
	if n := v.count(t, "registry", app); n != 1 {
		t.Fatalf("registry rows copied: %d, want the configuration and no watermark", n)
	}
	var pred store.Row
	if err := v.led.Do(func(tx *store.Tx) error {
		var err error
		pred, err = tx.QueryOne("SELECT * FROM `predecessors` WHERE app = " + store.Lit(app))
		return err
	}); err != nil || pred == nil {
		t.Fatalf("no predecessor row: %v", err)
	}
	var sc model.SignedCheckpoint
	if err := json.Unmarshal(pred.Bytes("conversion_checkpoint"), &sc); err != nil {
		t.Fatal(err)
	}
	if err := checkpoint.VerifyCheckpoint(v.mat.PublicKey(), &sc); err != nil {
		t.Fatalf("the checkpoint made at the conversion does not verify: %v", err)
	}
	if sc.Checkpoint.Reason != "conversion" || sc.Checkpoint.Summary["made_at_conversion"] != true {
		t.Fatalf("the conversion's checkpoint is not labelled as made at the conversion: %+v", sc.Checkpoint)
	}
	if sc.Checkpoint.Root != finalRoot || pred.Str("final_root") != finalRoot || pred.Str("source") != source {
		t.Fatalf("the conversion's checkpoint is not of the old record's final state: %s, want %s", sc.Checkpoint.Root, finalRoot)
	}
}

func TestAV040VolumeIsConvertedAndItsRecordsRemoved(t *testing.T) {
	v := newVolume(t)
	tenantDir := filepath.Join(v.dir, "tenants", app)
	tk, err := v.mat.TenantKeys(app, tenantDir)
	if err != nil {
		t.Fatal(err)
	}
	old, err := store.Open(filepath.Join(tenantDir, "record"), tk.Commitment)
	if err != nil {
		t.Fatal(err)
	}
	oldSchema(t, old)
	fillApp(t, old)
	root := oldRoot(t, old)
	old.Close()
	ck, _, _ := v.mat.CommitmentKey(nil)
	inst, err := store.Open(filepath.Join(v.dir, "record"), ck)
	if err != nil {
		t.Fatal(err)
	}
	oldSchema(t, inst)
	exec(t, inst, store.Insert("clock_readings", map[string]any{
		"id": "clk_1", "enclave_id": "e", "enclave_name": "", "tee_type": "", "cause": "", "incident_id": "",
		"seq": int64(77), "sent_ms": int64(0), "monitor_ms": int64(123456), "rtt_ms": int64(0), "outcome": "ok",
		"error_text": "", "http_status": 0, "runtime_kind": "", "host_ms": int64(0), "trusted_ms": int64(0),
		"floor_ms": int64(0), "flagged": false, "reason": "", "verdict": "", "nts_ms": int64(0), "nts_servers": "",
		"config_key_id": "", "platform_id": "", "drift_ms": int64(0),
	}))
	inst.Close()

	v.openLedger(t)
	if err := v.run(0); err != nil {
		t.Fatal(err)
	}
	v.checkConverted(t, hours.SourceV040, root)
	for _, dir := range []string{filepath.Join(tenantDir, "record"), filepath.Join(v.dir, "record")} {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("the old record at %s is still there: %v", dir, err)
		}
	}
	// The clock's high-water mark came across.
	if err := v.led.Do(func(tx *store.Tx) error {
		raw, ok, err := tx.Ledger().Backend().Get([]byte{'C', 'h'})
		if err != nil || !ok || !strings.Contains(string(raw), `"seq":77`) {
			t.Fatalf("the clock's high-water mark is %s %v %v", raw, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// A second start finds nothing left to do.
	if err := v.run(0); err != nil {
		t.Fatal(err)
	}
}

func TestAV043VolumeIsConvertedAndItsSpacesRemoved(t *testing.T) {
	v := newVolume(t)
	v.openLedger(t)
	tenantDir := filepath.Join(v.dir, "tenants", app)
	if err := os.MkdirAll(tenantDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tk, err := v.mat.TenantKeys(app, tenantDir)
	if err != nil {
		t.Fatal(err)
	}
	sp, _ := store.AppSpace(app)
	old, err := v.records.Open(sp, "", tk.Commitment)
	if err != nil {
		t.Fatal(err)
	}
	oldSchema(t, old)
	fillApp(t, old)
	// The minutes of the last hour as a committed window, and a reading of
	// the open window in the log beside the ledger.
	lastHour := now.Add(-time.Hour).Truncate(time.Hour).Unix()
	exec(t, old, store.Insert("reading_windows", map[string]any{
		"monitor_id": "mon-reachable", "window_start": lastHour + 1800, "width_seconds": int64(300),
		"component_id": "cmp-app", "service_id": "svc-app", "reading_count": int64(1), "merkle_root": strings.Repeat("0", 64),
		"scheme": "x", "minutes": []byte(`[[` + itoa(lastHour+1800) + `,0,0,1,0,0,40,40,40,"down"]]`), "created_at": int64(0), "txid": "t",
	}))
	raw, _ := json.Marshal(model.Sample{ID: "smp_z", MonitorID: "mon-reachable", StartedAt: lastHour + 2400, Verdict: "up", DurationMs: 30})
	if err := old.Do(func(tx *store.Tx) error {
		return tx.Ledger().Backend().WriteBatch([]ledger.BatchOp{{Key: append([]byte{'R', 0x01}, []byte("k")...), Value: raw}})
	}); err != nil {
		t.Fatal(err)
	}
	root := oldRoot(t, old)
	old.Close()

	if err := v.run(0); err != nil {
		t.Fatal(err)
	}
	v.checkConverted(t, hours.SourceV043, root)
	if held, err := v.records.Holds(sp); err != nil || held {
		t.Fatalf("the old record's space is still held: %v %v", held, err)
	}
	rows := v.appRows(t)
	for _, r := range rows {
		if r.Start == lastHour {
			if !r.Done.Get(6) || r.OK.Get(6) {
				t.Fatal("the committed window's down minute is not a down round")
			}
			if !r.Done.Get(8) || !r.OK.Get(8) {
				t.Fatal("the log's reading is not an up round")
			}
		}
	}
}

func itoa(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// A volume without room for the next record stops before it, having
// converted and removed the ones before; a start with room carries on.
func TestAConversionStopsWithoutRoomAndResumes(t *testing.T) {
	v := newVolume(t)
	tenantDir := filepath.Join(v.dir, "tenants", app)
	tk, err := v.mat.TenantKeys(app, tenantDir)
	if err != nil {
		t.Fatal(err)
	}
	old, err := store.Open(filepath.Join(tenantDir, "record"), tk.Commitment)
	if err != nil {
		t.Fatal(err)
	}
	oldSchema(t, old)
	fillApp(t, old)
	root := oldRoot(t, old)
	old.Close()
	v.openLedger(t)
	// A partial conversion's leftovers, as a crash would leave them.
	exec(t, v.led, store.Insert("incidents", map[string]any{
		"app": app, "id": "inc_partial", "service_id": "svc-app", "title": "x", "impact": "minor", "status": "open",
		"components": "", "opened_at": int64(1), "resolved_at": int64(0), "auto": false, "trigger_samples": "", "txid": "x",
	}))

	if err := v.run(1 << 20); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("a full volume should stop the conversion, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(tenantDir, "record")); err != nil {
		t.Fatal("a record that was not converted was removed")
	}
	if err := v.run(0); err != nil {
		t.Fatal(err)
	}
	v.checkConverted(t, hours.SourceV040, root)
	if n := v.count(t, "incidents", app); n != 1 {
		t.Fatalf("the partial conversion's rows were not removed first: %d incidents", n)
	}
}

// signOld signs the old record's state as a checkpoint and keeps it where
// the old versions kept theirs, as they would have.
func signOld(t *testing.T, v *volume, st *store.Store) []byte {
	t.Helper()
	var body []byte
	if err := st.Do(func(tx *store.Tx) error {
		root, version := tx.Root()
		head, _, err := tx.HistoryHead()
		if err != nil {
			return err
		}
		sc, err := checkpoint.Sign(v.mat.Signer, v.mat.KeyID, model.Checkpoint{Instance: "test", Version: version, Root: root, Head: head, IssuedAt: 1, Reason: "scheduled"})
		if err != nil {
			return err
		}
		body, _ = json.Marshal(sc)
		k := binary.BigEndian.AppendUint64([]byte{'K'}, version)
		return tx.Ledger().Backend().WriteBatch([]ledger.BatchOp{{Key: k, Value: body}})
	}); err != nil {
		t.Fatal(err)
	}
	return body
}

// The old record's last signed checkpoint is kept byte for byte, after it is
// verified and the old ledger is checked to extend it; one that does not
// verify stops the conversion, and nothing is removed.
func TestTheOldRecordsLastCheckpointIsKeptAsItWasSigned(t *testing.T) {
	v := newVolume(t)
	tenantDir := filepath.Join(v.dir, "tenants", app)
	tk, err := v.mat.TenantKeys(app, tenantDir)
	if err != nil {
		t.Fatal(err)
	}
	old, err := store.Open(filepath.Join(tenantDir, "record"), tk.Commitment)
	if err != nil {
		t.Fatal(err)
	}
	oldSchema(t, old)
	fillApp(t, old)
	signed := signOld(t, v, old)
	// The record wrote more after its last checkpoint.
	exec(t, old, store.Insert("registry", map[string]any{"k": "late", "v": []byte("1"), "updated_at": int64(0)}))
	root := oldRoot(t, old)
	old.Close()
	v.openLedger(t)
	if err := v.run(0); err != nil {
		t.Fatal(err)
	}
	var pred store.Row
	_ = v.led.Do(func(tx *store.Tx) error {
		var err error
		pred, err = tx.QueryOne("SELECT * FROM `predecessors` WHERE app = " + store.Lit(app))
		return err
	})
	if !bytes.Equal(pred.Bytes("checkpoint"), signed) {
		t.Fatal("the old record's last checkpoint is not kept byte for byte")
	}
	var conv model.SignedCheckpoint
	_ = json.Unmarshal(pred.Bytes("conversion_checkpoint"), &conv)
	if conv.Checkpoint.Root != root || conv.Checkpoint.Previous == nil || !strings.Contains(conv.Checkpoint.Summary["covers"].(string), "after its last checkpoint") {
		t.Fatalf("the conversion's checkpoint does not say it covers what came after the last one: %+v", conv.Checkpoint)
	}
}

func TestAnOldCheckpointThatDoesNotVerifyStopsTheConversion(t *testing.T) {
	v := newVolume(t)
	tenantDir := filepath.Join(v.dir, "tenants", app)
	tk, _ := v.mat.TenantKeys(app, tenantDir)
	old, err := store.Open(filepath.Join(tenantDir, "record"), tk.Commitment)
	if err != nil {
		t.Fatal(err)
	}
	oldSchema(t, old)
	fillApp(t, old)
	if err := old.Do(func(tx *store.Tx) error {
		root, version := tx.Root()
		_, other, _ := ed25519.GenerateKey(nil)
		sc, _ := checkpoint.Sign(other, "x", model.Checkpoint{Version: version, Root: root})
		body, _ := json.Marshal(sc)
		return tx.Ledger().Backend().WriteBatch([]ledger.BatchOp{{Key: binary.BigEndian.AppendUint64([]byte{'K'}, version), Value: body}})
	}); err != nil {
		t.Fatal(err)
	}
	old.Close()
	v.openLedger(t)
	if err := v.run(0); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("a forged last checkpoint must stop the conversion, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(tenantDir, "record")); err != nil {
		t.Fatal("the old record was removed although its checkpoint did not verify")
	}
}

// The v0.1.40 directory a move to v0.1.43 left behind is kept like a record:
// its last checkpoint byte for byte, checked, then the directory goes.
func TestTheDirectoryAMoveLeftIsKeptThenRemoved(t *testing.T) {
	v := newVolume(t)
	tenantDir := filepath.Join(v.dir, "tenants", app)
	tk, _ := v.mat.TenantKeys(app, tenantDir)
	stale, err := store.Open(filepath.Join(tenantDir, "record"), tk.Commitment)
	if err != nil {
		t.Fatal(err)
	}
	oldSchema(t, stale)
	signed := signOld(t, v, stale)
	stale.Close()
	v.openLedger(t)
	sp, _ := store.AppSpace(app)
	moved, err := v.records.Open(sp, "", tk.Commitment)
	if err != nil {
		t.Fatal(err)
	}
	oldSchema(t, moved)
	fillApp(t, moved)
	moved.Close()
	if err := v.run(0); err != nil {
		t.Fatal(err)
	}
	var row store.Row
	_ = v.led.Do(func(tx *store.Tx) error {
		var err error
		row, err = tx.QueryOne("SELECT * FROM `predecessors` WHERE app = " + store.Lit(app) + " AND source = 'v0.1.40'")
		return err
	})
	if row == nil || !bytes.Equal(row.Bytes("checkpoint"), signed) {
		t.Fatal("the directory a move left is not kept with its last checkpoint")
	}
	if _, err := os.Stat(filepath.Join(tenantDir, "record")); !os.IsNotExist(err) {
		t.Fatalf("the directory a move left is still there: %v", err)
	}
}

func TestAnHourKeptAsCountsIsNeverLessDownThanItsCounts(t *testing.T) {
	for _, c := range []struct {
		good, down       int64
		done, downRounds int
	}{
		{0, 0, 0, 0}, {1, 0, 1, 0}, {0, 1, 1, 1}, {59, 1, 12, 1}, {50, 10, 12, 2}, {6, 6, 12, 6}, {2, 1, 3, 1}, {0, 60, 12, 12},
	} {
		done, down := hourOnlyRounds(c.good, c.down)
		if done != c.done || down != c.downRounds {
			t.Errorf("%d good, %d down: %d done, %d down; want %d, %d", c.good, c.down, done, down, c.done, c.downRounds)
		}
		if c.down > 0 && float64(down)/float64(done) < float64(c.down)/float64(c.good+c.down) {
			t.Errorf("%d good, %d down: %d of %d rounds down is less than the counts say", c.good, c.down, down, done)
		}
	}
}

// Every checkpoint and continuity segment the old record kept is kept, byte
// for byte, so a holder of an older checkpoint can still prove the final one
// extends it once the old directory is gone.
func TestTheOldRecordsWholeChainIsKept(t *testing.T) {
	v := newVolume(t)
	tenantDir := filepath.Join(v.dir, "tenants", app)
	tk, _ := v.mat.TenantKeys(app, tenantDir)
	old, err := store.Open(filepath.Join(tenantDir, "record"), tk.Commitment)
	if err != nil {
		t.Fatal(err)
	}
	oldSchema(t, old)
	first := signOld(t, v, old)
	fillApp(t, old)
	second := signOld(t, v, old)
	segment := bytes.Repeat([]byte{7}, 100_000) // more than one part
	if err := old.Do(func(tx *store.Tx) error {
		_, version := tx.Root()
		return tx.Ledger().Backend().WriteBatch([]ledger.BatchOp{{Key: binary.BigEndian.AppendUint64([]byte{'L'}, version), Value: segment}})
	}); err != nil {
		t.Fatal(err)
	}
	old.Close()
	v.openLedger(t)
	if err := v.run(0); err != nil {
		t.Fatal(err)
	}
	c := &converter{opts: Options{Ledger: v.led}}
	kept, err := c.keptHistory(app, "app "+app)
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 3 || !bytes.Equal(kept[0].value, first) || !bytes.Equal(kept[1].value, second) ||
		kept[2].kind != "L" || !bytes.Equal(kept[2].value, segment) {
		t.Fatalf("the old record's chain is not kept as it was: %d entries", len(kept))
	}
}

// A last checkpoint whose root the old ledger no longer holds stops the
// conversion: it cannot be shown that the old ledger extends it.
func TestAMissingRootStopsTheConversion(t *testing.T) {
	v := newVolume(t)
	tenantDir := filepath.Join(v.dir, "tenants", app)
	tk, _ := v.mat.TenantKeys(app, tenantDir)
	old, err := store.Open(filepath.Join(tenantDir, "record"), tk.Commitment)
	if err != nil {
		t.Fatal(err)
	}
	oldSchema(t, old)
	signOld(t, v, old)
	fillApp(t, old)
	if err := old.Do(func(tx *store.Tx) error {
		_, version := tx.Root()
		_, err := tx.Ledger().Prune(version)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	old.Close()
	v.openLedger(t)
	if err := v.run(0); err == nil || !strings.Contains(err.Error(), "no longer holds the root") {
		t.Fatalf("a missing root must stop the conversion, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(tenantDir, "record")); err != nil {
		t.Fatal("the old record was removed")
	}
}
