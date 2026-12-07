// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package tenancy

import (
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/auth"
	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/fdcount"
	"github.com/Privasys/container-app-service-monitoring/internal/hours"
	"github.com/Privasys/container-app-service-monitoring/internal/journey"
	"github.com/Privasys/container-app-service-monitoring/internal/keys"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/secrets"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

// The cost model: what the one ledger, one commit a round, costs per app.
//
// It drives the real paths: the host opening N apps, each app's zero-config
// status, RecordSamples for one reading a round per app, and the round
// committer, on a simulated clock. A simulated day goes through the
// committer round by round. A simulated year is built at its steady state:
// every app's rows at the widths the ageing leaves them (24 hour rows, 174
// four-hour rows, 335 day rows and the current hour), produced by the hours
// package's own recording, closing and merging, and written through the
// ledger.
//
// It is skipped unless MONITOR_COSTMODEL is set:
//
//	MONITOR_COSTMODEL=10,100,1000 go test ./internal/tenancy -run TestCostModel -v -timeout 2h
func TestCostModel(t *testing.T) {
	spec := os.Getenv("MONITOR_COSTMODEL")
	if spec == "" {
		t.Skip("set MONITOR_COSTMODEL=10,100,1000 to run the cost model")
	}
	for _, part := range strings.Split(spec, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || n <= 0 {
			t.Fatalf("MONITOR_COSTMODEL: %q", part)
		}
		t.Run(fmt.Sprintf("apps=%d", n), func(t *testing.T) { costModel(t, n) })
	}
}

type costRig struct {
	t       *testing.T
	dir     string
	records *store.Shared
	led     *store.Store
	rounds  *core.Rounds
	inst    *core.Monitor
	host    *Host
	now     int64
}

func appIDOf(i int) string { return fmt.Sprintf("%08x-0000-4000-8000-%012x", i+1, i+1) }

func newCostRig(t *testing.T, n int) *costRig {
	dir := t.TempDir()
	r := &costRig{t: t, dir: dir, now: time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC).Unix()}
	clock := func() time.Time { return time.Unix(r.now, 0) }
	mat, err := keys.Load(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	ck, source, err := mat.CommitmentKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.records, err = store.OpenShared(filepath.Join(dir, "records"), nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.records.Close(time.Time{}) })
	if r.led, err = r.records.Open(store.LedgerSpace(), "", ck); err != nil {
		t.Fatal(err)
	}
	if err := r.led.Migrate(); err != nil {
		t.Fatal(err)
	}
	r.rounds = core.NewRounds(r.led, clock, nil)
	r.rounds.Lag = 0
	vault, err := secrets.Open(filepath.Join(dir, "secrets"), mat.Master)
	if err != nil {
		t.Fatal(err)
	}
	r.inst = core.New(r.led, mat, vault, journey.NewAllowlist(), core.Options{
		Name: "cost", Vantage: "cost", CommitmentSource: source, Now: clock, Rounds: r.rounds,
	})
	r.rounds.Register(r.inst)
	r.host = New(Options{
		Dir: filepath.Join(dir, "tenants"), Ledger: r.led, Rounds: r.rounds, Material: mat,
		Base: core.Options{Name: "cost", Vantage: "cost", Now: clock},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	for i := 0; i < n; i++ {
		tn, err := r.host.Ensure(appIDOf(i))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tn.EnsureStatus(App{ID: tn.ID, Name: fmt.Sprintf("app-%d", i), Hostname: fmt.Sprintf("app-%d.apps.example", i)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.rounds.Commit(r.now-hours.Round, false); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *costRig) version() uint64 {
	var v uint64
	_ = r.led.Do(func(tx *store.Tx) error { _, v = tx.Root(); return nil })
	return v
}

// round records one reading per app in the round at r.now, and commits it.
func (r *costRig) round(rng *rand.Rand) {
	r.t.Helper()
	for _, tn := range r.host.List() {
		mons, err := tn.Mon.Monitors("")
		if err != nil || len(mons) == 0 {
			r.t.Fatalf("no check: %v", err)
		}
		m := mons[0]
		verdict := model.VerdictUp
		if rng.Intn(200) == 0 {
			verdict = model.VerdictDown
		}
		if _, _, err := tn.Mon.RecordSamples([]model.Sample{{
			MonitorID: m.ID, MonitorVersion: m.Version, ComponentID: m.ComponentID, ServiceID: m.ServiceID,
			StartedAt: r.now + int64(rng.Intn(200)), DurationMs: 40 + rng.Intn(80), Verdict: verdict,
		}}); err != nil {
			r.t.Fatal(err)
		}
	}
	if _, err := r.rounds.Commit(r.now, false); err != nil {
		r.t.Fatal(err)
	}
	r.now += hours.Round
}

// settle anchors the ledger, reclaims the history behind the anchor, and
// compacts the database, so what is measured is what is kept.
func (r *costRig) settle() {
	r.t.Helper()
	cp, err := r.inst.IssueCheckpoint(core.ReasonScheduled)
	if err != nil {
		r.t.Fatal(err)
	}
	p := auth.System("")
	p.Grant(auth.PermRetention)
	if _, err := r.inst.ReclaimStorage(p, cp.Checkpoint.Version); err != nil {
		r.t.Fatal(err)
	}
	if err := r.records.CompactAll(); err != nil {
		r.t.Fatal(err)
	}
}

// kept is the ledger's logical bytes and the database's size on disk.
func (r *costRig) kept() (logical, disk int64) {
	r.t.Helper()
	_, logical, err := r.records.SpaceBytes(store.LedgerSpace())
	if err != nil {
		r.t.Fatal(err)
	}
	_ = filepath.WalkDir(filepath.Join(r.dir, "records"), func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if info, err := d.Info(); err == nil {
				disk += info.Size()
			}
		}
		return nil
	})
	return logical, disk
}

func costModel(t *testing.T, n int) {
	setup := time.Now()
	r := newCostRig(t, n)
	r.settle()
	baseLogical, baseDisk := r.kept()
	t.Logf("apps=%d: set up in %v; the empty ledger keeps %d B (%d B on disk)", n, time.Since(setup).Round(time.Millisecond), baseLogical, baseDisk)

	// A day, round by round.
	rng := rand.New(rand.NewSource(int64(n)))
	walBefore := r.records.Metrics().WAL.BytesIn
	versionBefore := r.version()
	started := time.Now()
	var slowest time.Duration
	for i := 0; i < 288; i++ {
		t0 := time.Now()
		r.round(rng)
		slowest = max(slowest, time.Since(t0))
	}
	elapsed := time.Since(started)
	written := r.records.Metrics().WAL.BytesIn - walBefore
	commits := r.version() - versionBefore
	r.settle()
	dayLogical, dayDisk := r.kept()
	t.Logf("apps=%d: a day: %d commits; written %d B through the WAL, %.1f KB per app per day; kept %.1f KB per app per day (%.1f KB on disk); a round took %v on average, %v at most",
		n, commits, written, float64(written)/float64(n)/1024,
		float64(dayLogical-baseLogical)/float64(n)/1024, float64(dayDisk-baseDisk)/float64(n)/1024,
		(elapsed / 288).Round(time.Millisecond), slowest.Round(time.Millisecond))
	census(t, n)

	// A year at its steady state.
	before, beforeDisk := r.kept()
	rows := steadyRows(r)
	r.settle()
	yearLogical, yearDisk := r.kept()
	t.Logf("apps=%d: a year at steady state: %d rows per app; kept %.1f KB per app (%.1f KB on disk), %.1f MB in all (%.1f MB on disk)",
		n, rows, float64(yearLogical-before)/float64(n)/1024, float64(yearDisk-beforeDisk)/float64(n)/1024,
		float64(yearLogical)/1e6, float64(yearDisk)/1e6)
	census(t, n)
	if parts, err := r.records.SpaceBreakdown(store.LedgerSpace()); err == nil {
		var b strings.Builder
		for tag, c := range parts {
			fmt.Fprintf(&b, " %q:%d keys/%.1f KB", tag, c[0], float64(c[1])/1024)
		}
		t.Logf("apps=%d: by key kind:%s", n, b.String())
	}
}

// steadyRows writes, for every app, the rows the ageing keeps a year on: the
// current hour with its entries, 23 closed hours, 174 four-hour rows and 335
// day rows, each built by recording, closing and merging rounds the way the
// committer does. It returns the rows per app.
func steadyRows(r *costRig) int {
	r.t.Helper()
	end := hours.Floor(r.now, hours.Day) + 400*hours.Day
	rng := rand.New(rand.NewSource(1))
	hourRow := func(app, check, cmp, svc string, start int64, open bool) *hours.Row {
		row := hours.NewHour(app, check, cmp, svc, start, 1)
		for i := 0; i < 12; i++ {
			round := start + int64(i)*hours.Round
			verdict := "up"
			if rng.Intn(200) == 0 {
				verdict = "down"
			}
			_ = row.Record(round, []hours.Attempt{{At: round + int64(rng.Intn(200)), Verdict: verdict, LatencyMs: int64(40 + rng.Intn(80))}}, "")
		}
		if !open {
			_ = row.Close(hours.Stopped)
		}
		return row
	}
	merge := func(start, width int64, src []*hours.Row) *hours.Row {
		out, err := hours.Merge(start, width, src, nil)
		if err != nil {
			r.t.Fatal(err)
		}
		return out
	}
	per := 0
	for _, tn := range r.host.List() {
		mons, _ := tn.Mon.Monitors("")
		m := mons[0]
		var rows []*hours.Row
		hourStart := hours.Floor(end, hours.Hour)
		rows = append(rows, hourRow(tn.ID, m.ID, m.ComponentID, m.ServiceID, hourStart, true))
		for h := int64(1); h < 24; h++ {
			rows = append(rows, hourRow(tn.ID, m.ID, m.ComponentID, m.ServiceID, hourStart-h*hours.Hour, false))
		}
		fourEnd := hours.Floor(hourStart-23*hours.Hour, hours.FourHours)
		for b := int64(1); b <= 174; b++ {
			start := fourEnd - b*hours.FourHours
			var src []*hours.Row
			for h := int64(0); h < 4; h++ {
				src = append(src, hourRow(tn.ID, m.ID, m.ComponentID, m.ServiceID, start+h*hours.Hour, false))
			}
			rows = append(rows, merge(start, hours.FourHours, src))
		}
		dayEnd := hours.Floor(fourEnd-174*hours.FourHours, hours.Day)
		for d := int64(1); d <= 335; d++ {
			start := dayEnd - d*hours.Day
			var fours []*hours.Row
			for b := int64(0); b < 6; b++ {
				var src []*hours.Row
				for h := int64(0); h < 4; h++ {
					src = append(src, hourRow(tn.ID, m.ID, m.ComponentID, m.ServiceID, start+b*hours.FourHours+h*hours.Hour, false))
				}
				fours = append(fours, merge(start+b*hours.FourHours, hours.FourHours, src))
			}
			rows = append(rows, merge(start, hours.Day, fours))
		}
		per = len(rows)
		// The app's own rows of the day simulated before are replaced.
		if err := r.led.Do(func(tx *store.Tx) error {
			if err := tx.Begin(); err != nil {
				return err
			}
			if err := tx.Exec("DELETE FROM `app_hours` WHERE app = " + store.Lit(tn.ID)); err != nil {
				return err
			}
			for _, row := range rows {
				if err := tx.Exec(store.Insert("app_hours", row.Values())); err != nil {
					return err
				}
			}
			return tx.Commit()
		}); err != nil {
			r.t.Fatal(err)
		}
	}
	return per
}

func census(t *testing.T, n int) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	line := fmt.Sprintf("apps=%d: heap in use %.1f MB, Go sys %.1f MB, goroutines %d", n,
		float64(ms.HeapInuse)/1e6, float64(ms.Sys)/1e6, runtime.NumGoroutine())
	if c, err := fdcount.Take(); err == nil {
		line += fmt.Sprintf(", fds %d", c.Total)
	}
	if raw, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, l := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(l, "VmRSS:") || strings.HasPrefix(l, "VmHWM:") {
				line += ", " + strings.Join(strings.Fields(l), " ")
			}
		}
	}
	t.Log(line)
}
