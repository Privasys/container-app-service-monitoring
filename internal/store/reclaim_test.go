// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package store

import (
	"context"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ledger "github.com/Privasys/immutable-ledger/ledger"
)

// history writes versions commits shaped like a monitor's: each records a
// reading (a new row), moves two state rows, and once the retention window
// is full removes the oldest reading. It returns the store, open.
func history(t *testing.T, dir string, versions int) *Store {
	t.Helper()
	var ck [32]byte
	ck[0] = 7
	st, err := open(dir, ck, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	rng := rand.New(rand.NewPCG(1, 2))
	value := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			// Readings are JSON: a few bytes vary, most repeat.
			if i%8 == 0 {
				b[i] = byte('a' + rng.IntN(26))
			} else {
				b[i] = '0' + byte(i%10)
			}
		}
		return b
	}
	const window = 20_000
	for v := 0; v < versions; v++ {
		ops := []ledger.Op{
			ledger.Put([]byte(fmt.Sprintf("samples/%09d", v)), value(320)),
			ledger.Put([]byte(fmt.Sprintf("state/monitor/%d", v%3)), value(160)),
			ledger.Put([]byte(fmt.Sprintf("state/component/%d", v%2)), value(120)),
		}
		if v >= window {
			ops = append(ops, ledger.Del([]byte(fmt.Sprintf("samples/%09d", v-window))))
		}
		if _, _, err := st.led.PutBatch(ops); err != nil {
			t.Fatal(err)
		}
		// A monitor writes a commit every few seconds, and Pebble's own
		// compactions keep up. Written in one burst, the history would
		// leave a backlog of hundreds of level-0 files no long-running
		// store has, so the writer waits for Pebble as time would.
		if v%500 == 499 {
			settle(st, 6)
		}
	}
	if err := st.backend.DB().Flush(); err != nil {
		t.Fatal(err)
	}
	settle(st, 4)
	return st
}

// settle waits, for up to five minutes, until Pebble has no more than l0
// level-0 sublevels, no compaction running and no replaced file left on disk.
func settle(st *Store, l0 int64) {
	db := st.backend.DB()
	for deadline := time.Now().Add(5 * time.Minute); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		m := db.Metrics()
		if m.Compact.NumInProgress == 0 && int64(m.Levels[0].Sublevels) <= l0 && m.Table.Local.ObsoleteSize+m.Table.Local.ZombieSize == 0 {
			return
		}
	}
}

// dirSize is what the store's files take on disk: what the volume sees.
func dirSize(dir string) int64 {
	var n int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if info, err := d.Info(); err == nil {
				n += info.Size()
			}
		}
		return nil
	})
	return n
}

// peak samples a directory's size until stopped and keeps the largest.
type peak struct {
	max  atomic.Int64
	stop chan struct{}
	wg   sync.WaitGroup
}

func watchPeak(dir string) *peak {
	p := &peak{stop: make(chan struct{})}
	p.max.Store(dirSize(dir))
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-p.stop:
				return
			case <-tick.C:
				p.see(dirSize(dir))
			}
		}
	}()
	return p
}

func (p *peak) see(n int64) {
	for {
		cur := p.max.Load()
		if n <= cur || p.max.CompareAndSwap(cur, n) {
			return
		}
	}
}

func (p *peak) done() int64 {
	close(p.stop)
	p.wg.Wait()
	return p.max.Load()
}

func mib(n int64) string { return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20)) }

// shape describes the store's levels.
func shape(st *Store) string {
	m := st.backend.DB().Metrics()
	out := ""
	for i, l := range m.Levels {
		if l.TablesCount > 0 {
			out += fmt.Sprintf(" L%d: %d files, %s;", i, l.TablesCount, mib(l.TablesSize))
		}
	}
	return out + fmt.Sprintf(" compaction debt %s", mib(int64(m.Compact.EstimatedDebt)))
}

// A first reclaim behind a long history frees the space as it goes: the
// store never grows past its starting size by more than the compactions
// Pebble already owed and a small margin, and it ends far smaller. MONITOR_RECLAIM_VERSIONS sets the length of the
// history (20,000 versions by default, which runs in seconds).
func TestAFirstReclaimNeverGrowsTheStore(t *testing.T) {
	versions := 20_000
	if s := os.Getenv("MONITOR_RECLAIM_VERSIONS"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatal(err)
		}
		versions = n
	}
	dir := t.TempDir()
	began := time.Now()
	st := history(t, dir, versions)
	t.Logf("wrote %d versions in %v", versions, time.Since(began).Round(time.Millisecond))
	t.Logf("the store at the start:%s", shape(st))
	_, current := st.led.Root()
	before := current - 1_000
	keep, err := st.led.RootAt(before)
	if err != nil {
		t.Fatal(err)
	}

	// A first reclaim keeps the continuity first: a root for every version
	// behind the checkpoint, read pair by pair.
	began = time.Now()
	for v := uint64(1); v < before; v++ {
		if _, err := st.led.RootAt(v); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("read the %d roots a first continuity keeps in %v (%d bytes kept)",
		before-1, time.Since(began).Round(time.Millisecond), 32*(before-1))

	startSize := dirSize(dir)
	// Pebble owes compactions it runs once enough is written, whoever
	// writes it: while one runs, its inputs and outputs are both on disk.
	// The reclaim may set off what is owed, and must add no more than a
	// small margin to it.
	debt := int64(st.backend.DB().Metrics().Compact.EstimatedDebt)
	p := watchPeak(dir)

	// Something that needs the store keeps asking for it, as checks and
	// pages do: it waits at most for one step.
	stop := make(chan struct{})
	var waiter sync.WaitGroup
	var longest atomic.Int64
	waiter.Add(1)
	go func() {
		defer waiter.Done()
		for {
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
			}
			t0 := time.Now()
			_ = st.Do(func(*Tx) error { return nil })
			if d := int64(time.Since(t0)); d > longest.Load() {
				longest.Store(d)
			}
		}
	}()

	began = time.Now()
	progressLines := 0
	out, err := st.ReclaimHistory(context.Background(), before, ReclaimOptions{
		Progress: func(r ReclaimProgress) {
			p.see(dirSize(dir))
			if progressLines < 40 {
				t.Logf("reclaimed %d records to version %d of %d; Pebble counts %s (from %s)",
					r.Records, r.Reached, r.Before, mib(int64(r.Bytes)), mib(int64(r.StartBytes)))
			}
			progressLines++
		},
	})
	took := time.Since(began)
	peakSize := p.done()
	close(stop)
	waiter.Wait()
	if err != nil {
		t.Fatal(err)
	}
	endSize := dirSize(dir)

	t.Logf("reclaimed %d records behind version %d of %d in %v, %d steps", out.Records, before, current, took.Round(time.Millisecond), out.Steps)
	t.Logf("on disk: start %s, peak %s (+%s; Pebble owed %s of compactions at the start), end %s (%.0f%% of the start)",
		mib(startSize), mib(peakSize), mib(peakSize-startSize), mib(debt), mib(endSize), 100*float64(endSize)/float64(startSize))
	t.Logf("longest wait for the store during the reclaim: %v", time.Duration(longest.Load()).Round(time.Millisecond))

	if !out.Done || out.Reached != before || out.Stopped != "" {
		t.Fatalf("the reclaim did not finish: %+v", out)
	}
	if margin := debt + startSize/20 + 16<<20; peakSize > startSize+margin {
		t.Fatalf("the store grew from %s to %s during the reclaim, more than Pebble's %s of owed compactions and a margin",
			mib(startSize), mib(peakSize), mib(debt))
	}
	if endSize > startSize/2 {
		t.Fatalf("the store is still %s of %s after the reclaim", mib(endSize), mib(startSize))
	}

	// Whole at the horizon and after it, gone before it.
	if got, err := st.led.RootAt(before); err != nil || got != keep {
		t.Fatalf("the root at the horizon is lost: %v", err)
	}
	if _, err := st.led.RootAt(before - 1); err == nil {
		t.Fatal("a root behind the horizon is still there")
	}
	if _, ok, err := st.led.GetAt(before, []byte(fmt.Sprintf("samples/%09d", before-1))); err != nil || !ok {
		t.Fatalf("a reading at the horizon cannot be read: %v", err)
	}
	if _, ok, err := st.led.Get([]byte("state/monitor/1")); err != nil || !ok {
		t.Fatalf("the current state cannot be read: %v", err)
	}
	if _, _, err := st.led.PutBatch([]ledger.Op{ledger.Put([]byte("after"), []byte("x"))}); err != nil {
		t.Fatal(err)
	}

	// Nothing more behind the same horizon.
	again, err := st.ReclaimHistory(context.Background(), before, ReclaimOptions{})
	if err != nil || again.Records != 0 || !again.Done {
		t.Fatalf("a second reclaim gave %+v %v", again, err)
	}
}

// Below the free space a step needs, a reclaim compacts what it removed
// and, if that is not enough, stops; the next one carries on from there and
// ends where one uninterrupted reclaim would.
func TestAReclaimStopsWhenTheVolumeIsLowAndResumes(t *testing.T) {
	st := history(t, t.TempDir(), 6_000)
	_, current := st.led.Root()
	before := current - 100

	full := func(string) (uint64, uint64, error) { return 95, 100, nil }
	out, err := st.ReclaimHistory(context.Background(), before, ReclaimOptions{Disk: full})
	if err != nil {
		t.Fatal(err)
	}
	if out.Records != 0 || out.Done || out.Stopped == "" {
		t.Fatalf("a reclaim ran on a full volume: %+v", out)
	}
	if _, err := st.led.RootAt(1); err != nil {
		t.Fatalf("a stopped reclaim removed history: %v", err)
	}

	// Room for a few steps, then the volume fills.
	steps := 0
	filling := func(string) (uint64, uint64, error) {
		steps++
		if steps > 4 {
			return 95, 100, nil
		}
		return 50, 100, nil
	}
	part, err := st.ReclaimHistory(context.Background(), before, ReclaimOptions{Disk: filling, StepRecords: 500})
	if err != nil {
		t.Fatal(err)
	}
	if part.Done || part.Records == 0 || part.Reached <= 1 || part.Reached >= before {
		t.Fatalf("the reclaim did not stop part way: %+v", part)
	}
	if _, err := st.led.RootAt(part.Reached - 1); err == nil {
		t.Fatal("history behind where the reclaim stopped is still there")
	}
	if _, err := st.led.RootAt(part.Reached); err != nil {
		t.Fatalf("history at where the reclaim stopped is gone: %v", err)
	}

	// A cancelled reclaim stops as well.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if out, err := st.ReclaimHistory(ctx, before, ReclaimOptions{}); err != nil || out.Done {
		t.Fatalf("a cancelled reclaim gave %+v %v", out, err)
	}

	rest, err := st.ReclaimHistory(context.Background(), before, ReclaimOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !rest.Done || rest.Records == 0 {
		t.Fatalf("the reclaim did not carry on: %+v", rest)
	}
	if _, err := st.led.RootAt(before - 1); err == nil {
		t.Fatal("history behind the horizon is still there")
	}

	// The same history reclaimed in one go removes the same records.
	whole := history(t, t.TempDir(), 6_000)
	one, err := whole.ReclaimHistory(context.Background(), before, ReclaimOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if one.Records != part.Records+rest.Records {
		t.Fatalf("in parts the reclaim removed %d records, in one go %d", part.Records+rest.Records, one.Records)
	}
}

// A store closed during a reclaim stops it with ErrClosed rather than a
// panic in the storage engine.
func TestAReclaimOnAClosedStoreStops(t *testing.T) {
	st := history(t, t.TempDir(), 2_000)
	_, current := st.led.Root()
	st.Close()
	if _, err := st.ReclaimHistory(context.Background(), current-10, ReclaimOptions{}); err != ErrClosed {
		t.Fatalf("a reclaim on a closed store gave %v", err)
	}
}
