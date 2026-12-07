// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package store

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	ledger "github.com/Privasys/immutable-ledger/ledger"

	"github.com/Privasys/container-app-service-monitoring/internal/fdcount"
)

// Reclaiming the ledger's history.
//
// ledger.Store.Prune removes, in one call, every superseded node and value
// and every root behind a version. Behind a long history that is millions
// of records. Done at once it would hold the store, and every check, page
// and clock reading waiting on it, for as long as it runs; and it would
// first grow the volume, because a deleted record only leaves the disk when
// a compaction drops it together with its tombstone. So the store reclaims
// in steps:
//
//   - each step moves the horizon forward by about as many versions as
//     hold StepRecords records, prunes behind it under the lock, and gives
//     the lock back, so checks, pages and the clock carry on between steps;
//   - every CompactRecords records, and at the end, the ranges the steps
//     emptied are compacted, outside the lock, so the space is freed as the
//     reclaim goes rather than after it;
//   - before each step the volume's free space is read, and below MinFree
//     the reclaim compacts what it has removed and, if that does not free
//     enough, stops; the next reclaim carries on from where this one
//     stopped.
//
// A step is ledger.Store.Prune at a nearer horizon, so it removes exactly
// what Prune removes, in the order the records died, and a reclaim that
// stops part way leaves the store as a Prune at the horizon it reached
// would: whole at that version and after it.

// ReclaimOptions bounds a reclaim. Zero values take the defaults.
type ReclaimOptions struct {
	// StepRecords is about how many records one step removes while it
	// holds the store.
	StepRecords int
	// CompactRecords is how many deletions are written between two
	// compactions of the ranges already reclaimed.
	CompactRecords int
	// MinFree is the fraction of the volume that must be free before a
	// step runs.
	MinFree float64
	// Disk reads the volume's use; nil reads it with fdcount.Disk. Where
	// it cannot be read the reclaim goes on without the check.
	Disk func(path string) (used, total uint64, err error)
	// Progress, when set, is told what has been done after each
	// compaction and at the end.
	Progress func(ReclaimProgress)
}

// The defaults keep a step to a fraction of a second on the monitor's
// volume, and a compaction to a few hundred thousand deletions.
const (
	DefaultStepRecords    = 5_000
	DefaultCompactRecords = 250_000
	DefaultMinFree        = 0.10
)

// ReclaimProgress is where a reclaim stands.
type ReclaimProgress struct {
	// Before is the version the reclaim works towards: history before it
	// goes.
	Before uint64 `json:"before_version"`
	// Reached is how far it got: history before Reached is gone, and the
	// store is whole at Reached and after it.
	Reached uint64 `json:"reached_version"`
	// Records counts the records removed: superseded tree nodes, values
	// and roots.
	Records int64 `json:"records"`
	// Steps counts the steps, each under the lock.
	Steps int `json:"steps"`
	// StartBytes and Bytes are the store's size on disk when the reclaim
	// started and now.
	StartBytes uint64 `json:"start_bytes"`
	Bytes      uint64 `json:"bytes"`
	// Done is true once Reached is Before.
	Done bool `json:"done"`
	// Stopped says why the reclaim stopped before Before, when it did.
	Stopped string `json:"stopped,omitempty"`
}

// ErrClosed is returned by a reclaim on a store that has been closed.
var ErrClosed = errors.New("store: the store is closed")

// reclaimSlot lets one reclaim run at a time in the process, so the apps a
// monitor hosts do not all compact the shared volume at once.
var reclaimSlot = make(chan struct{}, 1)

const maxReclaimStep = 1 << 24

// stepPause is how long a reclaim leaves the store alone between two steps.
const stepPause = 10 * time.Millisecond

// ReclaimHistory removes the ledger history behind version before, in
// bounded steps (see above). The caller decides that before may go: the
// store does not look at checkpoints. It returns what it did even when it
// stops early, and an error only when a step or a compaction fails.
func (s *Store) ReclaimHistory(ctx context.Context, before uint64, o ReclaimOptions) (ReclaimProgress, error) {
	if o.StepRecords <= 0 {
		o.StepRecords = DefaultStepRecords
	}
	if o.CompactRecords <= 0 {
		o.CompactRecords = DefaultCompactRecords
	}
	if o.MinFree <= 0 {
		o.MinFree = DefaultMinFree
	}
	if o.Disk == nil {
		o.Disk = fdcount.Disk
	}
	out := ReclaimProgress{Before: before}
	select {
	case reclaimSlot <- struct{}{}:
		defer func() { <-reclaimSlot }()
	case <-ctx.Done():
		out.Stopped = "the monitor is stopping"
		return out, nil
	}

	floor, err := s.reclaimFloor(before)
	if err != nil {
		return out, err
	}
	if out.StartBytes, err = s.diskUsage(); err != nil {
		return out, err
	}
	out.Bytes = out.StartBytes
	out.Reached = floor
	report := func() {
		if o.Progress != nil {
			o.Progress(out)
		}
	}
	// pending counts the deletions written since the last compaction.
	var pending int64
	compact := func(values bool) error {
		if err := s.compactHistory(out.Reached, values); err != nil {
			return err
		}
		pending = 0
		// Pebble deletes the files a compaction replaced just after it,
		// in the background; the size is read once they are gone.
		bytes, err := s.diskUsage()
		for wait := 0; err == nil && s.obsolete() && wait < 100; wait++ {
			time.Sleep(20 * time.Millisecond)
			bytes, err = s.diskUsage()
		}
		if err != nil {
			return err
		}
		out.Bytes = bytes
		report()
		return nil
	}

	step := uint64(64)
	for out.Reached < before {
		if ctx.Err() != nil {
			out.Stopped = "the monitor is stopping"
			break
		}
		if free, low := lowOnSpace(o, s.dir); low {
			if pending > 0 {
				if err := compact(false); err != nil {
					return out, err
				}
			}
			if free, low = lowOnSpace(o, s.dir); low {
				out.Stopped = fmt.Sprintf("only %.1f%% of the volume is free, under the %.0f%% a step needs",
					free*100, o.MinFree*100)
				break
			}
		}
		next := min(before, out.Reached+step)
		stats, err := s.pruneStep(next)
		if err != nil {
			return out, err
		}
		n := int64(stats.RecordsDeleted + stats.RootRecordsDeleted)
		out.Records += n
		out.Steps++
		out.Reached = next
		// Each stale entry is a deletion of its own, besides its target.
		pending += n + int64(stats.StaleEntries)
		step = nextStep(step, n, int64(o.StepRecords))
		if pending >= int64(o.CompactRecords) {
			if err := compact(false); err != nil {
				return out, err
			}
		}
		// A pause lets whatever waited for the store through before the
		// next step takes it again.
		select {
		case <-ctx.Done():
		case <-time.After(stepPause):
		}
	}
	out.Done = out.Reached >= before
	large := out.Records >= int64(o.CompactRecords)
	switch {
	case ctx.Err() != nil:
		// Stopping: what is left to compact is left to Pebble and to the
		// next reclaim, which compacts from the start of each range.
		report()
	case pending > 0 || (out.Done && large):
		// Values are spread over the whole value keyspace, so their range
		// is compacted once, at the end of a reclaim large enough to be
		// worth rewriting the live values for. Pebble's own compactions
		// take care of the few a routine reclaim removes.
		if err := compact(out.Done && large); err != nil {
			return out, err
		}
	default:
		report()
	}
	return out, nil
}

// nextStep sizes the next step from what the last one removed, so that a
// step removes about target records: no more than four times larger or
// smaller than the last.
func nextStep(step uint64, removed, target int64) uint64 {
	if removed <= 0 {
		return min(step*4, maxReclaimStep)
	}
	want := uint64(float64(step) * float64(target) / float64(removed))
	want = max(want, step/4, 1)
	return min(want, step*4, maxReclaimStep)
}

// lowOnSpace reports the volume's free fraction and whether it is under
// the minimum. A volume whose use cannot be read is not held to it.
func lowOnSpace(o ReclaimOptions, dir string) (free float64, low bool) {
	used, total, err := o.Disk(dir)
	if err != nil || total == 0 {
		return 1, false
	}
	if used > total {
		used = total
	}
	free = float64(total-used) / float64(total)
	return free, free < o.MinFree
}

// The ledger's record keyspaces (immutable-ledger, ledger/store.go): node
// records are keyed by the version that wrote them, stale entries by the
// version at which their target died, and roots by version. Values are
// keyed by their hash, so they are spread over their whole keyspace.
const (
	recNode  = 'n'
	recValue = 'v'
	recStale = 's'
	recRoot  = 'r'
)

func versionKey(prefix byte, version uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte{prefix}, version)
}

// reclaimFloor is the version just behind the oldest history that is
// still there to reclaim before version before: the reclaim starts there,
// rather than at version zero, when an earlier one has already run.
func (s *Store) reclaimFloor(before uint64) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, ErrClosed
	}
	floor := before
	stale, err := s.backend.Scan([]byte{recStale}, versionKey(recStale, before+1), 1)
	if err != nil {
		return 0, fmt.Errorf("store: find the history to reclaim: %w", err)
	}
	if len(stale) == 1 && len(stale[0].Key) >= 9 {
		// A stale entry goes once the horizon reaches the version at which
		// its target died.
		since := binary.BigEndian.Uint64(stale[0].Key[1:9])
		floor = min(floor, max(since, 1)-1)
	}
	roots, err := s.backend.Scan([]byte{recRoot}, versionKey(recRoot, before), 1)
	if err != nil {
		return 0, fmt.Errorf("store: find the history to reclaim: %w", err)
	}
	if len(roots) == 1 && len(roots[0].Key) == 9 {
		// A root goes once the horizon is past its version.
		floor = min(floor, binary.BigEndian.Uint64(roots[0].Key[1:9]))
	}
	return floor, nil
}

// pruneStep prunes behind horizon under the lock.
func (s *Store) pruneStep(horizon uint64) (ledger.PruneStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ledger.PruneStats{}, ErrClosed
	}
	stats, err := s.led.Prune(horizon)
	if err != nil {
		return stats, fmt.Errorf("store: reclaim the history behind version %d: %w", horizon, err)
	}
	return stats, nil
}

// compactHistory compacts the keyspaces a reclaim up to horizon emptied,
// outside the lock: Pebble compacts alongside reads and commits. Each range
// is compacted in parts split at the files of the level below, so the
// space a part needs while it runs is the size of the live records in it.
func (s *Store) compactHistory(horizon uint64, values bool) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrClosed
	}
	s.compacting.Add(1)
	s.mu.Unlock()
	defer s.compacting.Done()

	ranges := [][2][]byte{
		{{recStale}, versionKey(recStale, horizon+1)},
		{{recRoot}, versionKey(recRoot, horizon)},
		{{recNode}, versionKey(recNode, horizon+1)},
	}
	if values {
		ranges = append(ranges, [2][]byte{{recValue}, {recValue + 1}})
	}
	db := s.backend.DB()
	for _, r := range ranges {
		if err := db.Compact(s.closing, r[0], r[1], true); err != nil {
			if s.closing.Err() != nil {
				return ErrClosed
			}
			return fmt.Errorf("store: compact the reclaimed history: %w", err)
		}
	}
	return nil
}

// diskUsage is the store's size on disk, as Pebble counts it.
func (s *Store) diskUsage() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, ErrClosed
	}
	return s.backend.DB().Metrics().DiskSpaceUsage(), nil
}

// obsolete reports whether table files a compaction replaced are still on
// disk.
func (s *Store) obsolete() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	m := s.backend.DB().Metrics()
	return m.Table.Local.ObsoleteSize+m.Table.Local.ZombieSize > 0
}
