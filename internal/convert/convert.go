// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package convert turns the records of earlier versions into rows of the
// one ledger, once, at the upgrade to v0.2.0.
//
// Two layouts are found on a volume:
//
//   - v0.1.41 to v0.1.43: every record in one shared database
//     (data/records), the instance's and each app's under a prefix of its
//     own. A record moved there from v0.1.40 left its old directory behind,
//     untouched, for a rollback.
//   - v0.1.40: every record in a database of its own: data/record/ledger
//     for the instance, data/tenants/<app>/record/ledger for each app.
//
// A record is converted, then checked, then removed, one at a time, so the
// volume never holds much more than it did, and a stop part way resumes
// with the record it stopped in. What is converted:
//
//   - The readings become the app's trace (app_hours): the minutes the
//     record kept (minute rows, the minutes its windows committed, the
//     readings it still held) are turned into the bits of each five-minute
//     round, hour by hour, and the hours are merged to the width their age
//     calls for, as the ageing would have. Such rows say where they came
//     from (source "v0.1.40" or "v0.1.43"): they are the monitor's
//     computation from that version's data, not readings this version
//     committed. A round the record says nothing about is counted as "not
//     known".
//   - The configuration, incidents, maintenance windows, alerts, reports,
//     states, credentials' metadata, runtime events and the platform clock's
//     state are copied as rows of the app. So are the transactions that
//     carried them; the per-reading and fold transactions are not, and
//     neither are the old ledger's tree, its history or its readings.
//   - The old record's last signed checkpoint is kept in `predecessors` byte
//     for byte, after it is verified under the monitor's key and the old
//     ledger's history is checked to extend it. A checkpoint made at the
//     conversion is kept beside it, labelled as such: it covers what the old
//     record wrote after its last checkpoint. Anyone holding evidence from
//     the old record can
//     still check it, and the conversion, against that checkpoint.
//
// The production volume of v0.1.40 is mostly unreclaimed history, so nothing
// of the old ledger is copied wholesale, and the free space is checked before
// each record.
package convert

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	ledger "github.com/Privasys/immutable-ledger/ledger"

	"github.com/Privasys/container-app-service-monitoring/internal/canon"
	"github.com/Privasys/container-app-service-monitoring/internal/checkpoint"
	"github.com/Privasys/container-app-service-monitoring/internal/hours"
	"github.com/Privasys/container-app-service-monitoring/internal/keys"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
	"github.com/Privasys/container-app-service-monitoring/internal/tenancy"
)

// Options say where the old records are and where they go.
type Options struct {
	DataDir     string
	Records     *store.Shared
	Ledger      *store.Store
	Material    *keys.Material
	Instance    string
	ImageDigest string
	Log         *slog.Logger
	// Now is the clock; time.Now when nil.
	Now func() time.Time
	// MinFree is the free space a record's conversion needs besides its
	// own estimate; 256 MiB when zero.
	MinFree uint64
	// Free reports the free space of a path; the volume's when nil.
	Free func(path string) (uint64, error)
}

// ErrNoSpace is returned when the volume has too little room to convert the
// next record. Nothing of that record is written; the ones before it are
// converted and removed, and a start with more room carries on from it.
var ErrNoSpace = errors.New("convert: not enough free space to convert the next record")

// record is one old record to convert.
type record struct {
	app    string // "" for the instance's own record
	name   string // how predecessors names it
	source string // hours.SourceV040 or hours.SourceV043
	space  *store.Space
	dir    string // the old database's directory (holding ledger/)
	stale  string // a v0.1.40 directory a move left behind, removed with the record
	ck     [32]byte
}

// Run converts every record of an earlier version it finds.
func Run(opts Options) error {
	if opts.Log == nil {
		opts.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.MinFree == 0 {
		opts.MinFree = 256 << 20
	}
	if opts.Free == nil {
		opts.Free = freeBytes
	}
	found, err := discover(opts)
	if err != nil || len(found) == 0 {
		return err
	}
	c := &converter{opts: opts}
	if err := c.loadBoundary(); err != nil {
		return err
	}
	opts.Log.Info("converting the records of an earlier version into the ledger", "records", len(found),
		"boundary", time.Unix(c.boundary, 0).UTC().Format(time.RFC3339))
	for _, rec := range found {
		if err := c.convert(rec); err != nil {
			return fmt.Errorf("convert %s: %w", rec.name, err)
		}
	}
	return nil
}

// discover lists the old records on the volume, the instance's first.
func discover(opts Options) ([]record, error) {
	var out []record
	ck, _, err := opts.Material.CommitmentKey(nil)
	if err != nil {
		return nil, err
	}
	add := func(app, dir string, key [32]byte) error {
		var sp store.Space
		if app == "" {
			sp = store.InstanceSpace()
		} else {
			if sp, err = store.AppSpace(app); err != nil {
				return err
			}
		}
		name := "the instance"
		if app != "" {
			name = "app " + app
		}
		held, err := opts.Records.Holds(sp)
		if err != nil {
			return err
		}
		moved, _, err := opts.Records.Moved(sp)
		if err != nil {
			return err
		}
		_, statErr := os.Stat(filepath.Join(dir, "ledger"))
		hasDir := statErr == nil
		switch {
		case held:
			r := record{app: app, name: name, source: hours.SourceV043, space: &sp, ck: key}
			if hasDir {
				r.stale = dir
			}
			out = append(out, r)
		case hasDir && !moved:
			out = append(out, record{app: app, name: name, source: hours.SourceV040, dir: dir, ck: key})
		case hasDir:
			// Moved, and since emptied: only the stale copy is left.
			out = append(out, record{app: app, name: name, source: hours.SourceV043, stale: dir, ck: key})
		}
		return nil
	}
	if err := add("", filepath.Join(opts.DataDir, "record"), ck); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(filepath.Join(opts.DataDir, "tenants"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		// Only a directory named as the host names an app's: the canonical
		// form of its id. Anything else is not an app's record.
		if id, err := tenancy.Canonical(e.Name()); err != nil || id != e.Name() {
			opts.Log.Warn("a directory under tenants/ is not named as an app's; it is not converted", "name", e.Name())
			continue
		}
		dir := filepath.Join(opts.DataDir, "tenants", e.Name())
		tk, err := opts.Material.TenantKeys(e.Name(), dir)
		if err != nil {
			return nil, err
		}
		if err := add(e.Name(), filepath.Join(dir, "record"), tk.Commitment); err != nil {
			return nil, err
		}
	}
	return out, nil
}

type converter struct {
	opts     Options
	boundary int64
}

// loadBoundary reads, or sets once, the hour the converted history ends at:
// the hour this version first started in. Converted rows end before it,
// recorded ones start with it.
func (c *converter) loadBoundary() error {
	return c.opts.Ledger.Unscoped().Do(func(tx *store.Tx) error {
		row, err := tx.QueryOne("SELECT v FROM `registry` WHERE app = '' AND k = 'conversion.boundary'")
		if err != nil {
			return err
		}
		if row != nil {
			return json.Unmarshal(row.Bytes("v"), &c.boundary)
		}
		c.boundary = hours.Floor(c.opts.Now().Unix(), hours.Hour)
		raw, _ := json.Marshal(c.boundary)
		return tx.Exec(store.Insert("registry", map[string]any{
			"app": "", "k": "conversion.boundary", "v": raw, "updated_at": c.opts.Now().Unix(),
		}))
	})
}

// done reports whether a record's conversion is committed: its row in
// predecessors is the last thing a conversion writes.
func (c *converter) done(rec record) (bool, error) {
	var n int64
	err := c.opts.Ledger.Unscoped().Do(func(tx *store.Tx) error {
		var err error
		n, err = tx.Count("SELECT COUNT(*) FROM `predecessors` WHERE app = " + store.Lit(rec.app) +
			" AND record = " + store.Lit(rec.name))
		return err
	})
	return n > 0, err
}

func (c *converter) convert(rec record) error {
	log := c.opts.Log.With("record", rec.name, "from", rec.source)
	done, err := c.done(rec)
	if err != nil {
		return err
	}
	if rec.stale != "" {
		// The v0.1.40 directory a move left behind is an old record too: its
		// last checkpoint is kept and checked like any other.
		if err := c.keepStale(rec, log); err != nil {
			return err
		}
	}
	if !done && (rec.space != nil || rec.dir != "") {
		if err := c.checkSpace(rec); err != nil {
			return err
		}
		if err := c.purgePartial(rec); err != nil {
			return err
		}
		started := time.Now()
		res, err := c.convertRecord(rec)
		if err != nil {
			return err
		}
		log.Info("converted a record into the ledger", "rows", res.rows, "copied", res.copied,
			"final_version", res.version, "final_root", res.root, "took_ms", time.Since(started).Milliseconds())
	}
	if err := c.verifyKept(rec); err != nil {
		return fmt.Errorf("the old record is not removed: %w", err)
	}
	return c.remove(rec, log)
}

// kept is what predecessors keeps of an old record's end.
type kept struct {
	root    string
	version uint64
	// last is the old record's last signed checkpoint, byte for byte, or
	// nil when it signed none.
	last []byte
	// atConversion is the checkpoint signed at the conversion, over the old
	// record's final state.
	atConversion []byte
	// history is every checkpoint the old record kept, and every
	// continuity segment between them, byte for byte.
	history []histEntry
}

// histEntry is one entry of an old record's checkpoint chain ('K') or of
// its continuity segments ('L'), as it kept them beside its ledger.
type histEntry struct {
	kind    string
	version uint64
	value   []byte
}

// readHistory reads an old record's checkpoints and continuity segments.
func readHistory(tx *store.Tx) ([]histEntry, error) {
	var out []histEntry
	for _, kind := range []byte{'K', 'L'} {
		start, end := []byte{kind}, []byte{kind + 1}
		for {
			kvs, err := tx.Ledger().Backend().Scan(start, end, 256)
			if err != nil {
				return nil, err
			}
			for _, kv := range kvs {
				if len(kv.Key) != 9 {
					return nil, fmt.Errorf("an entry of keyspace %c has a key of %d bytes", kind, len(kv.Key))
				}
				out = append(out, histEntry{kind: string(kind), version: binary.BigEndian.Uint64(kv.Key[1:]),
					value: append([]byte(nil), kv.Value...)})
			}
			if len(kvs) < 256 {
				break
			}
			start = append(append([]byte{}, kvs[len(kvs)-1].Key...), 0)
		}
	}
	return out, nil
}

// histPart is how much of an entry one row of predecessor_history holds.
const histPart = 48 << 10

// writeHistory keeps an old record's checkpoints and continuity in
// predecessor_history, in parts, replacing what a conversion that did not
// finish wrote.
func (c *converter) writeHistory(app, name string, history []histEntry) error {
	if err := c.opts.Ledger.Unscoped().Do(func(tx *store.Tx) error {
		return tx.Exec("DELETE FROM `predecessor_history` WHERE app = " + store.Lit(app) + " AND record = " + store.Lit(name))
	}); err != nil {
		return err
	}
	type part struct {
		e    histEntry
		n    int
		data []byte
	}
	var parts []part
	for _, e := range history {
		for n, off := 0, 0; off < len(e.value) || (off == 0 && len(e.value) == 0); n, off = n+1, off+histPart {
			end := min(off+histPart, len(e.value))
			parts = append(parts, part{e: e, n: n, data: e.value[off:end]})
			if len(e.value) == 0 {
				break
			}
		}
	}
	return writeBatches(c.opts.Ledger, len(parts), func(tx *store.Tx, i int) error {
		p := parts[i]
		data := p.data
		if data == nil {
			data = []byte{}
		}
		return tx.Exec(store.Insert("predecessor_history", map[string]any{
			"app": app, "record": name, "kind": p.e.kind, "version": p.e.version, "part": int64(p.n), "data": data,
		}))
	})
}

// historyDigest hashes entries in their order.
func historyDigest(history []histEntry) string {
	h := sha256.New()
	for _, e := range history {
		var n [8]byte
		h.Write([]byte(e.kind))
		binary.BigEndian.PutUint64(n[:], e.version)
		h.Write(n[:])
		binary.BigEndian.PutUint64(n[:], uint64(len(e.value)))
		h.Write(n[:])
		h.Write(e.value)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// keptHistory reads back what predecessor_history holds of a record.
func (c *converter) keptHistory(app, name string) ([]histEntry, error) {
	var out []histEntry
	err := c.opts.Ledger.Unscoped().Do(func(tx *store.Tx) error {
		rows, err := tx.Query("SELECT kind, version, part, data FROM `predecessor_history` WHERE app = " + store.Lit(app) +
			" AND record = " + store.Lit(name) + " ORDER BY kind, version, part")
		if err != nil {
			return err
		}
		for _, row := range rows {
			k, v := row.Str("kind"), row.Uint("version")
			if n := len(out); n > 0 && out[n-1].kind == k && out[n-1].version == v && row.Int("part") > 0 {
				out[n-1].value = append(out[n-1].value, row.Bytes("data")...)
				continue
			}
			out = append(out, histEntry{kind: k, version: v, value: append([]byte(nil), row.Bytes("data")...)})
		}
		return nil
	})
	return out, err
}

// keepEnd reads an old record's end: its root and version, and its last
// signed checkpoint, byte for byte. The checkpoint must verify under the
// monitor's key, and the old ledger's history must extend it; otherwise the
// record is not converted. It then signs a checkpoint over the final state,
// labelled as made at the conversion.
func (c *converter) keepEnd(tx *store.Tx, rec record, name, source string) (*kept, error) {
	root, version := tx.Root()
	head, _, err := tx.HistoryHead()
	if err != nil {
		return nil, err
	}
	raw, last, err := lastCheckpoint(tx)
	if err != nil {
		return nil, err
	}
	if last != nil {
		if err := c.checkExtends(tx, last); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	cp := model.Checkpoint{
		Instance: c.opts.Instance, Version: version, Root: root, Head: head,
		IssuedAt: c.opts.Now().Unix(), Reason: "conversion", ImageDigest: c.opts.ImageDigest,
		Summary: map[string]any{
			"made_at_conversion": true, "record": name, "source": source,
			"converted_into": "v0.2.0",
		},
	}
	if last != nil {
		cp.Previous = &model.CheckpointRef{Version: last.Checkpoint.Version, Root: last.Checkpoint.Root}
		cp.TxSeq = last.Checkpoint.TxSeq
		cp.Summary["covers"] = fmt.Sprintf("what %s wrote after its last checkpoint (version %d), up to version %d", name, last.Checkpoint.Version, version)
	} else {
		cp.Summary["covers"] = fmt.Sprintf("everything %s wrote, up to version %d: it signed no checkpoint", name, version)
	}
	signed, err := checkpoint.Sign(c.opts.Material.Signer, c.opts.Material.KeyID, cp)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(signed)
	if err != nil {
		return nil, err
	}
	history, err := readHistory(tx)
	if err != nil {
		return nil, err
	}
	return &kept{root: root, version: version, last: raw, atConversion: body, history: history}, nil
}

// checkExtends verifies an old record's checkpoint under the monitor's key,
// and that the old ledger's history extends it: its root at that version is
// the checkpoint's, and the lineage from the checkpoint's head folds to the
// live root.
func (c *converter) checkExtends(tx *store.Tx, sc *model.SignedCheckpoint) error {
	if err := checkpoint.VerifyCheckpoint(c.opts.Material.PublicKey(), sc); err != nil {
		return fmt.Errorf("its last checkpoint does not verify under the monitor's key: %w", err)
	}
	root, err := tx.RootAt(sc.Checkpoint.Version)
	if err != nil {
		return fmt.Errorf("its ledger no longer holds the root of its last checkpoint (version %d): %w", sc.Checkpoint.Version, err)
	}
	if root != sc.Checkpoint.Root {
		return fmt.Errorf("its ledger holds root %s at version %d, its last checkpoint %s", root, sc.Checkpoint.Version, sc.Checkpoint.Root)
	}
	if tx.HistoryEnabled() {
		if err := tx.VerifyHistory(sc.Checkpoint.Version, sc.Checkpoint.Head); err != nil {
			return fmt.Errorf("its ledger's history does not extend its last checkpoint: %w", err)
		}
	}
	return nil
}

func staleName(rec record) string { return rec.name + " (v0.1.40 directory)" }

// keepStale keeps the end of the v0.1.40 directory a move left behind, once.
func (c *converter) keepStale(rec record, log *slog.Logger) error {
	name := staleName(rec)
	done, err := c.done(record{app: rec.app, name: name})
	if err != nil || done {
		return err
	}
	old, err := store.Open(rec.stale, rec.ck)
	if err != nil {
		return fmt.Errorf("open the v0.1.40 directory a move left: %w", err)
	}
	defer old.Close()
	var k *kept
	if err := old.Do(func(tx *store.Tx) error {
		var err error
		k, err = c.keepEnd(tx, rec, name, hours.SourceV040)
		return err
	}); err != nil {
		return err
	}
	if err := c.writeHistory(rec.app, name, k.history); err != nil {
		return err
	}
	now := c.opts.Now().Unix()
	return c.opts.Ledger.Unscoped().Do(func(tx *store.Tx) error {
		return tx.Exec(store.Insert("predecessors", predecessorRow(rec.app, name, hours.SourceV040, k, 0, 0, 0, "", now)))
	})
}

func predecessorRow(app, name, source string, k *kept, from, to, rows int64, digest string, now int64) map[string]any {
	last := k.last
	if last == nil {
		last = []byte{}
	}
	return map[string]any{
		"app": app, "record": name, "source": source,
		"final_root": k.root, "final_version": k.version, "checkpoint": last,
		"conversion_checkpoint": k.atConversion,
		"converted_from":        from, "converted_to": to, "rows_converted": rows,
		"digest": digest, "converted_at": now,
	}
}

// verifyKept checks, right before an old record is removed, that what is
// kept of it is still what it holds: the same final root and version, and
// the same last checkpoint, byte for byte, which still verifies and which
// its history still extends.
func (c *converter) verifyKept(rec record) error {
	check := func(name string, open func() (*store.Store, error)) error {
		var row store.Row
		if err := c.opts.Ledger.Unscoped().Do(func(tx *store.Tx) error {
			var err error
			row, err = tx.QueryOne("SELECT * FROM `predecessors` WHERE app = " + store.Lit(rec.app) + " AND record = " + store.Lit(name))
			return err
		}); err != nil {
			return err
		}
		if row == nil {
			return fmt.Errorf("nothing is kept of %s", name)
		}
		old, err := open()
		if err != nil {
			return err
		}
		defer old.Close()
		return old.Do(func(tx *store.Tx) error {
			root, version := tx.Root()
			if root != row.Str("final_root") || version != row.Uint("final_version") {
				return fmt.Errorf("%s is at version %d, root %s, not what was kept (%d, %s)", name, version, root, row.Uint("final_version"), row.Str("final_root"))
			}
			raw, last, err := lastCheckpoint(tx)
			if err != nil {
				return err
			}
			if !bytes.Equal(raw, row.Bytes("checkpoint")) {
				return fmt.Errorf("the last checkpoint of %s is not the one kept", name)
			}
			held, err := readHistory(tx)
			if err != nil {
				return err
			}
			copied, err := c.keptHistory(rec.app, name)
			if err != nil {
				return err
			}
			if historyDigest(held) != historyDigest(copied) {
				return fmt.Errorf("the checkpoints and continuity kept of %s are not the ones it holds (%d kept, %d held)", name, len(copied), len(held))
			}
			if last != nil {
				return c.checkExtends(tx, last)
			}
			return nil
		})
	}
	if rec.space != nil || rec.dir != "" {
		if err := check(rec.name, func() (*store.Store, error) { return c.open(rec) }); err != nil {
			return err
		}
	}
	if rec.stale != "" {
		if err := check(staleName(rec), func() (*store.Store, error) { return store.Open(rec.stale, rec.ck) }); err != nil {
			return err
		}
	}
	return nil
}

// checkSpace refuses to start a record without room for it: what it will
// write is a small part of what it holds, so a tenth of its size, and at
// least MinFree, must be free.
func (c *converter) checkSpace(rec record) error {
	size := int64(0)
	if rec.dir != "" {
		size = dirSize(filepath.Join(rec.dir, "ledger"))
	} else if rec.space != nil {
		_, n, err := c.opts.Records.SpaceBytes(*rec.space)
		if err != nil {
			return err
		}
		size = n
	}
	need := c.opts.MinFree + uint64(size/10)
	free, err := c.opts.Free(c.opts.DataDir)
	if err != nil {
		return fmt.Errorf("convert: the free space of %s: %w", c.opts.DataDir, err)
	}
	if free < need {
		return fmt.Errorf("%w: %s holds %d bytes, %d are free, %d are needed", ErrNoSpace, rec.name, size, free, need)
	}
	return nil
}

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

// purgePartial removes what a conversion of the record that did not finish
// wrote, so it is done again from the start. An app whose rounds this
// version has already recorded is not converted over them: that would mix
// two histories, and is refused.
func (c *converter) purgePartial(rec record) error {
	return c.opts.Ledger.Unscoped().Do(func(tx *store.Tx) error {
		recorded, err := tx.Count("SELECT COUNT(*) FROM `rounds` WHERE app = ''")
		if err != nil {
			return err
		}
		if recorded > 0 {
			return fmt.Errorf("convert: this version has already recorded rounds, and %s has not been converted; it is left as it is for an operator", rec.name)
		}
		tables, err := tx.Tables()
		if err != nil {
			return err
		}
		if err := tx.Begin(); err != nil {
			return err
		}
		for t := range tables {
			if t == "predecessors" || t == "predecessor_history" {
				continue
			}
			stmt := "DELETE FROM " + store.Ident(t) + " WHERE app = " + store.Lit(rec.app)
			if t == "registry" {
				stmt += " AND k NOT LIKE 'conversion.%'"
			}
			if err := tx.Exec(stmt); err != nil {
				_ = tx.Rollback()
				return err
			}
		}
		return tx.Commit()
	})
}

// result is what a record's conversion wrote.
type result struct {
	rows, copied int64
	version      uint64
	root         string
}

// open opens an old record for reading through its SQL layer.
func (c *converter) open(rec record) (*store.Store, error) {
	if rec.space != nil {
		return c.opts.Records.Open(*rec.space, "", rec.ck)
	}
	return store.Open(rec.dir, rec.ck)
}

func (c *converter) convertRecord(rec record) (*result, error) {
	old, err := c.open(rec)
	if err != nil {
		return nil, fmt.Errorf("open the old record: %w", err)
	}
	defer old.Close()

	var end *kept
	var trace []*hours.Row
	var copies []tableCopy
	var working []ledger.BatchOp
	var hw [2]int64
	res := &result{}
	from, to := int64(0), int64(0)
	if err := old.Do(func(tx *store.Tx) error {
		var err error
		if end, err = c.keepEnd(tx, rec, rec.name, rec.source); err != nil {
			return err
		}
		res.root, res.version = end.root, end.version
		tables, err := tx.Tables()
		if err != nil {
			return err
		}
		if trace, from, to, err = c.convertTrace(tx, tables, rec); err != nil {
			return err
		}
		if copies, err = readCopies(tx, tables); err != nil {
			return err
		}
		if working, err = readWorking(tx, rec.app); err != nil {
			return err
		}
		if rec.app == "" && tables["clock_readings"] {
			seq, err := tx.Count("SELECT COALESCE(MAX(seq), 0) FROM `clock_readings`")
			if err != nil {
				return err
			}
			ms, err := tx.Count("SELECT COALESCE(MAX(monitor_ms), 0) FROM `clock_readings`")
			if err != nil {
				return err
			}
			hw = [2]int64{seq, ms}
		}
		return nil
	}); err != nil {
		return nil, err
	}

	// The trace, then the copies, in commits of a bounded size; the
	// record's row in predecessors last, in the same commit as its runtime
	// event.
	digest := sha256.New()
	for _, row := range trace {
		digest.Write(canon.MustMarshal(row.Values()))
	}
	sum := hex.EncodeToString(digest.Sum(nil))
	if err := writeBatches(c.opts.Ledger, len(trace), func(tx *store.Tx, i int) error {
		return tx.Exec(store.Insert("app_hours", trace[i].Values()))
	}); err != nil {
		return nil, fmt.Errorf("write the converted trace: %w", err)
	}
	res.rows = int64(len(trace))
	for _, tc := range copies {
		tc := tc
		if err := writeBatches(c.opts.Ledger, len(tc.rows), func(tx *store.Tx, i int) error {
			values := map[string]any{"app": rec.app}
			for k, v := range tc.rows[i] {
				values[k] = v
			}
			return tx.Exec(store.Insert(tc.table, values))
		}); err != nil {
			return nil, fmt.Errorf("copy %s: %w", tc.table, err)
		}
		res.copied += int64(len(tc.rows))
	}
	if err := c.verify(rec, trace, sum, copies); err != nil {
		return nil, err
	}
	if err := c.writeHistory(rec.app, rec.name, end.history); err != nil {
		return nil, fmt.Errorf("keep the old record's checkpoints: %w", err)
	}
	now := c.opts.Now().Unix()
	err = c.opts.Ledger.Unscoped().Do(func(tx *store.Tx) error {
		if len(working) > 0 || hw[0] > 0 || hw[1] > 0 {
			ops := working
			if hw[0] > 0 || hw[1] > 0 {
				raw, _ := json.Marshal(map[string]int64{"seq": hw[0], "monitor_ms": hw[1]})
				ops = append(ops, ledger.BatchOp{Key: []byte{'C', 'h'}, Value: raw})
			}
			if err := tx.Ledger().Backend().WriteBatch(ops); err != nil {
				return err
			}
		}
		if err := tx.Begin(); err != nil {
			return err
		}
		detail := fmt.Sprintf("Converted from %s: %d rows of the trace, the monitor's computation from that version's data (%s to %s), and %d rows copied; the old record ends at version %d, root %s, and its last signed checkpoint is kept as it was",
			rec.source, res.rows, iso(from), iso(to), res.copied, res.version, res.root)
		if err := tx.Exec(store.Insert("runtime_events", map[string]any{
			"app": rec.app, "id": "evt_conversion_" + strings.ReplaceAll(rec.source, ".", "_"),
			"kind": "conversion", "at_time": now, "detail": clip(detail, 1024), "image_digest": c.opts.ImageDigest,
		})); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Exec(store.Insert("predecessors", predecessorRow(rec.app, rec.name, rec.source, end, from, to, res.rows, sum, now))); err != nil {
			_ = tx.Rollback()
			return err
		}
		return tx.Commit()
	})
	return res, err
}

func iso(t int64) string {
	if t <= 0 {
		return "none"
	}
	return time.Unix(t, 0).UTC().Format(time.RFC3339)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// writeBatches runs n writes in commits of at most 500.
func writeBatches(st *store.Store, n int, write func(tx *store.Tx, i int) error) error {
	const batch = 500
	for start := 0; start < n; start += batch {
		end := min(start+batch, n)
		if err := st.Unscoped().Do(func(tx *store.Tx) error {
			if err := tx.Begin(); err != nil {
				return err
			}
			for i := start; i < end; i++ {
				if err := write(tx, i); err != nil {
					_ = tx.Rollback()
					return err
				}
			}
			return tx.Commit()
		}); err != nil {
			return err
		}
	}
	return nil
}

// lastCheckpoint reads the newest checkpoint the old record kept beside its
// ledger.
func lastCheckpoint(tx *store.Tx) ([]byte, *model.SignedCheckpoint, error) {
	start, end := []byte{'K'}, []byte{'K' + 1}
	var last []byte
	for {
		kvs, err := tx.Ledger().Backend().Scan(start, end, 256)
		if err != nil {
			return nil, nil, err
		}
		if len(kvs) == 0 {
			break
		}
		last = append([]byte(nil), kvs[len(kvs)-1].Value...)
		start = append(append([]byte{}, kvs[len(kvs)-1].Key...), 0)
	}
	if last == nil {
		return nil, nil, nil
	}
	var sc model.SignedCheckpoint
	if err := json.Unmarshal(last, &sc); err != nil {
		return nil, nil, err
	}
	return last, &sc, nil
}

// readWorking reads the old record's detection counters and keys them as the
// ledger keeps them since v0.2.0, by app.
func readWorking(tx *store.Tx, app string) ([]ledger.BatchOp, error) {
	var out []ledger.BatchOp
	start, end := []byte{'R', 0x03}, []byte{'R', 0x04}
	for {
		kvs, err := tx.Ledger().Backend().Scan(start, end, 512)
		if err != nil {
			return nil, err
		}
		for _, kv := range kvs {
			k := append([]byte{'R', 0x03}, app...)
			k = append(k, 0)
			k = append(k, kv.Key[2:]...)
			out = append(out, ledger.BatchOp{Key: k, Value: kv.Value})
		}
		if len(kvs) < 512 {
			return out, nil
		}
		start = append(append([]byte{}, kvs[len(kvs)-1].Key...), 0)
	}
}

// -- what is copied -----------------------------------------------------------

// copied lists the tables copied as rows of the app, with the order their
// rows are read in. The transactions are copied but for the readings' and
// the folds', which are what made the old ledgers large and are what the
// trace replaces.
var copied = []struct {
	table string
	order string
}{
	{"services", "id"}, {"components", "id"}, {"monitors", "id"},
	{"monitor_versions", "monitor_id, version"}, {"schedules", "id"}, {"objectives", "id"},
	{"incidents", "id"}, {"incident_updates", "id"}, {"maintenance_windows", "id"},
	{"secrets_meta", "name"}, {"alerts", "id"}, {"alert_deliveries", "id"},
	{"reports", "id"}, {"runtime_events", "id"}, {"states", "subject"}, {"registry", "k"},
	{"clock_incidents", "id"}, {"clock_actions", "id"}, {"clock_enclaves", "enclave_id"},
	{"clock_vault_alerts", "enclave_id"},
}

// notCopied are the kinds of transaction that are not copied.
var notCopied = []string{model.KindSamples, model.KindRollup, model.KindClockReadings, model.KindRetentionPrune}

type tableCopy struct {
	table string
	rows  []map[string]any
}

func readCopies(tx *store.Tx, tables map[string]bool) ([]tableCopy, error) {
	var out []tableCopy
	for _, t := range copied {
		if !tables[t.table] {
			continue
		}
		rows, err := pagedRows(tx, "SELECT * FROM "+store.Ident(t.table), t.order)
		if err != nil {
			return nil, err
		}
		tc := tableCopy{table: t.table}
		for _, row := range rows {
			if t.table == "registry" && strings.HasPrefix(row.Str("k"), "watermark.") {
				continue
			}
			tc.rows = append(tc.rows, plain(row))
		}
		out = append(out, tc)
	}
	if tables["transactions"] {
		quoted := make([]string, len(notCopied))
		for i, k := range notCopied {
			quoted[i] = store.Lit(k)
		}
		var rows []store.Row
		err := keyset(tx, "SELECT * FROM `transactions` WHERE kind NOT IN ("+strings.Join(quoted, ", ")+")",
			"seq", int64(0), func(row store.Row) any { return row.Int("seq") },
			func(row store.Row) error { rows = append(rows, row); return nil })
		if err != nil {
			return nil, err
		}
		tc := tableCopy{table: "transactions"}
		txids := map[string]bool{}
		for _, row := range rows {
			values := plain(row)
			// The sequence is the ledger's, and the ledger is new: the row gets
			// the next one.
			delete(values, "seq")
			txids[row.Str("txid")] = true
			tc.rows = append(tc.rows, values)
		}
		out = append(out, tc)
		if tables["tx_refs"] {
			refs, err := pagedRows(tx, "SELECT * FROM `tx_refs`", "txid, idx")
			if err != nil {
				return nil, err
			}
			rc := tableCopy{table: "tx_refs"}
			for _, row := range refs {
				if txids[row.Str("txid")] {
					rc.rows = append(rc.rows, plain(row))
				}
			}
			out = append(out, rc)
		}
	}
	return out, nil
}

// pagedRows reads a query's rows a page at a time, so a large table is never
// one result.
func pagedRows(tx *store.Tx, stmt, order string) ([]store.Row, error) {
	var out []store.Row
	const page = 1000
	for offset := 0; ; offset += page {
		rows, err := tx.Query(fmt.Sprintf("%s ORDER BY %s LIMIT %d OFFSET %d", stmt, order, page, offset))
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
		if len(rows) < page {
			return out, nil
		}
	}
}

// keyset visits a query's rows a page at a time along one ordered column,
// each page starting after the last row of the one before, so a large table
// is read once, and never held whole.
func keyset(tx *store.Tx, stmt, col string, from any, next func(store.Row) any, visit func(store.Row) error) error {
	const page = 2000
	cursor := from
	join := " WHERE "
	if strings.Contains(stmt, " WHERE ") {
		join = " AND "
	}
	for {
		rows, err := tx.Query(fmt.Sprintf("%s%s%s > %s ORDER BY %s LIMIT %d", stmt, join, col, store.Lit(cursor), col, page))
		if err != nil {
			return err
		}
		for _, row := range rows {
			if err := visit(row); err != nil {
				return err
			}
		}
		if len(rows) < page {
			return nil
		}
		cursor = next(rows[len(rows)-1])
	}
}

// plain gives a row's values the types a statement can carry.
func plain(row store.Row) map[string]any {
	out := make(map[string]any, len(row))
	for k, v := range row {
		switch t := v.(type) {
		case int8:
			out[k] = int64(t)
		case int16:
			out[k] = int64(t)
		case int32:
			out[k] = int64(t)
		case uint8:
			out[k] = int64(t)
		case uint16:
			out[k] = int64(t)
		case uint32:
			out[k] = int64(t)
		case bool:
			out[k] = t
		default:
			out[k] = v
		}
	}
	return out
}

// -- checking it ---------------------------------------------------------------

// verify reads back what was written and compares it with what was meant:
// the converted rows byte for byte, and the copied rows by count.
func (c *converter) verify(rec record, trace []*hours.Row, sum string, copies []tableCopy) error {
	return c.opts.Ledger.Unscoped().Do(func(tx *store.Tx) error {
		rows, err := tx.Query("SELECT * FROM `app_hours` WHERE app = " + store.Lit(rec.app) + " ORDER BY check_id, period_start")
		if err != nil {
			return err
		}
		byKey := map[string]*hours.Row{}
		for _, raw := range rows {
			row, err := hours.FromColumns(raw)
			if err != nil {
				return err
			}
			byKey[fmt.Sprintf("%s/%d", row.Check, row.Start)] = row
		}
		digest := sha256.New()
		for _, want := range trace {
			got := byKey[fmt.Sprintf("%s/%d", want.Check, want.Start)]
			if got == nil {
				return fmt.Errorf("convert: the converted row of %s at %d is not in the ledger", want.Check, want.Start)
			}
			digest.Write(canon.MustMarshal(got.Values()))
		}
		if hex.EncodeToString(digest.Sum(nil)) != sum {
			return errors.New("convert: the converted trace read back differs from what was written")
		}
		for _, tc := range copies {
			stmt := "SELECT COUNT(*) FROM " + store.Ident(tc.table) + " WHERE app = " + store.Lit(rec.app)
			if tc.table == "registry" {
				stmt += " AND k NOT LIKE 'conversion.%'"
			}
			n, err := tx.Count(stmt)
			if err != nil {
				return err
			}
			if n != int64(len(tc.rows)) {
				return fmt.Errorf("convert: %s holds %d rows of %s, %d were copied", tc.table, n, rec.name, len(tc.rows))
			}
		}
		return nil
	})
}

// remove deletes the old record once its conversion is committed and
// checked: its directory, or its space in the shared database, and the
// directory a move left behind.
func (c *converter) remove(rec record, log *slog.Logger) error {
	if rec.dir != "" {
		if err := os.RemoveAll(rec.dir); err != nil {
			return fmt.Errorf("remove the old record: %w", err)
		}
	}
	if rec.space != nil {
		if err := c.opts.Records.Remove(*rec.space); err != nil {
			return fmt.Errorf("remove the old record: %w", err)
		}
		if err := c.opts.Records.Compact(*rec.space); err != nil {
			log.Warn("could not compact the space a converted record left", "error", err)
		}
	}
	if rec.stale != "" {
		if err := os.RemoveAll(rec.stale); err != nil {
			return fmt.Errorf("remove the old directory a move left: %w", err)
		}
	}
	log.Info("removed a converted record")
	return nil
}

// -- the trace ----------------------------------------------------------------

// minute is what a record kept of one check's minute.
type minute struct {
	up, degraded, down, errors, maint int64
	p50, p95, max                     int64
}

// check is what the record says of one check.
type check struct {
	id, component, service string
	version                uint64
	minutes                map[int64]*minute
	hours                  map[int64]model.Bucket
	// lastMinuteRow is the newest minute v0.1.40 folded into a row: its
	// readings before it are in the rows already.
	lastMinuteRow int64
}

// convertTrace reads a record's readings, in whichever form it kept them, and
// returns the trace rows they make: hour rows up to the boundary, merged to
// the width their age calls for. It also returns the period converted.
func (c *converter) convertTrace(tx *store.Tx, tables map[string]bool, rec record) ([]*hours.Row, int64, int64, error) {
	checks := map[string]*check{}
	if tables["monitors"] {
		rows, err := tx.Query("SELECT id, component_id, service_id, version FROM `monitors`")
		if err != nil {
			return nil, 0, 0, err
		}
		for _, row := range rows {
			checks[row.Str("id")] = &check{
				id: row.Str("id"), component: row.Str("component_id"), service: row.Str("service_id"),
				version: row.Uint("version"), minutes: map[int64]*minute{}, hours: map[int64]model.Bucket{},
			}
		}
	}
	addMinute := func(b model.Bucket, override bool) {
		ch := checks[b.MonitorID]
		if ch == nil || b.Start >= c.boundary {
			return
		}
		at := hours.Floor(b.Start, 60)
		if _, ok := ch.minutes[at]; ok && !override {
			return
		}
		ch.minutes[at] = &minute{
			up: int64(b.Up), degraded: int64(b.Degraded), down: int64(b.Down), errors: int64(b.Errors),
			maint: int64(b.InMaintenance), p50: int64(b.LatencyP50), p95: int64(b.LatencyP95), max: int64(b.LatencyMax),
		}
	}
	// Only the last year is converted: the trace keeps no more.
	since := hours.Floor(c.opts.Now().Unix()-hours.DayRowsFor, hours.Day) - 1
	// Rows first: minute rows, then the minutes windows committed. Each
	// check's rows are a range of the key, read along it.
	if tables["buckets"] {
		for id, ch := range checks {
			for _, width := range []int64{60, 3600} {
				err := keyset(tx, "SELECT * FROM `buckets` WHERE monitor_id = "+store.Lit(id)+" AND width_seconds = "+store.Lit(width),
					"bucket_start", since, func(row store.Row) any { return row.Int("bucket_start") },
					func(row store.Row) error {
						b := bucketOf(row)
						if width == 60 {
							addMinute(b, true)
							ch.lastMinuteRow = max(ch.lastMinuteRow, b.Start)
						} else if b.Start < c.boundary {
							ch.hours[b.Start] = b
						}
						return nil
					})
				if err != nil {
					return nil, 0, 0, err
				}
			}
		}
	}
	if tables["reading_windows"] {
		for id := range checks {
			err := keyset(tx, "SELECT monitor_id, component_id, service_id, window_start, minutes FROM `reading_windows` WHERE monitor_id = "+store.Lit(id),
				"window_start", since, func(row store.Row) any { return row.Int("window_start") },
				func(row store.Row) error {
					for _, b := range model.DecodeMinutes(row.Bytes("minutes"), row.Str("monitor_id"), row.Str("component_id"), row.Str("service_id")) {
						addMinute(b, false)
					}
					return nil
				})
			if err != nil {
				return nil, 0, 0, err
			}
		}
	}
	// Then the readings themselves, for the minutes no row kept: v0.1.40's
	// reading rows, and the log v0.1.41 and later kept beside the ledger.
	computed := map[string]map[int64]*minute{}
	addReading := func(s model.Sample) {
		ch := checks[s.MonitorID]
		if ch == nil || s.Manual || s.StartedAt >= c.boundary {
			return
		}
		at := hours.Floor(s.StartedAt, 60)
		if _, ok := ch.minutes[at]; ok {
			return
		}
		if computed[s.MonitorID] == nil {
			computed[s.MonitorID] = map[int64]*minute{}
		}
		m := computed[s.MonitorID][at]
		if m == nil {
			m = &minute{}
			computed[s.MonitorID][at] = m
		}
		switch s.Verdict {
		case model.VerdictUp:
			m.up++
		case model.VerdictDegraded:
			m.degraded++
		case model.VerdictDown:
			m.down++
		default:
			m.errors++
		}
		if s.InMaintenance {
			m.maint++
		}
		if d := int64(s.DurationMs); s.Verdict != model.VerdictError && d > m.max {
			m.max, m.p95, m.p50 = d, d, d
		}
	}
	if tables["samples"] {
		// A check's readings are a range of its index on time; only the
		// minutes after its last minute row are not kept already.
		for id, ch := range checks {
			after := since
			if ch.lastMinuteRow > 0 {
				after = max(after, ch.lastMinuteRow+59)
			}
			err := keyset(tx, "SELECT * FROM `samples` WHERE monitor_id = "+store.Lit(id)+" AND pruned = FALSE",
				"started_at", after, func(row store.Row) any { return row.Int("started_at") },
				func(row store.Row) error { addReading(model.SampleFromRow(row)); return nil })
			if err != nil {
				return nil, 0, 0, err
			}
		}
	}
	start, end := []byte{'R', 0x01}, []byte{'R', 0x02}
	for {
		kvs, err := tx.Ledger().Backend().Scan(start, end, 512)
		if err != nil {
			return nil, 0, 0, err
		}
		for _, kv := range kvs {
			var s model.Sample
			if json.Unmarshal(kv.Value, &s) == nil {
				addReading(s)
			}
		}
		if len(kvs) < 512 {
			break
		}
		start = append(append([]byte{}, kvs[len(kvs)-1].Key...), 0)
	}
	for id, list := range computed {
		for at, m := range list {
			checks[id].minutes[at] = m
		}
	}

	now := c.opts.Now().Unix()
	ids := make([]string, 0, len(checks))
	for id := range checks {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var out []*hours.Row
	from, to := int64(0), int64(0)
	for _, id := range ids {
		ch := checks[id]
		first := int64(0)
		for at := range ch.minutes {
			if first == 0 || at < first {
				first = at
			}
		}
		for at := range ch.hours {
			if first == 0 || at < first {
				first = at
			}
		}
		if first == 0 {
			continue
		}
		// A year is kept, and no more.
		first = max(hours.Floor(first, hours.Hour), hours.Floor(now-hours.DayRowsFor, hours.Day))
		if first >= c.boundary {
			continue
		}
		if from == 0 || first < from {
			from = first
		}
		to = c.boundary
		rows, err := c.checkRows(rec, ch, first, now)
		if err != nil {
			return nil, 0, 0, err
		}
		out = append(out, rows...)
	}
	return out, from, to, nil
}

func bucketOf(row store.Row) model.Bucket {
	return model.Bucket{
		MonitorID: row.Str("monitor_id"), ComponentID: row.Str("component_id"), ServiceID: row.Str("service_id"),
		Start: row.Int("bucket_start"), Width: row.Int("width_seconds"),
		Up: int(row.Int("up_count")), Degraded: int(row.Int("degraded_count")), Down: int(row.Int("down_count")),
		Errors: int(row.Int("error_count")), InMaintenance: int(row.Int("maint_count")),
		LatencyP50: int(row.Int("latency_p50")), LatencyP95: int(row.Int("latency_p95")),
		LatencyMax: int(row.Int("latency_max")), Verdict: row.Str("verdict"),
	}
}

// checkRows builds a check's hour rows from its first hour to the boundary,
// every hour, and merges them as the ageing would have by now.
func (c *converter) checkRows(rec record, ch *check, first, now int64) ([]*hours.Row, error) {
	var hourRows []*hours.Row
	for h := first; h < c.boundary; h += hours.Hour {
		hourRows = append(hourRows, c.hourRow(rec, ch, h))
	}
	// Group by what each hour becomes: a day, four hours, or itself.
	var out []*hours.Row
	for i := 0; i < len(hourRows); {
		h := hourRows[i]
		day, block := hours.Floor(h.Start, hours.Day), hours.Floor(h.Start, hours.FourHours)
		var start, width int64
		switch {
		case hours.Due(day, hours.Day, now):
			start, width = day, hours.Day
		case hours.Due(block, hours.FourHours, now):
			start, width = block, hours.FourHours
		default:
			out = append(out, h)
			i++
			continue
		}
		var src []*hours.Row
		for i < len(hourRows) && hourRows[i].Start < start+width {
			src = append(src, hourRows[i])
			i++
		}
		merged, err := hours.Merge(start, width, src, hours.Because(hours.ReasonConverted))
		if err != nil {
			return nil, err
		}
		out = append(out, merged)
	}
	return out, nil
}

// hourRow is one hour of a check, from what the record kept of it: its
// minutes where it kept them, and otherwise its hour row. A round is done
// when a minute in it read the service, and up when none of those minutes
// was down. An hour the record kept only as an hour row is turned into
// rounds by its counts (see hourOnlyRounds).
func (c *converter) hourRow(rec record, ch *check, h int64) *hours.Row {
	row := &hours.Row{
		App: rec.app, Check: ch.id, Component: ch.component, Service: ch.service,
		Start: h, Width: hours.Hour, Done: hours.NewBitmap(12), OK: hours.NewBitmap(12),
		ConfigVersion: ch.version, Source: rec.source,
	}
	skip := map[string]int64{}
	var p50s, p95s []int64
	haveMinutes := false
	for i := 0; i < 12; i++ {
		var up, degraded, down, errs int64
		for m := int64(0); m < 5; m++ {
			at := h + int64(i)*hours.Round + m*60
			mm := ch.minutes[at]
			if mm == nil {
				continue
			}
			haveMinutes = true
			up, degraded, down, errs = up+mm.up, degraded+mm.degraded, down+mm.down, errs+mm.errors
			row.Maint += mm.maint
			row.LatencyMax = max(row.LatencyMax, mm.max)
			if mm.up+mm.degraded+mm.down > 0 {
				p50s, p95s = append(p50s, mm.p50), append(p95s, mm.p95)
			}
		}
		row.Up, row.Degraded, row.Down, row.Errors = row.Up+up, row.Degraded+degraded, row.Down+down, row.Errors+errs
		row.Attempts += up + degraded + down + errs
		switch {
		case up+degraded+down > 0:
			row.Done.Set(i)
			if down == 0 {
				row.OK.Set(i)
			}
		case errs > 0:
			skip[hours.ReasonError]++
		default:
			skip[hours.ReasonConverted]++
		}
	}
	if !haveMinutes {
		if b, ok := ch.hours[h]; ok {
			row.Up, row.Degraded, row.Down, row.Errors = int64(b.Up), int64(b.Degraded), int64(b.Down), int64(b.Errors)
			row.Attempts = row.Up + row.Degraded + row.Down + row.Errors
			row.Maint = int64(b.InMaintenance)
			row.LatencyP50, row.LatencyP95, row.LatencyMax = int64(b.LatencyP50), int64(b.LatencyP95), int64(b.LatencyMax)
			skip = map[string]int64{}
			done, down := hourOnlyRounds(row.Up+row.Degraded, row.Down)
			for i := 0; i < done; i++ {
				row.Done.Set(i)
				if i >= down {
					row.OK.Set(i)
				}
			}
			if done < 12 {
				if done == 0 && row.Errors > 0 {
					skip[hours.ReasonError] = int64(12 - done)
				} else {
					skip[hours.ReasonConverted] = int64(12 - done)
				}
			}
		}
	} else {
		row.LatencyP50, row.LatencyP95 = quantile(p50s, 0.5), quantile(p95s, 0.95)
	}
	if len(skip) > 0 {
		row.Skipped = skip
	}
	return row
}

func quantile(values []int64, q float64) int64 {
	if len(values) == 0 {
		return 0
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	return values[int(q*float64(len(values)-1))]
}

// hourOnlyRounds turns an hour kept only as counts into rounds: as many done
// rounds as it had readings of the service, up to the hour's twelve, and of
// those, as many down as the share of down readings justifies, rounded up, so
// an outage is never made smaller than the counts say. Which rounds they were
// cannot be told from the counts: the down rounds are placed first, and the
// row says it was converted.
func hourOnlyRounds(good, down int64) (done, downRounds int) {
	readings := good + down
	if readings <= 0 {
		return 0, 0
	}
	done = int(min(readings, 12))
	if down > 0 {
		downRounds = int((int64(done)*down + readings - 1) / readings)
		downRounds = max(downRounds, 1)
	}
	return done, downRounds
}
