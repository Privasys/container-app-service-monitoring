package core_test

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Privasys/container-app-service-monitoring/internal/auth"
	"github.com/Privasys/container-app-service-monitoring/internal/checkpoint"
	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

// What a conversion keeps of an old record, its checkpoints and continuity
// byte for byte, is served back as a continuity proof that verifies from any
// checkpoint of it a reader holds: the proof that the record converted is
// the history that checkpoint belongs to.
func TestAConvertedRecordsKeptChainVerifiesFromAHeldCheckpoint(t *testing.T) {
	h := newHarness(t)
	h.record(10, model.VerdictUp)
	held, err := h.mon.IssueCheckpoint(core.ReasonManual)
	if err != nil {
		t.Fatal(err)
	}
	h.record(10, model.VerdictUp)
	if _, err := h.mon.IssueCheckpoint(core.ReasonManual); err != nil {
		t.Fatal(err)
	}
	h.record(10, model.VerdictUp)
	last, err := h.mon.IssueCheckpoint(core.ReasonManual)
	if err != nil {
		t.Fatal(err)
	}
	reader := auth.System("tenant")
	reader.Grant(auth.PermCheckpoints)
	proof, err := h.mon.Continuity(reader, held.Checkpoint.Version, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Kept as a conversion keeps an old record: checkpoints under K, the
	// segments under L, each keyed by the version it ends at, in parts.
	app := h.mon.App()
	err = h.st.Do(func(tx *store.Tx) error {
		if err := tx.Begin(); err != nil {
			return err
		}
		put := func(kind string, version uint64, data []byte) error {
			for part, off := 0, 0; off < len(data); part, off = part+1, off+7 {
				end := min(off+7, len(data))
				if err := tx.Exec(store.Insert("predecessor_history", map[string]any{
					"app": app, "record": "the old one", "kind": kind, "version": version, "part": int64(part), "data": data[off:end],
				})); err != nil {
					return err
				}
			}
			return nil
		}
		for _, sc := range proof.Checkpoints {
			raw, _ := json.Marshal(sc)
			if err := put("K", sc.Checkpoint.Version, raw); err != nil {
				return err
			}
		}
		for _, seg := range proof.Segments {
			raw := binary.BigEndian.AppendUint64(nil, seg.FromVersion)
			for _, r := range seg.Roots {
				b, _ := hex.DecodeString(r)
				raw = append(raw, b...)
			}
			if err := put("L", seg.ToVersion, raw); err != nil {
				return err
			}
		}
		lastRaw, _ := json.Marshal(last)
		if err := tx.Exec(store.Insert("predecessors", map[string]any{
			"app": app, "record": "the old one", "source": "v0.1.40",
			"final_root": last.Checkpoint.Root, "final_version": last.Checkpoint.Version, "checkpoint": lastRaw,
			"conversion_checkpoint": []byte("{}"), "converted_from": int64(0), "converted_to": int64(0),
			"rows_converted": int64(0), "digest": "00", "converted_at": h.now,
		})); err != nil {
			return err
		}
		return tx.Commit()
	})
	if err != nil {
		t.Fatal(err)
	}

	list, err := h.mon.Predecessors(reader, held.Checkpoint.Version, core.MaxPredecessorSpan)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Continuity == nil || list[0].FinalVersion != last.Checkpoint.Version {
		t.Fatalf("predecessors: %+v", list)
	}
	end, err := checkpoint.VerifyContinuity(h.mon.PublicKey(), list[0].Continuity)
	if err != nil {
		t.Fatalf("the kept chain does not verify: %v", err)
	}
	if list[0].Continuity.Checkpoints[0].Checkpoint.Version != held.Checkpoint.Version || end.Checkpoint.Version != last.Checkpoint.Version {
		t.Fatalf("the proof runs from %d to %d, want %d to %d", list[0].Continuity.Checkpoints[0].Checkpoint.Version,
			end.Checkpoint.Version, held.Checkpoint.Version, last.Checkpoint.Version)
	}
	// The public route asks with a narrower span: past it, a narrower range.
	if _, err := h.mon.Predecessors(reader, held.Checkpoint.Version, 1); err == nil || !strings.Contains(err.Error(), "narrower range") {
		t.Fatalf("a span past the bound: %v", err)
	}
	if _, err := h.mon.Predecessors(reader, held.Checkpoint.Version+1, core.MaxPredecessorSpan); err == nil {
		t.Fatal("a version the old record kept no checkpoint at gives a proof")
	}
}
