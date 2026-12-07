// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package checkpoint

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	ledger "github.com/Privasys/immutable-ledger/ledger"

	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// history is a ledger's root sequence and the lineage heads it produces,
// computed with the ledger's own link function.
type history struct {
	roots []ledger.Hash // roots[v] is the root at version v
	heads []ledger.Hash // heads[v] is the head at version v
}

func newHistory(versions int, seed string) *history {
	h := &history{roots: make([]ledger.Hash, versions+1), heads: make([]ledger.Hash, versions+1)}
	h.roots[0] = ledger.Placeholder()
	for v := 1; v <= versions; v++ {
		h.roots[v] = sha256.Sum256([]byte(fmt.Sprintf("%s root %d", seed, v)))
	}
	h.relink()
	return h
}

func (h *history) relink() {
	for v := 1; v < len(h.roots); v++ {
		h.heads[v] = ledger.HistoryLink(h.heads[v-1], h.roots[v-1], uint64(v))
	}
}

func (h *history) clone() *history {
	return &history{roots: append([]ledger.Hash(nil), h.roots...), heads: append([]ledger.Hash(nil), h.heads...)}
}

type signer struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

func newSigner(t *testing.T) signer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return signer{priv: priv, pub: pub}
}

func (s signer) checkpoint(t *testing.T, h *history, v uint64, prev *model.SignedCheckpoint) *model.SignedCheckpoint {
	t.Helper()
	cp := model.Checkpoint{
		Instance: "test", Version: v, Root: hex.EncodeToString(h.roots[v][:]),
		Head: hex.EncodeToString(h.heads[v][:]), IssuedAt: int64(1_000 + v), Reason: "scheduled",
	}
	if prev != nil {
		cp.Previous = &model.CheckpointRef{Version: prev.Checkpoint.Version, Root: prev.Checkpoint.Root}
	}
	sc, err := Sign(s.priv, "k1", cp)
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

func segment(h *history, from, to uint64) model.ContinuitySegment {
	seg := model.ContinuitySegment{FromVersion: from, ToVersion: to, Roots: []string{}}
	for v := from + 1; v < to; v++ {
		seg.Roots = append(seg.Roots, hex.EncodeToString(h.roots[v][:]))
	}
	return seg
}

// run builds the continuity proof over checkpoints at the given versions.
func (s signer) run(t *testing.T, h *history, versions ...uint64) *model.Continuity {
	t.Helper()
	c := &model.Continuity{Instance: "test"}
	var prev *model.SignedCheckpoint
	for i, v := range versions {
		cp := s.checkpoint(t, h, v, prev)
		c.Checkpoints = append(c.Checkpoints, cp)
		if i > 0 {
			c.Segments = append(c.Segments, segment(h, versions[i-1], v))
		}
		prev = cp
	}
	return c
}

// copyOf is the proof as an auditor receives it, so tampering one copy
// leaves the others alone.
func copyOf(t *testing.T, c *model.Continuity) *model.Continuity {
	t.Helper()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var out model.Continuity
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

func TestAnHonestRunOfCheckpointsIsContinuous(t *testing.T) {
	s := newSigner(t)
	h := newHistory(200, "honest")
	// Adjacent versions (no roots between) and wide gaps alike.
	c := s.run(t, h, 3, 4, 40, 41, 120, 200)
	last, err := VerifyContinuity(s.pub, copyOf(t, c))
	if err != nil {
		t.Fatal(err)
	}
	if last.Checkpoint.Version != 200 {
		t.Fatalf("the run reaches version %d", last.Checkpoint.Version)
	}
	// One checkpoint alone is a run of length one.
	if _, err := VerifyContinuity(s.pub, &model.Continuity{Checkpoints: c.Checkpoints[:1]}); err != nil {
		t.Fatal(err)
	}
}

// A newer checkpoint over a history that differs from the older one's at or
// before the older one's version does not extend it, whatever roots are
// offered between them.
func TestACheckpointThatDoesNotExtendIsRefused(t *testing.T) {
	s := newSigner(t)
	honest := newHistory(100, "honest")
	a := s.checkpoint(t, honest, 40, nil)

	for _, rewritten := range []uint64{1, 20, 39, 40} {
		forked := honest.clone()
		forked.roots[rewritten] = sha256.Sum256([]byte(fmt.Sprintf("rewritten %d", rewritten)))
		forked.relink()
		b := s.checkpoint(t, forked, 100, a)
		for name, seg := range map[string]model.ContinuitySegment{
			"the forked roots": segment(forked, 40, 100),
			"the honest roots": segment(honest, 40, 100),
		} {
			c := &model.Continuity{Checkpoints: []*model.SignedCheckpoint{a, b}, Segments: []model.ContinuitySegment{seg}}
			if _, err := VerifyContinuity(s.pub, c); err == nil || !strings.Contains(err.Error(), "does not extend") {
				t.Fatalf("a history rewritten at version %d verified with %s: %v", rewritten, name, err)
			}
		}
	}
}

func TestATamperedContinuityIsRefused(t *testing.T) {
	s := newSigner(t)
	h := newHistory(120, "honest")
	honest := s.run(t, h, 10, 50, 90, 120)
	other := newSigner(t)

	for name, tamper := range map[string]func(c *model.Continuity){
		"a changed root": func(c *model.Continuity) {
			c.Segments[1].Roots[7] = hex.EncodeToString(make([]byte, 32))
		},
		"two roots swapped": func(c *model.Continuity) {
			r := c.Segments[0].Roots
			r[3], r[4] = r[4], r[3]
		},
		"a root dropped": func(c *model.Continuity) { c.Segments[2].Roots = c.Segments[2].Roots[1:] },
		"a root added": func(c *model.Continuity) {
			c.Segments[2].Roots = append(c.Segments[2].Roots, c.Segments[2].Roots[0])
		},
		"a segment moved to other checkpoints": func(c *model.Continuity) {
			c.Segments[0], c.Segments[1] = c.Segments[1], c.Segments[0]
		},
		"a segment missing": func(c *model.Continuity) { c.Segments = c.Segments[:2] },
		"checkpoints out of order": func(c *model.Continuity) {
			c.Checkpoints[1], c.Checkpoints[2] = c.Checkpoints[2], c.Checkpoints[1]
		},
		"the run reversed": func(c *model.Continuity) {
			for i, j := 0, len(c.Checkpoints)-1; i < j; i, j = i+1, j-1 {
				c.Checkpoints[i], c.Checkpoints[j] = c.Checkpoints[j], c.Checkpoints[i]
			}
			for i, j := 0, len(c.Segments)-1; i < j; i, j = i+1, j-1 {
				c.Segments[i], c.Segments[j] = c.Segments[j], c.Segments[i]
			}
		},
		"an edited head": func(c *model.Continuity) {
			c.Checkpoints[2].Checkpoint.Head = hex.EncodeToString(h.heads[89][:])
		},
		"a checkpoint signed by another key": func(c *model.Continuity) {
			c.Checkpoints[3] = other.checkpoint(t, h, 120, c.Checkpoints[2])
		},
		"a checkpoint with no head": func(c *model.Continuity) { c.Checkpoints[0].Checkpoint.Head = "" },
	} {
		c := copyOf(t, honest)
		tamper(c)
		if _, err := VerifyContinuity(s.pub, c); err == nil {
			t.Fatalf("%s verified", name)
		}
	}
	if _, err := VerifyContinuity(s.pub, copyOf(t, honest)); err != nil {
		t.Fatalf("the untampered run fails: %v", err)
	}
}

// The fold is the ledger's own: it reaches the head the ledger itself
// writes, version by version.
func TestTheFoldIsTheLedgersLineage(t *testing.T) {
	backend := ledger.NewMemBackend()
	var ck [32]byte
	led, err := ledger.Create(backend, ck, ledger.WithHistoryChain())
	if err != nil {
		t.Fatal(err)
	}
	roots := []ledger.Hash{}
	heads := []ledger.Hash{}
	root0, _ := led.Root()
	roots = append(roots, root0)
	heads = append(heads, ledger.Hash{})
	for i := 0; i < 30; i++ {
		root, _, err := led.PutBatch([]ledger.Op{ledger.Put([]byte(fmt.Sprintf("k%d", i%7)), []byte(fmt.Sprintf("v%d", i)))})
		if err != nil {
			t.Fatal(err)
		}
		head, _, err := led.HistoryHead()
		if err != nil {
			t.Fatal(err)
		}
		roots = append(roots, root)
		heads = append(heads, head)
	}
	got, err := FoldSegment(heads[5], roots[5], 5, 30, roots[6:30])
	if err != nil {
		t.Fatal(err)
	}
	if got != heads[30] {
		t.Fatal("the fold does not reach the head the ledger wrote")
	}
}
