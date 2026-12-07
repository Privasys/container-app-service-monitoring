// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package anchor

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/Privasys/container-app-service-monitoring/internal/checkpoint"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

func signed(t *testing.T, key ed25519.PrivateKey, version uint64, root string) *model.SignedCheckpoint {
	t.Helper()
	sc, err := checkpoint.Sign(key, "k", model.Checkpoint{Instance: "m", Version: version, Root: root, IssuedAt: 1})
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

func TestALedgerBehindOrForkedFromItsAnchorIsRefused(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	mine := map[uint64]*model.SignedCheckpoint{10: signed(t, key, 10, strings.Repeat("a", 64))}
	local := Local{Version: 12, PublicKey: pub, CheckpointAt: func(v uint64) (*model.SignedCheckpoint, error) { return mine[v], nil }}

	if err := Check(local, nil); err != nil {
		t.Fatalf("no anchor yet must pass: %v", err)
	}
	if err := Check(local, &Record{Checkpoint: *mine[10], KeySHA256: Fingerprint(pub)}); err != nil {
		t.Fatalf("the ledger's own checkpoint must pass: %v", err)
	}
	ahead := signed(t, key, 20, strings.Repeat("b", 64))
	if err := Check(local, &Record{Checkpoint: *ahead}); !errors.Is(err, ErrBehind) {
		t.Fatalf("a ledger behind its anchor must be refused, got %v", err)
	}
	other := signed(t, key, 10, strings.Repeat("c", 64))
	if err := Check(local, &Record{Checkpoint: *other}); !errors.Is(err, ErrFork) {
		t.Fatalf("another checkpoint at the same version is a fork, got %v", err)
	}
	unknown := signed(t, key, 11, strings.Repeat("d", 64))
	if err := Check(local, &Record{Checkpoint: *unknown}); !errors.Is(err, ErrFork) {
		t.Fatalf("a checkpoint the ledger never signed is a fork, got %v", err)
	}
	_, stranger, _ := ed25519.GenerateKey(nil)
	if err := Check(local, &Record{Checkpoint: *signed(t, stranger, 10, strings.Repeat("a", 64))}); !errors.Is(err, ErrFork) {
		t.Fatalf("a checkpoint under another key must be refused, got %v", err)
	}
}

func TestThePublisherStopsQuietlyWithoutAnAnchorService(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	calls := 0
	h := &HTTP{Call: func(ctx context.Context, method, path string, body, out any) (int, error) {
		calls++
		return http.StatusNotFound, errors.New("404")
	}}
	p := &Publisher{Store: h, Instance: "m", Key: pub, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	p.Add(signed(t, key, 1, strings.Repeat("a", 64)))
	p.Add(signed(t, key, 2, strings.Repeat("b", 64)))
	if err := p.Flush(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("got %v", err)
	}
	if calls != 1 {
		t.Fatalf("%d calls, want one before giving up", calls)
	}
	if _, err := h.Latest(context.Background(), "m"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("got %v", err)
	}
}

func TestThePublisherReportsAFork(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	var forked uint64
	h := &HTTP{Call: func(ctx context.Context, method, path string, body, out any) (int, error) {
		return http.StatusConflict, errors.New("409")
	}}
	p := &Publisher{Store: h, Instance: "m", Key: pub, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		OnFork: func(sc *model.SignedCheckpoint, err error) { forked = sc.Checkpoint.Version }}
	p.Add(signed(t, key, 7, strings.Repeat("a", 64)))
	if err := p.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if forked != 7 {
		t.Fatal("a refused checkpoint was not reported as a fork")
	}
}
