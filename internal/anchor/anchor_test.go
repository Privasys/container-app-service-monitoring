// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package anchor

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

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

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// fakeAnchor is the control plane's endpoint as docs/operations.md specifies
// it, with a switch for each way it can fail.
type fakeAnchor struct {
	mu       sync.Mutex
	held     map[uint64]*model.SignedCheckpoint
	latest   uint64
	key      string
	mode     string // "", "404", "500", "slow"
	accepted int
}

func (f *fakeAnchor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch f.mode {
	case "404":
		http.NotFound(w, r)
		return
	case "500":
		http.Error(w, "boom", http.StatusInternalServerError)
		return
	case "slow":
		f.mu.Unlock()
		time.Sleep(300 * time.Millisecond)
		f.mu.Lock()
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == checkpointsPath:
		var body struct {
			Checkpoint model.SignedCheckpoint `json:"checkpoint"`
			PublicKey  string                 `json:"public_key"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		pub, _ := base64.StdEncoding.DecodeString(body.PublicKey)
		if checkpoint.VerifyCheckpoint(pub, &body.Checkpoint) != nil {
			http.Error(w, "bad signature", 400)
			return
		}
		v := body.Checkpoint.Checkpoint.Version
		if held := f.held[v]; held != nil {
			if checkpoint.SameCheckpoint(&held.Checkpoint, &body.Checkpoint.Checkpoint) {
				w.WriteHeader(200)
				return
			}
			http.Error(w, "fork", http.StatusConflict)
			return
		}
		if v < f.latest {
			http.Error(w, "rollback", http.StatusConflict)
			return
		}
		f.held[v], f.latest, f.key = &body.Checkpoint, v, Fingerprint(pub)
		f.accepted++
		w.WriteHeader(http.StatusCreated)
	case r.Method == http.MethodGet && r.URL.Path == checkpointsPath+"/latest":
		var rec *Record
		if f.latest > 0 {
			rec = &Record{Checkpoint: *f.held[f.latest], KeySHA256: f.key}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"anchor": rec})
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeAnchor) set(mode string) { f.mu.Lock(); f.mode = mode; f.mu.Unlock() }

func newFake(t *testing.T) (*fakeAnchor, *HTTP, *httptest.Server) {
	t.Helper()
	f := &fakeAnchor{held: map[uint64]*model.SignedCheckpoint{}}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	client := srv.Client()
	client.Timeout = 100 * time.Millisecond
	call, err := HTTPSCaller(srv.URL, client)
	if err != nil {
		t.Fatal(err)
	}
	return f, &HTTP{Call: call}, srv
}

func TestTheAnchorIsReadOnlyOverHTTPS(t *testing.T) {
	if _, err := HTTPSCaller("http://anchor.example", http.DefaultClient); err == nil {
		t.Fatal("an anchor over plain HTTP was accepted")
	}
	if _, err := NewHTTP("http://api.example", nil); err == nil {
		t.Fatal("a control plane over plain HTTP was accepted")
	}
	if _, err := NewHTTP("https://api.example", nil); err != nil {
		t.Fatal(err)
	}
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
	if err := Check(local, &Record{Checkpoint: *signed(t, key, 20, strings.Repeat("b", 64))}); !errors.Is(err, ErrBehind) {
		t.Fatalf("a ledger behind its anchor must be refused, got %v", err)
	}
	if err := Check(local, &Record{Checkpoint: *signed(t, key, 10, strings.Repeat("c", 64))}); !errors.Is(err, ErrFork) {
		t.Fatalf("another checkpoint at the same version is a fork, got %v", err)
	}
	if err := Check(local, &Record{Checkpoint: *signed(t, key, 11, strings.Repeat("d", 64))}); !errors.Is(err, ErrFork) {
		t.Fatalf("a checkpoint the ledger never signed is a fork, got %v", err)
	}
	_, stranger, _ := ed25519.GenerateKey(nil)
	if err := Check(local, &Record{Checkpoint: *signed(t, stranger, 10, strings.Repeat("a", 64))}); !errors.Is(err, ErrFork) {
		t.Fatalf("a checkpoint under another key must be refused, got %v", err)
	}
}

// Before the control plane ever accepted a checkpoint, a missing anchor
// service lets the monitor run, and says rollback protection is not active.
// Once one was accepted, every way of failing to read the anchor refuses.
func TestAStartIsRefusedOnceAnAnchorWasSeenAndCannotBeRead(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	f, store, srv := newFake(t)
	mine := map[uint64]*model.SignedCheckpoint{}
	local := Local{Version: 5, PublicKey: pub, CheckpointAt: func(v uint64) (*model.SignedCheckpoint, error) { return mine[v], nil }}
	ctx := context.Background()
	opts := func(seen bool, s Store) StartOptions {
		return StartOptions{Store: s, Instance: "m", Seen: seen, Local: local, Log: quiet}
	}

	f.set("404")
	if state, _, err := Start(ctx, opts(false, store)); err != nil || state != StateNoService {
		t.Fatalf("no anchor service, never seen: %s %v", state, err)
	}
	if state, _, err := Start(ctx, opts(false, nil)); err != nil || state != StateNoPlane {
		t.Fatalf("no control plane, never seen: %s %v", state, err)
	}

	// The anchor comes up and takes a checkpoint.
	f.set("")
	mine[5] = signed(t, key, 5, strings.Repeat("a", 64))
	if err := store.Publish(ctx, "m", mine[5], pub); err != nil {
		t.Fatal(err)
	}
	if state, rec, err := Start(ctx, opts(false, store)); err != nil || state != StateActive || rec == nil {
		t.Fatalf("the anchor holds the ledger's checkpoint, and it is returned so the start records it seen: %s %v", state, err)
	}
	if state, _, err := Start(ctx, opts(true, store)); err != nil || state != StateActive {
		t.Fatalf("the anchor holds the ledger's checkpoint: %s %v", state, err)
	}
	for _, mode := range []string{"404", "500", "slow"} {
		f.set(mode)
		if _, _, err := Start(ctx, opts(true, store)); !errors.Is(err, ErrAnchorLost) {
			t.Fatalf("an anchor seen before and now %s must refuse the start, got %v", mode, err)
		}
	}
	f.set("")
	if _, _, err := Start(ctx, opts(true, nil)); !errors.Is(err, ErrAnchorLost) {
		t.Fatalf("an anchor seen before and no control plane now must refuse the start, got %v", err)
	}
	srv.Close()
	if _, _, err := Start(ctx, opts(true, store)); !errors.Is(err, ErrAnchorLost) {
		t.Fatalf("an anchor seen before and unreachable now must refuse the start, got %v", err)
	}
	// A ledger restored from before the anchored checkpoint is refused.
	f2, store2, _ := newFake(t)
	_ = f2
	mine[9] = signed(t, key, 9, strings.Repeat("b", 64))
	if err := store2.Publish(ctx, "m", mine[9], pub); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Start(ctx, opts(true, store2)); !errors.Is(err, ErrBehind) {
		t.Fatalf("a ledger behind its anchor must be refused, got %v", err)
	}
}

// A 404 keeps the queue for when the anchor exists; a 409 stops publishing
// and is reported, so the process can halt signing.
func TestThePublisherKeepsItsQueueOn404AndStopsOn409(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	f, store, _ := newFake(t)
	ctx := context.Background()
	p := NewPublisher(quiet)
	// Signed before the anchor is known: queued.
	p.Add(signed(t, key, 1, strings.Repeat("a", 64)))
	var published []uint64
	var forked *model.SignedCheckpoint
	p.Configure(store, "m", pub,
		func(sc *model.SignedCheckpoint, err error) { forked = sc },
		func(sc *model.SignedCheckpoint) { published = append(published, sc.Checkpoint.Version) })
	f.set("404")
	p.Add(signed(t, key, 2, strings.Repeat("b", 64)))
	if err := p.Flush(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("got %v", err)
	}
	if p.Queued() != 2 {
		t.Fatalf("a 404 dropped the queue: %d left", p.Queued())
	}
	f.set("")
	if err := p.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if len(published) != 2 || f.accepted != 2 {
		t.Fatalf("published %v, the anchor accepted %d", published, f.accepted)
	}
	// Someone else anchored version 3 first: ours is a fork.
	f.mu.Lock()
	f.held[3], f.latest = signed(t, key, 3, strings.Repeat("e", 64)), 3
	f.mu.Unlock()
	p.Add(signed(t, key, 3, strings.Repeat("c", 64)))
	p.Add(signed(t, key, 4, strings.Repeat("d", 64)))
	if err := p.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if forked == nil || forked.Checkpoint.Version != 3 {
		t.Fatal("the fork was not reported")
	}
	p.Add(signed(t, key, 5, strings.Repeat("f", 64)))
	_ = p.Flush(ctx)
	if f.accepted != 2 || p.Queued() != 0 {
		t.Fatalf("the publisher went on after a fork: %d accepted, %d queued", f.accepted, p.Queued())
	}
}

func TestAReaderFindsAMonitorBehindOrBesideItsAnchor(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	at := func(v uint64, root string) *Record { return &Record{Checkpoint: *signed(t, key, v, root)} }
	latest := signed(t, key, 10, strings.Repeat("a", 64))
	if err := CompareLatest(latest, nil); err != nil {
		t.Fatal(err)
	}
	if err := CompareLatest(latest, at(10, strings.Repeat("a", 64))); err != nil {
		t.Fatalf("the same checkpoint: %v", err)
	}
	if err := CompareLatest(latest, at(8, strings.Repeat("c", 64))); err != nil {
		t.Fatalf("an anchor behind is lag: %v", err)
	}
	if err := CompareLatest(latest, at(12, strings.Repeat("b", 64))); !errors.Is(err, ErrBehind) {
		t.Fatalf("an anchor ahead: %v", err)
	}
	if err := CompareLatest(latest, at(10, strings.Repeat("d", 64))); !errors.Is(err, ErrFork) {
		t.Fatalf("another checkpoint at the same version: %v", err)
	}
}

// A start whose anchor was seen before asks again while the anchor cannot be
// read, and runs once it can; it still refuses when the time runs out, and an
// anchor that answers with a checkpoint the ledger is behind refuses at once.
func TestAStartAsksAgainWhileTheAnchorCannotBeRead(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	f, store, _ := newFake(t)
	mine := map[uint64]*model.SignedCheckpoint{5: signed(t, key, 5, strings.Repeat("a", 64))}
	local := Local{Version: 5, PublicKey: pub, CheckpointAt: func(v uint64) (*model.SignedCheckpoint, error) { return mine[v], nil }}
	ctx := context.Background()
	if err := store.Publish(ctx, "m", mine[5], pub); err != nil {
		t.Fatal(err)
	}
	opts := func(seen bool, retry time.Duration) StartOptions {
		return StartOptions{Store: store, Instance: "m", Seen: seen, Local: local, Log: quiet,
			Retry: retry, Attempt: 200 * time.Millisecond, Pause: 20 * time.Millisecond}
	}

	f.set("500")
	go func() { time.Sleep(150 * time.Millisecond); f.set("") }()
	if state, _, err := Start(ctx, opts(true, 5*time.Second)); err != nil || state != StateActive {
		t.Fatalf("an anchor readable again within the time must let the start run: %s %v", state, err)
	}

	f.set("500")
	began := time.Now()
	if _, _, err := Start(ctx, opts(true, 200*time.Millisecond)); !errors.Is(err, ErrAnchorLost) {
		t.Fatalf("an anchor still unreadable when the time runs out must refuse the start, got %v", err)
	}
	if time.Since(began) > 2*time.Second {
		t.Fatalf("the start asked for longer than it was allowed: %s", time.Since(began))
	}

	if state, _, err := Start(ctx, opts(false, 5*time.Second)); err != nil || state != StateUnreachable {
		t.Fatalf("an anchor never seen is not waited for: %s %v", state, err)
	}

	f.set("")
	mine[9] = signed(t, key, 9, strings.Repeat("b", 64))
	if err := store.Publish(ctx, "m", mine[9], pub); err != nil {
		t.Fatal(err)
	}
	began = time.Now()
	if _, _, err := Start(ctx, opts(true, 5*time.Second)); !errors.Is(err, ErrBehind) {
		t.Fatalf("a ledger behind its anchor must be refused, got %v", err)
	}
	if time.Since(began) > time.Second {
		t.Fatalf("an anchor that answered was asked again: %s", time.Since(began))
	}
}
