// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package anchor keeps the monitor's signed checkpoints somewhere it does
// not control: the control plane. Each checkpoint the monitor signs is
// published there; on start, the monitor reads back the latest one and
// refuses to run if its own ledger is behind it (a rollback to an older
// copy of its storage) or holds a different checkpoint at that version (a
// fork). The control plane refuses a second, different checkpoint for a
// version it already holds.
//
// The control plane does not offer the endpoint yet. The monitor's side is
// built against the Store interface below, and the HTTP client speaks the
// endpoint docs/operations.md specifies; until the control plane serves it,
// every call answers 404, which the monitor reads as "no anchor service",
// logs, and carries on as before.
package anchor

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/checkpoint"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// Record is a checkpoint as the control plane holds it.
type Record struct {
	Checkpoint model.SignedCheckpoint `json:"checkpoint"`
	// KeySHA256 is SHA-256 of the key the checkpoint verifies under, hex:
	// the value the monitor's attested certificate carries under OID
	// 1.3.6.1.4.1.65230.5.4.1.
	KeySHA256  string `json:"key_sha256"`
	ReceivedAt int64  `json:"received_at,omitempty"`
}

// Store is where checkpoints are anchored.
type Store interface {
	// Publish anchors a checkpoint. ErrFork is returned when a different
	// checkpoint is anchored for its version.
	Publish(ctx context.Context, instance string, sc *model.SignedCheckpoint, publicKey ed25519.PublicKey) error
	// Latest is the newest checkpoint anchored for an instance, or nil.
	Latest(ctx context.Context, instance string) (*Record, error)
}

// Errors.
var (
	// ErrUnavailable means the control plane offers no anchor service.
	ErrUnavailable = errors.New("anchor: the control plane offers no anchor service")
	// ErrBehind means the ledger is older than a checkpoint it published.
	ErrBehind = errors.New("anchor: the ledger is behind the checkpoint it published")
	// ErrFork means the anchored checkpoint is not this ledger's.
	ErrFork = errors.New("anchor: the anchored checkpoint is not this ledger's history")
)

// Local is what Check needs of the ledger.
type Local struct {
	// Version is the ledger's live version.
	Version uint64
	// CheckpointAt returns the checkpoint the monitor signed at a version,
	// or nil when it signed none there.
	CheckpointAt func(version uint64) (*model.SignedCheckpoint, error)
	// PublicKey is the key the monitor signs with.
	PublicKey ed25519.PublicKey
}

// Check compares the ledger with the latest anchored checkpoint. A ledger
// that is behind it, or that holds another checkpoint at its version, is
// refused: carrying on would sign a second history for versions the anchor
// already holds one for. An anchored checkpoint that does not verify under
// the monitor's own key is refused too.
func Check(local Local, anchored *Record) error {
	if anchored == nil {
		return nil
	}
	sc := &anchored.Checkpoint
	if err := checkpoint.VerifyCheckpoint(local.PublicKey, sc); err != nil {
		return fmt.Errorf("%w: the anchored checkpoint does not verify under this monitor's key: %v", ErrFork, err)
	}
	if want := Fingerprint(local.PublicKey); anchored.KeySHA256 != "" && anchored.KeySHA256 != want {
		return fmt.Errorf("%w: the anchor names key %s, this monitor signs with %s", ErrFork, anchored.KeySHA256, want)
	}
	v := sc.Checkpoint.Version
	if v > local.Version {
		return fmt.Errorf("%w: the anchored checkpoint is at version %d (root %s), the ledger at %d",
			ErrBehind, v, sc.Checkpoint.Root, local.Version)
	}
	mine, err := local.CheckpointAt(v)
	if err != nil {
		return err
	}
	if mine == nil {
		return fmt.Errorf("%w: the ledger holds no checkpoint at version %d, which the anchor holds", ErrFork, v)
	}
	if !checkpoint.SameCheckpoint(&mine.Checkpoint, &sc.Checkpoint) {
		return fmt.Errorf("%w: at version %d the anchor holds root %s, the ledger %s", ErrFork, v, sc.Checkpoint.Root, mine.Checkpoint.Root)
	}
	return nil
}

// Fingerprint is SHA-256 of a public key, hex: what the attested
// certificate carries for the signing key.
func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// -- publishing ---------------------------------------------------------------

// Publisher publishes checkpoints in the background, in order, each until it
// lands. A checkpoint the anchor refuses as a fork is logged as the alarm it
// is, and dropped.
type Publisher struct {
	Store    Store
	Instance string
	Key      ed25519.PublicKey
	Log      *slog.Logger
	// OnFork is told when the anchor refuses a checkpoint as a fork.
	OnFork func(sc *model.SignedCheckpoint, err error)

	mu          sync.Mutex
	queue       []*model.SignedCheckpoint
	last        uint64
	wake        chan struct{}
	unavailable bool
}

// Add queues a checkpoint. It never blocks.
func (p *Publisher) Add(sc *model.SignedCheckpoint) {
	if p == nil || sc == nil {
		return
	}
	p.mu.Lock()
	if sc.Checkpoint.Version > p.last {
		p.queue = append(p.queue, sc)
		p.last = sc.Checkpoint.Version
	}
	if p.wake == nil {
		p.wake = make(chan struct{}, 1)
	}
	wake := p.wake
	p.mu.Unlock()
	select {
	case wake <- struct{}{}:
	default:
	}
}

// Run publishes until ctx ends.
func (p *Publisher) Run(ctx context.Context) {
	p.mu.Lock()
	if p.wake == nil {
		p.wake = make(chan struct{}, 1)
	}
	wake := p.wake
	p.mu.Unlock()
	retry := time.Minute
	for {
		if err := p.Flush(ctx); err != nil && !errors.Is(err, ErrUnavailable) {
			p.Log.Error("could not publish a checkpoint to the anchor; it is tried again", "error", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(retry):
			}
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-wake:
		}
	}
}

// Flush publishes what is queued, oldest first.
func (p *Publisher) Flush(ctx context.Context) error {
	for {
		p.mu.Lock()
		if len(p.queue) == 0 {
			p.mu.Unlock()
			return nil
		}
		sc := p.queue[0]
		p.mu.Unlock()
		err := p.Store.Publish(ctx, p.Instance, sc, p.Key)
		switch {
		case errors.Is(err, ErrUnavailable):
			p.mu.Lock()
			if !p.unavailable {
				p.Log.Warn("the control plane offers no anchor service yet; checkpoints are not anchored")
			}
			p.unavailable = true
			p.queue = nil
			p.mu.Unlock()
			return err
		case errors.Is(err, ErrFork):
			p.Log.Error("THE ANCHOR REFUSED A CHECKPOINT AS A FORK: it holds a different checkpoint for this version",
				"version", sc.Checkpoint.Version, "root", sc.Checkpoint.Root, "error", err)
			if p.OnFork != nil {
				p.OnFork(sc, err)
			}
		case err != nil:
			return err
		}
		p.mu.Lock()
		p.queue = p.queue[1:]
		p.mu.Unlock()
	}
}

// -- the control plane's endpoint --------------------------------------------

// Caller makes an authenticated call to the control plane, as the attested
// app the monitor is, and decodes a JSON answer into out. It returns the
// status code.
type Caller func(ctx context.Context, method, path string, body, out any) (int, error)

// HTTP is the Store the control plane serves, at the endpoint
// docs/operations.md specifies:
//
//	POST /api/v1/platform/monitor/checkpoints        {"instance", "checkpoint", "public_key"}
//	GET  /api/v1/platform/monitor/checkpoints/latest?instance=NAME
type HTTP struct {
	Call Caller
}

const checkpointsPath = "/api/v1/platform/monitor/checkpoints"

// Publish implements Store.
func (h *HTTP) Publish(ctx context.Context, instance string, sc *model.SignedCheckpoint, pub ed25519.PublicKey) error {
	status, err := h.Call(ctx, http.MethodPost, checkpointsPath, map[string]any{
		"instance": instance, "checkpoint": sc, "public_key": base64.StdEncoding.EncodeToString(pub),
	}, nil)
	switch {
	case status == http.StatusNotFound || status == http.StatusMethodNotAllowed:
		return ErrUnavailable
	case status == http.StatusConflict:
		return fmt.Errorf("%w: %v", ErrFork, err)
	}
	return err
}

// Latest implements Store.
func (h *HTTP) Latest(ctx context.Context, instance string) (*Record, error) {
	var out struct {
		Record *Record `json:"anchor"`
	}
	status, err := h.Call(ctx, http.MethodGet, checkpointsPath+"/latest?instance="+url.QueryEscape(instance), nil, &out)
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
		return nil, ErrUnavailable
	}
	if err != nil {
		return nil, err
	}
	return out.Record, nil
}
