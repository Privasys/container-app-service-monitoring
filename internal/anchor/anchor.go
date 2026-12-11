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
// every call answers 404, which the monitor reads as "no anchor service": it
// logs at error level that rollback protection is not active, queues its
// checkpoints, and runs. Once the control plane has accepted a checkpoint,
// the ledger records it, and from then on a start that cannot read the
// anchor back is refused.
package anchor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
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

// -- starting -----------------------------------------------------------------

// Errors of the start check.
var (
	// ErrAnchorLost means the anchor was seen before and cannot be read now.
	ErrAnchorLost = errors.New("anchor: the control plane anchored this ledger's checkpoints before, and the anchor cannot be read now")
)

// StartOptions are what the start check needs.
type StartOptions struct {
	// Store is the anchor, or nil when no control plane is configured.
	Store    Store
	Instance string
	// Seen is whether the ledger recorded that the control plane accepted
	// one of its checkpoints.
	Seen  bool
	Local Local
	Log   *slog.Logger
	// Retry is how long, at most, a start whose anchor was seen before keeps
	// asking when the anchor cannot be read, before it refuses. Only a failed
	// read is asked again: an anchor that answers, with a checkpoint the
	// ledger is behind or beside, refuses at once. Zero asks once.
	Retry time.Duration
	// Attempt bounds each read; 20 seconds when zero.
	Attempt time.Duration
	// Pause is the first wait between reads, doubled up to 15 seconds;
	// 2 seconds when zero.
	Pause time.Duration
}

// State says whether rollback protection is active, for the logs and the
// census lines.
type State string

// States.
const (
	StateActive        State = "active"
	StateNoService     State = "not active (no anchor service)"
	StateNoPlane       State = "not active (no control plane)"
	StateUnreachable   State = "not active (the anchor could not be read)"
	StateRefused       State = "refused"
	StateSigningHalted State = "signing halted (the anchor refused a checkpoint as a fork)"
)

// Start checks the ledger against its anchor before the monitor runs.
//
// Once the control plane has accepted a checkpoint (Seen), any failure to
// read the anchor back refuses the start: no control plane, a 404, a
// network error, a 5xx, a timeout. Before that, the monitor runs without
// rollback protection, and the state says so; the control plane does not
// serve the endpoint yet, so this is where every monitor is today.
//
// A read that fails is asked again for up to o.Retry: a runtime still busy
// after a restart, or a control plane between two starts, delays the start
// rather than refusing it. Refusing later is the same outcome, so waiting
// weakens nothing: the monitor neither signs nor serves before Start
// returns.
//
// It returns the anchored record it read, so the caller records "seen" when
// the anchor already holds one of this ledger's checkpoints.
func Start(ctx context.Context, o StartOptions) (State, *Record, error) {
	if o.Store == nil {
		if o.Seen {
			return StateRefused, nil, fmt.Errorf("%w: no control plane is configured", ErrAnchorLost)
		}
		return StateNoPlane, nil, nil
	}
	rec, err := readLatest(ctx, o)
	switch {
	case err != nil && o.Seen:
		return StateRefused, nil, fmt.Errorf("%w: %v", ErrAnchorLost, err)
	case errors.Is(err, ErrUnavailable):
		o.Log.Error("ROLLBACK PROTECTION IS NOT ACTIVE: the control plane offers no anchor service, so the ledger is not checked against a checkpoint it published")
		return StateNoService, nil, nil
	case err != nil:
		o.Log.Error("ROLLBACK PROTECTION IS NOT ACTIVE: the anchor could not be read, and the control plane has never accepted a checkpoint of this ledger", "error", err)
		return StateUnreachable, nil, nil
	}
	if rec == nil && o.Seen {
		return StateRefused, nil, fmt.Errorf("%w: the anchor holds nothing for this instance", ErrAnchorLost)
	}
	if err := Check(o.Local, rec); err != nil {
		return StateRefused, rec, err
	}
	return StateActive, rec, nil
}

// readLatest reads the anchored record, asking again while the read fails,
// the anchor was seen before, and o.Retry allows.
func readLatest(ctx context.Context, o StartOptions) (*Record, error) {
	attempt := o.Attempt
	if attempt <= 0 {
		attempt = 20 * time.Second
	}
	pause := o.Pause
	if pause <= 0 {
		pause = 2 * time.Second
	}
	deadline := time.Now().Add(o.Retry)
	for tries := 1; ; tries++ {
		actx, cancel := context.WithTimeout(ctx, attempt)
		rec, err := o.Store.Latest(actx, o.Instance)
		cancel()
		if err == nil || !o.Seen || ctx.Err() != nil || time.Now().Add(pause).After(deadline) {
			if err == nil && tries > 1 && o.Log != nil {
				o.Log.Info("read the anchor after asking again", "tries", tries)
			}
			return rec, err
		}
		if o.Log != nil {
			o.Log.Warn("could not read the anchor; asking again before refusing the start",
				"error", err, "tries", tries, "until", deadline.UTC().Format(time.RFC3339))
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(pause):
		}
		pause = min(pause*2, 15*time.Second)
	}
}

// NewHTTP is the anchor at a control plane, which must be https.
func NewHTTP(base string, call Caller) (*HTTP, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("anchor: the control plane %q is not an https URL", base)
	}
	return &HTTP{Call: call}, nil
}

// -- publishing ---------------------------------------------------------------

// Publisher publishes checkpoints in the background, in order, each until it
// lands. A checkpoint signed before the anchor is known is queued, and so is
// every one while the anchor answers 404. A checkpoint the anchor refuses as
// a fork stops the publishing: OnFork is told (the process halts signing and
// pages), and nothing more is sent until the process starts again.
type Publisher struct {
	// RetryUnavailable is how long to wait before asking an anchor that
	// answered 404 again; ten minutes when zero.
	RetryUnavailable time.Duration
	// RetryFailed is how long to wait after any other failure; a minute
	// when zero.
	RetryFailed time.Duration

	mu          sync.Mutex
	store       Store
	instance    string
	key         ed25519.PublicKey
	log         *slog.Logger
	onFork      func(sc *model.SignedCheckpoint, err error)
	onPublished func(sc *model.SignedCheckpoint)
	queue       []*model.SignedCheckpoint
	last        uint64
	wake        chan struct{}
	unavailable bool
	forked      bool
}

// NewPublisher returns a publisher that queues until it is configured.
func NewPublisher(log *slog.Logger) *Publisher {
	return &Publisher{log: log, wake: make(chan struct{}, 1)}
}

// Configure sets where checkpoints go. onFork is told of a checkpoint the
// anchor refused; onPublished of each one it accepted.
func (p *Publisher) Configure(store Store, instance string, key ed25519.PublicKey,
	onFork func(*model.SignedCheckpoint, error), onPublished func(*model.SignedCheckpoint)) {
	p.mu.Lock()
	p.store, p.instance, p.key, p.onFork, p.onPublished = store, instance, key, onFork, onPublished
	p.mu.Unlock()
	p.poke()
}

// Add queues a checkpoint. It never blocks.
func (p *Publisher) Add(sc *model.SignedCheckpoint) {
	if p == nil || sc == nil {
		return
	}
	p.mu.Lock()
	if sc.Checkpoint.Version > p.last && !p.forked {
		p.queue = append(p.queue, sc)
		p.last = sc.Checkpoint.Version
	}
	p.mu.Unlock()
	p.poke()
}

func (p *Publisher) poke() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// Queued is how many checkpoints wait to be published.
func (p *Publisher) Queued() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.queue)
}

// Run publishes until ctx ends.
func (p *Publisher) Run(ctx context.Context) {
	for {
		wait := time.Duration(0)
		err := p.Flush(ctx)
		switch {
		case errors.Is(err, ErrUnavailable):
			wait = p.RetryUnavailable
			if wait <= 0 {
				wait = 10 * time.Minute
			}
		case err != nil:
			p.log.Error("could not publish a checkpoint to the anchor; it is tried again", "error", err)
			wait = p.RetryFailed
			if wait <= 0 {
				wait = time.Minute
			}
		}
		if wait > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-p.wake:
		}
	}
}

// Flush publishes what is queued, oldest first. A 404 keeps the queue as it
// is, for when the anchor exists.
func (p *Publisher) Flush(ctx context.Context) error {
	for {
		p.mu.Lock()
		store, instance, key := p.store, p.instance, p.key
		onFork, onPublished := p.onFork, p.onPublished
		if store == nil || p.forked || len(p.queue) == 0 {
			p.mu.Unlock()
			return nil
		}
		sc := p.queue[0]
		p.mu.Unlock()
		err := store.Publish(ctx, instance, sc, key)
		switch {
		case errors.Is(err, ErrUnavailable):
			p.mu.Lock()
			if !p.unavailable {
				p.log.Error("ROLLBACK PROTECTION IS NOT ACTIVE: the control plane offers no anchor service; checkpoints are queued until it does",
					"queued", len(p.queue))
			}
			p.unavailable = true
			p.mu.Unlock()
			return err
		case errors.Is(err, ErrFork):
			p.log.Error("THE ANCHOR REFUSED A CHECKPOINT AS A FORK: it holds a different checkpoint for this version, or a later one; signing stops until an operator acts",
				"version", sc.Checkpoint.Version, "root", sc.Checkpoint.Root, "error", err)
			p.mu.Lock()
			p.forked = true
			p.queue = nil
			p.mu.Unlock()
			if onFork != nil {
				onFork(sc, err)
			}
			return nil
		case err != nil:
			return err
		}
		p.mu.Lock()
		p.unavailable = false
		p.queue = p.queue[1:]
		p.mu.Unlock()
		if onPublished != nil {
			onPublished(sc)
		}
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

// HTTPSCaller calls the anchor endpoint at an https base URL with a client
// of the caller's choosing. It refuses any other scheme: the anchor is what
// a rollback is checked against, and it is not read in the clear.
func HTTPSCaller(base string, client *http.Client) (Caller, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("anchor: %q is not an https URL", base)
	}
	base = strings.TrimRight(base, "/")
	return func(ctx context.Context, method, path string, body, out any) (int, error) {
		var rdr io.Reader
		if body != nil {
			raw, err := json.Marshal(body)
			if err != nil {
				return 0, err
			}
			rdr = bytes.NewReader(raw)
		}
		req, err := http.NewRequestWithContext(ctx, method, base+path, rdr)
		if err != nil {
			return 0, err
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode/100 != 2 {
			return resp.StatusCode, fmt.Errorf("anchor: %s %s answered %d", method, path, resp.StatusCode)
		}
		if out != nil {
			if err := json.Unmarshal(raw, out); err != nil {
				return resp.StatusCode, err
			}
		}
		return resp.StatusCode, nil
	}, nil
}

// CompareLatest is the reader's side of the anchor: the monitor's latest
// checkpoint, as the monitor serves it, against the latest the control plane
// holds. An anchor ahead of the monitor, or holding another checkpoint at
// the same version, means the monitor is serving an older or a different
// history: a rollback the monitor itself could not see (a volume restored to
// before the anchor was first seen, with the anchor unreachable at start).
// An anchor behind the monitor is publishing lag, not a failure.
func CompareLatest(latest *model.SignedCheckpoint, anchored *Record) error {
	if anchored == nil {
		return nil
	}
	if latest == nil {
		return fmt.Errorf("%w: the monitor serves no checkpoint, the anchor holds version %d", ErrBehind, anchored.Checkpoint.Checkpoint.Version)
	}
	a, m := anchored.Checkpoint.Checkpoint, latest.Checkpoint
	switch {
	case a.Version > m.Version:
		return fmt.Errorf("%w: the anchor holds version %d (root %s), the monitor's latest checkpoint is version %d", ErrBehind, a.Version, a.Root, m.Version)
	case a.Version == m.Version && !checkpoint.SameCheckpoint(&a, &m):
		return fmt.Errorf("%w: at version %d the anchor holds root %s, the monitor %s", ErrFork, a.Version, a.Root, m.Root)
	}
	return nil
}
