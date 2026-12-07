// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Privasys/container-app-service-monitoring/internal/checkpoint"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// A key is used only once it is confirmed: by a fingerprint the reader holds,
// or by the anchor, whose checkpoint must verify under it.
func TestTheKeyIsConfirmedBeforeItIsUsed(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	sum := sha256.Sum256(pub)
	fp := hex.EncodeToString(sum[:])
	if c, err := confirmKey(pub, keySources{Fingerprint: fp}); err != nil || !c.ok {
		t.Fatalf("the right fingerprint: %+v %v", c, err)
	}
	if c, _ := confirmKey(pub, keySources{Fingerprint: "00"}); c.ok {
		t.Fatal("a wrong fingerprint confirmed the key")
	}
	if _, err := confirmKey(pub, keySources{}); err == nil {
		t.Fatal("a key with nothing to confirm it was used")
	}
	if c, _ := confirmKey(pub, keySources{Unconfirmed: true}); c.ok {
		t.Fatal("an unconfirmed key must say so")
	}
	sc, _ := checkpoint.Sign(priv, "k", model.Checkpoint{Instance: "m", Version: 3, Root: "ab"})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"anchor": map[string]any{"checkpoint": sc, "key_sha256": fp}})
	}))
	defer srv.Close()
	anchorClient = srv.Client()
	if _, err := confirmKey(pub, keySources{Anchor: "http" + srv.URL[len("https"):]}); err == nil {
		t.Fatal("an anchor over plain HTTP was used")
	}
	if c, err := confirmKey(pub, keySources{Anchor: srv.URL}); err != nil || !c.ok {
		t.Fatalf("the anchor: %+v %v", c, err)
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if _, err := confirmKey(other, keySources{Anchor: srv.URL}); err == nil {
		t.Fatal("an anchor whose checkpoint does not verify under the key confirmed it")
	}
}

// An attested certificate confirms nothing unless its quote is verified and
// it carries the monitor's own app id and build: any app can put a
// fingerprint in its own certificate.
func TestAnAttestedKeyNeedsTheQuoteAndTheMonitorsIdentity(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	_, err := confirmKey(pub, keySources{Attest: "monitor.example", AppID: "0f2c1d9e-3b4a-4c5d-8e6f-7a8b9c0d1e2f", ImageDigest: strings.Repeat("ab", 32)})
	if err == nil || !strings.Contains(err.Error(), "quote not verified") {
		t.Fatalf("without an attestation server: %v", err)
	}
	_, err = confirmKey(pub, keySources{Attest: "monitor.example", AttestationServer: "https://as.example", ImageDigest: strings.Repeat("ab", 32)})
	if err == nil || !strings.Contains(err.Error(), "--app-id") {
		t.Fatalf("without the monitor's app id: %v", err)
	}
	_, err = confirmKey(pub, keySources{Attest: "monitor.example", AttestationServer: "https://as.example", AppID: "0f2c1d9e-3b4a-4c5d-8e6f-7a8b9c0d1e2f"})
	if err == nil || !strings.Contains(err.Error(), "build") {
		t.Fatalf("without the monitor's build: %v", err)
	}
}

// With an anchor, the newest checkpoint the monitor served is compared with
// the anchor's: an anchor ahead of it is a rollback the reader catches.
func TestTheChainIsComparedWithTheAnchor(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	sc, _ := checkpoint.Sign(priv, "k", model.Checkpoint{Instance: "m", Version: 9, Root: "cd"})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"anchor": map[string]any{"checkpoint": sc}})
	}))
	defer srv.Close()
	anchorClient = srv.Client()
	older, _ := checkpoint.Sign(priv, "k", model.Checkpoint{Instance: "m", Version: 5, Root: "ab"})
	if c := anchorCheck(older, srv.URL, pub); c.ok {
		t.Fatal("a monitor behind its anchor passed")
	}
	if c := anchorCheck(sc, srv.URL, pub); !c.ok {
		t.Fatalf("a monitor at its anchor failed: %s", c.detail)
	}
}

// A bundle read after its checkpoint is open, not a pass and not a failure;
// one read before it is a failure.
func TestABundleReadAfterItsCheckpointIsOpen(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	sc, _ := checkpoint.Sign(priv, "k", model.Checkpoint{Version: 5, Root: "ab"})
	b := &model.EvidenceBundle{Version: 6, Root: "cd", Checkpoint: sc}
	if c := anchorOutcome(b, pub); !c.open || c.ok || c.failed() {
		t.Fatalf("a bundle read after its checkpoint: %+v", c)
	}
	b.Version = 4
	if c := anchorOutcome(b, pub); !c.failed() {
		t.Fatalf("a bundle read before its checkpoint did not fail: %+v", c)
	}
	b.Version, b.Root = 5, "ab"
	if c := anchorOutcome(b, pub); !c.ok || c.open {
		t.Fatalf("a bundle at its checkpoint: %+v", c)
	}
}
