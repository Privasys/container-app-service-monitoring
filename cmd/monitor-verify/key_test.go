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
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"anchor": map[string]any{"checkpoint": sc, "key_sha256": fp}})
	}))
	defer srv.Close()
	if c, err := confirmKey(pub, keySources{Anchor: srv.URL}); err != nil || !c.ok {
		t.Fatalf("the anchor: %+v %v", c, err)
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if _, err := confirmKey(other, keySources{Anchor: srv.URL}); err == nil {
		t.Fatal("an anchor whose checkpoint does not verify under the key confirmed it")
	}
}
