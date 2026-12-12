// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package keys

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// TestCheckpointMLDSAKnownAnswer pins the derivation: a fixed master must
// always give the same ML-DSA-65 public key. A change here changes the
// key every monitor holds, so the pin on every anchor would break.
func TestCheckpointMLDSAKnownAnswer(t *testing.T) {
	var m Material
	for i := range m.Master {
		m.Master[i] = byte(i)
	}
	k, err := m.CheckpointMLDSA()
	if err != nil {
		t.Fatal(err)
	}
	pub := k.PublicKey().Bytes()
	if len(pub) != 1952 {
		t.Fatalf("public key is %d bytes", len(pub))
	}
	sum := sha256.Sum256(pub)
	const want = "e192d5adfc36fa73db81f3f87179f4f9d90ab00d8dbaa6e8e8f0dbd70955575d"
	if got := hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("SHA-256 of the public key for master 00..1f is %s, want %s", got, want)
	}
	// Not the clock key's derivation, nor the same seed.
	clock, _ := m.ClockKey()
	if hex.EncodeToString(clock.Seed()) == hex.EncodeToString(k.Bytes()) {
		t.Fatal("the ML-DSA seed equals the clock key seed")
	}
}
