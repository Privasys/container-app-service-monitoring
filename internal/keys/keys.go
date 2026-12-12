// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package keys manages the key material the register keeps on its
// sealed volume.
//
// The volume's LUKS key is released at boot only to a measurement the
// app owner has approved, so what is written here is readable only by
// an approved build of this register on this machine. Two secrets live
// here: the master secret, from which the operational data-encryption
// key wrapper is derived, and the checkpoint signing key, which is what
// lets a customer hold externally verifiable evidence of the
// register's state.
//
// The ledger commitment key is deliberately not one of them by default.
// It is delivered through the attested configure call and held in
// memory; what is written to the volume is only a check value, so a
// restart can tell a wrong key from a corrupt store instead of opening
// one over the other.
package keys

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Material is the register's sealed key material.
type Material struct {
	// Master is the sealed master secret.
	Master [32]byte
	// Signer signs root checkpoints and evidence bundles.
	Signer ed25519.PrivateKey
	// KeyID is SHA-256 of the public signing key, hex encoded.
	KeyID string
	// Dir is the directory the material lives in.
	Dir string
}

// PublicKey returns the checkpoint verification key.
func (m *Material) PublicKey() ed25519.PublicKey {
	return m.Signer.Public().(ed25519.PublicKey)
}

// Load reads the key material from dir, generating anything that is not
// there yet. A fresh register generates both secrets on first boot; a
// restarted one finds them where the previous boot left them.
func Load(dir string) (*Material, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	m := &Material{Dir: dir}

	master, err := loadOrCreate(filepath.Join(dir, "master.key"), 32)
	if err != nil {
		return nil, err
	}
	copy(m.Master[:], master)

	seed, err := loadOrCreate(filepath.Join(dir, "checkpoint.ed25519"), ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	m.Signer = ed25519.NewKeyFromSeed(seed)
	sum := sha256.Sum256(m.PublicKey())
	m.KeyID = hex.EncodeToString(sum[:])
	return m, nil
}

func loadOrCreate(path string, size int) ([]byte, error) {
	buf, err := os.ReadFile(path)
	switch {
	case err == nil:
		if len(buf) != size {
			return nil, fmt.Errorf("keys: %s is %d bytes, expected %d", filepath.Base(path), len(buf), size)
		}
		return buf, nil
	case errors.Is(err, os.ErrNotExist):
		buf = make([]byte, size)
		if _, err := rand.Read(buf); err != nil {
			return nil, fmt.Errorf("keys: generate %s: %w", filepath.Base(path), err)
		}
		if err := os.WriteFile(path, buf, 0o600); err != nil {
			return nil, fmt.Errorf("keys: write %s: %w", filepath.Base(path), err)
		}
		return buf, nil
	default:
		return nil, fmt.Errorf("keys: read %s: %w", filepath.Base(path), err)
	}
}

// Commitment-key sources, reported at /api/v1/health so an operator can
// see at a glance whether the register is holding its own key or being
// given one.
const (
	// SourceDelivered means the key arrived through the attested
	// configure call and exists only in memory.
	SourceDelivered = "delivered"
	// SourceDerived means the register derived the key from its own
	// sealed master secret. Convenient, and the right answer for a
	// single-custodian deployment, but the key is then only as separate
	// from the data as the volume is.
	SourceDerived = "derived"
)

// CommitmentKey resolves the ledger commitment key. When delivered is
// nil the key is derived from the master secret. Either way the result
// is checked against the value the store was created with, so a
// register never opens a store with the wrong key and reports the
// resulting mismatch as corruption.
func (m *Material) CommitmentKey(delivered *[32]byte) (ck [32]byte, source string, err error) {
	if delivered != nil {
		ck, source = *delivered, SourceDelivered
	} else {
		source = SourceDerived
		derived, dErr := hkdf.Key(sha256.New, m.Master[:], nil, "monitor/commitment-key/v1", 32)
		if dErr != nil {
			return ck, source, fmt.Errorf("keys: derive commitment key: %w", dErr)
		}
		copy(ck[:], derived)
	}
	if err := m.checkCommitmentKey(ck); err != nil {
		return ck, source, err
	}
	return ck, source, nil
}

// ClockKey derives the key the platform clock signs its floors and its
// incident receipts with.
//
// It is derived from the sealed master secret rather than generated
// beside it, the way the commitment key is: the same approved build on
// the same volume always comes back with the same key, so the runtimes
// that pinned it keep accepting it across a restart, and a different
// build cannot hold it. It is a separate key from the report signing
// key on purpose. A floor is a short, unauthenticated-looking message
// sent to every enclave of a fleet, and nothing about it should be
// usable as a signature over a report.
func (m *Material) ClockKey() (ed25519.PrivateKey, error) {
	seed, err := hkdf.Key(sha256.New, m.Master[:], nil, "monitor/clock-key/v1", ed25519.SeedSize)
	if err != nil {
		return nil, fmt.Errorf("keys: derive clock key: %w", err)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// CheckpointMLDSALabel is the HKDF info label the checkpoint ML-DSA-65
// seed is derived under. It is registered with the key-derivation labels
// of the signature profile, beside "monitor/clock-key/v1", so no other
// key is ever derived from the master under the same label.
const CheckpointMLDSALabel = "privasys-monitor-checkpoint-mldsa65-v1"

// CheckpointMLDSA derives the ML-DSA-65 key that signs checkpoints and
// evidence bundles next to the Ed25519 key (checkpoint format v2).
//
// It is derived from the sealed master rather than generated beside it.
// The master and the Ed25519 key live on the same volume and are lost
// together, so the root of trust does not change, and the same approved
// build on the same volume always comes back with the same key.
func (m *Material) CheckpointMLDSA() (*mldsa.PrivateKey, error) {
	seed, err := hkdf.Key(sha256.New, m.Master[:], nil, CheckpointMLDSALabel, mldsa.PrivateKeySize)
	if err != nil {
		return nil, fmt.Errorf("keys: derive checkpoint ML-DSA key: %w", err)
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
}

// checkCommitmentKey records, and thereafter enforces, which key this
// store belongs to.
func (m *Material) checkCommitmentKey(ck [32]byte) error {
	return checkKeyFile(filepath.Join(m.Dir, "ck.check"), ck)
}

// Fingerprint is the value committed to the RA-TLS leaf so a verifying
// client can confirm the register was given exactly the commitment key
// the deployer delivered, without the key itself ever leaving the
// enclave.
func Fingerprint(ck [32]byte) []byte {
	sum := sha256.Sum256(append([]byte("monitor/ck-fingerprint/v1"), ck[:]...))
	return sum[:]
}

// TenantKeys are the keys of one tenant's record and credential vault.
type TenantKeys struct {
	// Commitment opens the tenant's ledger.
	Commitment [32]byte
	// Vault seals the tenant's credentials.
	Vault [32]byte
}

// TenantKeys derives the keys of one tenant from the sealed master
// secret, and checks the commitment key against the one the tenant's
// store was created with.
//
// Each tenant gets keys of its own rather than sharing the instance's,
// so nothing written for one app opens under another app's key: a
// credential one team delivered cannot be unsealed by a journey that
// belongs to somebody else, even through a bug that confused the two.
// The derivation is deterministic, so the same approved build on the
// same volume reopens every tenant after a restart without anything
// being delivered. The check value is written in dir, beside the
// tenant's record.
func (m *Material) TenantKeys(tenant, dir string) (*TenantKeys, error) {
	if tenant == "" {
		return nil, errors.New("keys: a tenant key needs a tenant")
	}
	out := &TenantKeys{}
	for _, k := range []struct {
		label string
		dst   *[32]byte
	}{
		{"commitment-key", &out.Commitment},
		{"vault-key", &out.Vault},
	} {
		derived, err := hkdf.Key(sha256.New, m.Master[:], nil, "monitor/tenant/"+tenant+"/"+k.label+"/v1", 32)
		if err != nil {
			return nil, fmt.Errorf("keys: derive %s for tenant %s: %w", k.label, tenant, err)
		}
		copy(k.dst[:], derived)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	if err := checkKeyFile(filepath.Join(dir, "ck.check"), out.Commitment); err != nil {
		return nil, err
	}
	return out, nil
}

// checkKeyFile records, and thereafter enforces, which commitment key a
// store belongs to.
func checkKeyFile(path string, ck [32]byte) error {
	mac := hmac.New(sha256.New, ck[:])
	mac.Write([]byte("monitor/ck-check/v1"))
	want := mac.Sum(nil)
	have, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return os.WriteFile(path, want, 0o600)
	case err != nil:
		return fmt.Errorf("keys: read commitment-key check: %w", err)
	}
	if subtle.ConstantTimeCompare(have, want) != 1 {
		return errors.New("keys: the commitment key does not match the one this store was created with; " +
			"the store is intact, the key is wrong")
	}
	return nil
}
