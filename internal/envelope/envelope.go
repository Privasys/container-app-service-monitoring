// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package envelope seals and opens the signed envelope that the monitor's
// checkpoints (format v2) share with the verifiers' receipt log, so one
// auditor tool checks the signatures of both and dispatches on the tree.
//
// The rules (F5 plan section 4, monitor checkpoint v2 spec):
//
//  1. The label and the tree are fixed by the pin, never read from the
//     envelope. An envelope that names any other label or tree is refused.
//  2. A signature whose kid is not pinned fails the whole envelope, and
//     every pinned key must have exactly one signature (anti-stripping).
//     Whether a second signature is required comes from the pin alone.
//  3. The body is the exact signed bytes, base64. Nothing is
//     re-canonicalised before verifying.
//  4. A kid is SHA-256 of the SubjectPublicKeyInfo DER for Ed25519 and
//     ES256, and SHA-256 of the raw 1,952-byte public key for ML-DSA-65.
//  5. alg comes from a closed list: ed25519, es256 (P-256, SHA-256, raw
//     r||s, 64 bytes), ml-dsa-65 (pure, empty context).
//
// Every signature is over label || 0x00 || body.
package envelope

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
)

// Algorithms, the closed list.
const (
	AlgEd25519  = "ed25519"
	AlgES256    = "es256"
	AlgMLDSA65  = "ml-dsa-65"
	es256SigLen = 64
)

// Labels and tree names the monitor uses.
const (
	LabelCheckpointV2 = "privasys-monitor-checkpoint-sig-v2"
	LabelBundleV2     = "privasys-monitor-bundle-sig-v2"
	// TreeLedger is the immutable-ledger sparse Merkle tree plus its
	// lineage head chain.
	TreeLedger = "privasys-ledger-smt+head"
)

// Envelope is the signed wrapper.
type Envelope struct {
	Body       string      `json:"body"`
	Tree       string      `json:"tree"`
	Label      string      `json:"label"`
	Signatures []Signature `json:"signatures"`
}

// Signature is one signature in an envelope.
type Signature struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Sig string `json:"sig"`
}

// Signer produces one of an envelope's signatures.
type Signer interface {
	Alg() string
	Kid() string
	Sign(message []byte) ([]byte, error)
}

// Key is a pinned verification key.
type Key struct {
	Alg     string
	Ed25519 ed25519.PublicKey
	ES256   *ecdsa.PublicKey
	MLDSA   *mldsa.PublicKey
}

// Pin is what a verifier holds before it sees any envelope: the label and
// tree it expects and the keys, by kid, that must all have signed.
type Pin struct {
	Label string
	Tree  string
	Keys  map[string]Key
}

// NewPin builds a pin whose kids are computed from the keys themselves,
// so no kid can name a key it does not belong to.
func NewPin(label, tree string, keys ...Key) (Pin, error) {
	p := Pin{Label: label, Tree: tree, Keys: make(map[string]Key, len(keys))}
	for _, k := range keys {
		kid, err := KidOf(k)
		if err != nil {
			return Pin{}, err
		}
		if _, dup := p.Keys[kid]; dup {
			return Pin{}, fmt.Errorf("envelope: key %s is pinned twice", kid)
		}
		p.Keys[kid] = k
	}
	return p, nil
}

// KidOf computes a key's kid by the rule for its algorithm.
func KidOf(k Key) (string, error) {
	switch k.Alg {
	case AlgEd25519:
		if len(k.Ed25519) != ed25519.PublicKeySize {
			return "", errors.New("envelope: not an Ed25519 key")
		}
		return KidEd25519(k.Ed25519), nil
	case AlgES256:
		if k.ES256 == nil || k.ES256.Curve != elliptic.P256() {
			return "", errors.New("envelope: not a P-256 key")
		}
		return KidES256(k.ES256), nil
	case AlgMLDSA65:
		if k.MLDSA == nil || k.MLDSA.Parameters() != mldsa.MLDSA65() {
			return "", errors.New("envelope: not an ML-DSA-65 key")
		}
		return KidMLDSA65(k.MLDSA), nil
	}
	return "", fmt.Errorf("envelope: algorithm %q is not on the list", k.Alg)
}

// Message is the byte string every signature covers.
func Message(label string, body []byte) []byte {
	out := make([]byte, 0, len(label)+1+len(body))
	out = append(out, label...)
	out = append(out, 0)
	return append(out, body...)
}

// Seal signs body with every signer, in order.
func Seal(label, tree string, body []byte, signers ...Signer) (*Envelope, error) {
	if label == "" || tree == "" || len(signers) == 0 {
		return nil, errors.New("envelope: a label, a tree and at least one signer are required")
	}
	msg := Message(label, body)
	env := &Envelope{Body: base64.StdEncoding.EncodeToString(body), Tree: tree, Label: label}
	for _, s := range signers {
		sig, err := s.Sign(msg)
		if err != nil {
			return nil, fmt.Errorf("envelope: %s signature: %w", s.Alg(), err)
		}
		env.Signatures = append(env.Signatures, Signature{Alg: s.Alg(), Kid: s.Kid(), Sig: base64.StdEncoding.EncodeToString(sig)})
	}
	return env, nil
}

// Open checks an envelope against a pin and returns the signed body.
func Open(pin Pin, env *Envelope) ([]byte, error) {
	if env == nil {
		return nil, errors.New("envelope: missing")
	}
	if pin.Label == "" || pin.Tree == "" || len(pin.Keys) == 0 {
		return nil, errors.New("envelope: the pin names no label, tree or key")
	}
	// A pin built by hand could file a key under a kid that is not its
	// own; every kid is recomputed from its key before anything is trusted.
	for kid, key := range pin.Keys {
		got, err := KidOf(key)
		if err != nil {
			return nil, err
		}
		if got != kid {
			return nil, fmt.Errorf("envelope: the pin files key %s under kid %s", got, kid)
		}
	}
	if env.Label != pin.Label {
		return nil, fmt.Errorf("envelope: label %q is not the pinned %q", env.Label, pin.Label)
	}
	if env.Tree != pin.Tree {
		return nil, fmt.Errorf("envelope: tree %q is not the pinned %q", env.Tree, pin.Tree)
	}
	body, err := base64.StdEncoding.Strict().DecodeString(env.Body)
	if err != nil {
		return nil, fmt.Errorf("envelope: body: %w", err)
	}
	msg := Message(pin.Label, body)
	seen := make(map[string]bool, len(env.Signatures))
	for _, s := range env.Signatures {
		key, ok := pin.Keys[s.Kid]
		if !ok {
			return nil, fmt.Errorf("envelope: kid %s is not pinned", s.Kid)
		}
		if seen[s.Kid] {
			return nil, fmt.Errorf("envelope: kid %s signed twice", s.Kid)
		}
		seen[s.Kid] = true
		if s.Alg != key.Alg {
			return nil, fmt.Errorf("envelope: kid %s is pinned as %s, not %s", s.Kid, key.Alg, s.Alg)
		}
		sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if err != nil {
			return nil, fmt.Errorf("envelope: %s signature: %w", s.Alg, err)
		}
		if err := verify(key, msg, sig); err != nil {
			return nil, fmt.Errorf("envelope: %s signature by %s: %w", s.Alg, s.Kid, err)
		}
	}
	for kid := range pin.Keys {
		if !seen[kid] {
			return nil, fmt.Errorf("envelope: pinned kid %s did not sign", kid)
		}
	}
	return body, nil
}

func verify(key Key, msg, sig []byte) error {
	switch key.Alg {
	case AlgEd25519:
		if len(key.Ed25519) != ed25519.PublicKeySize {
			return errors.New("pinned key is not an Ed25519 key")
		}
		if !ed25519.Verify(key.Ed25519, msg, sig) {
			return errors.New("does not verify")
		}
	case AlgES256:
		if key.ES256 == nil || key.ES256.Curve != elliptic.P256() {
			return errors.New("pinned key is not a P-256 key")
		}
		if len(sig) != es256SigLen {
			return fmt.Errorf("is %d bytes, not %d", len(sig), es256SigLen)
		}
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		sum := sha256.Sum256(msg)
		if !ecdsa.Verify(key.ES256, sum[:], r, s) {
			return errors.New("does not verify")
		}
	case AlgMLDSA65:
		if key.MLDSA == nil || key.MLDSA.Parameters() != mldsa.MLDSA65() {
			return errors.New("pinned key is not an ML-DSA-65 key")
		}
		if err := mldsa.Verify(key.MLDSA, msg, sig, nil); err != nil {
			return errors.New("does not verify")
		}
	default:
		return fmt.Errorf("algorithm %q is not on the list", key.Alg)
	}
	return nil
}

// KidEd25519 is SHA-256 of the key's SubjectPublicKeyInfo DER, hex.
func KidEd25519(pub ed25519.PublicKey) string {
	return spkiKid(pub)
}

// KidES256 is SHA-256 of the key's SubjectPublicKeyInfo DER, hex.
func KidES256(pub *ecdsa.PublicKey) string {
	return spkiKid(pub)
}

// KidMLDSA65 is SHA-256 of the raw public key, hex: the value the
// attested certificate carries under OID 1.3.6.1.4.1.65230.5.4.4.
func KidMLDSA65(pub *mldsa.PublicKey) string {
	sum := sha256.Sum256(pub.Bytes())
	return hex.EncodeToString(sum[:])
}

func spkiKid(pub any) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		// Only reachable with a key type the list does not hold.
		panic("envelope: " + err.Error())
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// Ed25519Signer signs with an Ed25519 key.
type Ed25519Signer struct{ Key ed25519.PrivateKey }

func (s Ed25519Signer) Alg() string { return AlgEd25519 }
func (s Ed25519Signer) Kid() string { return KidEd25519(s.Key.Public().(ed25519.PublicKey)) }
func (s Ed25519Signer) Sign(m []byte) ([]byte, error) {
	return ed25519.Sign(s.Key, m), nil
}

// MLDSA65Signer signs with an ML-DSA-65 key, pure, empty context.
type MLDSA65Signer struct{ Key *mldsa.PrivateKey }

func (s MLDSA65Signer) Alg() string { return AlgMLDSA65 }
func (s MLDSA65Signer) Kid() string { return KidMLDSA65(s.Key.PublicKey()) }
func (s MLDSA65Signer) Sign(m []byte) ([]byte, error) {
	return s.Key.Sign(nil, m, nil)
}
