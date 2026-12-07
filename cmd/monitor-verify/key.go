// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"enclave-os-mini/clients/go/ratls"

	"github.com/Privasys/container-app-service-monitoring/internal/checkpoint"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// signingKeyOID carries SHA-256 of the monitor's signing key in its attested
// certificate.
const signingKeyOID = "1.3.6.1.4.1.65230.5.4.1"

// keySources are where a key may be confirmed from.
type keySources struct {
	Attest            string
	AttestationServer string
	AttestationToken  string
	AllowDebug        bool
	Anchor            string
	Fingerprint       string
	Unconfirmed       bool
}

// confirmKey checks that a verification key is the monitor's: its SHA-256
// is what the monitor's attested certificate carries, or what the anchor
// holds, or what the reader obtained themselves. A key fetched over plain
// HTTP is never trusted on its own.
func confirmKey(pub ed25519.PublicKey, src keySources) (check, error) {
	sum := sha256.Sum256(pub)
	have := hex.EncodeToString(sum[:])
	switch {
	case src.Fingerprint != "":
		if !strings.EqualFold(strings.TrimSpace(src.Fingerprint), have) {
			return fault("key", "the key is not the one whose fingerprint you gave"), nil
		}
		return pass("key", "the key has the fingerprint you gave"), nil
	case src.Anchor != "":
		want, err := anchorFingerprint(src.Anchor, pub)
		if err != nil {
			return check{}, err
		}
		if want != have {
			return fault("key", "the anchor names another key: "+want), nil
		}
		return pass("key", "the key is the one the anchor holds for the monitor"), nil
	case src.Attest != "":
		want, err := attestedFingerprint(src)
		if err != nil {
			return check{}, err
		}
		if want != have {
			return fault("key", "the monitor's attested certificate names another key: "+want), nil
		}
		detail := "the key is the one the monitor's attested certificate names"
		if src.AttestationServer == "" {
			detail += " (the quote was not verified by an attestation server: pass --attestation-server)"
		}
		return pass("key", detail), nil
	case src.Unconfirmed:
		return fault("key", "the key was not confirmed against the attested certificate or the anchor"), nil
	}
	return check{}, errors.New("the key must be confirmed: --attest, --anchor or --key-sha256 (or --unconfirmed-key to see the rest anyway)")
}

// anchorFingerprint reads the anchor the control plane holds for the monitor,
// checks its checkpoint verifies under the key, and returns the fingerprint
// it names.
func anchorFingerprint(url string, pub ed25519.PublicKey) (string, error) {
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return "", fmt.Errorf("the anchor: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the anchor answered %d", resp.StatusCode)
	}
	var doc struct {
		Anchor *struct {
			Checkpoint model.SignedCheckpoint `json:"checkpoint"`
			KeySHA256  string                 `json:"key_sha256"`
		} `json:"anchor"`
	}
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&doc); err != nil {
		return "", fmt.Errorf("the anchor: %w", err)
	}
	if doc.Anchor == nil {
		return "", errors.New("the anchor holds nothing for the monitor yet")
	}
	if err := checkpoint.VerifyCheckpoint(pub, &doc.Anchor.Checkpoint); err != nil {
		return "", fmt.Errorf("the anchored checkpoint does not verify under the key: %w", err)
	}
	return strings.ToLower(doc.Anchor.KeySHA256), nil
}

// attestedFingerprint opens an RA-TLS connection to the monitor in challenge
// mode and reads the signing key's fingerprint from its verified
// certificate.
func attestedFingerprint(src keySources) (string, error) {
	host, port := src.Attest, 443
	if h, p, err := net.SplitHostPort(src.Attest); err == nil {
		host = h
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	}
	cli, err := ratls.Connect(host, port, &ratls.Options{ServerName: host, Timeout: 20 * time.Second, Attestation: ratls.AttestationChallenge})
	if err != nil {
		return "", fmt.Errorf("could not open an attested connection to the monitor: %w", err)
	}
	defer cli.Close()
	policy := &ratls.VerificationPolicy{TEE: ratls.TeeTypeTDX, AllowDebugImages: src.AllowDebug}
	if src.AttestationServer != "" {
		policy.QuoteVerification = &ratls.QuoteVerificationConfig{Endpoint: src.AttestationServer, Token: src.AttestationToken}
	}
	info, err := cli.VerifyCertificate(policy)
	if err != nil {
		return "", fmt.Errorf("the monitor's attestation did not verify: %w", err)
	}
	for _, ext := range info.CustomOids {
		if ext.OID == signingKeyOID {
			return hex.EncodeToString(ext.Value), nil
		}
	}
	return "", errors.New("the monitor's attested certificate carries no signing key")
}
