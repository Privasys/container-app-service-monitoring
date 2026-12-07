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

	"github.com/Privasys/container-app-service-monitoring/internal/anchor"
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
	// AppID and ImageDigest are the monitor's own identity, which the
	// certificate must carry: the runtime sets both, an app cannot.
	AppID        string
	ImageDigest  string
	ControlPlane string
	Anchor       string
	Fingerprint  string
	Unconfirmed  bool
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
		if !strings.HasPrefix(strings.ToLower(src.Anchor), "https://") {
			return check{}, errors.New("--anchor must be an https URL")
		}
		want, err := anchorFingerprint(src.Anchor, pub)
		if err != nil {
			return check{}, err
		}
		if want != have {
			return fault("key", "the anchor names another key: "+want), nil
		}
		return pass("key", "the key is the one the anchor holds for the monitor"), nil
	case src.Attest != "":
		want, err := attestedFingerprint(&src)
		if err != nil {
			return check{}, err
		}
		if want != have {
			return fault("key", "the monitor's attested certificate names another key: "+want), nil
		}
		return pass("key", fmt.Sprintf("the key is the one the attested certificate of app %s, build %s, names", src.AppID, src.ImageDigest)), nil
	case src.Unconfirmed:
		return fault("key", "the key was not confirmed against the attested certificate or the anchor"), nil
	}
	return check{}, errors.New("the key must be confirmed: --attest, --anchor or --key-sha256 (or --unconfirmed-key to see the rest anyway)")
}

// anchorClient fetches the anchor; tests replace it.
var anchorClient = &http.Client{Timeout: 20 * time.Second}

// anchorFingerprint reads the anchor the control plane holds for the monitor,
// checks its checkpoint verifies under the key, and returns the fingerprint
// it names.
func anchorFingerprint(url string, pub ed25519.PublicKey) (string, error) {
	rec, err := fetchAnchor(url, pub)
	if err != nil {
		return "", err
	}
	return strings.ToLower(rec.KeySHA256), nil
}

// fetchAnchor reads the anchor the control plane holds for the monitor, over
// https, and checks its checkpoint verifies under the key.
func fetchAnchor(url string, pub ed25519.PublicKey) (*anchor.Record, error) {
	if !strings.HasPrefix(strings.ToLower(url), "https://") {
		return nil, errors.New("--anchor must be an https URL")
	}
	resp, err := anchorClient.Get(url)
	if err != nil {
		return nil, fmt.Errorf("the anchor: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the anchor answered %d", resp.StatusCode)
	}
	var doc struct {
		Anchor *anchor.Record `json:"anchor"`
	}
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("the anchor: %w", err)
	}
	if doc.Anchor == nil {
		return nil, errors.New("the anchor holds nothing for the monitor yet")
	}
	if err := checkpoint.VerifyCheckpoint(pub, &doc.Anchor.Checkpoint); err != nil {
		return nil, fmt.Errorf("the anchored checkpoint does not verify under the key: %w", err)
	}
	return doc.Anchor, nil
}

// anchorCheck compares the newest checkpoint the monitor served with the
// one the anchor holds: an anchor ahead of the monitor, or holding another
// checkpoint at the same version, is a monitor serving a rolled back or a
// different history.
func anchorCheck(newest *model.SignedCheckpoint, url string, pub ed25519.PublicKey) check {
	rec, err := fetchAnchor(url, pub)
	if err != nil {
		return fault("anchor", err.Error())
	}
	if err := anchor.CompareLatest(newest, rec); err != nil {
		return fault("anchor", err.Error())
	}
	return pass("anchor", fmt.Sprintf("the anchor holds version %d, which the monitor's newest checkpoint (version %d) is not behind or beside",
		rec.Checkpoint.Checkpoint.Version, newest.Checkpoint.Version))
}

// attestedFingerprint opens an RA-TLS connection to the monitor in challenge
// mode and reads the signing key's fingerprint from its verified
// certificate.
//
// Any app can put any value in its own part of the certificate (the
// runtime lets a container set extensions in the per-app arc), so a
// fingerprint under 1.3.6.1.4.1.65230.5.4.1 means nothing on its own. The
// certificate must also carry the monitor's app id and build, which the
// runtime stamps and a container cannot, and its quote must be verified by
// an attestation server.
func attestedFingerprint(src *keySources) (string, error) {
	if src.AttestationServer == "" {
		return "", errors.New("quote not verified: --attest needs --attestation-server")
	}
	if src.AppID == "" {
		return "", errors.New("--attest needs --app-id, the monitor's app id, which its certificate must carry")
	}
	idHex := strings.ReplaceAll(strings.ToLower(src.AppID), "-", "")
	id, err := hex.DecodeString(idHex)
	if err != nil || len(id) != 16 {
		return "", fmt.Errorf("--app-id %q is not an app id", src.AppID)
	}
	if src.ImageDigest == "" && src.ControlPlane != "" {
		d, err := resolveDigest(src.ControlPlane, src.AppID)
		if err != nil {
			return "", err
		}
		src.ImageDigest = d
	}
	if src.ImageDigest == "" {
		return "", errors.New("--attest needs the monitor's build: --image-digest, or --control-plane to read it from")
	}
	digest, err := hex.DecodeString(strings.ToLower(src.ImageDigest))
	if err != nil || len(digest) != 32 {
		return "", fmt.Errorf("--image-digest %q is not a 32-byte hex digest", src.ImageDigest)
	}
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
	policy := &ratls.VerificationPolicy{
		TEE: ratls.TeeTypeTDX, AllowDebugImages: src.AllowDebug,
		QuoteVerification: &ratls.QuoteVerificationConfig{Endpoint: src.AttestationServer, Token: src.AttestationToken},
		ExpectedOids: []ratls.ExpectedOid{
			{OID: ratls.OidWorkloadAppID, ExpectedValue: id},
			{OID: ratls.OidWorkloadCodeHash, ExpectedValue: digest},
		},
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

// resolveDigest reads the build the control plane says an app runs.
func resolveDigest(controlPlane, appID string) (string, error) {
	if !strings.HasPrefix(strings.ToLower(controlPlane), "https://") {
		return "", errors.New("--control-plane must be an https URL")
	}
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Get(strings.TrimRight(controlPlane, "/") + "/api/v1/apps/" + appID + "/resolve")
	if err != nil {
		return "", fmt.Errorf("the control plane: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the control plane's resolve answered %d", resp.StatusCode)
	}
	var doc struct {
		AppID       string `json:"app_id"`
		ImageDigest string `json:"image_digest"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return "", fmt.Errorf("the control plane's resolve: %w", err)
	}
	if !strings.EqualFold(strings.ReplaceAll(doc.AppID, "-", ""), strings.ReplaceAll(appID, "-", "")) {
		return "", errors.New("the control plane resolved another app")
	}
	return doc.ImageDigest, nil
}
