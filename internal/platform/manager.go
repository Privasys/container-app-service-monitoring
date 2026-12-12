// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package platform talks to the enclave manager that runs this
// container.
//
// The only thing the register asks of it is to carry two values into
// the per-container RA-TLS leaf certificate. A client that verifies the
// certificate is verifying a hardware quote over the measurement of
// this build; these extensions ride alongside it, so the same handshake
// that proves what code is running also proves what key it was given
// and what state it is serving.
package platform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/tlsgroup"
)

// Object identifiers under the app's attestation arc.
const (
	// OIDSigningKey carries SHA-256 over the public half of the key this
	// build signs its reports, checkpoints and alerts with. A verifying
	// client therefore knows which measurement holds the key behind any
	// evidence it is handed.
	OIDSigningKey = "1.3.6.1.4.1.65230.5.4.1"
	// OIDLedgerRoot carries the live ledger root, so a
	// challenge-mode handshake returns the current authenticated state
	// as part of the certificate rather than as a claim in the body.
	OIDLedgerRoot = "1.3.6.1.4.1.65230.5.4.2"
	// OIDClockKey carries SHA-256 over the public half of the key the
	// platform clock signs floors and incident receipts with. It is only
	// published by an instance running the platform clock. The platform
	// reads it from this certificate before it hands the key to the
	// enclave runtimes, so the key they pin is one only this measurement
	// holds.
	//
	// It sits in the app-defined arc the runtime reserves for workload
	// extensions (1.3.6.1.4.1.65230.5.4.<n>), at the next sub-arc after
	// the two values above.
	//
	// Deprecated: the registry now defines 5.4.3 for every app as the
	// statement-key SPKI hash. The clock key is published at both slots
	// until the control plane reads only OIDPlatformClockKey, then this
	// one is dropped. Readers must not act on 5.4.3 for the clock key.
	OIDClockKey = "1.3.6.1.4.1.65230.5.4.3"
	// OIDPlatformClockKey is the registry's PLATFORM_CLOCK_KEY_HASH:
	// SHA-256 of the raw 32-byte Ed25519 public key of the platform
	// clock. It replaces OIDClockKey.
	OIDPlatformClockKey = "1.3.6.1.4.1.65230.5.4.10"
	// OIDCheckpointPQKey carries SHA-256 over the raw 1,952-byte public
	// half of the ML-DSA-65 key that signs checkpoints and evidence
	// bundles next to the Ed25519 key (checkpoint format v2). It is the
	// registry's WORKLOAD_STATEMENT_PQ_KEY_HASH, and the envelope kid of
	// that key. A test holds it equal to the registry copy in testdata.
	OIDCheckpointPQKey = "1.3.6.1.4.1.65230.5.4.4"
)

// Manager is the in-enclave callback client.
type Manager struct {
	baseURL   string
	container string
	token     string
	client    *http.Client

	// group is the key exchange the last call's TLS handshake negotiated
	// ("" over plain HTTP). Recorded for information only.
	group atomic.Value
}

// Group is the key exchange the last call to the manager negotiated, or ""
// when none was seen.
func (m *Manager) Group() string {
	if m == nil {
		return ""
	}
	g, _ := m.group.Load().(string)
	return g
}

// NewManager returns a client, or nil when the callback credentials are
// absent (a developer's machine rather than the platform).
func NewManager(managerURL, container, token string) *Manager {
	if managerURL == "" || container == "" || token == "" {
		return nil
	}
	if _, err := url.Parse(managerURL); err != nil {
		return nil
	}
	return &Manager{
		baseURL: managerURL, container: container, token: token,
		client: &http.Client{Timeout: 10 * time.Second},
	}
}

// SetExtension installs an attestation extension on the next
// per-container leaf.
func (m *Manager) SetExtension(ctx context.Context, oid string, value []byte) error {
	if m == nil {
		return nil
	}
	body, err := json.Marshal(map[string]string{
		"oid":       oid,
		"value_b64": base64.StdEncoding.EncodeToString(value),
	})
	if err != nil {
		return err
	}
	endpoint := fmt.Sprintf("%s/api/v1/containers/%s/attestation-extensions",
		m.baseURL, url.PathEscape(m.container))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+m.token)
	resp, err := m.client.Do(req)
	if err != nil {
		return fmt.Errorf("platform: attestation extension: %w", err)
	}
	defer resp.Body.Close()
	m.group.Store(tlsgroup.Of(resp.TLS))
	if resp.StatusCode >= 300 {
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("platform: attestation extension %s: %d %s", oid, resp.StatusCode, detail)
	}
	return nil
}

// PublishRoot installs the live ledger root.
func (m *Manager) PublishRoot(ctx context.Context, rootHex string) error {
	raw, err := hex.DecodeString(rootHex)
	if err != nil {
		return fmt.Errorf("platform: root is not hex: %w", err)
	}
	return m.SetExtension(ctx, OIDLedgerRoot, raw)
}

// ConfigComplete lifts the runtime's configure gate without an owner
// present.
//
// The gate is the platform's, and it re-arms on every restart. That is
// right for a first boot and wrong for every boot after it: a monitor
// keeps its configuration on its own sealed volume, and nobody is
// standing by at three in the morning to type it again. Without this
// call every redeploy looks like configuration loss while the
// configuration was never gone.
//
// The manager authenticates this call like every self-targeted container
// call: the launcher-minted PRIVASYS_CONTAINER_TOKEN as a Bearer token,
// bound to the container named in the path. Any other header is refused
// with 401 "expected Bearer PRIVASYS_CONTAINER_TOKEN" and leaves the gate
// down.
func (m *Manager) ConfigComplete(ctx context.Context) error {
	if m == nil {
		return nil
	}
	endpoint := fmt.Sprintf("%s/api/v1/containers/%s/config-complete",
		m.baseURL, url.PathEscape(m.container))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader([]byte("{}")))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+m.token)
	resp, err := m.client.Do(req)
	if err != nil {
		return fmt.Errorf("platform: config-complete: %w", err)
	}
	defer resp.Body.Close()
	m.group.Store(tlsgroup.Of(resp.TLS))
	if resp.StatusCode >= 300 {
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("platform: config-complete: %d %s", resp.StatusCode, detail)
	}
	return nil
}

// PublishSigningKey commits SHA-256 of the report signing key to the
// per-container leaf certificate.
//
// This is the load-bearing extension. A report, a checkpoint and an
// alert are all signed with this key, so binding it to the measurement
// means a verifier who checked the certificate has checked which build
// holds the key that signed the evidence.
func (m *Manager) PublishSigningKey(ctx context.Context, publicKey []byte) error {
	sum := sha256.Sum256(publicKey)
	return m.SetExtension(ctx, OIDSigningKey, sum[:])
}

// PublishClockKey commits SHA-256 of the platform clock's key to the
// per-container leaf certificate, at the registry's slot and, until the
// control plane has moved, at the old one too.
func (m *Manager) PublishClockKey(ctx context.Context, publicKey []byte) error {
	sum := sha256.Sum256(publicKey)
	if err := m.SetExtension(ctx, OIDPlatformClockKey, sum[:]); err != nil {
		return err
	}
	return m.SetExtension(ctx, OIDClockKey, sum[:])
}
