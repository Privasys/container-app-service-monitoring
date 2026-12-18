// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package clock

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"enclave-os-mini/clients/go/ratls"

	"github.com/Privasys/container-app-service-monitoring/internal/journey"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/tlsgroup"
)

// Resolution is what the control plane says an app runs: its current
// deployed build, as the digest a client pins in the app's attested
// certificate, and the TEE it runs on.
type Resolution struct {
	AppID       string `json:"app_id"`
	Hostname    string `json:"hostname"`
	ImageOID    string `json:"image_oid"`
	ImageDigest string `json:"image_digest"`
	Version     int    `json:"version"`
	TeeType     string `json:"tee_type"`
	IsEnclave   bool   `json:"is_enclave"`
}

// Resolve reads an app's current build from the control plane
// (GET /api/v1/apps/{id}/resolve, public).
func (p *Platform) Resolve(ctx context.Context, appID string) (*Resolution, error) {
	var out Resolution
	if _, err := p.do(ctx, "GET", "/api/v1/apps/"+url.PathEscape(appID)+"/resolve", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Resolver reads an app's current build.
type Resolver func(ctx context.Context, appID string) (*Resolution, error)

// AttestedChecker makes the zero-config check of a platform app attested: an
// RA-TLS connection to the app in challenge mode, the quote verified by the
// attestation server, the app's build checked against the digest the
// platform names for it, and the readiness request made in that session. A
// wrong build is a failed check. Nothing from the handshake is kept.
type AttestedChecker struct {
	// Resolve reads what the app should run.
	Resolve Resolver
	// Credentials are the attestation server's, the clock's own.
	Credentials func(ctx context.Context) (server, token string, err error)
	// AllowDebugImages accepts apps on development images.
	AllowDebugImages bool
	// TTL is how long a resolution is used before it is read again; a
	// mismatch reads it again at once, in case the app was just redeployed.
	TTL time.Duration
	// dial is the RA-TLS step, replaceable in tests.
	dial func(host string, port int, opts *ratls.Options, policy *ratls.VerificationPolicy, path string) (journey.Attested, error)

	mu    sync.Mutex
	cache map[string]cachedResolution
}

type cachedResolution struct {
	res *Resolution
	at  time.Time
}

var _ journey.Attester = (*AttestedChecker)(nil)

// Attest implements journey.Attester.
func (c *AttestedChecker) Attest(ctx context.Context, app, host, path string, timeout time.Duration) (journey.Attested, error) {
	if c.Resolve == nil || c.Credentials == nil {
		return journey.Attested{}, &journey.AttestError{Class: model.ErrClassPolicy, Detail: "the monitor has no control plane to learn the app's build from"}
	}
	got, err := c.attest(ctx, app, host, path, timeout, false)
	var ae *journey.AttestError
	if errors.As(err, &ae) && ae.Class == model.ErrClassAttestation {
		// The app may have been redeployed since the build was read.
		return c.attest(ctx, app, host, path, timeout, true)
	}
	return got, err
}

func (c *AttestedChecker) attest(ctx context.Context, app, host, path string, timeout time.Duration, fresh bool) (journey.Attested, error) {
	res, err := c.resolution(ctx, app, fresh)
	if err != nil {
		return journey.Attested{}, &journey.AttestError{Class: model.ErrClassPolicy,
			Detail: "the control plane did not say what build the app runs, so it cannot be checked: " + err.Error()}
	}
	if res.ImageDigest == "" {
		return journey.Attested{}, &journey.AttestError{Class: model.ErrClassPolicy, Detail: "the control plane names no build for the app"}
	}
	// The check goes to the app's own address and nowhere else: the
	// attestation server's credentials are the clock's, and they are not
	// lent to reach any other host.
	h0 := host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		h0 = hh
	}
	if res.Hostname == "" || !strings.EqualFold(h0, res.Hostname) {
		return journey.Attested{}, &journey.AttestError{Class: model.ErrClassPolicy,
			Detail: fmt.Sprintf("an attested check goes to the app's own address (%s), not %s", res.Hostname, h0)}
	}
	digest, err := hex.DecodeString(strings.ToLower(res.ImageDigest))
	if err != nil || len(digest) != 32 {
		return journey.Attested{}, &journey.AttestError{Class: model.ErrClassPolicy, Detail: "the control plane's digest for the app is not a 32-byte hash"}
	}
	oid := res.ImageOID
	if oid == "" {
		oid = ratls.OidWorkloadCodeHash
	}
	server, token, err := c.Credentials(ctx)
	if err != nil {
		return journey.Attested{}, &journey.AttestError{Class: model.ErrClassCredentials, Detail: "the monitor has no attestation server and token of its own to verify the quote: " + err.Error()}
	}
	h, port := host, 443
	if hh, pp, err := net.SplitHostPort(host); err == nil {
		h = hh
		if n, err := strconv.Atoi(pp); err == nil {
			port = n
		}
	}
	opts := &ratls.Options{ServerName: h, Timeout: timeout, Attestation: ratls.AttestationChallenge}
	policy := &ratls.VerificationPolicy{
		TEE:               teeOf(res.TeeType),
		QuoteVerification: &ratls.QuoteVerificationConfig{Endpoint: server, Token: token},
		AllowDebugImages:  c.AllowDebugImages,
		ExpectedOids:      []ratls.ExpectedOid{{OID: oid, ExpectedValue: digest}},
	}
	dial := c.dial
	if dial == nil {
		dial = dialAttested
	}
	return dial(h, port, opts, policy, path)
}

func (c *AttestedChecker) resolution(ctx context.Context, app string, fresh bool) (*Resolution, error) {
	ttl := c.TTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	c.mu.Lock()
	cached, ok := c.cache[app]
	c.mu.Unlock()
	if ok && !fresh && time.Since(cached.at) < ttl {
		return cached.res, nil
	}
	res, err := c.Resolve(ctx, app)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.cache == nil {
		c.cache = map[string]cachedResolution{}
	}
	c.cache[app] = cachedResolution{res: res, at: time.Now()}
	c.mu.Unlock()
	return res, nil
}

func teeOf(t string) ratls.TeeType {
	switch strings.ToLower(t) {
	case "sgx":
		return ratls.TeeTypeSGX
	case "sev", "sev-snp", "sevsnp", "snp":
		return ratls.TeeTypeSEVSNP
	default:
		return ratls.TeeTypeTDX
	}
}

// dialAttested connects, verifies the certificate against the policy, and
// makes the GET in the verified session.
func dialAttested(host string, port int, opts *ratls.Options, policy *ratls.VerificationPolicy, path string) (journey.Attested, error) {
	cli, err := ratls.Connect(host, port, opts)
	if err != nil {
		class := model.ErrClassConnect
		if strings.Contains(strings.ToLower(err.Error()), "timeout") {
			class = model.ErrClassTimeout
		}
		return journey.Attested{}, &journey.AttestError{Class: class, Detail: fmt.Sprintf("could not open an attested connection to the app: %v", err)}
	}
	defer cli.Close()
	if _, err := cli.VerifyCertificate(policy); err != nil {
		return journey.Attested{}, &journey.AttestError{Class: model.ErrClassAttestation, Detail: fmt.Sprintf("the app's attestation did not verify: %v", err)}
	}
	_ = cli.Conn().SetDeadline(time.Now().Add(opts.Timeout))
	resp, err := cli.HTTPDo("GET", path, host, nil, "")
	if err != nil {
		return journey.Attested{}, &journey.AttestError{Class: model.ErrClassConnect, Detail: fmt.Sprintf("the attested session gave no answer: %v", err)}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	state := cli.Conn().ConnectionState()
	return journey.Attested{Status: resp.StatusCode, Group: tlsgroup.Of(&state)}, nil
}
