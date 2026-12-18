// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package clock

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"enclave-os-mini/clients/go/ratls"

	"github.com/Privasys/container-app-service-monitoring/internal/journey"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// The attested check pins the build the platform names, in the quote's
// certificate, and reads the build again once before calling a mismatch a
// failure: the app may just have been redeployed.
func TestTheAttestedCheckPinsTheBuildThePlatformNames(t *testing.T) {
	builds := []string{strings.Repeat("aa", 32), strings.Repeat("bb", 32)}
	resolved := 0
	running := []byte(nil)
	var pinned [][]byte
	c := &AttestedChecker{
		Resolve: func(context.Context, string) (*Resolution, error) {
			b := builds[min(resolved, len(builds)-1)]
			resolved++
			return &Resolution{ImageDigest: b, ImageOID: ratls.OidWorkloadCodeHash, TeeType: "tdx", Hostname: "app.apps.example"}, nil
		},
		Credentials: func(context.Context) (string, string, error) { return "https://as.example", "t", nil },
	}
	c.dial = func(host string, port int, opts *ratls.Options, policy *ratls.VerificationPolicy, path string) (journey.Attested, error) {
		if host != "app.apps.example" || port != 443 || path != "/readiness" || opts.Attestation != ratls.AttestationChallenge {
			t.Fatalf("dialled %s:%d%s in mode %v", host, port, path, opts.Attestation)
		}
		want := policy.ExpectedOids[0].ExpectedValue
		pinned = append(pinned, want)
		if !bytes.Equal(want, running) {
			return journey.Attested{}, &journey.AttestError{Class: model.ErrClassAttestation, Detail: "mismatch"}
		}
		return journey.Attested{Status: 204, Group: "X25519MLKEM768"}, nil
	}

	running = bytes.Repeat([]byte{0xbb}, 32)
	got, err := c.Attest(context.Background(), "app", "app.apps.example", "/readiness", time.Second)
	if err != nil || got.Status != 204 || got.Group != "X25519MLKEM768" || len(pinned) != 2 {
		t.Fatalf("a redeployed app should pass on the build read again: %+v %v (%d tries)", got, err, len(pinned))
	}
	// A build nobody named fails, as an attestation failure.
	running = bytes.Repeat([]byte{0xcc}, 32)
	_, err = c.Attest(context.Background(), "app", "app.apps.example", "/readiness", time.Second)
	var ae *journey.AttestError
	if !errors.As(err, &ae) || ae.Class != model.ErrClassAttestation {
		t.Fatalf("a wrong build must fail the check: %v", err)
	}
	// Another host than the app's own is refused before anything is dialled.
	running = bytes.Repeat([]byte{0xbb}, 32)
	_, err = c.Attest(context.Background(), "app", "elsewhere.example", "/readiness", time.Second)
	if !errors.As(err, &ae) || ae.Class != model.ErrClassPolicy {
		t.Fatalf("an attested check to another host must be refused: %v", err)
	}
	// No build named: the monitor could not take a reading, not a failure of
	// the app.
	c.Resolve = func(context.Context, string) (*Resolution, error) { return &Resolution{}, nil }
	c.cache = nil
	_, err = c.Attest(context.Background(), "app", "app.apps.example", "/readiness", time.Second)
	if !errors.As(err, &ae) || ae.Class != model.ErrClassPolicy {
		t.Fatalf("no build named should be the monitor's own error: %v", err)
	}
}

// The control plane's answer, as it serves it (GET /apps/{id}/resolve on the
// test control plane, 2026-12-08): the version is a number. A field typed
// differently fails the whole decode, and every attested check with it.
func TestTheControlPlanesResolutionDecodes(t *testing.T) {
	const served = `{"app_id":"bf8c3811-703b-4f5c-8560-7486c31154b7","name":"diom-dar","display_name":"DIoM DAR","app_type":"container","hostname":"diom-dar.apps.test.privasys.org","image_oid":"1.3.6.1.4.1.65230.4.2","image_digest":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","version":7,"tee_type":"tdx","is_enclave":true,"has_mcp":false,"attest_url":"/api/v1/apps/bf8c3811-703b-4f5c-8560-7486c31154b7/attest"}`
	var r Resolution
	if err := json.Unmarshal([]byte(served), &r); err != nil {
		t.Fatalf("the control plane's resolution does not decode: %v", err)
	}
	if r.Version != 7 || r.ImageDigest == "" || r.Hostname != "diom-dar.apps.test.privasys.org" || !r.IsEnclave {
		t.Fatalf("decoded %+v", r)
	}
}

// Without its own credentials the monitor cannot check a build: its error,
// never the app's.
func TestNoCredentialsIsTheMonitorsOwnError(t *testing.T) {
	c := &AttestedChecker{
		Resolve: func(context.Context, string) (*Resolution, error) {
			return &Resolution{ImageDigest: strings.Repeat("aa", 32), ImageOID: ratls.OidWorkloadCodeHash, TeeType: "tdx", Hostname: "app.apps.example"}, nil
		},
		Credentials: func(context.Context) (string, string, error) { return "", "", errors.New("answered 401") },
	}
	_, err := c.Attest(context.Background(), "app", "app.apps.example", "/readiness", time.Second)
	var ae *journey.AttestError
	if !errors.As(err, &ae) || ae.Class != model.ErrClassCredentials {
		t.Fatalf("no credentials: %v", err)
	}
}
