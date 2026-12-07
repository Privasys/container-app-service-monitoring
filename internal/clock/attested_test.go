// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package clock

import (
	"bytes"
	"context"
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
	c.dial = func(host string, port int, opts *ratls.Options, policy *ratls.VerificationPolicy, path string) (int, error) {
		if host != "app.apps.example" || port != 443 || path != "/readiness" || opts.Attestation != ratls.AttestationChallenge {
			t.Fatalf("dialled %s:%d%s in mode %v", host, port, path, opts.Attestation)
		}
		want := policy.ExpectedOids[0].ExpectedValue
		pinned = append(pinned, want)
		if !bytes.Equal(want, running) {
			return 0, &journey.AttestError{Class: model.ErrClassAttestation, Detail: "mismatch"}
		}
		return 204, nil
	}

	running = bytes.Repeat([]byte{0xbb}, 32)
	status, err := c.Attest(context.Background(), "app", "app.apps.example", "/readiness", time.Second)
	if err != nil || status != 204 || len(pinned) != 2 {
		t.Fatalf("a redeployed app should pass on the build read again: %d %v (%d tries)", status, err, len(pinned))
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
