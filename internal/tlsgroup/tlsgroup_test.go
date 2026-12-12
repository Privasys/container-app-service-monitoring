// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package tlsgroup

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNamesAndClasses(t *testing.T) {
	if !PostQuantum(tls.X25519MLKEM768) || PostQuantum(tls.X25519) || PostQuantum(tls.CurveP256) {
		t.Fatal("classification")
	}
	if Name(0) != "" || Name(tls.X25519MLKEM768) != "X25519MLKEM768" {
		t.Fatalf("names %q %q", Name(0), Name(tls.X25519MLKEM768))
	}
	if Classical(nil) || Classical(&tls.ConnectionState{CurveID: tls.X25519}) {
		t.Fatal("a missing or incomplete handshake is not classical")
	}
	if !Classical(&tls.ConnectionState{HandshakeComplete: true, CurveID: tls.X25519}) {
		t.Fatal("X25519 is classical")
	}
}

// What a real Go 1.27 client and server negotiate with defaults on both
// sides, and with a server that only offers X25519: the second is the
// case the monitor must notice.
func TestRealHandshakes(t *testing.T) {
	for _, c := range []struct {
		name   string
		curves []tls.CurveID
		want   string
		pq     bool
	}{
		{"defaults", nil, "X25519MLKEM768", true},
		{"classical-only server", []tls.CurveID{tls.X25519}, "X25519", false},
	} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: c.curves}
		srv.StartTLS()
		resp, err := srv.Client().Get(srv.URL)
		srv.Close()
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		resp.Body.Close()
		if got := Of(resp.TLS); got != c.want || PostQuantum(resp.TLS.CurveID) != c.pq || Classical(resp.TLS) == c.pq {
			t.Fatalf("%s: negotiated %q", c.name, got)
		}
	}
}
