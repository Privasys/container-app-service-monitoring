// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package tlsgroup names the key exchange a TLS connection negotiated and
// says whether it is post-quantum.
//
// The platform's direction (2026-12-12) makes post-quantum key exchange
// required between enclaves and preferred from clients to enclaves. Before
// any link is switched to required, the monitor records what each of its
// connections actually negotiates, so the switch is made on evidence and
// does not cut off a peer that cannot follow. Recording never fails a
// connection.
package tlsgroup

import "crypto/tls"

// Name is the group's IANA name, or "" when nothing was negotiated (a
// connection that never completed a handshake, or one the container's
// manager made on the monitor's behalf).
func Name(id tls.CurveID) string {
	if id == 0 {
		return ""
	}
	return id.String()
}

// PostQuantum reports whether the group is a hybrid with ML-KEM.
func PostQuantum(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	}
	return false
}

// Of is the group a completed handshake negotiated; "" without one.
func Of(state *tls.ConnectionState) string {
	if state == nil || !state.HandshakeComplete {
		return ""
	}
	return Name(state.CurveID)
}

// Classical reports whether state is a completed handshake whose key
// exchange is not post-quantum. A connection with no handshake to look at
// is not classical: there is nothing to say about it.
func Classical(state *tls.ConnectionState) bool {
	return state != nil && state.HandshakeComplete && state.CurveID != 0 && !PostQuantum(state.CurveID)
}

// ClassicalName reports whether a recorded group name is a negotiated key
// exchange that is not post-quantum. "" (nothing seen) is not classical.
// A name it does not know counts as classical: a new post-quantum group
// raises the informational finding until it is added to this list, which
// is the safe direction.
func ClassicalName(name string) bool {
	if name == "" {
		return false
	}
	for _, id := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024} {
		if id.String() == name {
			return false
		}
	}
	return true
}
