// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package clock

import (
	"strconv"
	"strings"
	"time"
)

// The key health of a TDX manager, as the control plane reports it.
//
// A key move that loses a race with a policy change leaves a key generation
// carrying the older policy on the target vault group, which a person must
// delete until the runtime can discard it itself. The manager keeps the list
// of those on its own disk and serves it to the monitoring role; the control
// plane reads every TDX manager in the background and carries the last answer
// on each entry of the enclave list. The monitor never calls a manager for it.

// Key-health states.
const (
	// KeyHealthOK carries the list, empty when there is nothing to delete.
	KeyHealthOK = "ok"
	// KeyHealthUnknown carries the error the read ended with, and never a
	// list: an unread list is not an empty one.
	KeyHealthUnknown = "unknown"
	// KeyHealthNotSupported is a runtime without the route (a 404), an SGX
	// runtime, or a vault.
	KeyHealthNotSupported = "not_supported"
)

// StaleKeyGeneration is one key generation to delete by hand. Handles and
// addresses only; nothing in it is secret.
type StaleKeyGeneration struct {
	StaleHandle     string    `json:"stale_handle"`
	SourceHandle    string    `json:"source_handle"`
	TargetEndpoints []string  `json:"target_endpoints"`
	At              time.Time `json:"at"`
}

// GivenUpGeneration is a generation of a machine's /data key that a failed
// renewal left behind and that is never used. Its vaults (endpoints, and
// what each answered) are not read: they are not for pages.
type GivenUpGeneration struct {
	Handle       string `json:"handle"`
	SourceHandle string `json:"source_handle"`
	// At is when it was given up (RFC 3339); kept as text so that one bad
	// time never hides the list.
	At string `json:"at"`
}

// Generation is the number after the handle's last "/v", digits only, or
// "unknown": no other part of a handle ever reaches a page.
func (g GivenUpGeneration) Generation() string { return generationOf(g.Handle) }

// SourceGeneration is the generation it was made from, the same way.
func (g GivenUpGeneration) SourceGeneration() string { return generationOf(g.SourceHandle) }

func generationOf(handle string) string {
	i := strings.LastIndex(handle, "/v")
	if i < 0 {
		return "unknown"
	}
	n := handle[i+2:]
	if n == "" || len(n) > 12 || strings.Trim(n, "0123456789") != "" {
		return "unknown"
	}
	return n
}

// KeyHealth is what the control plane last read from a manager.
type KeyHealth struct {
	State string `json:"state"`
	// StaleKeyGenerations is nil unless State is ok.
	StaleKeyGenerations *[]StaleKeyGeneration `json:"stale_key_generations,omitempty"`
	// GivenUpGenerations is nil from a runtime or control plane without the
	// list, and when the read failed; [] when there is nothing.
	GivenUpGenerations *[]GivenUpGeneration `json:"given_up_generations,omitempty"`
	Error              string               `json:"error,omitempty"`
	// CheckedAt is when the control plane last read the manager. Nil for an
	// SGX runtime or a vault, which are never read.
	CheckedAt *time.Time `json:"checked_at,omitempty"`
}

// keyHealthSince is, for each runtime line, the first release whose manager
// serves the key-health route.
var keyHealthSince = map[string][3]int{
	"tdx-v": {0, 2, 175},
	"gpu-":  {0, 6, 80},
}

// ServesKeyHealth reports whether a runtime release is one whose manager has
// the key-health route, so that a 404 from it is a fault and not its age. A
// tag it cannot read (none recorded, another line) is never taken to have
// the route: that would page about every runtime whose release is unknown.
func ServesKeyHealth(osRelease string) bool {
	tag := strings.TrimSuffix(strings.TrimSpace(osRelease), "-dev")
	for prefix, since := range keyHealthSince {
		rest, ok := strings.CutPrefix(tag, prefix)
		if !ok {
			continue
		}
		parts := strings.Split(rest, ".")
		if len(parts) != 3 {
			return false
		}
		var v [3]int
		for i, p := range parts {
			n, err := strconv.Atoi(p)
			if err != nil || n < 0 {
				return false
			}
			v[i] = n
		}
		for i := range v {
			if v[i] != since[i] {
				return v[i] > since[i]
			}
		}
		return true
	}
	return false
}
