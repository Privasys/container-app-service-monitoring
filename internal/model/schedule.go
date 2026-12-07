// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package model

import (
	"crypto/sha256"
	"encoding/binary"
)

// PhaseOffset is where in its interval a check runs: derived from its id,
// so checks that share an interval spread across it, and the slot survives
// restarts. The scheduler runs a check at every second t where
// (t + PhaseOffset) is a multiple of its interval.
func PhaseOffset(id string, interval int64) int64 {
	if interval <= 0 {
		return 0
	}
	sum := sha256.Sum256([]byte(id))
	return int64(binary.BigEndian.Uint64(sum[:8]) % uint64(interval))
}

// DueIn reports whether a check with an interval is due at some second of
// [from, to).
func DueIn(id string, interval, from, to int64) bool {
	if interval <= 0 {
		return false
	}
	off := PhaseOffset(id, interval)
	rem := (from + off) % interval
	if rem < 0 {
		rem += interval
	}
	first := from
	if rem != 0 {
		first = from + interval - rem
	}
	return first < to
}
