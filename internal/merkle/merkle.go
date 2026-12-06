// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package merkle is the binary Merkle tree of RFC 9162 (Certificate
// Transparency v2, the same tree as RFC 6962) over SHA-256.
//
// The monitor commits to an hour of one check's readings with the root of
// this tree, so a single reading can be proven with a path of at most a dozen
// hashes against a value the ledger holds. The tree is the standard one on
// purpose: an auditor can check a path with any implementation of the RFC,
// not only with ours.
//
//	leaf hash = SHA-256(0x00 ‖ data)
//	node hash = SHA-256(0x01 ‖ left ‖ right)
//
// A tree of n leaves splits at the largest power of two below n, so it is
// defined for every n and never pads.
package merkle

import (
	"crypto/sha256"
	"errors"
)

// Hash is one SHA-256 value.
type Hash = [32]byte

// LeafHash hashes one leaf's data.
func LeafHash(data []byte) Hash {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(data)
	var out Hash
	copy(out[:], h.Sum(nil))
	return out
}

func nodeHash(left, right Hash) Hash {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left[:])
	h.Write(right[:])
	var out Hash
	copy(out[:], h.Sum(nil))
	return out
}

// split is the largest power of two strictly below n, for n > 1.
func split(n int) int {
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}

// Root is the tree hash over leaf hashes, in order. The tree of no leaves is
// the hash of the empty string, as the RFC defines it.
func Root(leaves []Hash) Hash {
	switch len(leaves) {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return leaves[0]
	}
	k := split(len(leaves))
	return nodeHash(Root(leaves[:k]), Root(leaves[k:]))
}

// Path is the inclusion proof of the leaf at index: the sibling hashes from
// the leaf up to the root.
func Path(leaves []Hash, index int) ([]Hash, error) {
	if index < 0 || index >= len(leaves) {
		return nil, errors.New("merkle: index out of range")
	}
	if len(leaves) == 1 {
		return nil, nil
	}
	k := split(len(leaves))
	if index < k {
		sub, err := Path(leaves[:k], index)
		return append(sub, Root(leaves[k:])), err
	}
	sub, err := Path(leaves[k:], index-k)
	return append(sub, Root(leaves[:k])), err
}

// Verify checks that leaf sits at index in a tree of count leaves with the
// given root. It is the verification algorithm of RFC 9162, section 2.1.3.2.
func Verify(leaf Hash, index, count uint64, path []Hash, root Hash) bool {
	if index >= count {
		return false
	}
	fn, sn := index, count-1
	r := leaf
	for _, p := range path {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = nodeHash(p, r)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = nodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && r == root
}
