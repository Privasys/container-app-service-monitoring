// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package merkle

import (
	"encoding/hex"
	"testing"
)

// The reference leaves of the Certificate Transparency test suite.
var reference = [][]byte{
	{},
	{0x00},
	{0x10},
	{0x20, 0x21},
	{0x30, 0x31},
	{0x40, 0x41, 0x42, 0x43},
	{0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57},
	{0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f},
}

func hashes(data [][]byte) []Hash {
	out := make([]Hash, len(data))
	for i, d := range data {
		out[i] = LeafHash(d)
	}
	return out
}

// The roots are the published ones, so the tree is the standard tree and not
// merely self-consistent.
func TestTheTreeIsTheOneTheRFCDefines(t *testing.T) {
	for n, want := range map[int]string{
		1: "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
		8: "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
	} {
		root := Root(hashes(reference[:n]))
		if got := hex.EncodeToString(root[:]); got != want {
			t.Fatalf("root of %d leaves is %s, want %s", n, got, want)
		}
	}
}

// Every leaf of every tree size proves, and no other leaf, position or size
// does.
func TestEveryPathVerifiesAndNothingElseDoes(t *testing.T) {
	var data [][]byte
	for i := range 70 {
		data = append(data, []byte{byte(i), byte(i * 7)})
	}
	for n := 1; n <= len(data); n++ {
		leaves := hashes(data[:n])
		root := Root(leaves)
		for i := range n {
			path, err := Path(leaves, i)
			if err != nil {
				t.Fatal(err)
			}
			if !Verify(leaves[i], uint64(i), uint64(n), path, root) {
				t.Fatalf("leaf %d of %d does not verify", i, n)
			}
			other := (i + 1) % n
			if n > 1 && Verify(leaves[other], uint64(i), uint64(n), path, root) {
				t.Fatalf("leaf %d of %d verifies at position %d", other, n, i)
			}
			if n > 1 && Verify(leaves[i], uint64(other), uint64(n), path, root) {
				t.Fatalf("leaf %d of %d verifies at position %d", i, n, other)
			}
			if i == n-1 && Verify(leaves[i], uint64(i), uint64(n+1), path, root) {
				t.Fatalf("the last leaf of %d verifies in a tree of %d", n, n+1)
			}
		}
	}
}
