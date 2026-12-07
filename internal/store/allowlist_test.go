// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package store

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The ways around an app's scoped view, and the only places that use them.
//
//   - Unscoped(): the round committer (it writes every app's trace), the
//     conversion, the checkpoint summary's ledger-wide transaction number,
//     and the read of the last committed round (the rounds are the
//     instance's, and hold no app's data).
//   - Backend(): the keyspaces beside the ledger: checkpoints, continuity,
//     the detection counters (keyed by app), the clock's high-water mark,
//     the signing halt, and the conversion's reads of the old records.
//   - VerifiedGet(): the evidence bundle, which prepends the app to the key.
//
// A new use is a review: this test fails until it is listed here.
var allowed = map[string]int{
	"internal/convert/convert.go":  12,
	"internal/core/anchors.go":     5,
	"internal/core/anchorstate.go": 3,
	"internal/core/clock.go":       2,
	"internal/core/continuity.go":  2,
	"internal/core/readings.go":    5,
	"internal/core/rounds.go":      1,
	"internal/core/trace.go":       2,
	"internal/store/schema.go":     1,
}

func TestTheWaysAroundAScopedViewAreAllListed(t *testing.T) {
	root := filepath.Join("..", "..")
	pattern := regexp.MustCompile(`\.Unscoped\(\)|\.Backend\(\)|VerifiedGet\(`)
	found := map[string]int{}
	for _, dir := range []string{"internal", "cmd"} {
		_ = filepath.Walk(filepath.Join(root, dir), func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if n := len(pattern.FindAll(raw, -1)); n > 0 {
				rel, _ := filepath.Rel(root, path)
				found[filepath.ToSlash(rel)] = n
			}
			return nil
		})
	}
	for file, n := range found {
		if file == "internal/store/store.go" || file == "internal/store/shared.go" {
			continue // where they are defined
		}
		if allowed[file] != n {
			t.Errorf("%s uses a way around the scoped view %d times; the allow-list says %d", file, n, allowed[file])
		}
	}
	for file, n := range allowed {
		if found[file] != n {
			t.Errorf("the allow-list names %s %d times; it has %d", file, n, found[file])
		}
	}
}
