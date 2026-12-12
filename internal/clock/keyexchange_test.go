// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package clock

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// The key exchange of an enclave's poll is logged when first seen and when
// it changes, for information only, and not again while it holds.
func TestNoteGroupLogsChangesOnly(t *testing.T) {
	var buf bytes.Buffer
	s := &Service{log: slog.New(slog.NewTextHandler(&buf, nil))}
	e := Enclave{ID: "e1", Name: "one", TeeType: "sgx"}
	for _, g := range []string{"X25519", "X25519", "", "X25519MLKEM768", "X25519MLKEM768", "X25519"} {
		s.noteGroup(e, g)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("%d lines:\n%s", len(lines), buf.String())
	}
	if !strings.Contains(lines[0], "group=X25519 ") || !strings.Contains(lines[0], "post_quantum=false") ||
		!strings.Contains(lines[1], "group=X25519MLKEM768") || !strings.Contains(lines[1], "post_quantum=true") ||
		!strings.Contains(lines[2], "previous=X25519MLKEM768") || strings.Contains(buf.String(), "level=WARN") {
		t.Fatalf("lines:\n%s", buf.String())
	}
}
