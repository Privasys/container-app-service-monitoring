// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Privasys/container-app-service-monitoring/internal/checkpoint"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// An open check is never a pass: the run says OPEN and exits 2, or 0 with
// --allow-open, still saying OPEN. A failure exits 1 whatever else.
func TestAnOpenCheckIsNotAPass(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	dir := t.TempDir()
	write := func(name string, v any) string {
		raw, _ := json.Marshal(v)
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	key := write("key.json", map[string]string{"public_key": base64.StdEncoding.EncodeToString(pub)})
	sum := sha256.Sum256(pub)
	fp := hex.EncodeToString(sum[:])

	// A chain: one checkpoint. The chain is all PASS.
	cp, _ := checkpoint.Sign(priv, "k", model.Checkpoint{Instance: "m", Version: 5, Root: strings.Repeat("a", 64)})
	chain := write("chain.json", map[string]any{"checkpoints": []any{cp}})
	var out, errOut bytes.Buffer
	if code := run([]string{"chain", chain, "--key", key, "--key-sha256", fp}, &out, &errOut); code != exitPass {
		t.Fatalf("a passing chain exited %d: %s %s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "result: PASS") {
		t.Fatalf("a passing run does not say PASS: %s", out.String())
	}

	// Open: the summary of checks with one open and none failed.
	checks := []check{pass("a", "x"), open("anchor", "read after its checkpoint")}
	out.Reset()
	if code := summarise(checks, false, false, &out); code != exitOpen {
		t.Fatalf("an open check exited %d, want 2", code)
	}
	if !strings.Contains(out.String(), "OPEN  anchor") || !strings.Contains(out.String(), "result: OPEN") || strings.Contains(out.String(), "PASS  anchor") {
		t.Fatalf("an open check is not printed as OPEN: %s", out.String())
	}
	out.Reset()
	if code := summarise(checks, false, true, &out); code != exitPass {
		t.Fatalf("an open check with --allow-open exited %d, want 0", code)
	}
	if !strings.Contains(out.String(), "OPEN  anchor") || !strings.Contains(out.String(), "result: OPEN") {
		t.Fatalf("with --allow-open an open check is still printed as OPEN: %s", out.String())
	}

	// A failure exits 1, open or not, allowed or not.
	failing := append(checks, fault("signature", "does not verify"))
	for _, allow := range []bool{false, true} {
		out.Reset()
		if code := summarise(failing, false, allow, &out); code != exitFail {
			t.Fatalf("a failure exited %d (allow-open %v), want 1", code, allow)
		}
		if !strings.Contains(out.String(), "result: FAIL") {
			t.Fatalf("a failing run does not say FAIL: %s", out.String())
		}
	}

	// End to end: a bundle read after the checkpoint it carries.
	bundle := &model.EvidenceBundle{Version: 6, Root: strings.Repeat("b", 64), Checkpoint: cp}
	path := write("bundle.json", bundle)
	out.Reset()
	code := run([]string{"bundle", path, "--key", key, "--key-sha256", fp}, &out, &errOut)
	if code == exitPass {
		t.Fatalf("a bundle with an open anchor passed: %s", out.String())
	}
	if !strings.Contains(out.String(), "OPEN  anchor") {
		t.Fatalf("the bundle's anchor is not OPEN: %s", out.String())
	}
}

// A command line the tool could not run verified nothing, so it has its own
// code, never the one an open result gets.
func TestAUsageErrorIsNotAnOpenResult(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"bundle"},
		{"bunlde", "file.json"},
		{"bundle", "file.json", "--no-such-flag"},
	} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != exitUsage {
			t.Fatalf("%v: exit %d, want %d", args, code, exitUsage)
		}
	}
}
