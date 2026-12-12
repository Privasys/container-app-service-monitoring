// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package platform

import (
	"encoding/json"
	"os"
	"testing"
)

// registryCommit is the ra-tls-clients commit testdata/oids.json was
// copied from. Move both together.
const registryCommit = "3eb2d8cc107ed844d3937c53efe1651ed4fdb748"

// TestOIDsMatchTheRegistry keeps the string constants here from drifting
// away from the registry's slots unnoticed.
func TestOIDsMatchTheRegistry(t *testing.T) {
	raw, err := os.ReadFile("testdata/oids.json")
	if err != nil {
		t.Fatal(err)
	}
	var reg struct {
		Arc        string `json:"arc"`
		Extensions []struct {
			Name   string `json:"name"`
			Suffix string `json:"suffix"`
		} `json:"extensions"`
	}
	if err := json.Unmarshal(raw, &reg); err != nil {
		t.Fatalf("oids.json at %s: %v", registryCommit, err)
	}
	slot := map[string]string{}
	for _, e := range reg.Extensions {
		slot[e.Name] = reg.Arc + "." + e.Suffix
	}
	for name, got := range map[string]string{
		"WORKLOAD_STATEMENT_PQ_KEY_HASH": OIDCheckpointPQKey,
		"WORKLOAD_APP_SLOT_1":            OIDSigningKey,
		"WORKLOAD_APP_SLOT_2":            OIDLedgerRoot,
	} {
		if slot[name] != got {
			t.Errorf("%s is %q in the registry at %s, %q here", name, slot[name], registryCommit[:7], got)
		}
	}
}
