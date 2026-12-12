// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package journey

import (
	"testing"

	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

func TestNoteGroup(t *testing.T) {
	for _, c := range []struct {
		group    string
		attested bool
		finding  string
	}{
		{"X25519MLKEM768", true, ""},
		{"X25519MLKEM768", false, ""},
		{"", true, ""},
		{"X25519", true, ""},
		{"CurveP256", false, findingClassicalClient},
	} {
		sr := model.StepResult{OK: true}
		noteGroup(&sr, c.group, c.attested)
		if sr.TLSGroup != c.group || sr.Finding != c.finding || !sr.OK {
			t.Errorf("%q attested=%v: %+v", c.group, c.attested, sr)
		}
	}
}
