// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package fdcount

import "testing"

func TestTheVolumeUsageIsRead(t *testing.T) {
	used, total, err := Disk(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if total == 0 || used > total {
		t.Fatalf("used %d of %d", used, total)
	}
}
