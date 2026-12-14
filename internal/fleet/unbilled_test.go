// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package fleet

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// Unbilled AI usage pages while any happened in the last 24 hours, and a
// count that cannot be read leaves the page as it is.
func TestUnbilledAIUsagePages(t *testing.T) {
	x := newWorld(t)
	var last24h, total int64
	var readErr error
	x.w.Unbilled = func(context.Context) (int64, int64, error) { return last24h, total, readErr }
	x.group(3, 3, 2)

	x.check()
	last24h, total = 2, 5
	x.check(unbilledKey)
	if d := x.pager.open[unbilledKey].Detail; !strings.Contains(d, "2 usage lines") || !strings.Contains(d, "5 in all") {
		t.Fatalf("detail %q", d)
	}
	readErr = errors.New("503")
	last24h = 0
	x.check(unbilledKey)
	readErr = nil
	x.check()
	if got := x.pager.told; len(got) == 0 || got[len(got)-1] != "over "+unbilledKey {
		t.Fatalf("ended with %v", got)
	}
}

// A count that cannot be read for 15 minutes is paged about on its own.
func TestUnbilledUnreadablePages(t *testing.T) {
	x := newWorld(t)
	readErr := errors.New("404")
	x.w.Unbilled = func(context.Context) (int64, int64, error) { return 0, 0, readErr }
	x.check()
	x.now = x.now.Add(14 * time.Minute)
	x.check()
	x.now = x.now.Add(time.Minute)
	x.check(unbilledUnreadKey)
	readErr = nil
	x.now = x.now.Add(time.Minute)
	x.check()
	readErr = errors.New("503")
	x.now = x.now.Add(time.Minute)
	x.check()
}
