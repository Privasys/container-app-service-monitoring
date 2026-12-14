// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package fleet

import (
	"context"
	"fmt"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/oncall"
)

// unbilledKey is the page about AI usage the platform could not bill: a line
// with no current price, or a price catalog it could not read. Such usage is
// served and never charged, so it pages while any happened in the last 24
// hours. A count that cannot be read leaves the page as it is.
const unbilledKey = prefix + "ai-unpriced"

// unbilledUnreadKey is the page about that count when it cannot be read for
// unbilledUnreadFor: otherwise a broken route would silently end the alarm.
const (
	unbilledUnreadKey = prefix + "ai-unpriced-unread"
	unbilledUnreadFor = 15 * time.Minute
)

func unbilledUnreadProblem(err error) problem {
	return problem{Notice: oncall.Notice{
		Key: unbilledUnreadKey, Title: "Unbilled AI usage cannot be checked", Subject: "control plane",
		Detail: fmt.Sprintf("the monitor has not read the count for %d minutes: %v", int(unbilledUnreadFor.Minutes()), err),
		Advice: "Until it reads again, AI usage served without a price would not be paged about.",
	}}
}

func (w *Watcher) unbilledProblem(ctx context.Context) (problem, bool, error) {
	last24h, total, err := w.Unbilled(ctx)
	if err != nil {
		return problem{}, false, err
	}
	if last24h <= 0 {
		return problem{}, false, nil
	}
	return problem{Notice: oncall.Notice{
		Key: unbilledKey, Title: "AI usage is not being billed", Subject: "control plane",
		Detail: fmt.Sprintf("%d usage lines in the last 24 hours had no price (%d in all)", last24h, total),
		Advice: "A model in use has no current price, or the price catalog cannot be read. The usage is served and not charged.",
	}}, true, nil
}
