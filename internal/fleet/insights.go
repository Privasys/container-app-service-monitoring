// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package fleet

import (
	"fmt"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/clock"
	"github.com/Privasys/container-app-service-monitoring/internal/oncall"
)

// Usage-insights health: the platform's own faults in counting usage, paged to
// the platform's team. An app's traffic, errors and latency are shown, never
// paged here: an app that fails pages its owner through its own checks.
//
// Pages, none urgent:
//   - insightsKey: a runtime's insights cannot be read for more than two
//     hours, or its last read is too old. An unread hour is never a quiet one.
//   - insightsStoreKey: an app's store was set aside (its data restarted), at
//     once; or found unreadable two hours running.
//   - insightsOverflowKey: an app's rows overflowed two hours running: usage
//     is being lost, not just late.
// An hour the runtime restarted in (complete false) says nothing either way.

const (
	insightsKey         = prefix + "insights:"
	insightsStoreKey    = prefix + "insights-store:"
	insightsOverflowKey = prefix + "insights-overflow:"

	// insightsUnknownFor is how long a runtime's insights may go unread: two
	// of the control plane's hourly reads.
	insightsUnknownFor = 2 * time.Hour
	// insightsCheckedStale is how old the last read may be, against when the
	// list was read.
	insightsCheckedStale = 150 * time.Minute
)

// insightsRun is a run of bad hours for one app and one kind of fault.
type insightsRun struct{ first, last time.Time }

// insightsState is what the insights pages remember from one check to the
// next.
type insightsState struct {
	unknownSince map[string]time.Time
	runs         map[string]insightsRun
}

// note records an hour as bad or good for key, and reports whether the bad
// run now covers two hours or more.
func (s *insightsState) note(key string, hour time.Time, bad bool) bool {
	if !bad {
		delete(s.runs, key)
		return false
	}
	r, ok := s.runs[key]
	switch {
	case ok && r.last.Equal(hour):
	case ok && r.last.Add(time.Hour).Equal(hour):
		r.last = hour
	default:
		r = insightsRun{first: hour, last: hour}
	}
	s.runs[key] = r
	return r.last.Sub(r.first) >= time.Hour
}

func (s *insightsState) problems(f clock.Survey, now time.Time) []problem {
	if s.unknownSince == nil {
		s.unknownSince, s.runs = map[string]time.Time{}, map[string]insightsRun{}
	}
	var out []problem
	seen := map[string]bool{}
	for _, e := range f.Enclaves {
		ih := e.InsightsHealth
		if ih == nil || e.IsVault() {
			continue
		}
		name := e.Name
		if name == "" {
			name = e.ID
		}
		unread := func(detail string) {
			out = append(out, problem{Notice: oncall.Notice{
				Key: insightsKey + e.ID, Title: "Usage insights cannot be read", Subject: name, Detail: detail,
				Advice: "Until this is fixed, a runtime losing usage rows or its insights store would not be paged about.",
			}})
		}
		switch ih.State {
		case clock.KeyHealthUnknown:
			seen[e.ID] = true
			since, ok := s.unknownSince[e.ID]
			if !ok {
				since = now
				s.unknownSince[e.ID] = now
			}
			if now.Sub(since) >= insightsUnknownFor {
				unread("the control plane cannot read the runtime's usage insights: " + orNone(ih.Error))
			}
		case clock.KeyHealthOK, clock.KeyHealthNotSupported:
		default:
			unread(fmt.Sprintf("the control plane reports an insights state the monitor does not know: %q", ih.State))
		}
		if ih.State == clock.KeyHealthOK || ih.State == clock.KeyHealthUnknown {
			switch {
			case ih.CheckedAt == nil:
				unread("the control plane gives no time for its last read of the runtime's usage insights")
			case f.ListedAt.Sub(*ih.CheckedAt) > insightsCheckedStale:
				unread(fmt.Sprintf("the control plane last read the runtime's usage insights over %d minutes ago", int(insightsCheckedStale.Minutes())))
			}
		}
		if ih.State != clock.KeyHealthOK {
			continue
		}
		if ih.HourStart == nil {
			unread("the control plane gives no hour for the runtime's usage insights")
			continue
		}
		hour := ih.HourStart.UTC().Truncate(time.Hour)
		for _, a := range ih.Apps {
			if !a.Complete {
				continue
			}
			storeKey := insightsStoreKey + e.ID + ":" + a.AppID
			overflowKey := insightsOverflowKey + e.ID + ":" + a.AppID
			unreadableRun := s.note(storeKey, hour, a.StoreUnreadable)
			switch {
			case a.StoreMovedAside > 0:
				// On TDX the runtime sets a store aside only when something it
				// did not make sits where the store should be (a link, a file
				// it does not own), which the container cannot reach: whoever
				// controls the host's disk put it there.
				advice := "The app's earlier usage counts on this runtime are no longer read. Find out why the store could not be read."
				if ih.Runtime == "tdx" {
					advice = "Possible tampering with the app's volume: tell Security. The app's earlier usage counts on this runtime are no longer read."
				}
				out = append(out, problem{Notice: oncall.Notice{
					Key: storeKey, Title: "An app's usage insights were set aside", Subject: name,
					Detail: fmt.Sprintf("app %s: the runtime found its insights store unreadable and started a fresh one (%d times in the hour from %s)", a.AppID, a.StoreMovedAside, hour.Format("15:04 UTC")),
					Advice: advice,
				}})
			case unreadableRun:
				out = append(out, problem{Notice: oncall.Notice{
					Key: storeKey, Title: "An app's usage insights cannot be stored", Subject: name,
					Detail: fmt.Sprintf("app %s: the runtime found its insights store unreadable for two hours running", a.AppID),
				}})
			}
			if s.note(overflowKey, hour, a.OverflowRows > 0) {
				out = append(out, problem{Notice: oncall.Notice{
					Key: overflowKey, Title: "An app's usage is being lost", Subject: name,
					Detail: fmt.Sprintf("app %s: %d usage rows overflowed in the hour from %s, and rows overflowed the hour before too", a.AppID, a.OverflowRows, hour.Format("15:04 UTC")),
				}})
			}
		}
	}
	for id := range s.unknownSince {
		if !seen[id] {
			delete(s.unknownSince, id)
		}
	}
	byKey := map[string]bool{}
	deduped := out[:0]
	for _, p := range out {
		if !byKey[p.Key] {
			byKey[p.Key] = true
			deduped = append(deduped, p)
		}
	}
	return deduped
}
