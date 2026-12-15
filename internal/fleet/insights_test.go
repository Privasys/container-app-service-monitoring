// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package fleet

import (
	"strings"
	"testing"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/clock"
)

func ihEnclave(id string, ih *clock.InsightsHealth) clock.Enclave {
	return clock.Enclave{ID: id, Name: id, TeeType: "tdx", InsightsHealth: ih}
}

func ihOK(hour time.Time, checked time.Time, apps ...clock.InsightsApp) *clock.InsightsHealth {
	return &clock.InsightsHealth{State: clock.KeyHealthOK, CheckedAt: &checked, Runtime: "tdx", HourStart: &hour, Apps: apps}
}

func ihRun(s *insightsState, now time.Time, es ...clock.Enclave) map[string]problem {
	f := clock.Survey{ListedAt: now}
	f.Enclaves = es
	return khKeys(s.problems(f, now))
}

func TestInsightsCleanHourPagesNothing(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 30, 0, 0, time.UTC)
	var s insightsState
	got := ihRun(&s, now, ihEnclave("e", ihOK(now.Truncate(time.Hour).Add(-time.Hour), now,
		clock.InsightsApp{AppID: "a", Requests: 10, Complete: true, Status: map[string]int64{"5xx": 9}})))
	if len(got) != 0 {
		t.Fatalf("a busy, failing app paged the platform: %v", got)
	}
}

func TestInsightsStoreSetAsidePagesAtOnce(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 30, 0, 0, time.UTC)
	var s insightsState
	got := ihRun(&s, now, ihEnclave("e", ihOK(now.Truncate(time.Hour), now,
		clock.InsightsApp{AppID: "a", StoreMovedAside: 1, Complete: true})))
	if _, ok := got[insightsStoreKey+"e:a"]; !ok || len(got) != 1 {
		t.Fatalf("pages %v", got)
	}
}

// Unreadable and overflow page on the second bad hour running, not the first,
// and a good hour ends the run; an incomplete hour neither counts nor resets.
func TestInsightsTwoHoursRunning(t *testing.T) {
	h0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	var s insightsState
	bad := func(h time.Time, complete bool) map[string]problem {
		return ihRun(&s, h.Add(10*time.Minute), ihEnclave("e", ihOK(h, h.Add(5*time.Minute),
			clock.InsightsApp{AppID: "a", StoreUnreadable: true, OverflowRows: 3, Complete: complete})))
	}
	if got := bad(h0, true); len(got) != 0 {
		t.Fatalf("paged on the first hour: %v", got)
	}
	// The same hour read again is still one hour.
	if got := bad(h0, true); len(got) != 0 {
		t.Fatalf("paged on the same hour read twice: %v", got)
	}
	got := bad(h0.Add(time.Hour), true)
	if _, ok := got[insightsStoreKey+"e:a"]; !ok {
		t.Fatalf("no store page on the second hour: %v", got)
	}
	if _, ok := got[insightsOverflowKey+"e:a"]; !ok {
		t.Fatalf("no overflow page on the second hour: %v", got)
	}
	// A good hour ends both.
	good := h0.Add(2 * time.Hour)
	if got := ihRun(&s, good.Add(10*time.Minute), ihEnclave("e", ihOK(good, good.Add(5*time.Minute),
		clock.InsightsApp{AppID: "a", Complete: true}))); len(got) != 0 {
		t.Fatalf("still paged after a good hour: %v", got)
	}
	// A gap of an hour starts the run again.
	if got := bad(h0.Add(4*time.Hour), true); len(got) != 0 {
		t.Fatalf("a run across a gap paged: %v", got)
	}
	// An incomplete hour says nothing, and the next bad one is not adjacent.
	if got := bad(h0.Add(5*time.Hour), false); len(got) != 0 {
		t.Fatalf("an incomplete hour paged: %v", got)
	}
}

func TestInsightsUnreadPagesAfterTwoHours(t *testing.T) {
	start := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	var s insightsState
	at := func(now time.Time) map[string]problem {
		return ihRun(&s, now, ihEnclave("e", &clock.InsightsHealth{State: clock.KeyHealthUnknown, Error: "dial", CheckedAt: &now}))
	}
	if got := at(start); len(got) != 0 {
		t.Fatalf("paged at once: %v", got)
	}
	if got := at(start.Add(119 * time.Minute)); len(got) != 0 {
		t.Fatalf("paged before two hours: %v", got)
	}
	if _, ok := at(start.Add(2 * time.Hour))[insightsKey+"e"]; !ok {
		t.Fatal("no page after two hours")
	}
}

func TestInsightsOldOrUntimedReadPages(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 30, 0, 0, time.UTC)
	old := now.Add(-151 * time.Minute)
	var s insightsState
	if _, ok := ihRun(&s, now, ihEnclave("e", ihOK(now.Truncate(time.Hour), old)))[insightsKey+"e"]; !ok {
		t.Fatal("an old read did not page")
	}
	if _, ok := ihRun(&s, now, ihEnclave("e", &clock.InsightsHealth{State: clock.KeyHealthOK}))[insightsKey+"e"]; !ok {
		t.Fatal("a read with no time did not page")
	}
	if _, ok := ihRun(&s, now, ihEnclave("e", &clock.InsightsHealth{State: "fine", CheckedAt: &now}))[insightsKey+"e"]; !ok {
		t.Fatal("an unknown state did not page")
	}
	if got := ihRun(&s, now, ihEnclave("e", &clock.InsightsHealth{State: clock.KeyHealthNotSupported}), ihEnclave("f", nil)); len(got) != 0 {
		t.Fatalf("not_supported or no field paged: %v", got)
	}
}

func TestInsightsPageOfAGoneEnclave(t *testing.T) {
	f := clock.Survey{}
	if gone(f, insightsStoreKey+"x:app") == "" {
		t.Fatal("a page about an enclave not listed is not ended as gone")
	}
	f.Enclaves = []clock.Enclave{{ID: "x"}}
	if gone(f, insightsOverflowKey+"x:app") != "" || gone(f, insightsKey+"x") != "" {
		t.Fatal("a listed enclave is called gone")
	}
}

// On TDX a store set aside points to the host's disk, and says so.
func TestInsightsSetAsideOnTDXSaysTampering(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 30, 0, 0, time.UTC)
	var s insightsState
	ih := ihOK(now.Truncate(time.Hour), now, clock.InsightsApp{AppID: "a", StoreMovedAside: 1, Complete: true})
	p := ihRun(&s, now, ihEnclave("e", ih))[insightsStoreKey+"e:a"]
	if p.Urgent || !strings.Contains(p.Advice, "tampering") || !strings.Contains(p.Advice, "tell Security") {
		t.Fatalf("page %+v", p)
	}
	ih.Runtime = "mini"
	if p := ihRun(&s, now, ihEnclave("e", ih))[insightsStoreKey+"e:a"]; strings.Contains(p.Advice, "tampering") {
		t.Fatalf("mini page %+v", p)
	}
}
