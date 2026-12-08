// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package fleet

import (
	"context"
	"io"
	"log/slog"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/clock"
	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/oncall"
)

type fakePager struct {
	open map[string]oncall.Notice
	sent int
	// told is every message that ended a page, in order.
	told []string
}

func (p *fakePager) OpenNotice(_ context.Context, n oncall.Notice) {
	p.open[n.Key] = n
	p.sent++
}
func (p *fakePager) Resolve(_ context.Context, key string) {
	delete(p.open, key)
	p.told = append(p.told, "over "+key)
}
func (p *fakePager) Unwatch(_ context.Context, key, _ string) {
	delete(p.open, key)
	p.told = append(p.told, "gone "+key)
}
func (p *fakePager) Unresolved(string) []string {
	var out []string
	for k := range p.open {
		out = append(out, k)
	}
	return out
}

type world struct {
	t     *testing.T
	fleet clock.Survey
	pager *fakePager
	w     *Watcher
	now   time.Time
}

func newWorld(t *testing.T) *world {
	x := &world{t: t, now: time.Unix(1_796_000_000, 0), pager: &fakePager{open: map[string]oncall.Notice{}}}
	x.fleet.Enclaves = []clock.Enclave{{ID: "m1", Kind: "enclave", Name: "m1"}, {ID: "v1", Kind: "vault", Name: "g/v1"}}
	x.fleet.States, x.fleet.Standing = map[string]model.ClockEnclave{}, map[string]model.ClockVaultAlert{}
	x.w = &Watcher{
		Fleet: func(context.Context) (clock.Survey, error) { return x.fleet, nil },
		Pager: func() Pager { return x.pager }, Now: func() time.Time { return x.now },
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return x
}

// group sets the one group: v1 to vN, of which the first ones answer.
func (x *world) group(answering, total, needed int) {
	g := clock.VaultGroup{ID: "g", Name: "g", Needed: needed, Total: total, Answering: answering, CheckedAt: x.now}
	for i := range total {
		id := "v" + string(rune('1'+i))
		g.Members = append(g.Members, clock.VaultMember{ID: id, Name: "g/" + id, Answering: i < answering})
	}
	x.fleet.Groups = []clock.VaultGroup{g}
}

// check runs one round on a list just read, and compares the open pages.
func (x *world) check(want ...string) {
	x.t.Helper()
	x.fleet.ListedAt = x.now
	x.round(want...)
}

func (x *world) round(want ...string) {
	x.t.Helper()
	x.w.Check(context.Background())
	got := x.pager.Unresolved("")
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		x.t.Fatalf("open pages %v, want %v", got, want)
	}
}

func TestALostEnclaveIsPagedOnceAndCloses(t *testing.T) {
	x := newWorld(t)
	x.check()
	x.fleet.States["m1"] = model.ClockEnclave{EnclaveID: "m1", Quarantined: true, QuarantineReason: "unreachable"}
	x.check("fleet:enclave:m1")
	x.check("fleet:enclave:m1")
	if x.pager.sent != 1 {
		t.Fatalf("paged %d times", x.pager.sent)
	}
	delete(x.fleet.States, "m1")
	x.check()
}

func TestAVaultSeenLostByEitherSideIsOnePageUntilBothSeeIt(t *testing.T) {
	x := newWorld(t)
	x.fleet.Standing["v1"] = model.ClockVaultAlert{EnclaveID: "v1", Event: "clock.vault_unreachable", Reason: "silent"}
	x.group(3, 3, 1)
	x.check("fleet:vault:v1")
	x.fleet.Groups[0].Members[0].Answering = false
	x.check("fleet:vault:v1")
	delete(x.fleet.Standing, "v1")
	x.check("fleet:vault:v1")
	x.fleet.Groups[0].Members[0].Answering = true
	x.check()
	if x.pager.sent != 1 {
		t.Fatalf("paged %d times", x.pager.sent)
	}
}

func TestAGroupPagesUrgentlyAtItsThresholdAndBelow(t *testing.T) {
	x := newWorld(t)
	x.group(3, 4, 2)
	x.check("fleet:vault:v4")
	x.group(2, 4, 2)
	x.check("fleet:group:g:margin", "fleet:vault:v3", "fleet:vault:v4")
	if !x.pager.open["fleet:group:g:margin"].Urgent || x.pager.open["fleet:vault:v3"].Urgent {
		t.Fatal("the group's page is urgent, a vault's is not")
	}
	// Getting worse tells nobody that anything is over.
	x.group(1, 4, 2)
	x.check("fleet:group:g:lost", "fleet:group:g:margin", "fleet:vault:v2", "fleet:vault:v3", "fleet:vault:v4")
	if len(x.pager.told) != 0 {
		t.Fatalf("told %v as the group got worse", x.pager.told)
	}
	x.group(4, 4, 2)
	x.check()
	x.pager.told = nil
	// A group with no key left is gone from the list, which is no recovery.
	x.group(1, 4, 2)
	x.check("fleet:group:g:lost", "fleet:vault:v2", "fleet:vault:v3", "fleet:vault:v4")
	x.fleet.Groups = []clock.VaultGroup{}
	x.check()
	if len(x.pager.told) != 4 || strings.Contains(strings.Join(x.pager.told, " "), "over fleet:group") {
		t.Fatalf("told %v about a group that left the list", x.pager.told)
	}
}

func TestOneSlowAnswerWakesNobody(t *testing.T) {
	x := newWorld(t)
	x.group(2, 4, 2)
	since := x.now.Add(-2 * time.Minute)
	x.fleet.Groups[0].Members[2].FailingSince = &since
	x.fleet.Groups[0].Members[3].FailingSince = &since
	x.check()
	x.now = x.now.Add(time.Minute)
	x.fleet.Groups[0].CheckedAt = x.now
	x.check("fleet:group:g:margin", "fleet:vault:v3", "fleet:vault:v4")
}

func TestACheckFromTheFutureIsNotBelieved(t *testing.T) {
	x := newWorld(t)
	x.group(1, 4, 2)
	x.fleet.Groups[0].CheckedAt = x.now.Add(6 * time.Minute)
	x.check("fleet:vault-check")
}

func TestAListThatCannotBeReadIsPagedAsThat(t *testing.T) {
	x := newWorld(t)
	x.group(4, 4, 2)
	x.check()
	x.now = x.now.Add(16 * time.Minute)
	x.round("fleet:list")
	x.group(4, 4, 2)
	x.check()
	// Also when nothing was ever read since the monitor started.
	x = newWorld(t)
	x.fleet.Enclaves = nil
	x.round()
	x.now = x.now.Add(16 * time.Minute)
	x.round("fleet:list")
}

func TestWorkOnTheHostDoesNotExplainAWrongClock(t *testing.T) {
	x := newWorld(t)
	x.fleet.Enclaves[0].PlannedWork = &clock.PlannedWork{ID: "a", StartsAt: x.now, EndsAt: x.now.Add(30 * time.Minute)}
	x.fleet.States["m1"] = model.ClockEnclave{EnclaveID: "m1", Quarantined: true, QuarantineReason: "unreachable: 2 polls"}
	x.check()
	x.fleet.States["m1"] = model.ClockEnclave{EnclaveID: "m1", Quarantined: true, QuarantineReason: "clock: host_clock_wrong"}
	x.check("fleet:enclave:m1")
}

func TestAMemberDeclaredLostStillCountsInItsGroup(t *testing.T) {
	x := newWorld(t)
	x.group(2, 3, 2)
	x.fleet.Groups[0].Members[2].Lost = true
	x.check("fleet:group:g:margin")
}

func TestASilentCheckIsPagedAndClosesNothing(t *testing.T) {
	x := newWorld(t)
	x.group(2, 4, 2)
	x.check("fleet:group:g:margin", "fleet:vault:v3", "fleet:vault:v4")
	x.now = x.now.Add(16 * time.Minute)
	x.fleet.Groups[0].Answering = 4
	x.check("fleet:group:g:margin", "fleet:vault-check", "fleet:vault:v3", "fleet:vault:v4")
	// Nor does a control plane that says nothing about the groups.
	x.fleet.Groups = nil
	x.check("fleet:group:g:margin", "fleet:vault-check", "fleet:vault:v3", "fleet:vault:v4")
	x.group(4, 4, 2)
	x.check()
}

func TestAnOldListClosesNothing(t *testing.T) {
	x := newWorld(t)
	x.fleet.States["m1"] = model.ClockEnclave{EnclaveID: "m1", Quarantined: true, QuarantineReason: "unreachable"}
	x.check("fleet:enclave:m1")
	delete(x.fleet.States, "m1")
	x.now = x.now.Add(6 * time.Minute)
	x.round("fleet:enclave:m1")
	x.check()
}

func TestWorkOnTheHostHoldsItsPageForTwoHoursAtMost(t *testing.T) {
	x := newWorld(t)
	x.fleet.States["m1"] = model.ClockEnclave{EnclaveID: "m1", FailedPolls: clock.MaxFailedPolls}
	announce := func(id string) {
		x.fleet.Enclaves[0].PlannedWork = &clock.PlannedWork{ID: id, StartsAt: x.now, EndsAt: x.now.Add(30 * time.Minute)}
	}
	announce("a")
	x.check()
	x.now = x.now.Add(31 * time.Minute)
	x.check("fleet:enclave:m1")

	x = newWorld(t)
	x.fleet.States["m1"] = model.ClockEnclave{EnclaveID: "m1", FailedPolls: clock.MaxFailedPolls}
	for range 5 {
		announce("again")
		x.check()
		x.now = x.now.Add(25 * time.Minute)
	}
	announce("again")
	x.check("fleet:enclave:m1")
}

// Checks that take no reading page the operators once, however many there
// are, and the page ends when every check reads again.
func TestChecksThatTakeNoReadingArePagedOnceForAll(t *testing.T) {
	x := newWorld(t)
	var losses []core.CoverageLoss
	x.w.Coverage = func() []core.CoverageLoss { return losses }
	x.check()
	for i := range 5 {
		losses = append(losses, core.CoverageLoss{App: "app-" + string(rune('a'+i)), Check: "mon-reachable", Rounds: 3,
			Reason: "every reading was an error (policy)"})
	}
	x.check("fleet:coverage")
	x.check("fleet:coverage")
	if x.pager.sent != 1 {
		t.Fatalf("paged %d times for five checks", x.pager.sent)
	}
	n := x.pager.open["fleet:coverage"]
	if n.Subject != "5 checks" || !strings.Contains(n.Detail, "app-a/mon-reachable: 3 rounds, every reading was an error (policy)") ||
		!strings.Contains(n.Detail, "and 2 more") {
		t.Fatalf("the page: %+v", n)
	}
	losses = nil
	x.check()
	if len(x.pager.told) != 1 || x.pager.told[0] != "over fleet:coverage" {
		t.Fatalf("the page did not end: %v", x.pager.told)
	}
}
