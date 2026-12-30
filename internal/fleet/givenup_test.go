// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package fleet

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Privasys/container-app-service-monitoring/internal/clock"
	"github.com/Privasys/container-app-service-monitoring/internal/oncall"
)

func givenUp(gen int, source string, day int) clock.GivenUpGeneration {
	return clock.GivenUpGeneration{
		Handle:       fmt.Sprintf("apps.privasys.org/m1/data/v%d", gen),
		SourceHandle: "apps.privasys.org/m1/data/" + source,
		At:           fmt.Sprintf("2027-02-%02dT10:00:00Z", day),
	}
}

// givenUpWorld is a world whose one TDX machine m1 lists gens, read now.
func (x *world) givenUp(gens ...clock.GivenUpGeneration) {
	checked := x.now
	l := append([]clock.GivenUpGeneration{}, gens...)
	x.fleet.Enclaves[0].TeeType = "tdx"
	x.fleet.Enclaves[0].KeyHealth = &clock.KeyHealth{
		State: clock.KeyHealthOK, StaleKeyGenerations: khList(), GivenUpGenerations: &l, CheckedAt: &checked,
	}
}

func TestAGivenUpGenerationPagesOnceAndAgainOnlyWhenTheListGrows(t *testing.T) {
	x := newWorld(t)
	// No list (an older runtime) and an empty one say nothing.
	x.fleet.Enclaves[0].TeeType = "tdx"
	checked := x.now
	x.fleet.Enclaves[0].KeyHealth = &clock.KeyHealth{State: clock.KeyHealthOK, StaleKeyGenerations: khList(), CheckedAt: &checked}
	x.check()
	x.givenUp()
	x.check()

	x.givenUp(givenUp(17, "v16", 1))
	x.check("fleet:given-up:m1:17")
	n := x.pager.open["fleet:given-up:m1:17"]
	if n.Urgent || n.Subject != "m1" || !strings.Contains(n.Detail, "generation 17, given up on 1 February 2027 10:00 UTC") {
		t.Fatalf("page: %+v", n)
	}
	if strings.Contains(n.Detail+n.Advice, "apps.privasys.org") {
		t.Fatalf("the page names a handle: %+v", n)
	}
	// The same list, day after day: nothing new.
	x.check("fleet:given-up:m1:17")
	if x.pager.sent != 1 {
		t.Fatalf("paged %d times", x.pager.sent)
	}
	// The list grows: one new page, and the old one ends saying why.
	x.givenUp(givenUp(17, "v16", 1), givenUp(18, "v16", 2))
	x.check("fleet:given-up:m1:18")
	if got := x.pager.told; len(got) != 1 || got[0] != "gone fleet:given-up:m1:17" {
		t.Fatalf("ended as %v", got)
	}
	// An unread list keeps the page.
	x.fleet.Enclaves[0].KeyHealth = &clock.KeyHealth{State: clock.KeyHealthUnknown, Error: "503", CheckedAt: &checked}
	x.check("fleet:given-up:m1:18")
	// The entries age out: the page is over.
	x.givenUp()
	x.check()
	if got := x.pager.told; got[len(got)-1] != "over fleet:given-up:m1:18" {
		t.Fatalf("ended as %v", got)
	}
}

func TestFiveGivenUpFromTheKeyInUseIsUrgentButOlderOnesDoNotCount(t *testing.T) {
	x := newWorld(t)
	// Three left before a renewal that worked (from v10), then four from v16.
	gens := []clock.GivenUpGeneration{givenUp(11, "v10", 1), givenUp(12, "v10", 1), givenUp(13, "v10", 1)}
	for i := range 4 {
		gens = append(gens, givenUp(17+i, "v16", 2+i))
	}
	x.givenUp(gens...)
	x.check("fleet:given-up:m1:20")
	if n := x.pager.open["fleet:given-up:m1:20"]; n.Urgent || !strings.Contains(n.Detail, "7 given up in all, 4 from the same key as the newest") {
		t.Fatalf("page: %+v", n)
	}
	x.givenUp(append(gens, givenUp(21, "v16", 6))...)
	x.check("fleet:given-up:m1:21")
	if n := x.pager.open["fleet:given-up:m1:21"]; !n.Urgent || !strings.Contains(n.Advice, "After 8") {
		t.Fatalf("page: %+v", n)
	}
}

func TestAStaleKeyPageStaysWhileTheListCannotBeRead(t *testing.T) {
	x := newWorld(t)
	checked := x.now
	x.fleet.Enclaves[0].TeeType = "tdx"
	x.fleet.Enclaves[0].KeyHealth = &clock.KeyHealth{State: clock.KeyHealthOK, CheckedAt: &checked,
		StaleKeyGenerations: khList(clock.StaleKeyGeneration{StaleHandle: "h/v3", SourceHandle: "h/v2"})}
	x.check("fleet:stale-keys:m1")
	x.fleet.Enclaves[0].KeyHealth = &clock.KeyHealth{State: clock.KeyHealthUnknown, Error: "503", CheckedAt: &checked}
	x.check("fleet:stale-keys:m1")
}

func TestOkWithoutAListKeepsTheGivenUpAndStaleKeyPages(t *testing.T) {
	x := newWorld(t)
	checked := x.now
	x.fleet.Enclaves[0].TeeType = "tdx"
	x.fleet.Enclaves[0].KeyHealth = &clock.KeyHealth{State: clock.KeyHealthOK, CheckedAt: &checked,
		StaleKeyGenerations: khList(clock.StaleKeyGeneration{StaleHandle: "h/v3", SourceHandle: "h/v2"}),
		GivenUpGenerations:  &[]clock.GivenUpGeneration{givenUp(17, "v16", 1)}}
	x.check("fleet:given-up:m1:17", "fleet:stale-keys:m1")
	// Back to a runtime without the given-up list: its page stays.
	x.fleet.Enclaves[0].KeyHealth.GivenUpGenerations = nil
	x.check("fleet:given-up:m1:17", "fleet:stale-keys:m1")
	// "ok" without the stale list: that page stays too, and the list is
	// paged about as unread.
	x.fleet.Enclaves[0].KeyHealth.StaleKeyGenerations = nil
	x.check("fleet:given-up:m1:17", "fleet:stale-keys:m1", "fleet:key-health:m1")
}

func TestAGenerationIsDigitsOrUnknown(t *testing.T) {
	for handle, want := range map[string]string{
		"apps.privasys.org/m1/data/v17": "17",
		"apps.privasys.org/m1/data/vx":  "unknown",
		"apps.privasys.org/m1/data/v":   "unknown",
		"apps.privasys.org/m1/data/17":  "unknown",
		"apps.privasys.org/v1/secret":   "unknown",
		"":                              "unknown",
	} {
		if got := (clock.GivenUpGeneration{Handle: handle}).Generation(); got != want {
			t.Errorf("%q gives %q, want %q", handle, got, want)
		}
	}
}

func TestWithTheGenerationInUseOnlyItsFailuresCount(t *testing.T) {
	x := newWorld(t)
	gens := []clock.GivenUpGeneration{}
	for i := range 5 {
		gens = append(gens, givenUp(17+i, "v16", 1+i))
	}
	// The control plane says v22 is in use: a renewal worked since, so none
	// of the five counts, and the page is not urgent.
	x.fleet.Enclaves[0].DataKeyGeneration = "22"
	x.givenUp(gens...)
	x.check("fleet:given-up:m1:21")
	n := x.pager.open["fleet:given-up:m1:21"]
	if n.Urgent || !strings.Contains(n.Detail, "5 given up in all, 0 from the key in use, generation 22") {
		t.Fatalf("page: %+v", n)
	}
	// Still on v16: all five count.
	x.pager.open = map[string]oncall.Notice{}
	x.fleet.Enclaves[0].DataKeyGeneration = "16"
	x.check("fleet:given-up:m1:21")
	if n := x.pager.open["fleet:given-up:m1:21"]; !n.Urgent || strings.Contains(n.Advice, "may have worked") {
		t.Fatalf("page: %+v", n)
	}
	// Without the field, the cautious wording.
	x.pager.open = map[string]oncall.Notice{}
	x.fleet.Enclaves[0].DataKeyGeneration = ""
	x.check("fleet:given-up:m1:21")
	if n := x.pager.open["fleet:given-up:m1:21"]; !n.Urgent || !strings.Contains(n.Advice, "may have worked") {
		t.Fatalf("page: %+v", n)
	}
}
