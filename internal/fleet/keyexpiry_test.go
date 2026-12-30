// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package fleet

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/clock"
)

func yes() *bool { b := true; return &b }
func no() *bool  { b := false; return &b }

const day = 24 * time.Hour

// keysWorld is a world whose watcher keeps key dates in dir, with one app.
func keysWorld(t *testing.T, dir string) (*world, *[]clock.App, *error) {
	x := newWorld(t)
	k, err := LoadKeyDates(dir)
	if err != nil {
		t.Fatal(err)
	}
	x.w.Keys = k
	apps := &[]clock.App{}
	var readErr error
	x.w.Apps = func(context.Context) ([]clock.App, error) {
		if readErr != nil {
			return nil, readErr
		}
		return *apps, nil
	}
	return x, apps, &readErr
}

func TestAnAppKeyPagesTwentyFiveDaysBeforeItsEndAndStopsWhenRenewed(t *testing.T) {
	x, apps, _ := keysWorld(t, t.TempDir())
	end := x.now.Add(30 * day)
	*apps = []clock.App{{ID: "a1", Name: "drive", Deployed: true, ContainerState: "running",
		VaultKey: yes(), VaultKeyExpiresAt: end.Format(time.RFC3339)}}
	x.check()
	x.now = x.now.Add(5*day + time.Hour)
	x.check("fleet:key-expiry:app:a1")
	n := x.pager.open["fleet:key-expiry:app:a1"]
	if n.Urgent || n.Subject != "drive" || n.Title != "An app's vault key ends soon" || !strings.Contains(n.Detail, "in 24 days") ||
		!strings.Contains(n.Advice, "the renewal failed, or is switched off") {
		t.Fatalf("page: %+v", n)
	}
	// Renewed: the end moves on, and the page is over.
	(*apps)[0].VaultKeyExpiresAt = x.now.Add(90 * day).Format(time.RFC3339)
	x.check()
	if got := x.pager.told; len(got) != 1 || got[0] != "over fleet:key-expiry:app:a1" {
		t.Fatalf("ended as %v", got)
	}
}

func TestAKeyWithNoKnownEndPagesAndAnOlderListSaysNothing(t *testing.T) {
	x, apps, _ := keysWorld(t, t.TempDir())
	*apps = []clock.App{
		{ID: "a1", Name: "one", Deployed: true, ContainerState: "running", VaultKey: yes()},
		{ID: "a2", Name: "two", Deployed: true, ContainerState: "running", VaultKey: yes(), VaultKeyExpiresAt: "not a date"},
		{ID: "a3", Name: "three", Deployed: true, ContainerState: "running", VaultKey: no()},
		{ID: "a4", Name: "four", Deployed: true, ContainerState: "running"},
	}
	x.check("fleet:key-expiry:app:a1", "fleet:key-expiry:app:a2")
	if n := x.pager.open["fleet:key-expiry:app:a1"]; n.Title != "An app's vault key has no known end" || n.Urgent {
		t.Fatalf("page: %+v", n)
	}
	// A control plane older than the fields: what was kept stays.
	(*apps)[0].VaultKey, (*apps)[1].VaultKey = nil, nil
	x.check("fleet:key-expiry:app:a1", "fleet:key-expiry:app:a2")
	// No key any more: the page is over.
	(*apps)[0].VaultKey = no()
	x.check("fleet:key-expiry:app:a2")
}

func TestTheKeptDatesPageWhileTheControlPlaneDoesNotAnswerEvenAfterARestart(t *testing.T) {
	dir := t.TempDir()
	x, apps, _ := keysWorld(t, dir)
	x.fleet.Enclaves[0].DataKey = yes()
	x.fleet.Enclaves[0].DataKeyExpiresAt = x.now.Add(40 * day).Format(time.RFC3339)
	*apps = []clock.App{{ID: "a1", Name: "drive", Deployed: true, ContainerState: "running",
		VaultKey: yes(), VaultKeyExpiresAt: x.now.Add(40 * day).Format(time.RFC3339)}}
	x.check()
	if _, err := os.Stat(filepath.Join(dir, keyFile)); err != nil {
		t.Fatalf("the dates were not kept: %v", err)
	}

	// The monitor restarts while the control plane does not answer: nothing
	// is read, ever, and the kept dates still page when they come due.
	y, _, readErr := keysWorld(t, dir)
	*readErr = errors.New("connection refused")
	y.w.Fleet = func(context.Context) (clock.Survey, error) { return clock.Survey{}, nil }
	y.now = x.now.Add(16 * day)
	y.round("fleet:key-expiry:app:a1", "fleet:key-expiry:enclave:m1")
	if n := y.pager.open["fleet:key-expiry:enclave:m1"]; n.Title != "A machine's vault key ends soon" || n.Subject != "m1" {
		t.Fatalf("page: %+v", n)
	}
}

func TestAPageTurnsUrgentAWeekBeforeTheEnd(t *testing.T) {
	x, apps, _ := keysWorld(t, t.TempDir())
	end := x.now.Add(10 * day)
	*apps = []clock.App{{ID: "a1", Name: "drive", Deployed: true, ContainerState: "running",
		VaultKey: yes(), VaultKeyExpiresAt: end.Format(time.RFC3339)}}
	x.check("fleet:key-expiry:app:a1")
	x.now = x.now.Add(3*day + time.Hour)
	x.check("fleet:key-expiry:app:a1:urgent")
	if n := x.pager.open["fleet:key-expiry:app:a1:urgent"]; !n.Urgent || !strings.Contains(n.Detail, "in 6 days") {
		t.Fatalf("page: %+v", n)
	}
	if got := x.pager.told; len(got) != 1 || got[0] != "gone fleet:key-expiry:app:a1" {
		t.Fatalf("the first page ended as %v", got)
	}
	x.now = end.Add(time.Hour)
	x.check("fleet:key-expiry:app:a1:urgent")
}

func TestADeletedAppEndsItsPageButAListOfNoAppsDoesNot(t *testing.T) {
	x, apps, _ := keysWorld(t, t.TempDir())
	soon := x.now.Add(10 * day).Format(time.RFC3339)
	other := clock.App{ID: "a2", Name: "other", Deployed: true, ContainerState: "running", VaultKey: no()}
	*apps = []clock.App{{ID: "a1", Name: "drive", Deployed: true, ContainerState: "running",
		VaultKey: yes(), VaultKeyExpiresAt: soon, PullCredential: yes(), PullCredentialExpiresAt: soon}, other}
	x.check("fleet:key-expiry:app:a1", "fleet:key-expiry:pull:a1")
	// A list of no apps at all proves nothing.
	*apps = nil
	x.check("fleet:key-expiry:app:a1", "fleet:key-expiry:pull:a1")
	// A list without it does.
	*apps = []clock.App{other}
	x.check()
	got := append([]string(nil), x.pager.told...)
	sort.Strings(got)
	if len(got) != 2 || got[0] != "gone fleet:key-expiry:app:a1" || got[1] != "gone fleet:key-expiry:pull:a1" {
		t.Fatalf("ended as %v", got)
	}
}

func TestTheReadTimeIsKeptOnDiskAtLeastDaily(t *testing.T) {
	dir := t.TempDir()
	x, _, _ := keysWorld(t, dir)
	x.fleet.Enclaves[0].DataKey = yes()
	x.check("fleet:key-expiry:enclave:m1")
	x.now = x.now.Add(25 * time.Hour)
	x.check("fleet:key-expiry:enclave:m1")
	k, err := LoadKeyDates(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := k.recs["enclave:m1"].ReadAt; !got.Equal(x.now) {
		t.Fatalf("kept read time %v, want %v", got, x.now)
	}
}

func TestAPullCredentialSaysTheOwnerMustRegisterANewOne(t *testing.T) {
	x, apps, _ := keysWorld(t, t.TempDir())
	*apps = []clock.App{{ID: "a1", Name: "customer", Deployed: true, ContainerState: "running",
		VaultKey: no(), PullCredential: yes(), PullCredentialExpiresAt: x.now.Add(20 * day).Format(time.RFC3339)}}
	x.check("fleet:key-expiry:pull:a1")
	n := x.pager.open["fleet:key-expiry:pull:a1"]
	if n.Title != "An app's image pull credential ends soon" || !strings.Contains(n.Advice, "owner must register a new one") {
		t.Fatalf("page: %+v", n)
	}
	(*apps)[0].PullCredential = no()
	x.check()
}

func TestAStoppedAppsEndedKeyIsLetGoAfterTwoWeeks(t *testing.T) {
	x, apps, _ := keysWorld(t, t.TempDir())
	end := x.now.Add(2 * day)
	*apps = []clock.App{{ID: "a1", Name: "old", Deployed: false, VaultKey: yes(), VaultKeyExpiresAt: end.Format(time.RFC3339)}}
	x.check("fleet:key-expiry:app:a1:urgent")
	x.now = end.Add(13 * day)
	x.check("fleet:key-expiry:app:a1:urgent")
	x.now = end.Add(15 * day)
	x.check()
	if got := x.pager.told; got[len(got)-1] != "gone fleet:key-expiry:app:a1:urgent" {
		t.Fatalf("ended as %v", got)
	}
}

func TestAMachineThatLeftTheListKeepsItsPageUntilItsKeyEndsOrNinetyDays(t *testing.T) {
	x, _, _ := keysWorld(t, t.TempDir())
	soon := x.now.Add(10 * day)
	x.fleet.Enclaves = append(x.fleet.Enclaves, clock.Enclave{ID: "m2", Kind: "enclave", Name: "m2", DataKey: yes()})
	x.fleet.Enclaves[0].DataKey = yes()
	x.fleet.Enclaves[0].DataKeyExpiresAt = soon.Format(time.RFC3339)
	x.check("fleet:key-expiry:enclave:m1", "fleet:key-expiry:enclave:m2")
	// Both leave the list (m2 has no known end).
	x.fleet.Enclaves = x.fleet.Enclaves[1:2]
	x.check("fleet:key-expiry:enclave:m1", "fleet:key-expiry:enclave:m2")
	if ps := x.w.Keys.problems(x.now); len(ps) != 2 || !strings.Contains(ps[0].Advice, "not in the platform's list") {
		t.Fatalf("problems: %+v", ps)
	}
	// m1's key ends: its page goes. m2 stays until 90 days after its last read.
	x.now = soon.Add(-2 * day)
	x.check("fleet:key-expiry:enclave:m1:urgent", "fleet:key-expiry:enclave:m2")
	x.now = soon.Add(time.Hour)
	x.check("fleet:key-expiry:enclave:m2")
	x.now = x.now.Add(keyLongest)
	x.check()
	told := strings.Join(x.pager.told, " ")
	if !strings.Contains(told, "gone fleet:key-expiry:enclave:m1:urgent") || !strings.Contains(told, "gone fleet:key-expiry:enclave:m2") {
		t.Fatalf("ended as %v", x.pager.told)
	}
}

func TestAKeptFileThatSaysNullStartsEmpty(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, keyFile), []byte("null"), 0o600); err != nil {
		t.Fatal(err)
	}
	x, apps, _ := keysWorld(t, dir)
	*apps = []clock.App{{ID: "a1", Name: "a", Deployed: true, ContainerState: "running", VaultKey: yes()}}
	x.check("fleet:key-expiry:app:a1")
}
