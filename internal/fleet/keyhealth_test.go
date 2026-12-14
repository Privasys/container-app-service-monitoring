// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package fleet

import (
	"strings"
	"testing"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/clock"
)

func khEnclave(id, release string, kh *clock.KeyHealth) clock.Enclave {
	return clock.Enclave{ID: id, Name: id, TeeType: "tdx", OSReleaseTag: release, KeyHealth: kh}
}

func khList(gens ...clock.StaleKeyGeneration) *[]clock.StaleKeyGeneration {
	l := append([]clock.StaleKeyGeneration{}, gens...)
	return &l
}

func khKeys(ps []problem) map[string]problem {
	out := map[string]problem{}
	for _, p := range ps {
		out[p.Key] = p
	}
	return out
}

func TestKeyHealthPages(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	fresh := now.Add(-time.Minute)
	old := now.Add(-7 * time.Minute)
	gen := clock.StaleKeyGeneration{StaleHandle: "apps.privasys.org/abc/storage-kek/v3", SourceHandle: "apps.privasys.org/abc/storage-kek/v2"}

	cases := []struct {
		name string
		e    clock.Enclave
		want []string // keys paged at once
	}{
		{"empty list is clean", khEnclave("a", "tdx-v0.2.175", &clock.KeyHealth{State: clock.KeyHealthOK, StaleKeyGenerations: khList(), CheckedAt: &fresh}), nil},
		{"a stale generation pages", khEnclave("a", "tdx-v0.2.175", &clock.KeyHealth{State: clock.KeyHealthOK, StaleKeyGenerations: khList(gen), CheckedAt: &fresh}), []string{staleKeysKey + "a"}},
		{"ok without a list is not clean", khEnclave("a", "tdx-v0.2.175", &clock.KeyHealth{State: clock.KeyHealthOK, CheckedAt: &fresh}), []string{keyHealthKey + "a"}},
		{"an old read pages", khEnclave("a", "tdx-v0.2.175", &clock.KeyHealth{State: clock.KeyHealthOK, StaleKeyGenerations: khList(), CheckedAt: &old}), []string{keyHealthKey + "a"}},
		{"a read with no time pages", khEnclave("a", "tdx-v0.2.175", &clock.KeyHealth{State: clock.KeyHealthOK, StaleKeyGenerations: khList()}), []string{keyHealthKey + "a"}},
		{"an unknown state pages", khEnclave("a", "tdx-v0.2.175", &clock.KeyHealth{State: "fine", CheckedAt: &fresh}), []string{keyHealthKey + "a"}},
		{"unknown waits", khEnclave("a", "tdx-v0.2.175", &clock.KeyHealth{State: clock.KeyHealthUnknown, Error: "dial", CheckedAt: &fresh}), nil},
		{"an old runtime is not paged", khEnclave("a", "tdx-v0.2.174", &clock.KeyHealth{State: clock.KeyHealthNotSupported}), nil},
		{"no release recorded is not paged", khEnclave("a", "", &clock.KeyHealth{State: clock.KeyHealthNotSupported}), nil},
		{"not supported on 175 waits", khEnclave("a", "tdx-v0.2.175", &clock.KeyHealth{State: clock.KeyHealthNotSupported}), nil},
		{"an older control plane says nothing", khEnclave("a", "tdx-v0.2.175", nil), nil},
		{"SGX is never read", clock.Enclave{ID: "s", TeeType: "sgx", KeyHealth: &clock.KeyHealth{State: clock.KeyHealthNotSupported}}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := clock.Survey{ListedAt: now}
			f.Enclaves = []clock.Enclave{c.e}
			got := khKeys(keyHealthProblems(f, now, map[string]time.Time{}))
			if len(got) != len(c.want) {
				t.Fatalf("pages %v, want %v", got, c.want)
			}
			for _, k := range c.want {
				if _, ok := got[k]; !ok {
					t.Fatalf("no page %s in %v", k, got)
				}
			}
		})
	}
}

func TestStaleKeyPageNamesTheHandle(t *testing.T) {
	now := time.Now()
	gen := clock.StaleKeyGeneration{StaleHandle: "apps.privasys.org/abc/storage-kek/v3"}
	f := clock.Survey{ListedAt: now}
	f.Enclaves = []clock.Enclave{khEnclave("a", "tdx-v0.2.175", &clock.KeyHealth{State: clock.KeyHealthOK, StaleKeyGenerations: khList(gen), CheckedAt: &now})}
	ps := keyHealthProblems(f, now, map[string]time.Time{})
	if len(ps) != 1 || !ps[0].Urgent || !strings.Contains(ps[0].Detail, gen.StaleHandle) {
		t.Fatalf("page %+v", ps)
	}
}

// A read that fails pages only once it has failed for more than two of the
// control plane's checks, and the clock starts again once it is read.
func TestUnknownPagesAfterTwoChecks(t *testing.T) {
	start := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	since := map[string]time.Time{}
	at := func(now time.Time, kh *clock.KeyHealth) map[string]problem {
		f := clock.Survey{ListedAt: now}
		f.Enclaves = []clock.Enclave{khEnclave("a", "tdx-v0.2.175", kh)}
		return khKeys(keyHealthProblems(f, now, since))
	}
	unknown := func(now time.Time) *clock.KeyHealth {
		return &clock.KeyHealth{State: clock.KeyHealthUnknown, Error: "dial timeout", CheckedAt: &now}
	}
	if got := at(start, unknown(start)); len(got) != 0 {
		t.Fatalf("paged at once: %v", got)
	}
	if got := at(start.Add(3*time.Minute), unknown(start.Add(3*time.Minute))); len(got) != 0 {
		t.Fatalf("paged after 3 minutes: %v", got)
	}
	got := at(start.Add(4*time.Minute), unknown(start.Add(4*time.Minute)))
	if _, ok := got[keyHealthKey+"a"]; !ok {
		t.Fatalf("no page after 4 minutes: %v", got)
	}
	ok := start.Add(5 * time.Minute)
	if got := at(ok, &clock.KeyHealth{State: clock.KeyHealthOK, StaleKeyGenerations: khList(), CheckedAt: &ok}); len(got) != 0 {
		t.Fatalf("still paged once read: %v", got)
	}
	again := start.Add(6 * time.Minute)
	if got := at(again, unknown(again)); len(got) != 0 {
		t.Fatalf("the earlier failure counted again: %v", got)
	}
}

// A runtime whose recorded release has the route but answers 404 is a fault,
// after the same wait: a roll records the release before the reboot.
func TestNotServedOnANewRuntimePagesAfterAWait(t *testing.T) {
	start := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	since := map[string]time.Time{}
	at := func(now time.Time) map[string]problem {
		f := clock.Survey{ListedAt: now}
		f.Enclaves = []clock.Enclave{khEnclave("g", "gpu-0.6.80", &clock.KeyHealth{State: clock.KeyHealthNotSupported, CheckedAt: &now})}
		return khKeys(keyHealthProblems(f, now, since))
	}
	if got := at(start); len(got) != 0 {
		t.Fatalf("paged at once: %v", got)
	}
	if _, ok := at(start.Add(5 * time.Minute))[keyHealthKey+"g"]; !ok {
		t.Fatal("no page after the wait")
	}
}

func TestServesKeyHealth(t *testing.T) {
	for tag, want := range map[string]bool{
		"tdx-v0.2.175": true, "tdx-v0.2.175-dev": true, "tdx-v0.2.200": true, "tdx-v0.3.0": true, "tdx-v1.0.0": true,
		"tdx-v0.2.174": false, "tdx-v0.2.173-dev": false, "tdx-v0.1.999": false,
		"gpu-0.6.80": true, "gpu-0.7.0": true, "gpu-0.6.79": false,
		"": false, "tdx-v0.2": false, "tdx-v0.2.x": false, "sgx-v0.54.0": false, "v0.2.175": false,
	} {
		if got := clock.ServesKeyHealth(tag); got != want {
			t.Errorf("ServesKeyHealth(%q) = %v, want %v", tag, got, want)
		}
	}
}

// A page about an enclave that left the list ends as gone, not recovered.
func TestKeyHealthPageOfAGoneEnclave(t *testing.T) {
	f := clock.Survey{}
	if gone(f, staleKeysKey+"x") == "" || gone(f, keyHealthKey+"x") == "" {
		t.Fatal("a page about an enclave not listed is not ended as gone")
	}
	f.Enclaves = []clock.Enclave{{ID: "x"}}
	if gone(f, staleKeysKey+"x") != "" {
		t.Fatal("a listed enclave is called gone")
	}
}
