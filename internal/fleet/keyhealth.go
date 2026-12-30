// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package fleet

import (
	"fmt"
	"strings"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/clock"
	"github.com/Privasys/container-app-service-monitoring/internal/oncall"
)

// Key health: the key generations a failed key move left on a vault group,
// which a person must delete by hand, and whether the monitor can see them.
//
// Each TDX enclave is paged about on two keys. staleKeysKey stands while its
// manager lists a generation to delete. keyHealthKey stands while that list
// cannot be seen: the control plane's read failed for longer than two of its
// checks, its last read is too old, or a runtime that has the route answers
// as if it had not. An unseen list is never taken as an empty one.

const (
	staleKeysKey = prefix + "stale-keys:"
	keyHealthKey = prefix + "key-health:"

	// unknownFor is how long a read may fail before it is paged about: more
	// than two of the control plane's checks, one every two minutes.
	unknownFor = 4 * time.Minute
	// checkedStale is how old the control plane's last read of a manager may
	// be, against when the list was read, before that is paged about.
	checkedStale = 6 * time.Minute

	// notServedKey marks, in the unknownSince map, a runtime whose recorded
	// release has the route but which answers as if it had not.
	notServedKey = "not-served:"
)

// keyHealthProblems works out the key-health pages at now. unknownSince is
// when each enclave's read was first seen failing (and, under notServedKey,
// first seen answering as a runtime older than its recorded release), kept by
// the caller across checks; it is brought up to date here.
func keyHealthProblems(f clock.Survey, now time.Time, unknownSince map[string]time.Time) []problem {
	var out []problem
	seen := map[string]bool{}
	for _, e := range f.Enclaves {
		kh := e.KeyHealth
		// A control plane older than the field says nothing; an SGX runtime
		// or a vault has no manager to read.
		if kh == nil || e.IsSGX() {
			continue
		}
		name := e.Name
		if name == "" {
			name = e.ID
		}
		health := func(detail string) {
			out = append(out, problem{Notice: oncall.Notice{
				Key: keyHealthKey + e.ID, Title: "Stale keys cannot be checked", Subject: name,
				Detail: detail,
				Advice: "Until this is fixed, a key generation left behind by a failed key move would not be paged about.",
			}})
		}
		if kh.State == clock.KeyHealthUnknown {
			seen[e.ID] = true
			since, ok := unknownSince[e.ID]
			if !ok {
				since = now
				unknownSince[e.ID] = now
			}
			if now.Sub(since) >= unknownFor {
				health(fmt.Sprintf("the control plane cannot read the manager's key health: %s", orNone(kh.Error)))
			}
		}
		// The release is the one a roll recorded, which it records before the
		// host reboots into it: during a roll the old runtime still answers.
		// So this waits like a failed read does, and for announced work.
		if kh.State == clock.KeyHealthNotSupported && clock.ServesKeyHealth(e.OSReleaseTag) {
			seen[notServedKey+e.ID] = true
			since, ok := unknownSince[notServedKey+e.ID]
			if !ok {
				since = now
				unknownSince[notServedKey+e.ID] = now
			}
			if now.Sub(since) >= unknownFor {
				health(fmt.Sprintf("the manager answers as a runtime without the route, but its recorded release %s has it", e.OSReleaseTag))
				out[len(out)-1].planned = e.PlannedWork.Covers(now)
			}
		}
		if kh.State == clock.KeyHealthOK || kh.State == clock.KeyHealthUnknown {
			switch {
			case kh.CheckedAt == nil:
				health("the control plane gives no time for its last read of the manager")
			case f.ListedAt.Sub(*kh.CheckedAt) > checkedStale:
				health(fmt.Sprintf("the control plane last read the manager's key health over %d minutes ago", int(checkedStale.Minutes())))
			}
		}
		if kh.State != clock.KeyHealthOK && kh.State != clock.KeyHealthUnknown && kh.State != clock.KeyHealthNotSupported {
			health(fmt.Sprintf("the control plane reports a key-health state the monitor does not know: %q", kh.State))
		}
		if kh.State == clock.KeyHealthOK && kh.StaleKeyGenerations == nil {
			health("the control plane says the read worked but gives no list")
		}
		if kh.State == clock.KeyHealthOK && kh.GivenUpGenerations != nil && len(*kh.GivenUpGenerations) > 0 {
			out = append(out, givenUpProblem(e.ID, name, e.DataKeyGeneration, *kh.GivenUpGenerations))
		}
		if kh.State == clock.KeyHealthOK && kh.StaleKeyGenerations != nil && len(*kh.StaleKeyGenerations) > 0 {
			gens := *kh.StaleKeyGenerations
			handles := make([]string, 0, len(gens))
			for _, g := range gens {
				handles = append(handles, g.StaleHandle)
			}
			out = append(out, problem{Notice: oncall.Notice{
				Key: staleKeysKey + e.ID, Title: "A stale key generation must be deleted", Subject: name,
				Detail: fmt.Sprintf("%d left by a failed key move: %s", len(gens), strings.Join(handles, ", ")),
				Advice: "Each generation carries an older policy than its key. Ask Vaults to delete it on the target vault group.",
				Urgent: true,
			}})
		}
	}
	for id := range unknownSince {
		if !seen[id] {
			delete(unknownSince, id)
		}
	}
	// One enclave may have several reasons; the first is the page.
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

// Given-up generations: a renewal of a machine's /data key that failed
// leaves the generation it made behind, never to be used. A later renewal
// steps over them, but over givenUpBlocks at most; one more and the key
// cannot be renewed without help. An entry stays listed for about 100 days,
// even after a renewal that worked.
//
// One page per machine, keyed by its newest given-up generation, so that it
// pages again only when the list grows, never each day for the same entries;
// the page it replaces ends saying so. It is urgent from givenUpUrgent
// entries made from the same key as the newest: older ones were left before
// a renewal that worked, and no longer count towards the limit. The list
// alone cannot tell whether a renewal worked after the newest failure, and
// the page says so. The page
// names the machine, the count, and the newest generation and when it was
// given up, never its handle or vaults.
const (
	givenUpKey    = prefix + "given-up:"
	givenUpUrgent = 5
	givenUpBlocks = 8
)

func givenUpProblem(enclaveID, name, current string, gens []clock.GivenUpGeneration) problem {
	newest := gens[0]
	for _, g := range gens[1:] {
		if g.At > newest.At {
			newest = g
		}
	}
	// With the generation in use, count the failures from it. Without it,
	// count those from the same key as the newest, which a renewal that
	// worked since would leave too high.
	inUse := current != "" && strings.Trim(current, "0123456789") == ""
	counting := 0
	for _, g := range gens {
		if inUse && g.SourceGeneration() == current || !inUse && g.SourceHandle == newest.SourceHandle {
			counting++
		}
	}
	from := "from the same key as the newest"
	if inUse {
		from = "from the key in use, generation " + current
	}
	at := newest.At
	if t, err := time.Parse(time.RFC3339, newest.At); err == nil {
		at = t.UTC().Format("2 January 2006 15:04 UTC")
	}
	n := oncall.Notice{
		Key: givenUpKey + enclaveID + ":" + newest.Generation(), Subject: name,
		Title: "A data key renewal gave up a generation",
		Detail: fmt.Sprintf("%d given up in all, %d %s; the newest is generation %s, given up on %s",
			len(gens), counting, from, orUnknown(newest.Generation()), orUnknown(at)),
		Advice: fmt.Sprintf("A renewal of this machine's /data key failed. A later renewal steps over at most %d such generations; past that the key cannot be renewed without help. Find out why the renewal fails.", givenUpBlocks),
	}
	if counting >= givenUpUrgent {
		n.Urgent = true
		n.Advice = fmt.Sprintf("%d renewals from the key in use failed. After %d the key cannot be renewed without help: find out why now.", counting, givenUpBlocks)
		if !inUse {
			n.Advice = fmt.Sprintf("%d renewals from the same key failed. After %d the key cannot be renewed without help: find out why now. A renewal may have worked since the newest failure; the list alone cannot tell, so check the key in use first.", counting, givenUpBlocks)
		}
	}
	return problem{Notice: n}
}

// givenUpEnded says why a given-up page ends that is not a recovery: the
// machine's list now names a newer generation, which has its own page.
func givenUpEnded(f clock.Survey, key string) (why string, ok bool) {
	rest, isGivenUp := strings.CutPrefix(key, givenUpKey)
	if !isGivenUp {
		return "", false
	}
	id, _, _ := strings.Cut(rest, ":")
	for _, e := range f.Enclaves {
		if e.ID != id {
			continue
		}
		if kh := e.KeyHealth; kh != nil && kh.GivenUpGenerations != nil && len(*kh.GivenUpGenerations) > 0 {
			return "A newer generation was given up; the page about it stands.", true
		}
		return "", true
	}
	return "It is not in the platform's list any more.", true
}

// keyListUnread reports a key-health page whose machine's list cannot be
// read now: it stays as it is, as an unread list is not an empty one.
func keyListUnread(f clock.Survey, key string) bool {
	var rest string
	switch {
	case strings.HasPrefix(key, givenUpKey):
		rest = strings.TrimPrefix(key, givenUpKey)
	case strings.HasPrefix(key, staleKeysKey):
		rest = strings.TrimPrefix(key, staleKeysKey)
	default:
		return false
	}
	id, _, _ := strings.Cut(rest, ":")
	for _, e := range f.Enclaves {
		if e.ID != id {
			continue
		}
		kh := e.KeyHealth
		if kh == nil || kh.State != clock.KeyHealthOK {
			return true
		}
		// "ok" without the list (a runtime without it) is no list either.
		if strings.HasPrefix(key, givenUpKey) {
			return kh.GivenUpGenerations == nil
		}
		return kh.StaleKeyGenerations == nil
	}
	return false
}

// orUnknown stands for a value the list did not give.
func orUnknown(s string) string {
	if strings.TrimSpace(s) == "" {
		return "unknown"
	}
	return s
}

func orNone(s string) string {
	if strings.TrimSpace(s) == "" {
		return "no reason given"
	}
	return s
}
