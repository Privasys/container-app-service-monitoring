// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package fleet pages the platform's team when one of the platform's own
// runtimes is lost: an enclave, a vault, or so many vaults of a group that
// one more loss, or none, separates its keys from being unreadable.
//
// What is wrong is worked out afresh from the fleet's state every time, and
// the open pages are brought in line with it. So a page missed while the
// monitor was down is sent when it is back, and one whose cause ended then is
// closed.
package fleet

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/clock"
	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/oncall"
)

const (
	prefix        = "fleet:"
	enclaveKey    = prefix + "enclave:"
	vaultKey      = prefix + "vault:"
	groupKey      = prefix + "group:"
	vaultCheckKey = prefix + "vault-check"
	listKey       = prefix + "list"
	coverageKey   = prefix + "coverage"

	// interval is how often the pages are brought in line.
	interval = time.Minute
	// checkStale is how old the control plane's own check of the vaults may
	// be before its silence is itself paged about.
	// The same goes for the fleet's list.
	checkStale = 15 * time.Minute
	// checkAhead is how far in the future that check may claim to be.
	checkAhead = 5 * time.Minute
	// settled is how long a vault must have been silent to count as lost: one
	// slow answer wakes nobody.
	settled = 3 * time.Minute
	// listStale is how old the fleet's list may be and still close a page.
	listStale = 5 * time.Minute
)

// problem is one thing to page about.
type problem struct {
	oncall.Notice
	// planned is true while work announced on the host explains it.
	planned bool
}

// silentMember reports whether a member has not answered for long enough to
// count. The control plane dates its silence from the first failed check.
func silentMember(m clock.VaultMember, now time.Time) bool {
	return !m.Answering && (m.Lost || m.FailingSince == nil || now.Sub(*m.FailingSince) >= settled)
}

// assess works out what is wrong with the fleet at now. unknown reports the
// keys nothing can be said about: their pages stay as they are.
func assess(f clock.Survey, now time.Time) (problems map[string]problem, unknown func(key string) bool) {
	problems = map[string]problem{}
	listed := map[string]bool{}
	var silent []string
	add := func(p problem) { problems[p.Key] = p }

	for _, e := range f.Enclaves {
		what, key := "enclave", enclaveKey+e.ID
		if e.IsVault() {
			what, key = "vault", vaultKey+e.ID
		}
		listed[key] = true
		// Work on the host explains a silent enclave, and nothing else.
		reason, st := "", f.States[e.ID]
		silentNow := st.FailedPolls >= clock.MaxFailedPolls
		if silentNow {
			reason = "no answer to several polls in a row"
		}
		if a, ok := f.Standing[e.ID]; ok {
			reason = a.Reason
			silentNow = a.Event == core.EventClockUnconfiguredUnreachable || a.Event == core.EventClockVaultUnreachable
		}
		if st.Quarantined {
			reason = st.QuarantineReason
			silentNow = strings.HasPrefix(reason, "unreachable:")
		}
		if reason == "" {
			continue
		}
		add(problem{
			Notice: oncall.Notice{
				Key: key, Title: "A platform " + what + " needs attention",
				Subject: e.Name, Detail: reason,
			},
			planned: silentNow && e.PlannedWork.Covers(now),
		})
	}

	// On a list that cannot be read, the groups say nothing about now.
	oldList := now.Sub(f.ListedAt) > checkStale
	if oldList {
		add(problem{Notice: oncall.Notice{
			Key: listKey, Title: "The platform's list cannot be read", Subject: "control plane",
			Detail: fmt.Sprintf("the monitor last read it over %d minutes ago, and cannot see whether vaults are lost", int(checkStale.Minutes())),
		}})
	}

	stale := ""
	for _, g := range f.Groups {
		if oldList {
			break
		}
		if now.Sub(g.CheckedAt) > checkStale || g.CheckedAt.Sub(now) > checkAhead {
			stale = g.Name
			silent = append(silent, groupKey+g.ID+":")
			for _, m := range g.Members {
				silent = append(silent, vaultKey+m.ID)
			}
			continue
		}
		answering := g.Answering
		for _, m := range g.Members {
			if !m.Answering && !silentMember(m, now) {
				answering++
			}
			// A member declared lost is known to be. What its loss means
			// still shows in the group.
			if m.Lost {
				delete(problems, vaultKey+m.ID)
				continue
			}
			if _, known := problems[vaultKey+m.ID]; !silentMember(m, now) || known {
				continue
			}
			detail := "no attested answer"
			if m.Reason != "" {
				detail = m.Reason
			}
			add(problem{Notice: oncall.Notice{
				Key: vaultKey + m.ID, Title: "A platform vault needs attention",
				Subject: m.Name, Detail: detail,
			}})
		}
		count := fmt.Sprintf("%d of %d vaults answer, %d needed", answering, g.Total, g.Needed)
		switch {
		case answering < g.Needed:
			// Its earlier page says less than this one, and must not be
			// reported as over now: it stays until the group is well.
			silent = append(silent, groupKey+g.ID+":margin")
			add(problem{Notice: oncall.Notice{
				Key: groupKey + g.ID + ":lost", Title: "Vault keys cannot be read", Subject: g.Name,
				Detail: count, Urgent: true,
				Advice: "Do not restart, redeploy or stop anything whose key is on this group: its data could not be opened again.",
			}})
		case answering == g.Needed:
			add(problem{Notice: oncall.Notice{
				Key: groupKey + g.ID + ":margin", Title: "One vault from losing keys", Subject: g.Name,
				Detail: count, Urgent: true,
				Advice: "If one more vault is lost, the keys on this group cannot be read. Do not touch the remaining ones.",
			}})
		}
	}
	if stale != "" {
		add(problem{Notice: oncall.Notice{
			Key: vaultCheckKey, Title: "The vaults are not being checked", Subject: stale,
			Detail: fmt.Sprintf("the control plane's last check is over %d minutes old", int(checkStale.Minutes())),
		}})
	}
	return problems, func(key string) bool {
		if f.Groups == nil || oldList {
			// The control plane said nothing about the groups, nor about the
			// vaults only they name.
			return strings.HasPrefix(key, groupKey) || key == vaultCheckKey ||
				strings.HasPrefix(key, vaultKey) && !listed[key]
		}
		for _, p := range silent {
			if strings.HasPrefix(key, p) {
				return true
			}
		}
		return false
	}
}

// Pager is the on-call side of the platform's team.
type Pager interface {
	OpenNotice(ctx context.Context, n oncall.Notice)
	Resolve(ctx context.Context, key string)
	// Unwatch ends a page whose subject is gone, not well, saying why.
	Unwatch(ctx context.Context, key, why string)
	Unresolved(prefix string) []string
}

// Watcher keeps the pages in line with the fleet.
type Watcher struct {
	Fleet func(ctx context.Context) (clock.Survey, error)
	// Pager is the platform team's. Nil while it cannot be had, which is
	// logged: nobody would be told.
	Pager func() Pager
	Log   *slog.Logger
	Now   func() time.Time

	// Coverage lists the checks that have taken no reading for several
	// rounds in a row. One page covers them all, however many there are.
	Coverage func() []core.CoverageLoss

	// Unbilled reads how many AI usage lines the platform could not bill, in
	// the last 24 hours and in all. Nil when it cannot be asked.
	Unbilled func(ctx context.Context) (last24h, total int64, err error)

	// Apps lists every app on the platform, with the platform's record of
	// their load. Nil when it cannot be asked.
	Apps func(ctx context.Context) ([]clock.App, error)
	// Watched says whether this monitor watches an app. Only watched apps
	// are paged one by one; a host whose apps are all missing is paged
	// whether they are watched or not, to the platform's own on-call. Nil
	// means every app is watched.
	Watched func(id string) bool
	// Keys keeps the last dates read for the vault keys of apps and
	// machines, so that a key close to its end pages even while the control
	// plane does not answer. Nil when it cannot be kept.
	Keys *KeyDates

	started time.Time
	// held is when each problem first waited for planned work.
	held map[string]time.Time
	// keysUnknown is when each enclave's key health was first seen unread.
	keysUnknown map[string]time.Time
	// insights is what the usage-insights pages remember between checks.
	insights insightsState
	// unbilledFailing is when the unbilled count was first seen unreadable,
	// zero while it reads.
	unbilledFailing time.Time
	// loads is when each watched app was first seen not running.
	loads map[string]loadState
}

// Run keeps the pages in line until ctx ends.
func (w *Watcher) Run(ctx context.Context) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			w.Check(ctx)
		}
	}
}

// Check works out what is wrong now, pages for what is new and closes what is
// over.
func (w *Watcher) Check(ctx context.Context) {
	now := time.Now()
	if w.Now != nil {
		now = w.Now()
	}
	f, err := w.Fleet(ctx)
	if err != nil {
		w.Log.Error("could not read the state of the fleet", "error", err)
		return
	}
	if w.started.IsZero() {
		w.started = now
	}
	listRead := !f.ListedAt.IsZero()
	if f.ListedAt.IsZero() {
		// Nothing was read since the monitor started.
		f.ListedAt = w.started
	}
	problems, unknown := assess(f, now)
	if w.keysUnknown == nil {
		w.keysUnknown = map[string]time.Time{}
	}
	for _, p := range keyHealthProblems(f, now, w.keysUnknown) {
		problems[p.Key] = p
	}
	for _, p := range w.insights.problems(f, now) {
		problems[p.Key] = p
	}
	if w.Keys != nil && listRead && f.Enclaves != nil {
		if _, err := w.Keys.readEnclaves(f.Enclaves, now); err != nil {
			w.Log.Error("could not keep the machines' key dates", "error", err)
		}
	}
	unbilledUnread := false
	if w.Unbilled != nil {
		p, ok, err := w.unbilledProblem(ctx)
		switch {
		case err != nil:
			unbilledUnread = true
			w.Log.Warn("could not read the unbilled AI usage", "error", err)
			if w.unbilledFailing.IsZero() {
				w.unbilledFailing = now
			}
			if now.Sub(w.unbilledFailing) >= unbilledUnreadFor {
				problems[unbilledUnreadKey] = unbilledUnreadProblem(err)
			}
		case ok:
			w.unbilledFailing = time.Time{}
			problems[p.Key] = p
		default:
			w.unbilledFailing = time.Time{}
		}
	}
	loadsUnread := false
	if w.Apps != nil {
		names := make(map[string]string, len(f.Enclaves))
		for _, e := range f.Enclaves {
			names[e.ID] = e.Name
		}
		ps, ok := w.loadProblems(ctx, now, names)
		loadsUnread = !ok
		for _, p := range ps {
			problems[p.Key] = p
		}
	}
	// After the apps were read: the dates last kept page whether or not the
	// control plane answered now.
	if w.Keys != nil {
		for _, p := range w.Keys.problems(now) {
			problems[p.Key] = p
		}
	}
	if w.Coverage != nil {
		if p, ok := coverageProblem(w.Coverage()); ok {
			problems[p.Key] = p
		}
	}
	pager := w.Pager()
	if pager == nil {
		if len(problems) > 0 {
			w.Log.Error("the fleet has problems and nobody can be paged: the monitor's own app is not monitored",
				"problems", len(problems))
		}
		return
	}

	open := map[string]bool{}
	for _, key := range pager.Unresolved(prefix) {
		open[key] = true
	}
	keys := make([]string, 0, len(problems))
	for key := range problems {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if p := problems[key]; !open[key] && !w.wait(p, now) {
			w.Log.Warn("paging about the fleet", "what", p.Title, "subject", p.Subject, "detail", p.Detail)
			pager.OpenNotice(ctx, p.Notice)
		}
	}
	for key := range w.held {
		if _, still := problems[key]; !still {
			delete(w.held, key)
		}
	}
	// An old list says nothing about what has recovered since.
	if now.Sub(f.ListedAt) > listStale {
		return
	}
	for key := range open {
		if key == unbilledKey && unbilledUnread || loadsUnread && (strings.HasPrefix(key, loadKey) || strings.HasPrefix(key, hostLoadKey)) {
			continue
		}
		if _, still := problems[key]; still || unknown(key) || keyListUnread(f, key) {
			continue
		}
		why := gone(f, key)
		if reason, ok := givenUpEnded(f, key); ok {
			why = reason
		}
		if w.Keys != nil && strings.HasPrefix(key, keyExpiryKey) {
			why = w.Keys.endedWhy(key)
		}
		if why != "" {
			pager.Unwatch(ctx, key, why)
		} else {
			pager.Resolve(ctx, key)
		}
	}
	if w.Keys != nil {
		w.Keys.clearEnded()
	}
}

// gone says why a page ends when what it was about is not in the list any
// more: that is not a recovery, and must not read like one.
func gone(f clock.Survey, key string) string {
	if rest, ok := strings.CutPrefix(key, groupKey); ok {
		id, _, _ := strings.Cut(rest, ":")
		for _, g := range f.Groups {
			if g.ID == id {
				return ""
			}
		}
		return "The platform records no live key on this vault group any more."
	}
	for _, p := range []string{staleKeysKey, keyHealthKey, insightsKey, insightsStoreKey, insightsOverflowKey} {
		if rest, ok := strings.CutPrefix(key, p); ok {
			rest, _, _ = strings.Cut(rest, ":")
			for _, e := range f.Enclaves {
				if e.ID == rest {
					return ""
				}
			}
			return "It is not in the platform's list any more."
		}
	}
	id, enclave := strings.CutPrefix(key, enclaveKey)
	if !enclave {
		var vault bool
		if id, vault = strings.CutPrefix(key, vaultKey); !vault {
			return ""
		}
	}
	for _, g := range f.Groups {
		for _, m := range g.Members {
			if m.ID == id && !m.Lost {
				return ""
			} else if m.ID == id {
				return "An operator declared this vault lost."
			}
		}
	}
	for _, e := range f.Enclaves {
		if e.ID == id {
			return ""
		}
	}
	return "It is not in the platform's list any more."
}

// wait reports whether a page waits for work announced on the host. However
// often work is announced, it waits for core.PlannedMax at most.
func (w *Watcher) wait(p problem, now time.Time) bool {
	if !p.planned {
		return false
	}
	if w.held == nil {
		w.held = map[string]time.Time{}
	}
	since, ok := w.held[p.Key]
	if !ok {
		since = now
		w.held[p.Key] = now
	}
	return now.Sub(since) < core.PlannedMax
}

// ownCredentialsOnly reports whether every loss is the monitor without its own
// attestation credentials and nothing else.
func ownCredentialsOnly(losses []core.CoverageLoss) bool {
	for _, l := range losses {
		if l.Reason != core.ErrorReason(model.ErrClassCredentials) {
			return false
		}
	}
	return len(losses) > 0
}

// coverageProblem is the one page about checks that are not taking readings:
// how many, and the first few with their reason. A check that takes no
// reading is never downtime, but a monitor that cannot see has to say so to
// the people who run it, whatever the cause: a decode error, a policy, a
// configuration.
func coverageProblem(losses []core.CoverageLoss) (problem, bool) {
	if len(losses) == 0 {
		return problem{}, false
	}
	shown := losses
	if len(shown) > 3 {
		shown = shown[:3]
	}
	parts := make([]string, 0, len(shown))
	for _, l := range shown {
		who := l.Check
		if l.App != "" {
			who = l.App + "/" + l.Check
		}
		parts = append(parts, fmt.Sprintf("%s: %d rounds, %s", who, l.Rounds, l.Reason))
	}
	detail := strings.Join(parts, "; ")
	if more := len(losses) - len(shown); more > 0 {
		detail += fmt.Sprintf("; and %d more", more)
	}
	subject := "1 check"
	if len(losses) > 1 {
		subject = fmt.Sprintf("%d checks", len(losses))
	}
	if ownCredentialsOnly(losses) {
		// The monitor's own problem: nothing is known of the apps.
		return problem{Notice: oncall.Notice{
			Key: coverageKey, Title: "The monitor cannot verify builds", Subject: subject, Detail: detail,
			Advice: "This is the monitor's problem, not the apps': the control plane did not give it the attestation server and token it checks builds with, so no app is known to be down. It asks again every minute or so; if this stays, look at the control plane and the attestation server.",
		}}, true
	}
	return problem{Notice: oncall.Notice{
		Key: coverageKey, Title: "Checks are not taking readings", Subject: subject, Detail: detail,
		Advice: "No downtime is counted for these rounds, and no coverage either: the services are not being watched. The readings' detail is in the explorer.",
	}}, true
}
