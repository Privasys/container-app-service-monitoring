// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package fleet

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/clock"
	"github.com/Privasys/container-app-service-monitoring/internal/oncall"
)

// loadKey is the page about a watched app the platform has not got running:
// its container is still being pulled or loaded, failed, is missing, or its
// host is going down or cannot be reached, for loadStuckFor. The app's own
// check may still pass for a while (an old instance can keep answering), so
// this reads the platform's own record of the load, not the app.
//
// hostLoadKey is the one page for a host whose watched apps are all in that
// state: it names the host and lists them, instead of one page each.
//
// emptyHostKey is the page for a host whose deployed apps, watched or not,
// are all missing for loadStuckFor (emptyHostProblem).
const (
	loadKey      = prefix + "app-load:"
	hostLoadKey  = prefix + "host-load:"
	emptyHostKey = prefix + "host-empty:"
	loadStuckFor = 15 * time.Minute
)

// stuckStates are the control plane's container states that are not an app
// running. Planned work does not hold them: a load that takes longer than
// loadStuckFor is not part of any work the platform plans. "unhealthy" is
// left to the app's own check.
var stuckStates = map[string]string{
	"pulling":            "its image is still being pulled",
	"loading":            "it is still being loaded",
	"failed":             "its load failed",
	"missing":            "its container is missing",
	"host_shutting_down": "its host is shutting down",
	"unreachable":        "its host cannot be reached",
}

// episode groups states that are one event: a host that announces its
// shutdown and then cannot be reached is one outage, timed from the
// announcement, so the announcement can never hide a host that stays down.
func episode(state string) string {
	if state == "host_shutting_down" || state == "unreachable" {
		return "host"
	}
	return state
}

// loadState is when a watched app was first seen in its current episode.
type loadState struct {
	state string
	since time.Time
}

// loadProblems pages for each watched app stuck in one of stuckStates for
// loadStuckFor, once per host when all of a host's watched apps are, and
// once per host when all of its deployed apps, watched or not, are missing
// for that long. names gives hosts their names. ok is false when the list
// could not be read: the pages stay as they are.
func (w *Watcher) loadProblems(ctx context.Context, now time.Time, names map[string]string) (out []problem, ok bool) {
	apps, err := w.Apps(ctx)
	if err != nil {
		w.Log.Warn("could not read the apps' load state", "error", err)
		return nil, false
	}
	if w.Keys != nil {
		_, keptOnEmpty, err := w.Keys.readApps(apps, now)
		if err != nil {
			w.Log.Error("could not keep the apps' key dates", "error", err)
		}
		if keptOnEmpty {
			w.Log.Warn("the platform listed no apps at all; the kept app key dates stay as they were")
		}
	}
	seen := make(map[string]loadState, len(apps))
	var due []clock.App
	onHost := map[string]int{}
	// Every deployed app on a host, watched or not, and those of them
	// missing for loadStuckFor.
	allOnHost := map[string]int{}
	missingOnHost := map[string][]clock.App{}
	for _, a := range apps {
		if !a.Deployed {
			continue
		}
		watched := w.Watched == nil || w.Watched(a.ID)
		if a.EnclaveID != "" {
			allOnHost[a.EnclaveID]++
			if watched {
				onHost[a.EnclaveID]++
			}
		}
		if _, stuck := stuckStates[a.ContainerState]; !stuck {
			continue
		}
		st, known := w.loads[a.ID]
		if !known || episode(st.state) != episode(a.ContainerState) {
			st = loadState{since: now}
		}
		st.state = a.ContainerState
		seen[a.ID] = st
		if now.Sub(st.since) < loadStuckFor {
			continue
		}
		if a.ContainerState == "missing" && a.EnclaveID != "" {
			missingOnHost[a.EnclaveID] = append(missingOnHost[a.EnclaveID], a)
		}
		if watched {
			due = append(due, a)
		}
	}
	w.loads = seen

	// A host every one of whose deployed apps is missing, watched or not,
	// is one page to the platform's on-call, and the only page about it.
	whole := map[string]bool{}
	for host, list := range missingOnHost {
		if len(list) == allOnHost[host] {
			whole[host] = true
			out = append(out, emptyHostProblem(host, names[host], list))
		}
	}

	// A host every one of whose watched apps is due is one page.
	dueOnHost := map[string][]clock.App{}
	for _, a := range due {
		if a.EnclaveID != "" && !whole[a.EnclaveID] {
			dueOnHost[a.EnclaveID] = append(dueOnHost[a.EnclaveID], a)
		}
	}
	for host, list := range dueOnHost {
		if len(list) > 1 && len(list) == onHost[host] {
			whole[host] = true
			out = append(out, hostProblem(host, names[host], list))
		}
	}
	for _, a := range due {
		if whole[a.EnclaveID] {
			continue
		}
		out = append(out, problem{Notice: oncall.Notice{
			Key: loadKey + a.ID, Title: "An app is not loaded", Subject: appName(a),
			Detail: fmt.Sprintf("the platform says %s (%s) for over %d minutes",
				stuckStates[a.ContainerState], a.ContainerState, int(loadStuckFor.Minutes())),
			Advice: "Its address may still answer from an older instance, or not at all. Look at the runtime on its host.",
		}})
	}
	return out, true
}

// emptyHostProblem is the page for a host whose deployed apps are all
// missing: it came back listing none of them, and the platform does not
// load them again by itself. It goes to the platform's on-call alone, so
// it may name apps this monitor does not watch.
func emptyHostProblem(host, name string, apps []clock.App) problem {
	if name == "" {
		name = host
	}
	return problem{Notice: oncall.Notice{
		Key: emptyHostKey + host, Title: "A host lists none of its apps", Subject: name,
		Detail: fmt.Sprintf("for over %d minutes the platform says all %d apps deployed on it are missing: %s",
			int(loadStuckFor.Minutes()), len(apps), strings.Join(shownNames(apps), ", ")),
		Advice: "The host answers but runs none of its apps, and the platform will not load them again by itself. Look at the host and its runtime, then have the apps loaded again.",
	}}
}

// shownNames is the sorted names of apps, at most six and a count of the rest.
func shownNames(apps []clock.App) []string {
	listed := make([]string, 0, len(apps))
	for _, a := range apps {
		listed = append(listed, appName(a))
	}
	sort.Strings(listed)
	if len(listed) > 6 {
		return append(listed[:6:6], fmt.Sprintf("and %d more", len(listed)-6))
	}
	return listed
}

func hostProblem(host, name string, apps []clock.App) problem {
	if name == "" {
		name = host
	}
	states := map[string]bool{}
	for _, a := range apps {
		states[a.ContainerState] = true
	}
	shown := shownNames(apps)
	kinds := make([]string, 0, len(states))
	for s := range states {
		kinds = append(kinds, s)
	}
	sort.Strings(kinds)
	return problem{Notice: oncall.Notice{
		Key: hostLoadKey + host, Title: "No app on a host is running", Subject: name,
		Detail: fmt.Sprintf("for over %d minutes the platform says %s for all %d watched apps: %s",
			int(loadStuckFor.Minutes()), strings.Join(kinds, ", "), len(apps), strings.Join(shown, ", ")),
		Advice: "Look at the host and its runtime first: every app on it is out.",
	}}
}

func appName(a clock.App) string {
	if a.DisplayName != "" {
		return a.DisplayName
	}
	return a.Name
}
