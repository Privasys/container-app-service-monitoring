// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package fleet

import (
	"context"
	"fmt"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/oncall"
)

// loadKey is the page about a watched app the platform has not got running:
// its container is still being pulled or loaded, failed, or is missing, for
// loadStuckFor. The app's own check may still pass for a while (an old
// instance can keep answering), so this reads the platform's own record of
// the load, not the app.
const (
	loadKey      = prefix + "app-load:"
	loadStuckFor = 15 * time.Minute
)

// stuckStates are the control plane's container states that are not an app
// running. Planned work does not hold it: a load that takes longer than
// loadStuckFor is not part of any work the platform plans. "unhealthy" is left to the app's own check, and "unreachable" to
// the enclave's page.
var stuckStates = map[string]string{
	"pulling": "its image is still being pulled",
	"loading": "it is still being loaded",
	"failed":  "its load failed",
	"missing": "its container is missing",
}

// loadState is when a watched app was first seen in its current state.
type loadState struct {
	state string
	since time.Time
}

// loadProblems pages for each watched app stuck in one of stuckStates for
// loadStuckFor. ok is false when the list could not be read: the pages stay
// as they are.
func (w *Watcher) loadProblems(ctx context.Context, now time.Time) (out []problem, ok bool) {
	apps, err := w.Apps(ctx)
	if err != nil {
		w.Log.Warn("could not read the apps' load state", "error", err)
		return nil, false
	}
	seen := make(map[string]loadState, len(apps))
	for _, a := range apps {
		why, stuck := stuckStates[a.ContainerState]
		if !a.Deployed || !stuck {
			continue
		}
		st, known := w.loads[a.ID]
		if !known || st.state != a.ContainerState {
			st = loadState{state: a.ContainerState, since: now}
		}
		seen[a.ID] = st
		if now.Sub(st.since) < loadStuckFor {
			continue
		}
		name := a.DisplayName
		if name == "" {
			name = a.Name
		}
		out = append(out, problem{Notice: oncall.Notice{
			Key: loadKey + a.ID, Title: "An app is not loaded", Subject: name,
			Detail: fmt.Sprintf("the platform says %s (%s) for over %d minutes", why, a.ContainerState, int(loadStuckFor.Minutes())),
			Advice: "Its address may still answer from an older instance, or not at all. Look at the runtime on its host.",
		}})
	}
	w.loads = seen
	return out, true
}
