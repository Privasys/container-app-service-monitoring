// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

// Detection: turning readings into a state, and a state change into an
// incident and a notification.
//
// Three rules shape it, and all three exist because of how a monitor is
// wrong in practice rather than in theory.
//
// A single failure is not an outage. A monitor declares down after a
// declared number of consecutive failures and up again after a declared
// number of consecutive passes, so one dropped packet does not open an
// incident at three in the morning.
//
// An error is not downtime. A reading the monitor could not take does
// not advance either threshold: it neither declares the service down
// nor lets it look up. It is recorded, and it costs coverage.
//
// Maintenance suppresses notification, never observation. Readings
// continue and are recorded through a declared window, marked as taken
// inside it. Only the alerting and the arithmetic change. And it only
// holds the notification back: a component still down when the window
// closes is notified then, or an outage that began during planned work
// and never ended would be heard of by nobody.

// Alert is a notification the monitor decided to send.
type Alert struct {
	ID            string         `json:"id"`
	ServiceID     string         `json:"service_id"`
	Event         string         `json:"event"`
	Subject       string         `json:"subject"`
	DedupKey      string         `json:"dedup_key"`
	Payload       map[string]any `json:"payload"`
	CreatedAt     int64          `json:"created_at"`
	LedgerRoot    string         `json:"ledger_root"`
	LedgerVersion uint64         `json:"ledger_version"`
}

// Alert events.
const (
	EventComponentDown = "component.down"
	EventComponentUp   = "component.up"
	EventFlapping      = "component.flapping"
	EventIncidentOpen  = "incident.opened"
	EventIncidentClose = "incident.resolved"
	EventCheckpoint    = "checkpoint.issued"
	EventReport        = "report.issued"
)

// Flap damping. A component that changes state more often than this in
// the window is announced once as flapping and then left alone until it
// settles: the fifteenth alert about the same thing is not information.
const (
	flapWindow    = int64(3600)
	flapThreshold = 6
)

// detect updates the monitor and component states from a tick's
// readings and returns the alerts the changes call for, together with
// the write operations that record them.
//
// A monitor's run of identical readings moves with every reading and is
// returned as working state for the raw log. Only a change of what the
// state says (the verdict, since when, the incident, the flapping count)
// is a ledger write, so a reading that changes nothing costs the ledger
// nothing.
func (m *Monitor) detect(tx *store.Tx, samples []model.Sample, now int64) ([]Alert, []model.WriteOp, map[string]workingState, error) {
	var ops []model.WriteOp
	var alerts []Alert
	working := map[string]workingState{}

	// Group by monitor, keeping the last reading of each: a tick
	// normally carries one reading per monitor, and if a manual run
	// slipped in it does not move the state.
	latest := map[string]model.Sample{}
	for _, s := range samples {
		if s.Manual {
			continue
		}
		if prev, ok := latest[s.MonitorID]; !ok || s.StartedAt >= prev.StartedAt {
			latest[s.MonitorID] = s
		}
	}
	if len(latest) == 0 {
		return nil, nil, nil, nil
	}

	monitorIDs := make([]string, 0, len(latest))
	for id := range latest {
		monitorIDs = append(monitorIDs, id)
	}
	sort.Strings(monitorIDs)

	touchedComponents := map[string]bool{}
	states := map[string]*model.State{}

	for _, id := range monitorIDs {
		s := latest[id]
		mon, err := readMonitor(tx, id)
		if err != nil {
			return nil, nil, nil, err
		}
		if mon == nil {
			continue
		}
		recorded, err := readLedgerState(tx, id)
		if err != nil {
			return nil, nil, nil, err
		}
		st, err := withWorking(tx, recorded, id)
		if err != nil {
			return nil, nil, nil, err
		}
		if st == nil {
			st = &model.State{Subject: id, Kind: model.StateMonitor, Verdict: model.VerdictUp, Since: now}
		}
		before := st.Verdict
		advanceMonitor(st, mon, s.Verdict, now)
		states[id] = st
		working[id] = workingState{Raw: st.Raw, Consecutive: st.Consecutive, UpdatedAt: st.UpdatedAt}
		if recorded == nil || transitioned(recorded, st) {
			ops = append(ops, stateOp(st))
		}
		if st.Verdict != before {
			touchedComponents[s.ComponentID] = true
		}
		// A component whose state is unknown is evaluated anyway on the
		// first reading after a restart, so a service that came back
		// while the monitor was down is noticed.
		if before == "" {
			touchedComponents[s.ComponentID] = true
		}
		// A component that is still down is looked at on every reading: its
		// notification may have been held back, and fall due now.
		if st.Verdict == model.VerdictDown {
			touchedComponents[s.ComponentID] = true
		}
	}

	componentIDs := make([]string, 0, len(touchedComponents))
	for id := range touchedComponents {
		componentIDs = append(componentIDs, id)
	}
	sort.Strings(componentIDs)

	for _, componentID := range componentIDs {
		componentAlerts, componentOps, err := m.rollUpComponent(tx, componentID, states, latest, now)
		if err != nil {
			return nil, nil, nil, err
		}
		ops = append(ops, componentOps...)
		alerts = append(alerts, componentAlerts...)
	}
	return alerts, ops, working, nil
}

// transitioned reports whether a state says something the recorded one does
// not. The run of readings behind it is not part of what it says.
func transitioned(recorded, st *model.State) bool {
	return recorded.Kind != st.Kind || recorded.Verdict != st.Verdict || recorded.Since != st.Since ||
		recorded.IncidentID != st.IncidentID || recorded.Flaps != st.Flaps ||
		recorded.FlapsSince != st.FlapsSince
}

// advanceMonitor applies one reading to a monitor's state.
func advanceMonitor(st *model.State, mon *model.Monitor, verdict string, now int64) {
	st.UpdatedAt = now
	if verdict == model.VerdictError {
		// Not a reading of the service. It moves no threshold in either
		// direction, and the run of whatever came before is left intact
		// rather than reset, so an intermittent configuration problem
		// cannot mask a real recovery or a real failure.
		st.Raw = model.VerdictError
		return
	}
	if st.Raw == verdict {
		st.Consecutive++
	} else {
		st.Raw = verdict
		st.Consecutive = 1
	}
	switch {
	case st.Verdict != model.VerdictDown && verdict == model.VerdictDown:
		if st.Consecutive >= mon.FailureThreshold {
			st.Verdict = model.VerdictDown
			st.Since = now
		}
	case st.Verdict == model.VerdictDown && verdict != model.VerdictDown:
		if st.Consecutive >= mon.RecoveryThreshold {
			st.Verdict = verdict
			st.Since = now
		}
	default:
		if st.Verdict != verdict {
			st.Verdict = verdict
			st.Since = now
		}
	}
}

// rollUpComponent recomputes a component's state from its monitors and
// decides what that change means.
func (m *Monitor) rollUpComponent(tx *store.Tx, componentID string, updated map[string]*model.State,
	samples map[string]model.Sample, now int64) ([]Alert, []model.WriteOp, error) {

	component, err := readComponent(tx, componentID)
	if err != nil || component == nil {
		return nil, nil, err
	}
	rows, err := tx.Query("SELECT id FROM `monitors` WHERE " + tx.Mine() + " AND component_id = " + store.Lit(componentID) +
		" AND enabled = TRUE")
	if err != nil {
		return nil, nil, err
	}

	seen, down := 0, 0
	worst := model.VerdictUp
	for _, row := range rows {
		id := row.Str("id")
		st, ok := updated[id]
		if !ok {
			st, err = readState(tx, id)
			if err != nil {
				return nil, nil, err
			}
			if st == nil {
				continue
			}
		}
		if st.Verdict == "" || st.Raw == model.VerdictError && st.Verdict == model.VerdictUp && st.Since == 0 {
			continue
		}
		seen++
		if st.Verdict == model.VerdictDown {
			down++
		}
		worst = model.WorseVerdict(worst, st.Verdict)
	}
	if seen == 0 {
		return nil, nil, nil
	}

	verdict := model.VerdictUp
	switch component.Rollup {
	case model.RollupAll:
		if down == seen {
			verdict = model.VerdictDown
		} else {
			verdict = worst
			if verdict == model.VerdictDown {
				verdict = model.VerdictDegraded
			}
		}
	case model.RollupMajority:
		if down*2 > seen {
			verdict = model.VerdictDown
		} else {
			verdict = worst
			if verdict == model.VerdictDown {
				verdict = model.VerdictDegraded
			}
		}
	default:
		verdict = worst
	}

	st, err := readState(tx, componentID)
	if err != nil {
		return nil, nil, err
	}
	if st == nil {
		st = &model.State{Subject: componentID, Kind: model.StateComponent, Verdict: model.VerdictUp, Since: now}
	}

	// Was this observed inside a declared maintenance window, or while the
	// platform may be doing planned work? If so the state still moves and is
	// still recorded; only the notification is held back.
	held := m.hooks.HoldAlerts != nil && m.hooks.HoldAlerts()
	for _, s := range samples {
		if s.ComponentID == componentID && s.InMaintenance {
			held = true
		}
	}

	// Announcements are bounded one by one, and nothing bounds their sum: a
	// deploy loop, or a control plane that lies, could renew them for ever.
	// So the platform keeps one outage quiet for PlannedMax and no longer,
	// by the monitor's own readings. A window the team declared itself is
	// the length the team chose.
	if held && st.Verdict == model.VerdictDown && now-st.Since >= int64(PlannedMax.Seconds()) {
		if held, err = declaredByTeam(tx, component, now); err != nil {
			return nil, nil, err
		}
	}
	// An address that does not prove it runs the app's build is not an app
	// being worked on for long: something else may be answering there. The
	// platform's work excuses that for IdentityHoldMax, not for PlannedMax.
	if held && st.Verdict == model.VerdictDown && now-st.Since >= int64(IdentityHoldMax.Seconds()) &&
		identityFailing(samples, componentID) {
		if held, err = declaredByTeam(tx, component, now); err != nil {
			return nil, nil, err
		}
	}

	if st.Verdict == verdict {
		if verdict != model.VerdictDown || held ||
			(st.Flaps > flapThreshold && now-st.FlapsSince <= flapWindow) {
			return nil, nil, nil
		}
		announced, err := downAnnounced(tx, componentID, st.Since)
		if err != nil || announced {
			return nil, nil, err
		}
		// Held until now, so the incident opens now too.
		incidentID, ops, err := m.openAutoIncident(tx, component, samples, now)
		if err != nil {
			return nil, nil, err
		}
		st.IncidentID, st.UpdatedAt = incidentID, now
		alert, alertOps, err := m.raiseDown(tx, component, st, model.VerdictDown, samples, now)
		if err != nil {
			return nil, nil, err
		}
		return []Alert{alert}, append(append(ops, alertOps...), stateOp(st)), nil
	}

	previous, downSince := st.Verdict, st.Since
	st.Verdict = verdict
	st.Since = now
	st.UpdatedAt = now
	st.Kind = model.StateComponent
	if now-st.FlapsSince > flapWindow {
		st.Flaps = 1
		st.FlapsSince = now
	} else {
		st.Flaps++
	}

	ops := []model.WriteOp{}
	var alerts []Alert

	flapping := st.Flaps > flapThreshold

	switch {
	case verdict == model.VerdictDown && held:
		// Planned work, not an incident: one opens if it outlasts the work.
		st.IncidentID = ""

	case verdict == model.VerdictDown:
		incidentID, incidentOps, err := m.openAutoIncident(tx, component, samples, now)
		if err != nil {
			return nil, nil, err
		}
		ops = append(ops, incidentOps...)
		st.IncidentID = incidentID
		if !flapping {
			alert, alertOps, err := m.raiseDown(tx, component, st, previous, samples, now)
			if err != nil {
				return nil, nil, err
			}
			ops = append(ops, alertOps...)
			alerts = append(alerts, alert)
		}

	case previous == model.VerdictDown:
		if st.IncidentID != "" {
			resolveOps, err := m.resolveAutoIncident(tx, st.IncidentID, now)
			if err != nil {
				return nil, nil, err
			}
			ops = append(ops, resolveOps...)
		}
		// The recovery is told to exactly those who were told of the outage,
		// whatever is planned now: otherwise their page stays open and
		// escalates about something that is fixed.
		announced, err := downAnnounced(tx, componentID, downSince)
		if err != nil {
			return nil, nil, err
		}
		if announced {
			alert, alertOps, err := m.raise(tx, component.ServiceID, EventComponentUp, componentID,
				fmt.Sprintf("%s:%s:%d", componentID, model.VerdictUp, now),
				map[string]any{
					"component": component.Name, "component_id": componentID,
					"previous": previous, "current": verdict,
					"incident_id": st.IncidentID, "since": now,
				}, now)
			if err != nil {
				return nil, nil, err
			}
			ops = append(ops, alertOps...)
			alerts = append(alerts, alert)
		}
		st.IncidentID = ""
	}

	if flapping && st.Flaps == flapThreshold+1 && !held {
		alert, alertOps, err := m.raise(tx, component.ServiceID, EventFlapping, componentID,
			fmt.Sprintf("%s:flapping:%d", componentID, st.FlapsSince),
			map[string]any{
				"component": component.Name, "component_id": componentID,
				"changes": st.Flaps, "window_seconds": flapWindow,
			}, now)
		if err != nil {
			return nil, nil, err
		}
		ops = append(ops, alertOps...)
		alerts = append(alerts, alert)
	}

	ops = append(ops, stateOp(st))
	return alerts, ops, nil
}

// PlannedMax is the longest the platform's announcements keep an outage
// quiet, and the longest single one that is believed.
const PlannedMax = 2 * time.Hour

// PlatformWindowPrefix begins the id of a maintenance window the platform
// announced, as opposed to one the app's team declared.
const PlatformWindowPrefix = "mw-platform-"

// declaredByTeam reports whether a window the team declared covers the
// component now.
func declaredByTeam(tx *store.Tx, component *model.Component, now int64) (bool, error) {
	rows, err := tx.Query("SELECT * FROM `maintenance_windows` WHERE " + tx.Mine() + " AND cancelled = FALSE" +
		" AND starts_at <= " + store.Lit(now) + " AND ends_at > " + store.Lit(now))
	if err != nil {
		return false, err
	}
	for _, row := range rows {
		w := maintenanceFromRow(row)
		if strings.HasPrefix(w.ID, PlatformWindowPrefix) {
			continue
		}
		if len(w.Components) == 0 || slices.Contains(w.Components, component.ID) {
			return true, nil
		}
	}
	return false, nil
}

// downKey identifies the notification of one outage: the component and
// when it went down.
func downKey(componentID string, since int64) string {
	return fmt.Sprintf("%s:%s:%d", componentID, model.VerdictDown, since)
}

// downAnnounced reports whether the outage that began at since has been
// notified.
func downAnnounced(tx *store.Tx, componentID string, since int64) (bool, error) {
	row, err := tx.QueryOne("SELECT id FROM `alerts` WHERE " + tx.Mine() + " AND dedup_key = " +
		store.Lit(downKey(componentID, since)) + " LIMIT 1")
	return row != nil, err
}

// raiseDown notifies the outage st describes.
func (m *Monitor) raiseDown(tx *store.Tx, component *model.Component, st *model.State, previous string,
	samples map[string]model.Sample, now int64) (Alert, []model.WriteOp, error) {
	return m.raise(tx, component.ServiceID, EventComponentDown, component.ID, downKey(component.ID, st.Since),
		map[string]any{
			"component": component.Name, "component_id": component.ID,
			"previous": previous, "current": model.VerdictDown,
			"incident_id": st.IncidentID,
			"detail":      detailOf(samples, component.ID),
			"error_class": classOf(samples, component.ID),
			"since":       st.Since,
		}, now)
}

// IdentityHoldMax is the longest the platform's planned work keeps quiet an
// outage whose readings fail on the app's identity.
const IdentityHoldMax = 15 * time.Minute

// identityFailing reports whether the component's readings fail on who
// answered: a failed attestation, or a certificate that does not chain.
func identityFailing(samples map[string]model.Sample, componentID string) bool {
	for _, s := range samples {
		if s.ComponentID != componentID || s.Verdict != model.VerdictDown {
			continue
		}
		if s.ErrorClass == model.ErrClassAttestation ||
			s.ErrorClass == model.ErrClassConnect && strings.Contains(s.Detail, "RA-TLS") {
			return true
		}
	}
	return false
}

// classOf is the failure class of the reading detailOf describes.
func classOf(samples map[string]model.Sample, componentID string) string {
	for _, s := range samples {
		if s.ComponentID == componentID && s.Detail != "" {
			return s.ErrorClass
		}
	}
	return ""
}

func detailOf(samples map[string]model.Sample, componentID string) string {
	for _, s := range samples {
		if s.ComponentID == componentID && s.Detail != "" {
			return s.Detail
		}
	}
	return ""
}

// raise records an alert. Recording it is part of the same transaction
// as the change that caused it, so the alert's ledger coordinates are
// exact and a consumer can ask for the readings behind it.
func (m *Monitor) raise(tx *store.Tx, serviceID, event, subject, dedup string,
	payload map[string]any, now int64) (Alert, []model.WriteOp, error) {

	id, err := NewID("alt")
	if err != nil {
		return Alert{}, nil, err
	}
	a := Alert{
		ID: id, ServiceID: serviceID, Event: event, Subject: subject,
		DedupKey: dedup, Payload: payload, CreatedAt: now,
	}
	body, err := jsonBytes(payload)
	if err != nil {
		return Alert{}, nil, err
	}
	root, version := tx.Root()
	return a, []model.WriteOp{{
		Table: "alerts", Key: map[string]any{"id": id},
		Values: map[string]any{
			"service_id": serviceID, "event_type": event, "subject": subject,
			"dedup_key": dedup, "payload": body, "created_at": now,
			"ledger_root": root, "ledger_version": version,
		},
	}}, nil
}

// -- states ----------------------------------------------------------------

// readState reads a subject's state as detection sees it: what the ledger
// recorded at the last transition, with the counters the raw log has kept
// since.
func readState(tx *store.Tx, subject string) (*model.State, error) {
	recorded, err := readLedgerState(tx, subject)
	if err != nil {
		return nil, err
	}
	return withWorking(tx, recorded, subject)
}

func readLedgerState(tx *store.Tx, subject string) (*model.State, error) {
	row, err := tx.QueryOne("SELECT * FROM `states` WHERE " + tx.Mine() + " AND subject = " + store.Lit(subject))
	if err != nil || row == nil {
		return nil, err
	}
	return stateFromRow(row), nil
}

func stateFromRow(row store.Row) *model.State {
	return &model.State{
		Subject: row.Str("subject"), Kind: row.Str("kind"), Verdict: row.Str("verdict"),
		Raw: row.Str("raw"), Since: row.Int("since"), Consecutive: int(row.Int("consecutive")),
		Flaps: int(row.Int("flaps")), FlapsSince: row.Int("flaps_since"),
		IncidentID: row.Str("incident_id"), UpdatedAt: row.Int("updated_at"),
	}
}

// withWorking lays the raw log's counters over a recorded state. Counters
// with no recorded state behind them belong to a first reading whose
// transition was lost to a crash; they are kept, and the next reading
// records the state.
func withWorking(tx *store.Tx, recorded *model.State, subject string) (*model.State, error) {
	w, err := readWorking(tx, subject)
	if err != nil {
		return nil, err
	}
	if recorded == nil {
		if w == nil {
			return nil, nil
		}
		return &model.State{
			Subject: subject, Kind: model.StateMonitor, Verdict: model.VerdictUp,
			Raw: w.Raw, Consecutive: w.Consecutive, UpdatedAt: w.UpdatedAt, Since: w.UpdatedAt,
		}, nil
	}
	st := *recorded
	if w != nil && w.UpdatedAt >= st.UpdatedAt {
		st.Raw, st.Consecutive, st.UpdatedAt = w.Raw, w.Consecutive, w.UpdatedAt
	}
	return &st, nil
}

func stateOp(st *model.State) model.WriteOp {
	return model.WriteOp{
		Table: "states", Key: map[string]any{"subject": st.Subject},
		Values: map[string]any{
			"kind": st.Kind, "verdict": st.Verdict, "raw": st.Raw, "since": st.Since,
			"consecutive": st.Consecutive, "flaps": st.Flaps, "flaps_since": st.FlapsSince,
			"incident_id": st.IncidentID, "updated_at": st.UpdatedAt,
		},
	}
}

// States returns the current state of every subject, for the status
// page and the health document.
func (m *Monitor) States() (map[string]model.State, error) {
	out := map[string]model.State{}
	err := m.st.Do(func(tx *store.Tx) error {
		rows, err := tx.Query("SELECT * FROM `states` WHERE " + tx.Mine())
		if err != nil {
			return err
		}
		working, err := allWorking(tx)
		if err != nil {
			return err
		}
		for _, row := range rows {
			st := stateFromRow(row)
			if w, ok := working[st.Subject]; ok && w.UpdatedAt >= st.UpdatedAt {
				st.Raw, st.Consecutive, st.UpdatedAt = w.Raw, w.Consecutive, w.UpdatedAt
			}
			out[st.Subject] = *st
		}
		return nil
	})
	return out, err
}

// openAutoIncident opens an incident the monitor decided on itself.
func (m *Monitor) openAutoIncident(tx *store.Tx, c *model.Component,
	samples map[string]model.Sample, now int64) (string, []model.WriteOp, error) {

	// An incident already open on this component is not reopened: the
	// timeline of one interruption is one timeline.
	row, err := tx.QueryOne("SELECT id FROM `incidents` WHERE " + tx.Mine() + " AND service_id = " + store.Lit(c.ServiceID) +
		" AND status <> " + store.Lit(model.IncidentResolved) +
		" AND components LIKE " + store.Lit("%"+c.ID+"%") + " ORDER BY opened_at DESC LIMIT 1")
	if err != nil {
		return "", nil, err
	}
	if row != nil {
		return row.Str("id"), nil, nil
	}

	id, err := NewID("inc")
	if err != nil {
		return "", nil, err
	}
	updateID, err := NewID("iup")
	if err != nil {
		return "", nil, err
	}
	var triggers []string
	detail := ""
	for _, s := range samples {
		if s.ComponentID == c.ID {
			triggers = append(triggers, s.ID)
			if detail == "" {
				detail = s.Detail
			}
		}
	}
	sort.Strings(triggers)

	title := c.Name + " is not responding"
	body := "The monitor watching " + c.Name + " has failed its threshold of consecutive checks."
	if detail != "" {
		body += " The last failure was: " + detail
	}

	return id, []model.WriteOp{
		{
			Table: "incidents", Key: map[string]any{"id": id},
			Values: map[string]any{
				"service_id": c.ServiceID, "title": clip(title, 255), "impact": model.ImpactMajor,
				"status": model.IncidentInvestigating, "components": c.ID,
				"opened_at": now, "resolved_at": int64(0), "auto": true,
				"trigger_samples": clip(csv(triggers), 1024), "txid": model.TxIDPlaceholder,
			},
		},
		{
			Table: "incident_updates", Key: map[string]any{"id": updateID},
			Values: map[string]any{
				"incident_id": id, "status": model.IncidentInvestigating,
				"body": clip(body, 4096), "author_sub": "system", "author_display": "Monitor",
				"author_role": "system", "created_at": now, "txid": model.TxIDPlaceholder,
			},
		},
	}, nil
}

// resolveAutoIncident closes an incident the monitor opened, once the
// readings say the component is back. An incident a human opened is
// left alone: the monitor knows the component answers again, which is
// not the same as knowing the incident is over.
func (m *Monitor) resolveAutoIncident(tx *store.Tx, incidentID string, now int64) ([]model.WriteOp, error) {
	row, err := tx.QueryOne("SELECT * FROM `incidents` WHERE " + tx.Mine() + " AND id = " + store.Lit(incidentID))
	if err != nil || row == nil {
		return nil, err
	}
	if !row.Bool("auto") || row.Str("status") == model.IncidentResolved {
		return nil, nil
	}
	updateID, err := NewID("iup")
	if err != nil {
		return nil, err
	}
	return []model.WriteOp{
		{
			Table: "incidents", Key: map[string]any{"id": incidentID},
			Values: map[string]any{"status": model.IncidentResolved, "resolved_at": now},
		},
		{
			Table: "incident_updates", Key: map[string]any{"id": updateID},
			Values: map[string]any{
				"incident_id": incidentID, "status": model.IncidentResolved,
				"body":       "The monitor's checks are passing again.",
				"author_sub": "system", "author_display": "Monitor", "author_role": "system",
				"created_at": now, "txid": model.TxIDPlaceholder,
			},
		},
	}, nil
}

// RecordDelivery writes the outcome of one attempt to deliver an alert.
//
// Every attempt is recorded, not only the one that worked. "You never
// told us" then has an answer, and so does "you told us six hours
// late".
func (m *Monitor) RecordDelivery(alertID, url string, attempt, status, durationMs int, deliverErr string, delivered bool) error {
	id, err := NewID("dlv")
	if err != nil {
		return err
	}
	now := m.Now()
	return m.st.Do(func(tx *store.Tx) error {
		outcome := "failed"
		if delivered {
			outcome = "accepted"
		}
		_, err := m.commit(tx, model.Envelope{
			Kind: model.KindAlertDeliver, ObjectIDs: []string{alertID},
			Author: model.SystemAuthor(), Timestamp: now,
			Message: fmt.Sprintf("Delivery attempt %d %s", attempt, outcome),
		}, []model.WriteOp{{
			Table: "alert_deliveries", Key: map[string]any{"id": id},
			Values: map[string]any{
				"alert_id": alertID, "attempt": attempt, "url": clip(url, 512),
				"status": status, "duration_ms": durationMs,
				"error":     clip(strings.TrimSpace(deliverErr), 512),
				"delivered": delivered, "created_at": now,
			},
		}})
		return err
	})
}
