// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
	ledger "github.com/Privasys/immutable-ledger/ledger"
)

// The platform clock's record.
//
// The orchestration (polling, NTS, the platform calls) lives in the
// clock package. What lives here is what every other part of the
// monitor also goes through: the transaction, its envelope and its
// write set, so a clock reading is ledgered, rooted and explorable the
// same way a journey reading is.

// ClockServiceID is the subject the platform clock's alerts are raised
// under. It is not a service in the catalogue: it names the fleet.
const ClockServiceID = "platform-clock"

// Clock alert events.
const (
	EventClockQuarantined     = "clock.quarantined"
	EventClockReleased        = "clock.released"
	EventClockActionFailed    = "clock.action_failed"
	EventClockMonitorWrong    = "clock.monitor_clock_wrong"
	EventClockTrustedTimeLost = "clock.trusted_time_lost"
	EventClockConfigMissing   = "clock.runtime_config_missing"
	// A vault is never quarantined: its clock problems are alerts, and
	// the next clean poll after one is a recovered alert.
	EventClockVaultHostClockWrong = "clock.vault_host_clock_wrong"
	EventClockVaultUnreachable    = "clock.vault_unreachable"
	EventClockVaultRecovered      = "clock.vault_recovered"
	// An enclave whose runtime has not acknowledged the current clock
	// config is never quarantined either: what would quarantine one that
	// holds it raises these instead, once per change. Recovered is raised
	// by the next clean poll, or when the runtime acknowledges the config
	// (from then on it is held to the clock like any other).
	EventClockUnconfiguredClockWrong  = "clock.unconfigured_clock_wrong"
	EventClockUnconfiguredUnreachable = "clock.unconfigured_unreachable"
	EventClockUnconfiguredRecovered   = "clock.unconfigured_recovered"
)

// clockAlertSubject names the runtime an alert standing in
// clock_vault_alerts is about: a vault, or an enclave that does not hold
// the clock config.
func clockAlertSubject(event string) string {
	if strings.HasPrefix(event, "clock.unconfigured_") {
		return "enclave "
	}
	return "vault "
}

// normalisePlatformClock validates the clock part of a configure call.
// The clock's alerts go to the configure call's callback unless the
// clock names its own.
func normalisePlatformClock(req *PlatformClock, callbackURL string) (*PlatformClock, error) {
	if req == nil || !req.Enabled {
		return nil, nil
	}
	out := *req
	out.ManagementURL = strings.TrimRight(strings.TrimSpace(out.ManagementURL), "/")
	u, err := url.Parse(out.ManagementURL)
	if err != nil || u.Host == "" || u.Scheme != "https" {
		return nil, fmt.Errorf("configure: platform_clock needs the https management_url of the platform")
	}
	out.CallbackURL = strings.TrimSpace(out.CallbackURL)
	if out.CallbackURL == "" {
		out.CallbackURL = strings.TrimSpace(callbackURL)
	}
	return &out, nil
}

// PlatformClockConfig returns the clock's configuration, or nil when
// the instance does not run it.
func (m *Monitor) PlatformClockConfig() *PlatformClock {
	cfg := m.Config()
	if cfg.PlatformClock == nil || !cfg.PlatformClock.Enabled {
		return nil
	}
	c := *cfg.PlatformClock
	return &c
}

// AlertCallback returns where an alert raised under serviceID is
// delivered: the service's own callback, or for the platform clock the
// clock's.
func (m *Monitor) AlertCallback(serviceID string) string {
	if serviceID == ClockServiceID {
		if c := m.PlatformClockConfig(); c != nil {
			return c.CallbackURL
		}
		return ""
	}
	svc, err := m.Service(serviceID)
	if err != nil || svc == nil {
		return ""
	}
	return svc.CallbackURL
}

// RecordClockReadings hands one round of polls, and the fleet positions
// they produced, to the round they were taken in: the round's commit records
// them with everything else (see Rounds). The highest floor sequence number
// and trusted time are kept at once, beside the ledger, so a restart never
// reuses a number or believes an earlier time even if the round's commit
// never came.
func (m *Monitor) RecordClockReadings(readings []model.ClockReading, states []model.ClockEnclave, message string) (*model.Transaction, error) {
	if len(readings) == 0 {
		return nil, nil
	}
	var seq, monitorMs int64
	for _, r := range readings {
		seq = max(seq, r.Seq)
		monitorMs = max(monitorMs, r.MonitorMs)
	}
	if err := m.st.Do(func(tx *store.Tx) error { return raiseHighWater(tx, seq, monitorMs) }); err != nil {
		return nil, err
	}
	if m.opts.Rounds != nil {
		m.opts.Rounds.ClockReadings(readings, states)
		return nil, nil
	}
	// With no round to carry them (a monitor without the round committer),
	// the fleet positions are committed at once; the readings themselves
	// are not kept.
	if len(states) == 0 {
		return nil, nil
	}
	var tr *model.Transaction
	err := m.st.Do(func(tx *store.Tx) error {
		ops := make([]model.WriteOp, 0, len(states))
		for _, st := range states {
			ops = append(ops, clockEnclaveOp(st))
		}
		var err error
		tr, err = m.commit(tx, model.Envelope{
			Kind: model.KindClockReadings, Service: ClockServiceID,
			Author: model.SystemAuthor(), Timestamp: m.Now(), Message: summarise(message, 72),
		}, ops)
		return err
	})
	return tr, err
}

// pendingClock is the fleet positions handed to the round in progress, which
// are newer than the ledger's until the round commits.
func (m *Monitor) pendingClock() map[string]model.ClockEnclave {
	if m.opts.Rounds == nil || m.App() != "" {
		return nil
	}
	states, _ := m.opts.Rounds.PendingClock()
	return states
}

// highWaterKey is where the clock's high-water mark is kept, outside every
// prefix the ledger, its SQL layer and the checkpoints use.
var highWaterKey = []byte{'C', 'h'}

type highWater struct {
	Seq       int64 `json:"seq"`
	MonitorMs int64 `json:"monitor_ms"`
}

func readHighWater(tx *store.Tx) (highWater, error) {
	var hw highWater
	raw, ok, err := tx.Ledger().Backend().Get(highWaterKey)
	if err != nil || !ok {
		return hw, err
	}
	err = json.Unmarshal(raw, &hw)
	return hw, err
}

func raiseHighWater(tx *store.Tx, seq, monitorMs int64) error {
	hw, err := readHighWater(tx)
	if err != nil {
		return err
	}
	if seq <= hw.Seq && monitorMs <= hw.MonitorMs {
		return nil
	}
	hw.Seq, hw.MonitorMs = max(hw.Seq, seq), max(hw.MonitorMs, monitorMs)
	raw, _ := json.Marshal(hw)
	return tx.Ledger().Backend().WriteBatch([]ledger.BatchOp{{Key: highWaterKey, Value: raw}})
}

// RecordClockIncident writes an incident report as it was received.
func (m *Monitor) RecordClockIncident(inc model.ClockIncident) (*model.Transaction, error) {
	var tr *model.Transaction
	now := m.Now()
	err := m.st.Do(func(tx *store.Tx) error {
		var err error
		tr, err = m.commit(tx, model.Envelope{
			Kind: model.KindClockIncident, Service: ClockServiceID, ObjectIDs: []string{inc.ID},
			Author: model.SystemAuthor(), Timestamp: now,
			Message: summarise("Receive a "+inc.Reason+" report from "+inc.EnclaveID, 72),
		}, []model.WriteOp{{
			Table: "clock_incidents", Key: map[string]any{"id": inc.ID},
			Values: map[string]any{
				"enclave_id": inc.EnclaveID, "reason": clip(inc.Reason, 64),
				"host_ms": inc.HostMs, "floor_ms": inc.FloorMs, "nts_ms": inc.NTSMs,
				"nonce": clip(inc.Nonce, 64), "received_ms": inc.ReceivedMs,
				"known_enclave": inc.KnownFleet, "remote_addr": clip(inc.RemoteAddr, 96),
			},
		}})
		return err
	})
	return tr, err
}

// RecordClockAction writes a quarantine or a release, the enclave's new
// position, and the alert that goes with it, as one transaction. The
// alert is then handed to delivery.
func (m *Monitor) RecordClockAction(a model.ClockAction, st model.ClockEnclave, event string,
	payload map[string]any) (*model.Transaction, error) {

	var tr *model.Transaction
	var alert *Alert
	now := m.Now()
	err := m.st.Do(func(tx *store.Tx) error {
		evidence, err := jsonBytes(a.Evidence)
		if err != nil {
			return err
		}
		ops := []model.WriteOp{
			{
				Table: "clock_actions", Key: map[string]any{"id": a.ID},
				Values: map[string]any{
					"enclave_id": a.EnclaveID, "op_kind": a.Op, "reason": clip(a.Reason, 255),
					"reading_id": a.ReadingID, "evidence": evidence, "applied": a.Applied,
					"http_status": int64(a.HTTPStatus), "error_text": clip(a.Error, 512),
					"at_ms": a.AtMs,
				},
			},
			clockEnclaveOp(st),
		}
		if event != "" {
			raised, alertOps, err := m.raise(tx, ClockServiceID, event, a.EnclaveID,
				event+":"+a.EnclaveID+":"+a.ID, payload, now)
			if err != nil {
				return err
			}
			ops = append(ops, alertOps...)
			alert = &raised
		}
		kind, verb := model.KindClockQuarantine, "Quarantine"
		if a.Op == model.ClockOpRelease {
			kind, verb = model.KindClockRelease, "Release"
		}
		message := verb + " " + orString(st.Name, a.EnclaveID)
		if !a.Applied {
			message = "Record a refused " + strings.ToLower(verb) + " of " + orString(st.Name, a.EnclaveID)
		}
		tr, err = m.commit(tx, model.Envelope{
			Kind: kind, Service: ClockServiceID, ObjectIDs: []string{a.ID, a.EnclaveID},
			Author: model.SystemAuthor(), Timestamp: now,
			Message: summarise(message, 72) + "\n\n" + a.Reason,
		}, ops)
		if err != nil {
			return err
		}
		if alert != nil {
			alert.LedgerRoot, alert.LedgerVersion = tx.Root()
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// A position staged for the round is now older than the one just
	// committed: the round carries this one instead.
	if m.opts.Rounds != nil {
		m.opts.Rounds.SetClockState(st)
	}
	if alert != nil && m.hooks.OnAlert != nil {
		m.hooks.OnAlert(*alert)
	}
	return tr, nil
}

// RaiseClockAlert records an alert about the platform clock itself,
// such as its own time being wrong, and hands it to delivery.
func (m *Monitor) RaiseClockAlert(event, subject, message string, payload map[string]any) error {
	var alert Alert
	now := m.Now()
	err := m.st.Do(func(tx *store.Tx) error {
		raised, ops, err := m.raise(tx, ClockServiceID, event, subject,
			fmt.Sprintf("%s:%s:%d", event, subject, now/300), payload, now)
		if err != nil {
			return err
		}
		if _, err := m.commit(tx, model.Envelope{
			Kind: model.KindAlertEmit, Service: ClockServiceID, ObjectIDs: []string{raised.ID},
			Author: model.SystemAuthor(), Timestamp: now, Message: summarise(message, 72),
		}, ops); err != nil {
			return err
		}
		raised.LedgerRoot, raised.LedgerVersion = tx.Root()
		alert = raised
		return nil
	})
	if err != nil {
		return err
	}
	if m.hooks.OnAlert != nil {
		m.hooks.OnAlert(alert)
	}
	return nil
}

// ClockEnclaves returns the monitor's position on every enclave it has
// polled.
func (m *Monitor) ClockEnclaves() ([]model.ClockEnclave, error) {
	if m.App() != "" {
		return nil, errNotTheInstance
	}
	var out []model.ClockEnclave
	err := m.st.Do(func(tx *store.Tx) error {
		rows, err := tx.Query("SELECT * FROM `clock_enclaves` WHERE " + tx.Mine() + " ORDER BY name, enclave_id")
		if err != nil {
			return err
		}
		pending := m.pendingClock()
		seen := map[string]bool{}
		for _, row := range rows {
			st := rowToClockEnclave(row)
			if p, ok := pending[st.EnclaveID]; ok {
				st = p
			}
			seen[st.EnclaveID] = true
			out = append(out, st)
		}
		for id, p := range pending {
			if !seen[id] {
				out = append(out, p)
			}
		}
		sort.SliceStable(out, func(i, j int) bool {
			if out[i].Name != out[j].Name {
				return out[i].Name < out[j].Name
			}
			return out[i].EnclaveID < out[j].EnclaveID
		})
		return nil
	})
	return out, err
}

// ClockEnclave returns the monitor's position on one enclave, or nil
// when it has never polled it.
func (m *Monitor) ClockEnclave(enclaveID string) (*model.ClockEnclave, error) {
	if m.App() != "" {
		return nil, errNotTheInstance
	}
	if p, ok := m.pendingClock()[enclaveID]; ok {
		return &p, nil
	}
	var out *model.ClockEnclave
	err := m.st.Do(func(tx *store.Tx) error {
		row, err := tx.QueryOne("SELECT * FROM `clock_enclaves` WHERE " + tx.Mine() + " AND enclave_id = " + store.Lit(enclaveID))
		if err != nil || row == nil {
			return err
		}
		st := rowToClockEnclave(row)
		out = &st
		return nil
	})
	return out, err
}

// ClockReadings returns the readings of the rounds still held one by one
// (the current hour's), newest first, optionally for one enclave. Older
// rounds keep a summary per enclave.
func (m *Monitor) ClockReadings(enclaveID string, limit int) ([]model.ClockReading, error) {
	// The clock is platform data: only the instance reads it.
	if m.App() != "" {
		return nil, errNotTheInstance
	}
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	var out []model.ClockReading
	// The round in progress first: its readings are not committed yet.
	if m.opts.Rounds != nil {
		_, pending := m.opts.Rounds.PendingClock()
		for i := len(pending) - 1; i >= 0 && len(out) < limit; i-- {
			if enclaveID == "" || pending[i].EnclaveID == enclaveID {
				out = append(out, pending[i])
			}
		}
	}
	err := m.st.Do(func(tx *store.Tx) error {
		if len(out) >= limit {
			return nil
		}
		rows, err := tx.Query("SELECT period_start, clock FROM `rounds` WHERE " + tx.Mine() +
			" AND width_seconds = " + store.Lit(WidthRound) + " ORDER BY period_start DESC LIMIT 24")
		if err != nil {
			return err
		}
		for _, row := range rows {
			var rc RoundClock
			if err := json.Unmarshal(row.Bytes("clock"), &rc); err != nil {
				return fmt.Errorf("core: the clock of the round at %d: %w", row.Int("period_start"), err)
			}
			for i := len(rc.Readings) - 1; i >= 0; i-- {
				e := rc.Readings[i]
				if enclaveID != "" && e.Enclave != enclaveID {
					continue
				}
				out = append(out, model.ClockReading{
					EnclaveID: e.Enclave, EnclaveName: e.Name, TeeType: e.TeeType, Cause: e.Cause, IncidentID: e.Incident,
					Seq: e.Seq, MonitorMs: e.MonitorMs, Outcome: e.Outcome, Flagged: e.Flagged,
					Reason: e.Reason, Verdict: e.Verdict, DriftMs: e.DriftMs,
				})
				if len(out) >= limit {
					return nil
				}
			}
		}
		return nil
	})
	return out, err
}

// ClockIncidents returns the latest incident reports, newest first.
func (m *Monitor) ClockIncidents(limit int) ([]model.ClockIncident, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	var out []model.ClockIncident
	err := m.st.Do(func(tx *store.Tx) error {
		rows, err := tx.Query(fmt.Sprintf(
			"SELECT * FROM `clock_incidents` WHERE "+tx.Mine()+" ORDER BY received_ms DESC LIMIT %d", limit))
		if err != nil {
			return err
		}
		for _, row := range rows {
			out = append(out, model.ClockIncident{
				ID: row.Str("id"), EnclaveID: row.Str("enclave_id"), Reason: row.Str("reason"),
				HostMs: row.Int("host_ms"), FloorMs: row.Int("floor_ms"), NTSMs: row.Int("nts_ms"),
				Nonce: row.Str("nonce"), ReceivedMs: row.Int("received_ms"),
				KnownFleet: row.Bool("known_enclave"), RemoteAddr: row.Str("remote_addr"),
			})
		}
		return nil
	})
	return out, err
}

// ClockActions returns the latest quarantines and releases, newest
// first.
func (m *Monitor) ClockActions(limit int) ([]model.ClockAction, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	var out []model.ClockAction
	err := m.st.Do(func(tx *store.Tx) error {
		rows, err := tx.Query(fmt.Sprintf(
			"SELECT * FROM `clock_actions` WHERE "+tx.Mine()+" ORDER BY at_ms DESC LIMIT %d", limit))
		if err != nil {
			return err
		}
		for _, row := range rows {
			a := model.ClockAction{
				ID: row.Str("id"), EnclaveID: row.Str("enclave_id"), Op: row.Str("op_kind"),
				Reason: row.Str("reason"), ReadingID: row.Str("reading_id"),
				Applied: row.Bool("applied"), HTTPStatus: int(row.Int("http_status")),
				Error: row.Str("error_text"), AtMs: row.Int("at_ms"),
			}
			if raw := row.Bytes("evidence"); len(raw) > 0 {
				_ = json.Unmarshal(raw, &a.Evidence)
			}
			out = append(out, a)
		}
		return nil
	})
	return out, err
}

// ClockHighWater returns the highest floor sequence number and the
// latest trusted time the monitor has kept, so a restarted instance never
// reuses a sequence number and never believes a time earlier than one it
// already signed.
func (m *Monitor) ClockHighWater() (seq, monitorMs int64, err error) {
	if m.App() != "" {
		return 0, 0, errNotTheInstance
	}
	err = m.st.Do(func(tx *store.Tx) error {
		hw, err := readHighWater(tx)
		if err != nil {
			return err
		}
		seq, monitorMs = hw.Seq, hw.MonitorMs
		// The rounds committed say the same or less; they are read too, for
		// a ledger converted from a record that kept its readings as rows.
		rows, err := tx.Query("SELECT clock FROM `rounds` WHERE " + tx.Mine() + " ORDER BY period_start DESC LIMIT 2")
		if err != nil {
			return err
		}
		for _, row := range rows {
			var rc RoundClock
			if json.Unmarshal(row.Bytes("clock"), &rc) == nil {
				seq, monitorMs = max(seq, rc.SeqMax), max(monitorMs, rc.MonitorMsMax)
			}
		}
		return nil
	})
	return seq, monitorMs, err
}

func clockEnclaveOp(st model.ClockEnclave) model.WriteOp {
	return model.WriteOp{
		Table: "clock_enclaves", Key: map[string]any{"enclave_id": st.EnclaveID},
		Values: map[string]any{
			"name": clip(st.Name, 160), "tee_type": clip(st.TeeType, 16),
			"mgr_hostname":    clip(st.MgrHostname, 255),
			"last_reading_id": st.LastReadingID, "last_outcome": st.LastOutcome,
			"last_ms": st.LastMs, "last_ok_ms": st.LastOKMs,
			"last_verdict": clip(st.LastVerdict, 32), "last_flagged": st.LastFlagged,
			"last_reason": clip(st.LastReason, 64), "last_drift_ms": st.LastDriftMs,
			"last_host_ms": st.LastHostMs, "last_config_key_id": clip(st.LastConfigKey, 32),
			"config_missing": st.ConfigMissing, "failed_polls": int64(st.FailedPolls),
			"quarantined": st.Quarantined, "quarantined_ms": st.QuarantinedMs,
			"quarantine_reason": clip(st.QuarantineReason, 255), "updated_ms": st.UpdatedMs,
		},
	}
}

func rowToClockEnclave(row store.Row) model.ClockEnclave {
	return model.ClockEnclave{
		EnclaveID: row.Str("enclave_id"), Name: row.Str("name"), TeeType: row.Str("tee_type"),
		MgrHostname: row.Str("mgr_hostname"), LastReadingID: row.Str("last_reading_id"),
		LastOutcome: row.Str("last_outcome"), LastMs: row.Int("last_ms"),
		LastOKMs: row.Int("last_ok_ms"), LastVerdict: row.Str("last_verdict"),
		LastFlagged: row.Bool("last_flagged"), LastReason: row.Str("last_reason"),
		LastDriftMs: row.Int("last_drift_ms"), LastHostMs: row.Int("last_host_ms"),
		LastConfigKey: row.Str("last_config_key_id"), ConfigMissing: row.Bool("config_missing"),
		FailedPolls:   int(row.Int("failed_polls")),
		Quarantined:   row.Bool("quarantined"),
		QuarantinedMs: row.Int("quarantined_ms"), QuarantineReason: row.Str("quarantine_reason"),
		UpdatedMs: row.Int("updated_ms"),
	}
}

// RecordClockVaultAlert writes the alert standing on a vault, or on an
// enclave whose runtime does not hold the clock config, and raises event
// with payload, as one transaction, then hands the alert to delivery.
// Neither is ever quarantined, so this is the whole of what the monitor
// does about a clock problem on one.
func (m *Monitor) RecordClockVaultAlert(st model.ClockVaultAlert, event string, payload map[string]any) (*model.Transaction, error) {
	var tr *model.Transaction
	var alert Alert
	now := m.Now()
	err := m.st.Do(func(tx *store.Tx) error {
		raised, ops, err := m.raise(tx, ClockServiceID, event, st.EnclaveID,
			event+":"+st.EnclaveID+":"+st.ReadingID, payload, now)
		if err != nil {
			return err
		}
		ops = append(ops, model.WriteOp{
			Table: "clock_vault_alerts", Key: map[string]any{"enclave_id": st.EnclaveID},
			Values: map[string]any{
				"name": clip(st.Name, 160), "alert_event": clip(st.Event, 48),
				"reason": clip(st.Reason, 255), "reading_id": st.ReadingID,
				"raised_ms": st.RaisedMs, "updated_ms": st.UpdatedMs,
			},
		})
		verb := "Alert on the clock of " + clockAlertSubject(event)
		if event == EventClockVaultRecovered || event == EventClockUnconfiguredRecovered {
			verb = "Record the recovery of the clock of " + clockAlertSubject(event)
		}
		tr, err = m.commit(tx, model.Envelope{
			Kind: model.KindAlertEmit, Service: ClockServiceID, ObjectIDs: []string{raised.ID, st.EnclaveID},
			Author: model.SystemAuthor(), Timestamp: now,
			Message: summarise(verb+orString(st.Name, st.EnclaveID), 72) + "\n\n" + st.Reason,
		}, ops)
		if err != nil {
			return err
		}
		raised.LedgerRoot, raised.LedgerVersion = tx.Root()
		alert = raised
		return nil
	})
	if err != nil {
		return nil, err
	}
	if m.hooks.OnAlert != nil {
		m.hooks.OnAlert(alert)
	}
	return tr, nil
}

// ClockVaultAlert returns the alert standing on a vault, or nil when none
// was ever raised on it.
func (m *Monitor) ClockVaultAlert(enclaveID string) (*model.ClockVaultAlert, error) {
	var out *model.ClockVaultAlert
	err := m.st.Do(func(tx *store.Tx) error {
		row, err := tx.QueryOne("SELECT * FROM `clock_vault_alerts` WHERE " + tx.Mine() + " AND enclave_id = " + store.Lit(enclaveID))
		if err != nil || row == nil {
			return err
		}
		a := rowToClockVaultAlert(row)
		out = &a
		return nil
	})
	return out, err
}

// ClockVaultAlerts returns the alert position on every vault that ever had
// one.
func (m *Monitor) ClockVaultAlerts() ([]model.ClockVaultAlert, error) {
	var out []model.ClockVaultAlert
	err := m.st.Do(func(tx *store.Tx) error {
		rows, err := tx.Query("SELECT * FROM `clock_vault_alerts` WHERE " + tx.Mine() + " ORDER BY name, enclave_id")
		if err != nil {
			return err
		}
		for _, row := range rows {
			out = append(out, rowToClockVaultAlert(row))
		}
		return nil
	})
	return out, err
}

func rowToClockVaultAlert(row store.Row) model.ClockVaultAlert {
	return model.ClockVaultAlert{
		EnclaveID: row.Str("enclave_id"), Name: row.Str("name"), Event: row.Str("alert_event"),
		Reason: row.Str("reason"), ReadingID: row.Str("reading_id"),
		RaisedMs: row.Int("raised_ms"), UpdatedMs: row.Int("updated_ms"),
	}
}
