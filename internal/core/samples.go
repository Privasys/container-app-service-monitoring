// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Privasys/container-app-service-monitoring/internal/hours"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

// Readings, and the round that commits them.
//
// A tick of the scheduler produces every reading that was due in that
// second. Detection runs over them at once, and what they change (a state,
// an incident, an alert) is one ledger transaction, as before. The readings
// themselves are not kept: each goes to the round it was taken in, and once
// the round is over one commit records, for every app and check at once,
// what the round saw (see Rounds and internal/hours). Until then a reading
// is held in memory, with the last few of each check for the pages.

// WidthMinute and WidthHour are the widths the pages ask for: the finest
// figures, and the hour bars. Since v0.2.0 the finest figure is the
// five-minute round, so a request for minutes is answered in rounds.
const (
	WidthMinute = int64(60)
	WidthRound  = hours.Round
	WidthHour   = hours.Hour
)

// RecordSamples runs detection over a tick's readings, and hands them to
// the round they were taken in.
//
// Detection runs under the hold of the store. A reading that changes a
// state is followed, in the same hold, by the ledger transaction recording
// the change, and an alert names the root and version of that transaction.
//
// The transaction is nil when nothing changed, which is the common case.
func (m *Monitor) RecordSamples(samples []model.Sample) (*model.Transaction, []Alert, error) {
	if len(samples) == 0 {
		return nil, nil, nil
	}
	now := m.Now()
	var tr *model.Transaction
	var alerts []Alert

	err := m.st.Do(func(tx *store.Tx) error {
		ids := make([]string, 0, len(samples))
		for i := range samples {
			s := &samples[i]
			if s.ID == "" {
				id, err := NewID("smp")
				if err != nil {
					return err
				}
				s.ID = id
			}
			// The images go to the volume; the reading keeps their
			// measurements and their digests.
			s.Captures = m.storeCaptures(s.Captures)
			s.Detail = clip(s.Detail, 1024)
			ids = append(ids, s.ID)
		}

		detected, ops, working, err := m.detect(tx, samples, now)
		if err != nil {
			return err
		}
		if err := writeWorking(tx, working); err != nil {
			return err
		}
		if len(ops) == 0 {
			return nil
		}

		message := fmt.Sprintf("Record what %d readings changed", len(samples))
		if len(samples) == 1 {
			message = fmt.Sprintf("Record what a reading of %s changed", summarise(monitorName(tx, samples[0].MonitorID), 36))
		}
		tr, err = m.commit(tx, model.Envelope{
			Kind: model.KindStateChange, Service: samples[0].ServiceID, ObjectIDs: ids,
			Author: model.SystemAuthor(), Timestamp: now, Message: message,
		}, ops)
		if err != nil {
			return err
		}
		// The alerts carry the state the transaction produced, which is
		// only known once it has committed.
		for i := range detected {
			detected[i].LedgerRoot, detected[i].LedgerVersion = tx.Root()
		}
		alerts = detected
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	m.keepRecent(samples)
	if m.opts.Rounds != nil {
		attempts := make([]RoundAttempt, 0, len(samples))
		for _, s := range samples {
			// A manual run is visible, and never part of the trace: an
			// operator pressing the button during an outage must not change
			// what the month's report says.
			if s.Manual {
				continue
			}
			attempts = append(attempts, RoundAttempt{
				App: m.opts.Tenant, Check: s.MonitorID, Component: s.ComponentID, Service: s.ServiceID,
				ConfigVersion: s.MonitorVersion,
				Attempt: hours.Attempt{
					At: s.StartedAt, Verdict: s.Verdict, LatencyMs: int64(s.DurationMs),
					Class: s.ErrorClass, InMaintenance: s.InMaintenance,
				},
			})
		}
		m.opts.Rounds.Attempts(attempts)
	}
	for _, a := range alerts {
		if m.hooks.OnAlert != nil {
			m.hooks.OnAlert(a)
		}
	}
	if m.hooks.OnFailing != nil {
		for _, s := range samples {
			if s.Verdict == model.VerdictDown && !s.Manual {
				m.hooks.OnFailing()
				break
			}
		}
	}
	return tr, alerts, nil
}

// recentPerCheck is how many readings of each check the pages are shown
// from memory. They are not kept: a restart starts with the current hour's
// entries only.
const recentPerCheck = 12

// keepRecent remembers the last readings of each check, with their detail,
// for the explorer.
func (m *Monitor) keepRecent(samples []model.Sample) {
	m.recentMu.Lock()
	defer m.recentMu.Unlock()
	if m.recent == nil {
		m.recent = map[string][]model.Sample{}
	}
	for _, s := range samples {
		list := append(m.recent[s.MonitorID], s)
		if len(list) > recentPerCheck {
			list = list[len(list)-recentPerCheck:]
		}
		m.recent[s.MonitorID] = list
	}
}

func (m *Monitor) recentSamples(monitorID string) []model.Sample {
	m.recentMu.Lock()
	defer m.recentMu.Unlock()
	var out []model.Sample
	for id, list := range m.recent {
		if monitorID == "" || id == monitorID {
			out = append(out, list...)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].StartedAt > out[j].StartedAt })
	return out
}

func monitorName(tx *store.Tx, id string) string {
	row, err := tx.QueryOne("SELECT name FROM `monitors` WHERE " + tx.Mine() + " AND id = " + store.Lit(id))
	if err != nil || row == nil {
		return id
	}
	return row.Str("name")
}

// min64 is min for times: the package's own min takes ints.
func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

// -- the small registry of watermarks --------------------------------------

func (m *Monitor) watermark(tx *store.Tx, name string) (int64, error) {
	row, err := tx.QueryOne("SELECT v FROM `registry` WHERE " + tx.Mine() + " AND k = " + store.Lit("watermark."+name))
	if err != nil || row == nil {
		return 0, err
	}
	var v int64
	if err := json.Unmarshal(row.Bytes("v"), &v); err != nil {
		return 0, nil
	}
	return v, nil
}

func watermarkOp(name string, value int64) model.WriteOp {
	raw, _ := json.Marshal(value)
	return model.WriteOp{
		Table: "registry", Key: map[string]any{"k": "watermark." + name},
		Values: map[string]any{"v": model.Binary(raw), "updated_at": value},
	}
}

// registryPut stores a small instance-level document.
func registryPut(name string, v any) (model.WriteOp, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return model.WriteOp{}, err
	}
	return model.WriteOp{
		Table: "registry", Key: map[string]any{"k": name},
		Values: map[string]any{"v": model.Binary(raw), "updated_at": int64(0)},
	}, nil
}

func registryGet(tx *store.Tx, name string, into any) (bool, error) {
	row, err := tx.QueryOne("SELECT v FROM `registry` WHERE " + tx.Mine() + " AND k = " + store.Lit(name))
	if err != nil || row == nil {
		return false, err
	}
	raw := row.Bytes("v")
	if len(raw) == 0 {
		return false, nil
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return false, fmt.Errorf("core: registry %s: %w", name, err)
	}
	return true, nil
}

// refreshEgress rebuilds the outbound allowlist from the monitors and
// the declared callbacks. It runs after every change to either, so the
// set of hosts this instance may contact is always exactly the set
// somebody signed a transaction to declare.
func (m *Monitor) refreshEgress() {
	if m.egress == nil || m.egress.IsOpen() {
		return
	}
	entries := map[string]bool{}
	for _, h := range m.Config().CallbackHosts {
		entries[strings.ToLower(h)] = true
	}
	_ = m.st.Do(func(tx *store.Tx) error {
		rows, err := tx.Query("SELECT steps FROM `monitors` WHERE " + tx.Mine() + " AND enabled = TRUE")
		if err != nil {
			return err
		}
		for _, row := range rows {
			var steps []model.Step
			if raw := row.Bytes("steps"); len(raw) > 0 {
				if err := json.Unmarshal(raw, &steps); err != nil {
					continue
				}
			}
			for _, s := range steps {
				if host := hostOfTemplate(s.URL); host != "" {
					entries[host] = true
				}
			}
		}
		rows, err = tx.Query("SELECT callback_url FROM `services` WHERE " + tx.Mine())
		if err != nil {
			return err
		}
		for _, row := range rows {
			if host := hostOfTemplate(row.Str("callback_url")); host != "" {
				entries[host] = true
			}
		}
		return nil
	})
	list := make([]string, 0, len(entries))
	for h := range entries {
		list = append(list, h)
	}
	sort.Strings(list)
	m.egress.Replace(list)
}

// hostOfTemplate extracts the host from a possibly templated URL. A URL
// whose host is itself a placeholder cannot be allowlisted, and is
// refused at request time rather than silently permitted.
func hostOfTemplate(raw string) string {
	if raw == "" {
		return ""
	}
	rest := raw
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if strings.Contains(rest, "{{") {
		return ""
	}
	if i := strings.LastIndex(rest, ":"); i > 0 {
		rest = rest[:i]
	}
	return strings.ToLower(rest)
}
