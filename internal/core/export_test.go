// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core

import (
	"fmt"

	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

// The record as v0.1.40 wrote it, for the tests of the upgrade: every reading
// a `samples` row, and every minute and hour a `buckets` row.

// RecordLegacySamples writes readings as v0.1.40 did, one transaction a tick.
func (m *Monitor) RecordLegacySamples(samples []model.Sample) error {
	return m.st.Do(func(tx *store.Tx) error {
		ops := make([]model.WriteOp, 0, len(samples))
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
			steps, err := jsonBytes(s.Steps)
			if err != nil {
				return err
			}
			captures, err := jsonBytes(s.Captures)
			if err != nil {
				return err
			}
			ops = append(ops, model.WriteOp{
				Table: "samples", Key: map[string]any{"id": s.ID},
				Values: map[string]any{
					"monitor_id": s.MonitorID, "monitor_version": s.MonitorVersion,
					"component_id": s.ComponentID, "service_id": s.ServiceID,
					"vantage": s.Vantage, "started_at": s.StartedAt, "duration_ms": s.DurationMs,
					"verdict": s.Verdict, "failed_step": s.FailedStep, "error_class": s.ErrorClass,
					"detail": clip(s.Detail, 1024), "steps": steps, "captures": captures,
					"manual": s.Manual, "in_maintenance": s.InMaintenance, "pruned": false,
				},
			})
			ids = append(ids, s.ID)
		}
		_, err := m.commit(tx, model.Envelope{
			Kind: model.KindSamples, Service: samples[0].ServiceID, ObjectIDs: ids,
			Author: model.SystemAuthor(), Timestamp: m.Now(),
			Message: fmt.Sprintf("Record %d readings", len(samples)),
		}, ops)
		return err
	})
}

// FoldLegacy folds minutes and then hours into ledger rows as v0.1.40 did.
func (m *Monitor) FoldLegacy(before int64) error {
	minuteEnd := (before / WidthMinute) * WidthMinute
	hourEnd := (before / WidthHour) * WidthHour
	return m.st.Do(func(tx *store.Tx) error {
		from, err := m.watermark(tx, "fold.minute")
		if err != nil {
			return err
		}
		obs, err := legacyObservations(tx, "", from, minuteEnd)
		if err != nil {
			return err
		}
		var ops []model.WriteOp
		for _, b := range minuteBucketsOf(obs) {
			ops = append(ops, bucketOp(b))
		}
		ops = append(ops, watermarkOp("fold.minute", minuteEnd))
		if _, err := m.commit(tx, model.Envelope{
			Kind: model.KindRollup, Author: model.SystemAuthor(), Timestamp: m.Now(),
			Message: "Fold the minutes",
		}, ops); err != nil {
			return err
		}

		hour, err := m.watermark(tx, "fold.hour")
		if err != nil {
			return err
		}
		if hour == 0 && len(obs) > 0 {
			hour = (obs[0].at / WidthHour) * WidthHour
		}
		if hour == 0 {
			hour = hourEnd
		}
		ops = nil
		for ; hour < hourEnd; hour += WidthHour {
			minutes, err := legacyMinuteBuckets(tx, "", hour, hour+WidthHour)
			if err != nil {
				return err
			}
			folds := map[string]*fold{}
			for _, b := range minutes {
				f := folds[b.MonitorID]
				if f == nil {
					f = &fold{monitorID: b.MonitorID, componentID: b.ComponentID, serviceID: b.ServiceID,
						start: hour, width: WidthHour}
					folds[b.MonitorID] = f
				}
				f.addBucket(b)
			}
			for _, f := range folds {
				ops = append(ops, bucketOp(f.bucket()))
			}
		}
		ops = append(ops, watermarkOp("fold.hour", hourEnd))
		_, err = m.commit(tx, model.Envelope{
			Kind: model.KindRollup, Author: model.SystemAuthor(), Timestamp: m.Now(),
			Message: "Fold the hours",
		}, ops)
		return err
	})
}

// CheckpointKey and ContinuityKey are where a checkpoint and the continuity
// ending at it are kept, for the tests that damage them.
func CheckpointKey(version uint64) []byte { return checkpointKey(version) }

func ContinuityKey(version uint64) []byte { return continuityKey(version) }
