// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package hours

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/Privasys/container-app-service-monitoring/internal/canon"
)

// Columns are the columns of the app_hours table, in schema order. A row
// read back from the ledger, or out of an evidence bundle, is decoded from
// them, so a verifier and the monitor read a row the same way.
var Columns = []string{
	"app", "check_id", "period_start", "width_seconds", "component_id", "service_id",
	"done_bits", "ok_bits", "attempts", "up_count", "degraded_count", "down_count",
	"error_count", "maint_count", "classes", "skipped", "latency_p50", "latency_p95",
	"latency_max", "entries", "config_version", "source",
}

// Values renders a row as column values for an INSERT or an UPDATE. The
// maps and the entries are canonical JSON, so the same row is the same
// bytes.
func (r *Row) Values() map[string]any {
	return map[string]any{
		"app": r.App, "check_id": r.Check, "period_start": r.Start, "width_seconds": r.Width,
		"component_id": r.Component, "service_id": r.Service,
		"done_bits": []byte(r.Done), "ok_bits": []byte(r.OK),
		"attempts": r.Attempts, "up_count": r.Up, "degraded_count": r.Degraded,
		"down_count": r.Down, "error_count": r.Errors, "maint_count": r.Maint,
		"classes": canonOf(r.Classes), "skipped": canonOf(r.Skipped),
		"latency_p50": r.LatencyP50, "latency_p95": r.LatencyP95, "latency_max": r.LatencyMax,
		"entries": canonOf(r.Entries), "config_version": r.ConfigVersion, "source": r.Source,
	}
}

func canonOf(v any) []byte {
	switch t := v.(type) {
	case map[string]int64:
		if len(t) == 0 {
			return []byte("{}")
		}
	case []Entry:
		if len(t) == 0 {
			return []byte("[]")
		}
	}
	return canon.MustMarshal(v)
}

// FromColumns decodes a row from its column values, as the SQL layer or an
// evidence bundle returns them. Binary columns may come as raw bytes, as
// base64 (a bundle's JSON) or as hex.
func FromColumns(cols map[string]any) (*Row, error) {
	r := &Row{
		App: str(cols["app"]), Check: str(cols["check_id"]),
		Component: str(cols["component_id"]), Service: str(cols["service_id"]),
		Start: num(cols["period_start"]), Width: num(cols["width_seconds"]),
		Attempts: num(cols["attempts"]), Up: num(cols["up_count"]),
		Degraded: num(cols["degraded_count"]), Down: num(cols["down_count"]),
		Errors: num(cols["error_count"]), Maint: num(cols["maint_count"]),
		LatencyP50: num(cols["latency_p50"]), LatencyP95: num(cols["latency_p95"]),
		LatencyMax: num(cols["latency_max"]), ConfigVersion: uint64(num(cols["config_version"])),
		Source: str(cols["source"]),
	}
	var err error
	if r.Done, err = binary(cols["done_bits"]); err != nil {
		return nil, fmt.Errorf("hours: done_bits: %w", err)
	}
	if r.OK, err = binary(cols["ok_bits"]); err != nil {
		return nil, fmt.Errorf("hours: ok_bits: %w", err)
	}
	if err := jsonColumn(cols["classes"], &r.Classes); err != nil {
		return nil, fmt.Errorf("hours: classes: %w", err)
	}
	if err := jsonColumn(cols["skipped"], &r.Skipped); err != nil {
		return nil, fmt.Errorf("hours: skipped: %w", err)
	}
	if err := jsonColumn(cols["entries"], &r.Entries); err != nil {
		return nil, fmt.Errorf("hours: entries: %w", err)
	}
	if len(r.Classes) == 0 {
		r.Classes = nil
	}
	if len(r.Skipped) == 0 {
		r.Skipped = nil
	}
	if len(r.Entries) == 0 {
		r.Entries = nil
	}
	return r, nil
}

func str(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []byte:
		return string(t)
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}

func num(v any) int64 {
	switch t := v.(type) {
	case int64:
		return t
	case int32:
		return int64(t)
	case int:
		return int64(t)
	case uint64:
		return int64(t)
	case uint32:
		return int64(t)
	case int8:
		return int64(t)
	case int16:
		return int64(t)
	case uint8:
		return int64(t)
	case uint16:
		return int64(t)
	case float64:
		return int64(t)
	case json.Number:
		n, _ := t.Int64()
		return n
	case string:
		n, _ := strconv.ParseInt(t, 10, 64)
		return n
	}
	return 0
}

func binary(v any) (Bitmap, error) {
	switch t := v.(type) {
	case []byte:
		return Bitmap(append([]byte(nil), t...)), nil
	case string:
		if raw, err := base64.StdEncoding.DecodeString(t); err == nil {
			return Bitmap(raw), nil
		}
		raw, err := hex.DecodeString(t)
		return Bitmap(raw), err
	case nil:
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected %T", v)
}

func jsonColumn(v any, into any) error {
	var raw []byte
	switch t := v.(type) {
	case []byte:
		raw = t
	case string:
		// A bundle's JSON carries bytes as base64; a SQL layer may return
		// them as text.
		if decoded, err := base64.StdEncoding.DecodeString(t); err == nil && len(decoded) > 0 && (decoded[0] == '{' || decoded[0] == '[') {
			raw = decoded
		} else {
			raw = []byte(t)
		}
	case nil:
		return nil
	default:
		return fmt.Errorf("unexpected %T", v)
	}
	if len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, into)
}
