// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package store

import "fmt"

// The monitor's base tables. Every one of them is ordinary ledger
// state: the root commits to the transaction log, the service model,
// the readings, the incidents, the maintenance windows and the reports
// alike. Nothing lives outside the tree, so nothing can be adjusted
// without moving the root.
//
// Constraints the SQL layer imposes, and how the monitor lives with
// them: every table declares a primary key; there are no foreign keys,
// so referential rules are enforced in the core; there are no column
// defaults, so every INSERT names every column; and there is no
// DECIMAL, JSON or ENUM, so structured values travel as canonical JSON
// in BLOB columns, timestamps as Unix seconds, and every ratio as an
// integer in parts per million. A contractual threshold is the last
// place to accept binary floating point rounding.
//
// One ledger holds the instance and every app it watches. Every table's
// first column is `app`, and it leads every primary key and index: an app's
// rows are its own, a scoped view of the store only ever reaches them (see
// Store.Scoped), and an inclusion proof for one of them shows nothing of
// another app's. The instance's own rows have the empty app.
var baseTables = []tableDDL{
	{
		name: "transactions",
		ddl: `CREATE TABLE ` + "`transactions`" + ` (
			app VARCHAR(64) NOT NULL,
			seq BIGINT UNSIGNED PRIMARY KEY AUTO_INCREMENT,
			txid CHAR(64) NOT NULL,
			tenant VARCHAR(64) NOT NULL,
			kind VARCHAR(48) NOT NULL,
			service_id VARCHAR(96) NOT NULL,
			object_id VARCHAR(96) NOT NULL,
			author_sub VARCHAR(160) NOT NULL,
			author_display VARCHAR(160) NOT NULL,
			author_role VARCHAR(64) NOT NULL,
			summary VARCHAR(255) NOT NULL,
			created_at BIGINT NOT NULL,
			root_before CHAR(64) NOT NULL,
			version_before BIGINT UNSIGNED NOT NULL,
			version_after BIGINT UNSIGNED NOT NULL,
			envelope BLOB NOT NULL,
			write_set BLOB NOT NULL
		)`,
		indexes: []string{
			"CREATE UNIQUE INDEX `tx_txid` ON `transactions` (app, txid)",
			"CREATE INDEX `tx_time` ON `transactions` (app, created_at)",
			"CREATE INDEX `tx_kind` ON `transactions` (app, kind, seq)",
			"CREATE INDEX `tx_object` ON `transactions` (app, object_id, seq)",
			"CREATE INDEX `tx_author` ON `transactions` (app, author_sub)",
		},
	},
	{
		name: "tx_refs",
		ddl: `CREATE TABLE ` + "`tx_refs`" + ` (
			app VARCHAR(64) NOT NULL,
			txid CHAR(64) NOT NULL,
			idx INT UNSIGNED NOT NULL,
			ref_type VARCHAR(24) NOT NULL,
			target VARCHAR(160) NOT NULL,
			PRIMARY KEY (app, txid, idx)
		)`,
		indexes: []string{
			"CREATE INDEX `ref_target` ON `tx_refs` (app, target)",
		},
	},
	{
		name: "services",
		ddl: `CREATE TABLE ` + "`services`" + ` (
			app VARCHAR(64) NOT NULL,
			id VARCHAR(96) NOT NULL,
			tenant VARCHAR(64) NOT NULL,
			name VARCHAR(160) NOT NULL,
			slug VARCHAR(96) NOT NULL,
			description VARCHAR(1024) NOT NULL,
			timezone VARCHAR(64) NOT NULL,
			schedule_id VARCHAR(96) NOT NULL,
			visibility VARCHAR(16) NOT NULL,
			maintenance_lead_time BIGINT NOT NULL,
			coverage_floor_ppm BIGINT NOT NULL,
			callback_url VARCHAR(512) NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			PRIMARY KEY (app, id)
		)`,
		indexes: []string{
			"CREATE UNIQUE INDEX `svc_slug` ON `services` (app, tenant, slug)",
		},
	},
	{
		name: "components",
		ddl: `CREATE TABLE ` + "`components`" + ` (
			app VARCHAR(64) NOT NULL,
			id VARCHAR(96) NOT NULL,
			service_id VARCHAR(96) NOT NULL,
			parent_id VARCHAR(96) NOT NULL,
			name VARCHAR(160) NOT NULL,
			description VARCHAR(1024) NOT NULL,
			user_weight BIGINT NOT NULL,
			rollup VARCHAR(16) NOT NULL,
			sort_order BIGINT NOT NULL,
			showcase BOOLEAN NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			PRIMARY KEY (app, id)
		)`,
		indexes: []string{
			"CREATE INDEX `cmp_service` ON `components` (app, service_id, sort_order)",
		},
	},
	{
		// The live definition of a monitor. Its history is in
		// monitor_versions, and a reading names the version it was taken
		// under, so a report can state what it measured and not only what
		// the answer was.
		name: "monitors",
		ddl: `CREATE TABLE ` + "`monitors`" + ` (
			app VARCHAR(64) NOT NULL,
			id VARCHAR(96) NOT NULL,
			service_id VARCHAR(96) NOT NULL,
			component_id VARCHAR(96) NOT NULL,
			name VARCHAR(160) NOT NULL,
			version BIGINT UNSIGNED NOT NULL,
			enabled BOOLEAN NOT NULL,
			interval_seconds INT NOT NULL,
			timeout_seconds INT NOT NULL,
			failure_threshold INT NOT NULL,
			recovery_threshold INT NOT NULL,
			latency_budget_ms INT NOT NULL,
			steps BLOB NOT NULL,
			engine VARCHAR(16) NOT NULL,
			viewport BLOB NOT NULL,
			retired BOOLEAN NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			PRIMARY KEY (app, id)
		)`,
		indexes: []string{
			"CREATE INDEX `mon_service` ON `monitors` (app, service_id, name)",
			"CREATE INDEX `mon_component` ON `monitors` (app, component_id)",
		},
	},
	{
		name: "monitor_versions",
		ddl: `CREATE TABLE ` + "`monitor_versions`" + ` (
			app VARCHAR(64) NOT NULL,
			monitor_id VARCHAR(96) NOT NULL,
			version BIGINT UNSIGNED NOT NULL,
			txid CHAR(64) NOT NULL,
			definition BLOB NOT NULL,
			created_at BIGINT NOT NULL,
			PRIMARY KEY (app, monitor_id, version)
		)`,
	},
	{
		name: "schedules",
		ddl: `CREATE TABLE ` + "`schedules`" + ` (
			app VARCHAR(64) NOT NULL,
			id VARCHAR(96) NOT NULL,
			service_id VARCHAR(96) NOT NULL,
			name VARCHAR(96) NOT NULL,
			timezone VARCHAR(64) NOT NULL,
			version BIGINT UNSIGNED NOT NULL,
			definition BLOB NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			PRIMARY KEY (app, id)
		)`,
	},
	{
		name: "objectives",
		ddl: `CREATE TABLE ` + "`objectives`" + ` (
			app VARCHAR(64) NOT NULL,
			id VARCHAR(96) NOT NULL,
			service_id VARCHAR(96) NOT NULL,
			name VARCHAR(160) NOT NULL,
			metric VARCHAR(32) NOT NULL,
			target_ppm BIGINT NOT NULL,
			window_kind VARCHAR(24) NOT NULL,
			latency_budget_ms INT NOT NULL,
			credits BLOB NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			PRIMARY KEY (app, id)
		)`,
		indexes: []string{
			"CREATE INDEX `obj_service` ON `objectives` (app, service_id)",
		},
	},
	{
		name: "incidents",
		ddl: `CREATE TABLE ` + "`incidents`" + ` (
			app VARCHAR(64) NOT NULL,
			id VARCHAR(96) NOT NULL,
			service_id VARCHAR(96) NOT NULL,
			title VARCHAR(255) NOT NULL,
			impact VARCHAR(16) NOT NULL,
			status VARCHAR(24) NOT NULL,
			components VARCHAR(1024) NOT NULL,
			opened_at BIGINT NOT NULL,
			resolved_at BIGINT NOT NULL,
			auto BOOLEAN NOT NULL,
			trigger_samples VARCHAR(1024) NOT NULL,
			txid CHAR(64) NOT NULL,
			PRIMARY KEY (app, id)
		)`,
		indexes: []string{
			"CREATE INDEX `inc_service_time` ON `incidents` (app, service_id, opened_at)",
			"CREATE INDEX `inc_status` ON `incidents` (app, status, opened_at)",
		},
	},
	{
		name: "incident_updates",
		ddl: `CREATE TABLE ` + "`incident_updates`" + ` (
			app VARCHAR(64) NOT NULL,
			id VARCHAR(96) NOT NULL,
			incident_id VARCHAR(96) NOT NULL,
			status VARCHAR(24) NOT NULL,
			body VARCHAR(4096) NOT NULL,
			author_sub VARCHAR(160) NOT NULL,
			author_display VARCHAR(160) NOT NULL,
			author_role VARCHAR(64) NOT NULL,
			created_at BIGINT NOT NULL,
			txid CHAR(64) NOT NULL,
			PRIMARY KEY (app, id)
		)`,
		indexes: []string{
			"CREATE INDEX `iu_incident` ON `incident_updates` (app, incident_id, created_at)",
		},
	},
	{
		// declared_at is not a decoration. The gap between it and
		// starts_at decides whether the window leaves agreed service
		// time, and a report states it either way.
		name: "maintenance_windows",
		ddl: `CREATE TABLE ` + "`maintenance_windows`" + ` (
			app VARCHAR(64) NOT NULL,
			id VARCHAR(96) NOT NULL,
			service_id VARCHAR(96) NOT NULL,
			components VARCHAR(1024) NOT NULL,
			class VARCHAR(32) NOT NULL,
			title VARCHAR(255) NOT NULL,
			description VARCHAR(4096) NOT NULL,
			declared_at BIGINT NOT NULL,
			starts_at BIGINT NOT NULL,
			ends_at BIGINT NOT NULL,
			excluded BOOLEAN NOT NULL,
			lead_time BIGINT NOT NULL,
			published BOOLEAN NOT NULL,
			cancelled BOOLEAN NOT NULL,
			txid CHAR(64) NOT NULL,
			PRIMARY KEY (app, id)
		)`,
		indexes: []string{
			"CREATE INDEX `mw_service_time` ON `maintenance_windows` (app, service_id, starts_at)",
		},
	},
	{
		// Secret values never appear here. What is recorded is the name,
		// the host binding that stops the credential travelling anywhere
		// else, and a keyed fingerprint so an operator can confirm a
		// rotation changed something.
		name: "secrets_meta",
		ddl: `CREATE TABLE ` + "`secrets_meta`" + ` (
			app VARCHAR(64) NOT NULL,
			name VARCHAR(96) NOT NULL,
			hosts VARCHAR(1024) NOT NULL,
			description VARCHAR(512) NOT NULL,
			fingerprint CHAR(64) NOT NULL,
			created_at BIGINT NOT NULL,
			rotated_at BIGINT NOT NULL,
			destroyed_at BIGINT NOT NULL,
			used_at BIGINT NOT NULL,
			PRIMARY KEY (app, name)
		)`,
	},
	{
		name: "alerts",
		ddl: `CREATE TABLE ` + "`alerts`" + ` (
			app VARCHAR(64) NOT NULL,
			id VARCHAR(96) NOT NULL,
			service_id VARCHAR(96) NOT NULL,
			event_type VARCHAR(48) NOT NULL,
			subject VARCHAR(96) NOT NULL,
			dedup_key VARCHAR(160) NOT NULL,
			payload BLOB NOT NULL,
			created_at BIGINT NOT NULL,
			ledger_root CHAR(64) NOT NULL,
			ledger_version BIGINT UNSIGNED NOT NULL,
			PRIMARY KEY (app, id)
		)`,
		indexes: []string{
			"CREATE INDEX `alert_service_time` ON `alerts` (app, service_id, created_at)",
			"CREATE INDEX `alert_dedup` ON `alerts` (app, dedup_key)",
		},
	},
	{
		// Every attempt, not just the successful one. "You never told us"
		// is then a question with an answer.
		name: "alert_deliveries",
		ddl: `CREATE TABLE ` + "`alert_deliveries`" + ` (
			app VARCHAR(64) NOT NULL,
			id VARCHAR(96) NOT NULL,
			alert_id VARCHAR(96) NOT NULL,
			attempt INT NOT NULL,
			url VARCHAR(512) NOT NULL,
			status INT NOT NULL,
			duration_ms INT NOT NULL,
			error VARCHAR(512) NOT NULL,
			delivered BOOLEAN NOT NULL,
			created_at BIGINT NOT NULL,
			PRIMARY KEY (app, id)
		)`,
		indexes: []string{
			"CREATE INDEX `del_alert` ON `alert_deliveries` (app, alert_id, attempt)",
		},
	},
	{
		// The report row commits to a hash over the exact evidence the
		// arithmetic used, so one inclusion proof covers the whole
		// document.
		name: "reports",
		ddl: `CREATE TABLE ` + "`reports`" + ` (
			app VARCHAR(64) NOT NULL,
			id VARCHAR(96) NOT NULL,
			service_id VARCHAR(96) NOT NULL,
			period_from BIGINT NOT NULL,
			period_to BIGINT NOT NULL,
			label VARCHAR(96) NOT NULL,
			availability_ppm BIGINT NOT NULL,
			user_availability_ppm BIGINT NOT NULL,
			coverage_ppm BIGINT NOT NULL,
			downtime_seconds BIGINT NOT NULL,
			outages INT NOT NULL,
			evidence_hash CHAR(64) NOT NULL,
			evidence BLOB NOT NULL,
			document BLOB NOT NULL,
			generated_at BIGINT NOT NULL,
			txid CHAR(64) NOT NULL,
			PRIMARY KEY (app, id)
		)`,
		indexes: []string{
			"CREATE INDEX `rep_service_period` ON `reports` (app, service_id, period_from)",
		},
	},
	{
		// A gap in the record is otherwise indistinguishable from a quiet
		// period. A restart is written down.
		name: "runtime_events",
		ddl: `CREATE TABLE ` + "`runtime_events`" + ` (
			app VARCHAR(64) NOT NULL,
			id VARCHAR(96) NOT NULL,
			kind VARCHAR(32) NOT NULL,
			at_time BIGINT NOT NULL,
			detail VARCHAR(1024) NOT NULL,
			image_digest VARCHAR(160) NOT NULL,
			PRIMARY KEY (app, id)
		)`,
		indexes: []string{
			"CREATE INDEX `rt_kind_time` ON `runtime_events` (app, kind, at_time)",
		},
	},
	{
		name: "states",
		ddl: `CREATE TABLE ` + "`states`" + ` (
			app VARCHAR(64) NOT NULL,
			subject VARCHAR(96) NOT NULL,
			kind VARCHAR(16) NOT NULL,
			verdict VARCHAR(16) NOT NULL,
			raw VARCHAR(16) NOT NULL,
			since BIGINT NOT NULL,
			consecutive INT NOT NULL,
			flaps INT NOT NULL,
			flaps_since BIGINT NOT NULL,
			incident_id VARCHAR(96) NOT NULL,
			updated_at BIGINT NOT NULL,
			PRIMARY KEY (app, subject)
		)`,
	},
	{
		name: "prune_marks",
		ddl: `CREATE TABLE ` + "`prune_marks`" + ` (
			app VARCHAR(64) NOT NULL,
			txid CHAR(64) NOT NULL,
			idx INT UNSIGNED NOT NULL,
			scope VARCHAR(32) NOT NULL,
			from_time BIGINT NOT NULL,
			to_time BIGINT NOT NULL,
			rows_removed BIGINT NOT NULL,
			policy VARCHAR(64) NOT NULL,
			created_at BIGINT NOT NULL,
			PRIMARY KEY (app, txid, idx)
		)`,
	},
	{
		name: "registry",
		ddl: `CREATE TABLE ` + "`registry`" + ` (
			app VARCHAR(64) NOT NULL,
			k VARCHAR(96) NOT NULL,
			v VARBINARY(8192) NOT NULL,
			updated_at BIGINT NOT NULL,
			PRIMARY KEY (app, k)
		)`,
	},

	// The platform clock. Empty on every instance that does not run it.
	// Times here are Unix milliseconds, the unit the runtimes speak.
	{
		// Incident reports as received. A report is a claim; what the
		// monitor did about it is in the reading and the action that
		// followed.
		name: "clock_incidents",
		ddl: `CREATE TABLE ` + "`clock_incidents`" + ` (
			app VARCHAR(64) NOT NULL,
			id VARCHAR(96) NOT NULL,
			enclave_id VARCHAR(96) NOT NULL,
			reason VARCHAR(64) NOT NULL,
			host_ms BIGINT NOT NULL,
			floor_ms BIGINT NOT NULL,
			nts_ms BIGINT NOT NULL,
			nonce VARCHAR(64) NOT NULL,
			received_ms BIGINT NOT NULL,
			known_enclave BOOLEAN NOT NULL,
			remote_addr VARCHAR(96) NOT NULL,
			PRIMARY KEY (app, id)
		)`,
		indexes: []string{
			"CREATE INDEX `clki_enclave_time` ON `clock_incidents` (app, enclave_id, received_ms)",
		},
	},
	{
		// Every quarantine and release the monitor asked for, including
		// the ones the platform refused.
		name: "clock_actions",
		ddl: `CREATE TABLE ` + "`clock_actions`" + ` (
			app VARCHAR(64) NOT NULL,
			id VARCHAR(96) NOT NULL,
			enclave_id VARCHAR(96) NOT NULL,
			op_kind VARCHAR(16) NOT NULL,
			reason VARCHAR(255) NOT NULL,
			reading_id VARCHAR(96) NOT NULL,
			evidence BLOB NOT NULL,
			applied BOOLEAN NOT NULL,
			http_status INT NOT NULL,
			error_text VARCHAR(512) NOT NULL,
			at_ms BIGINT NOT NULL,
			PRIMARY KEY (app, id)
		)`,
		indexes: []string{
			"CREATE INDEX `clka_enclave_time` ON `clock_actions` (app, enclave_id, at_ms)",
		},
	},
	{
		// The current position on each enclave: the fleet view.
		name: "clock_enclaves",
		ddl: `CREATE TABLE ` + "`clock_enclaves`" + ` (
			app VARCHAR(64) NOT NULL,
			enclave_id VARCHAR(96) NOT NULL,
			name VARCHAR(160) NOT NULL,
			tee_type VARCHAR(16) NOT NULL,
			mgr_hostname VARCHAR(255) NOT NULL,
			last_reading_id VARCHAR(96) NOT NULL,
			last_outcome VARCHAR(16) NOT NULL,
			last_ms BIGINT NOT NULL,
			last_ok_ms BIGINT NOT NULL,
			last_verdict VARCHAR(32) NOT NULL,
			last_flagged BOOLEAN NOT NULL,
			last_reason VARCHAR(64) NOT NULL,
			last_drift_ms BIGINT NOT NULL,
			last_host_ms BIGINT NOT NULL,
			last_config_key_id VARCHAR(32) NOT NULL,
			config_missing BOOLEAN NOT NULL,
			failed_polls INT NOT NULL,
			quarantined BOOLEAN NOT NULL,
			quarantined_ms BIGINT NOT NULL,
			quarantine_reason VARCHAR(255) NOT NULL,
			updated_ms BIGINT NOT NULL,
			PRIMARY KEY (app, enclave_id)
		)`,
	},
	{
		// The alert standing on each vault. A vault is never quarantined
		// (nothing sits between its callers and it), so a clock problem on
		// one is an alert, and the next clean poll a recovered alert.
		name: "clock_vault_alerts",
		ddl: `CREATE TABLE ` + "`clock_vault_alerts`" + ` (
			app VARCHAR(64) NOT NULL,
			enclave_id VARCHAR(96) NOT NULL,
			name VARCHAR(160) NOT NULL,
			alert_event VARCHAR(48) NOT NULL,
			reason VARCHAR(255) NOT NULL,
			reading_id VARCHAR(96) NOT NULL,
			raised_ms BIGINT NOT NULL,
			updated_ms BIGINT NOT NULL,
			PRIMARY KEY (app, enclave_id)
		)`,
	},

	// The trace. One commit a round writes it, for every app at once.
	{
		// One row per app, per check, per period: an hour, four hours or a
		// day as the row ages (see internal/hours). done_bits and ok_bits
		// hold one bit per five-minute round of the period; entries holds
		// the rounds of the current hour only, and is empty once the hour
		// has closed. source is empty for a row this monitor recorded, and
		// names the version a converted row came from. The table has no
		// index besides its key: an index entry costs about as much as the
		// row's tree nodes, and every read is of one app's rows, which the
		// key already orders.
		name: "app_hours",
		ddl: `CREATE TABLE ` + "`app_hours`" + ` (
			app VARCHAR(64) NOT NULL,
			check_id VARCHAR(96) NOT NULL,
			period_start BIGINT NOT NULL,
			width_seconds BIGINT NOT NULL,
			component_id VARCHAR(96) NOT NULL,
			service_id VARCHAR(96) NOT NULL,
			done_bits VARBINARY(64) NOT NULL,
			ok_bits VARBINARY(64) NOT NULL,
			attempts BIGINT NOT NULL,
			up_count BIGINT NOT NULL,
			degraded_count BIGINT NOT NULL,
			down_count BIGINT NOT NULL,
			error_count BIGINT NOT NULL,
			maint_count BIGINT NOT NULL,
			classes BLOB NOT NULL,
			skipped BLOB NOT NULL,
			latency_p50 BIGINT NOT NULL,
			latency_p95 BIGINT NOT NULL,
			latency_max BIGINT NOT NULL,
			entries BLOB NOT NULL,
			config_version BIGINT UNSIGNED NOT NULL,
			source VARCHAR(32) NOT NULL,
			PRIMARY KEY (app, check_id, period_start)
		)`,
	},
	{
		// One row per round for the current hour, then one per period as it
		// ages, like app_hours. A round's row is its commit's description:
		// when the round was, by the trusted clock, what the commit wrote,
		// and the platform clock's reading of every enclave and vault in that
		// round. ran_bits has one bit per round of the period: the rounds the
		// monitor committed, which is what explains a gap in app_hours.
		// Clock data is platform data, so every row is the instance's (app
		// is empty).
		name: "rounds",
		ddl: `CREATE TABLE ` + "`rounds`" + ` (
			app VARCHAR(64) NOT NULL,
			period_start BIGINT NOT NULL,
			width_seconds BIGINT NOT NULL,
			ran_bits VARBINARY(64) NOT NULL,
			trusted_ms BIGINT NOT NULL,
			committed_ms BIGINT NOT NULL,
			rows_written BIGINT NOT NULL,
			rows_merged BIGINT NOT NULL,
			rows_deleted BIGINT NOT NULL,
			clock BLOB NOT NULL,
			PRIMARY KEY (app, period_start)
		)`,
	},
	{
		// The records this ledger was converted from: for each, its final
		// root and version, its last signed checkpoint exactly as it signed
		// it (empty when it signed none), and the checkpoint made at the
		// conversion over its final state, so anyone holding evidence from
		// the old record can check it, and the conversion, against them.
		name: "predecessors",
		ddl: `CREATE TABLE ` + "`predecessors`" + ` (
			app VARCHAR(64) NOT NULL,
			record VARCHAR(160) NOT NULL,
			source VARCHAR(32) NOT NULL,
			final_root CHAR(64) NOT NULL,
			final_version BIGINT UNSIGNED NOT NULL,
			checkpoint BLOB NOT NULL,
			conversion_checkpoint BLOB NOT NULL,
			converted_from BIGINT NOT NULL,
			converted_to BIGINT NOT NULL,
			rows_converted BIGINT NOT NULL,
			digest CHAR(64) NOT NULL,
			converted_at BIGINT NOT NULL,
			PRIMARY KEY (app, record)
		)`,
	},
	{
		// Every checkpoint a converted record signed, and every continuity
		// segment it kept between them, byte for byte, in parts of at most
		// 48 KiB: what lets a holder of any of its older checkpoints prove
		// that its final one extends theirs, after its directory is gone.
		// kind is 'K' for a checkpoint and 'L' for a segment, keyed by the
		// version it ends at, as the old record kept them.
		name: "predecessor_history",
		ddl: `CREATE TABLE ` + "`predecessor_history`" + ` (
			app VARCHAR(64) NOT NULL,
			record VARCHAR(160) NOT NULL,
			kind CHAR(1) NOT NULL,
			version BIGINT UNSIGNED NOT NULL,
			part BIGINT NOT NULL,
			data BLOB NOT NULL,
			PRIMARY KEY (app, record, kind, version, part)
		)`,
	},
}

type tableDDL struct {
	name    string
	ddl     string
	indexes []string
}

// Migrate creates any base table that does not exist yet. Creating a
// table is itself a ledger commit, so a fresh monitor's first
// transactions are the ones that bring its own catalogue into being.
func (s *Store) Migrate() error {
	return s.Unscoped().Do(func(tx *Tx) error {
		existing, err := tx.Tables()
		if err != nil {
			return err
		}
		for _, t := range baseTables {
			if existing[t.name] {
				continue
			}
			if err := tx.Exec(t.ddl); err != nil {
				return fmt.Errorf("store: create %s: %w", t.name, err)
			}
			for _, idx := range t.indexes {
				if err := tx.Exec(idx); err != nil {
					return fmt.Errorf("store: index on %s: %w", t.name, err)
				}
			}
		}
		return nil
	})
}

// VerifiedColumns names the columns of the tables an evidence bundle
// can be built over, in schema order. Rows come back from the SQL layer
// as positional values, and a bundle that mislabels them is a bundle
// nobody can check.
var VerifiedColumns = map[string][]string{
	"app_hours": {"app", "check_id", "period_start", "width_seconds", "component_id", "service_id",
		"done_bits", "ok_bits", "attempts", "up_count", "degraded_count", "down_count",
		"error_count", "maint_count", "classes", "skipped", "latency_p50", "latency_p95",
		"latency_max", "entries", "config_version", "source"},
	"rounds": {"app", "period_start", "width_seconds", "ran_bits", "trusted_ms", "committed_ms",
		"rows_written", "rows_merged", "rows_deleted", "clock"},
	"predecessors": {"app", "record", "source", "final_root", "final_version", "checkpoint",
		"conversion_checkpoint", "converted_from", "converted_to", "rows_converted", "digest", "converted_at"},
	"reports": {"app", "id", "service_id", "period_from", "period_to", "label",
		"availability_ppm", "user_availability_ppm", "coverage_ppm",
		"downtime_seconds", "outages", "evidence_hash", "evidence", "document",
		"generated_at", "txid"},
	"maintenance_windows": {"app", "id", "service_id", "components", "class", "title",
		"description", "declared_at", "starts_at", "ends_at", "excluded",
		"lead_time", "published", "cancelled", "txid"},
	"incidents": {"app", "id", "service_id", "title", "impact", "status", "components",
		"opened_at", "resolved_at", "auto", "trigger_samples", "txid"},
}
