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
var baseTables = []tableDDL{
	{
		name: "transactions",
		ddl: `CREATE TABLE ` + "`transactions`" + ` (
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
			"CREATE UNIQUE INDEX `tx_txid` ON `transactions` (txid)",
			"CREATE INDEX `tx_time` ON `transactions` (created_at)",
			"CREATE INDEX `tx_kind` ON `transactions` (kind, seq)",
			"CREATE INDEX `tx_object` ON `transactions` (object_id, seq)",
			"CREATE INDEX `tx_author` ON `transactions` (author_sub)",
		},
	},
	{
		name: "tx_refs",
		ddl: `CREATE TABLE ` + "`tx_refs`" + ` (
			txid CHAR(64) NOT NULL,
			idx INT UNSIGNED NOT NULL,
			ref_type VARCHAR(24) NOT NULL,
			target VARCHAR(160) NOT NULL,
			PRIMARY KEY (txid, idx)
		)`,
		indexes: []string{
			"CREATE INDEX `ref_target` ON `tx_refs` (target)",
		},
	},
	{
		name: "services",
		ddl: `CREATE TABLE ` + "`services`" + ` (
			id VARCHAR(96) PRIMARY KEY,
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
			updated_at BIGINT NOT NULL
		)`,
		indexes: []string{
			"CREATE UNIQUE INDEX `svc_slug` ON `services` (tenant, slug)",
		},
	},
	{
		name: "components",
		ddl: `CREATE TABLE ` + "`components`" + ` (
			id VARCHAR(96) PRIMARY KEY,
			service_id VARCHAR(96) NOT NULL,
			parent_id VARCHAR(96) NOT NULL,
			name VARCHAR(160) NOT NULL,
			description VARCHAR(1024) NOT NULL,
			user_weight BIGINT NOT NULL,
			rollup VARCHAR(16) NOT NULL,
			sort_order BIGINT NOT NULL,
			showcase BOOLEAN NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `cmp_service` ON `components` (service_id, sort_order)",
		},
	},
	{
		// The live definition of a monitor. Its history is in
		// monitor_versions, and a reading names the version it was taken
		// under, so a report can state what it measured and not only what
		// the answer was.
		name: "monitors",
		ddl: `CREATE TABLE ` + "`monitors`" + ` (
			id VARCHAR(96) PRIMARY KEY,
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
			updated_at BIGINT NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `mon_service` ON `monitors` (service_id, name)",
			"CREATE INDEX `mon_component` ON `monitors` (component_id)",
		},
	},
	{
		name: "monitor_versions",
		ddl: `CREATE TABLE ` + "`monitor_versions`" + ` (
			monitor_id VARCHAR(96) NOT NULL,
			version BIGINT UNSIGNED NOT NULL,
			txid CHAR(64) NOT NULL,
			definition BLOB NOT NULL,
			created_at BIGINT NOT NULL,
			PRIMARY KEY (monitor_id, version)
		)`,
	},
	{
		name: "schedules",
		ddl: `CREATE TABLE ` + "`schedules`" + ` (
			id VARCHAR(96) PRIMARY KEY,
			service_id VARCHAR(96) NOT NULL,
			name VARCHAR(96) NOT NULL,
			timezone VARCHAR(64) NOT NULL,
			version BIGINT UNSIGNED NOT NULL,
			definition BLOB NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL
		)`,
	},
	{
		name: "objectives",
		ddl: `CREATE TABLE ` + "`objectives`" + ` (
			id VARCHAR(96) PRIMARY KEY,
			service_id VARCHAR(96) NOT NULL,
			name VARCHAR(160) NOT NULL,
			metric VARCHAR(32) NOT NULL,
			target_ppm BIGINT NOT NULL,
			window_kind VARCHAR(24) NOT NULL,
			latency_budget_ms INT NOT NULL,
			credits BLOB NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `obj_service` ON `objectives` (service_id)",
		},
	},
	{
		// One row per journey execution. The atom of the record: pruned
		// on a retention policy, folded into buckets before that, and
		// individually provable while it is here.
		name: "samples",
		ddl: `CREATE TABLE ` + "`samples`" + ` (
			id VARCHAR(96) PRIMARY KEY,
			monitor_id VARCHAR(96) NOT NULL,
			monitor_version BIGINT UNSIGNED NOT NULL,
			component_id VARCHAR(96) NOT NULL,
			service_id VARCHAR(96) NOT NULL,
			vantage VARCHAR(64) NOT NULL,
			started_at BIGINT NOT NULL,
			duration_ms INT NOT NULL,
			verdict VARCHAR(16) NOT NULL,
			failed_step VARCHAR(96) NOT NULL,
			error_class VARCHAR(24) NOT NULL,
			detail VARCHAR(1024) NOT NULL,
			steps BLOB NOT NULL,
			captures BLOB NOT NULL,
			manual BOOLEAN NOT NULL,
			in_maintenance BOOLEAN NOT NULL,
			pruned BOOLEAN NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `smp_monitor_time` ON `samples` (monitor_id, started_at)",
			"CREATE INDEX `smp_service_time` ON `samples` (service_id, started_at)",
			"CREATE INDEX `smp_verdict` ON `samples` (verdict, started_at)",
		},
	},
	{
		// Folded readings. The primary key is (monitor, width, start) so
		// a range scan over a period is a primary-key scan, and the
		// evidence a report bundles is a contiguous run of rows.
		name: "buckets",
		ddl: `CREATE TABLE ` + "`buckets`" + ` (
			monitor_id VARCHAR(96) NOT NULL,
			width_seconds BIGINT NOT NULL,
			bucket_start BIGINT NOT NULL,
			component_id VARCHAR(96) NOT NULL,
			service_id VARCHAR(96) NOT NULL,
			up_count INT NOT NULL,
			degraded_count INT NOT NULL,
			down_count INT NOT NULL,
			error_count INT NOT NULL,
			maint_count INT NOT NULL,
			latency_p50 INT NOT NULL,
			latency_p95 INT NOT NULL,
			latency_max INT NOT NULL,
			verdict VARCHAR(16) NOT NULL,
			PRIMARY KEY (monitor_id, width_seconds, bucket_start)
		)`,
		indexes: []string{
			"CREATE INDEX `bkt_service` ON `buckets` (service_id, width_seconds, bucket_start)",
			"CREATE INDEX `bkt_component` ON `buckets` (component_id, width_seconds, bucket_start)",
		},
	},
	{
		// One row per check per window (five minutes by default): the
		// commitment to that window's raw readings, which live beside the
		// ledger rather than in it. The root is an RFC 9162 Merkle root over
		// the readings' canonical encodings, so any one of them is provable
		// through this row. minutes holds the window's minute buckets, so
		// every minute the status page draws or a report cites is provable
		// once its window is committed, and stays so after the readings
		// have passed their retention.
		name: "reading_windows",
		ddl: `CREATE TABLE ` + "`reading_windows`" + ` (
			monitor_id VARCHAR(96) NOT NULL,
			window_start BIGINT NOT NULL,
			width_seconds BIGINT NOT NULL,
			component_id VARCHAR(96) NOT NULL,
			service_id VARCHAR(96) NOT NULL,
			reading_count BIGINT NOT NULL,
			merkle_root CHAR(64) NOT NULL,
			scheme VARCHAR(48) NOT NULL,
			minutes BLOB NOT NULL,
			created_at BIGINT NOT NULL,
			txid CHAR(64) NOT NULL,
			PRIMARY KEY (monitor_id, window_start)
		)`,
		indexes: []string{
			"CREATE INDEX `rw_service` ON `reading_windows` (service_id, window_start)",
		},
	},
	{
		name: "incidents",
		ddl: `CREATE TABLE ` + "`incidents`" + ` (
			id VARCHAR(96) PRIMARY KEY,
			service_id VARCHAR(96) NOT NULL,
			title VARCHAR(255) NOT NULL,
			impact VARCHAR(16) NOT NULL,
			status VARCHAR(24) NOT NULL,
			components VARCHAR(1024) NOT NULL,
			opened_at BIGINT NOT NULL,
			resolved_at BIGINT NOT NULL,
			auto BOOLEAN NOT NULL,
			trigger_samples VARCHAR(1024) NOT NULL,
			txid CHAR(64) NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `inc_service_time` ON `incidents` (service_id, opened_at)",
			"CREATE INDEX `inc_status` ON `incidents` (status, opened_at)",
		},
	},
	{
		name: "incident_updates",
		ddl: `CREATE TABLE ` + "`incident_updates`" + ` (
			id VARCHAR(96) PRIMARY KEY,
			incident_id VARCHAR(96) NOT NULL,
			status VARCHAR(24) NOT NULL,
			body VARCHAR(4096) NOT NULL,
			author_sub VARCHAR(160) NOT NULL,
			author_display VARCHAR(160) NOT NULL,
			author_role VARCHAR(64) NOT NULL,
			created_at BIGINT NOT NULL,
			txid CHAR(64) NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `iu_incident` ON `incident_updates` (incident_id, created_at)",
		},
	},
	{
		// declared_at is not a decoration. The gap between it and
		// starts_at decides whether the window leaves agreed service
		// time, and a report states it either way.
		name: "maintenance_windows",
		ddl: `CREATE TABLE ` + "`maintenance_windows`" + ` (
			id VARCHAR(96) PRIMARY KEY,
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
			txid CHAR(64) NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `mw_service_time` ON `maintenance_windows` (service_id, starts_at)",
		},
	},
	{
		// Secret values never appear here. What is recorded is the name,
		// the host binding that stops the credential travelling anywhere
		// else, and a keyed fingerprint so an operator can confirm a
		// rotation changed something.
		name: "secrets_meta",
		ddl: `CREATE TABLE ` + "`secrets_meta`" + ` (
			name VARCHAR(96) PRIMARY KEY,
			hosts VARCHAR(1024) NOT NULL,
			description VARCHAR(512) NOT NULL,
			fingerprint CHAR(64) NOT NULL,
			created_at BIGINT NOT NULL,
			rotated_at BIGINT NOT NULL,
			destroyed_at BIGINT NOT NULL,
			used_at BIGINT NOT NULL
		)`,
	},
	{
		name: "alerts",
		ddl: `CREATE TABLE ` + "`alerts`" + ` (
			id VARCHAR(96) PRIMARY KEY,
			service_id VARCHAR(96) NOT NULL,
			event_type VARCHAR(48) NOT NULL,
			subject VARCHAR(96) NOT NULL,
			dedup_key VARCHAR(160) NOT NULL,
			payload BLOB NOT NULL,
			created_at BIGINT NOT NULL,
			ledger_root CHAR(64) NOT NULL,
			ledger_version BIGINT UNSIGNED NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `alert_service_time` ON `alerts` (service_id, created_at)",
			"CREATE INDEX `alert_dedup` ON `alerts` (dedup_key)",
		},
	},
	{
		// Every attempt, not just the successful one. "You never told us"
		// is then a question with an answer.
		name: "alert_deliveries",
		ddl: `CREATE TABLE ` + "`alert_deliveries`" + ` (
			id VARCHAR(96) PRIMARY KEY,
			alert_id VARCHAR(96) NOT NULL,
			attempt INT NOT NULL,
			url VARCHAR(512) NOT NULL,
			status INT NOT NULL,
			duration_ms INT NOT NULL,
			error VARCHAR(512) NOT NULL,
			delivered BOOLEAN NOT NULL,
			created_at BIGINT NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `del_alert` ON `alert_deliveries` (alert_id, attempt)",
		},
	},
	{
		// The report row commits to a hash over the exact evidence the
		// arithmetic used, so one inclusion proof covers the whole
		// document.
		name: "reports",
		ddl: `CREATE TABLE ` + "`reports`" + ` (
			id VARCHAR(96) PRIMARY KEY,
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
			txid CHAR(64) NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `rep_service_period` ON `reports` (service_id, period_from)",
		},
	},
	{
		// A gap in the record is otherwise indistinguishable from a quiet
		// period. A restart is written down.
		name: "runtime_events",
		ddl: `CREATE TABLE ` + "`runtime_events`" + ` (
			id VARCHAR(96) PRIMARY KEY,
			kind VARCHAR(32) NOT NULL,
			at_time BIGINT NOT NULL,
			detail VARCHAR(1024) NOT NULL,
			image_digest VARCHAR(160) NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `rt_kind_time` ON `runtime_events` (kind, at_time)",
		},
	},
	{
		name: "states",
		ddl: `CREATE TABLE ` + "`states`" + ` (
			subject VARCHAR(96) PRIMARY KEY,
			kind VARCHAR(16) NOT NULL,
			verdict VARCHAR(16) NOT NULL,
			raw VARCHAR(16) NOT NULL,
			since BIGINT NOT NULL,
			consecutive INT NOT NULL,
			flaps INT NOT NULL,
			flaps_since BIGINT NOT NULL,
			incident_id VARCHAR(96) NOT NULL,
			updated_at BIGINT NOT NULL
		)`,
	},
	{
		name: "prune_marks",
		ddl: `CREATE TABLE ` + "`prune_marks`" + ` (
			txid CHAR(64) NOT NULL,
			idx INT UNSIGNED NOT NULL,
			scope VARCHAR(32) NOT NULL,
			from_time BIGINT NOT NULL,
			to_time BIGINT NOT NULL,
			rows_removed BIGINT NOT NULL,
			policy VARCHAR(64) NOT NULL,
			created_at BIGINT NOT NULL,
			PRIMARY KEY (txid, idx)
		)`,
	},
	{
		name: "registry",
		ddl: `CREATE TABLE ` + "`registry`" + ` (
			k VARCHAR(96) PRIMARY KEY,
			v VARBINARY(8192) NOT NULL,
			updated_at BIGINT NOT NULL
		)`,
	},

	// The platform clock. Empty on every instance that does not run it.
	// Times here are Unix milliseconds, the unit the runtimes speak.
	{
		// One row per poll of an enclave runtime, answered or not.
		name: "clock_readings",
		ddl: `CREATE TABLE ` + "`clock_readings`" + ` (
			id VARCHAR(96) PRIMARY KEY,
			enclave_id VARCHAR(96) NOT NULL,
			enclave_name VARCHAR(160) NOT NULL,
			tee_type VARCHAR(16) NOT NULL,
			cause VARCHAR(16) NOT NULL,
			incident_id VARCHAR(96) NOT NULL,
			seq BIGINT NOT NULL,
			sent_ms BIGINT NOT NULL,
			monitor_ms BIGINT NOT NULL,
			rtt_ms BIGINT NOT NULL,
			outcome VARCHAR(16) NOT NULL,
			error_text VARCHAR(512) NOT NULL,
			http_status INT NOT NULL,
			runtime_kind VARCHAR(16) NOT NULL,
			host_ms BIGINT NOT NULL,
			trusted_ms BIGINT NOT NULL,
			floor_ms BIGINT NOT NULL,
			flagged BOOLEAN NOT NULL,
			reason VARCHAR(64) NOT NULL,
			verdict VARCHAR(32) NOT NULL,
			nts_ms BIGINT NOT NULL,
			nts_servers VARCHAR(512) NOT NULL,
			config_key_id VARCHAR(32) NOT NULL,
			platform_id VARCHAR(96) NOT NULL,
			drift_ms BIGINT NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `clk_enclave_time` ON `clock_readings` (enclave_id, monitor_ms)",
			"CREATE INDEX `clk_seq` ON `clock_readings` (seq)",
		},
	},
	{
		// Incident reports as received. A report is a claim; what the
		// monitor did about it is in the reading and the action that
		// followed.
		name: "clock_incidents",
		ddl: `CREATE TABLE ` + "`clock_incidents`" + ` (
			id VARCHAR(96) PRIMARY KEY,
			enclave_id VARCHAR(96) NOT NULL,
			reason VARCHAR(64) NOT NULL,
			host_ms BIGINT NOT NULL,
			floor_ms BIGINT NOT NULL,
			nts_ms BIGINT NOT NULL,
			nonce VARCHAR(64) NOT NULL,
			received_ms BIGINT NOT NULL,
			known_enclave BOOLEAN NOT NULL,
			remote_addr VARCHAR(96) NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `clki_enclave_time` ON `clock_incidents` (enclave_id, received_ms)",
		},
	},
	{
		// Every quarantine and release the monitor asked for, including
		// the ones the platform refused.
		name: "clock_actions",
		ddl: `CREATE TABLE ` + "`clock_actions`" + ` (
			id VARCHAR(96) PRIMARY KEY,
			enclave_id VARCHAR(96) NOT NULL,
			op_kind VARCHAR(16) NOT NULL,
			reason VARCHAR(255) NOT NULL,
			reading_id VARCHAR(96) NOT NULL,
			evidence BLOB NOT NULL,
			applied BOOLEAN NOT NULL,
			http_status INT NOT NULL,
			error_text VARCHAR(512) NOT NULL,
			at_ms BIGINT NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `clka_enclave_time` ON `clock_actions` (enclave_id, at_ms)",
		},
	},
	{
		// The current position on each enclave: the fleet view.
		name: "clock_enclaves",
		ddl: `CREATE TABLE ` + "`clock_enclaves`" + ` (
			enclave_id VARCHAR(96) PRIMARY KEY,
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
			updated_ms BIGINT NOT NULL
		)`,
	},
	{
		// The alert standing on each vault. A vault is never quarantined
		// (nothing sits between its callers and it), so a clock problem on
		// one is an alert, and the next clean poll a recovered alert.
		name: "clock_vault_alerts",
		ddl: `CREATE TABLE ` + "`clock_vault_alerts`" + ` (
			enclave_id VARCHAR(96) PRIMARY KEY,
			name VARCHAR(160) NOT NULL,
			alert_event VARCHAR(48) NOT NULL,
			reason VARCHAR(255) NOT NULL,
			reading_id VARCHAR(96) NOT NULL,
			raised_ms BIGINT NOT NULL,
			updated_ms BIGINT NOT NULL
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
	return s.Do(func(tx *Tx) error {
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
	"buckets": {"monitor_id", "width_seconds", "bucket_start", "component_id", "service_id",
		"up_count", "degraded_count", "down_count", "error_count", "maint_count",
		"latency_p50", "latency_p95", "latency_max", "verdict"},
	"samples": {"id", "monitor_id", "monitor_version", "component_id", "service_id",
		"vantage", "started_at", "duration_ms", "verdict", "failed_step",
		"error_class", "detail", "steps", "captures", "manual", "in_maintenance", "pruned"},
	"reading_windows": {"monitor_id", "window_start", "width_seconds", "component_id", "service_id",
		"reading_count", "merkle_root", "scheme", "minutes", "created_at", "txid"},
	"reports": {"id", "service_id", "period_from", "period_to", "label",
		"availability_ppm", "user_availability_ppm", "coverage_ppm",
		"downtime_seconds", "outages", "evidence_hash", "evidence", "document",
		"generated_at", "txid"},
	"maintenance_windows": {"id", "service_id", "components", "class", "title",
		"description", "declared_at", "starts_at", "ends_at", "excluded",
		"lead_time", "published", "cancelled", "txid"},
	"incidents": {"id", "service_id", "title", "impact", "status", "components",
		"opened_at", "resolved_at", "auto", "trigger_samples", "txid"},
}
