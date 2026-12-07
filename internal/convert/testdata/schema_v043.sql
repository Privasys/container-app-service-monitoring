CREATE TABLE `transactions` (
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
		)
;
CREATE TABLE `tx_refs` (
			txid CHAR(64) NOT NULL,
			idx INT UNSIGNED NOT NULL,
			ref_type VARCHAR(24) NOT NULL,
			target VARCHAR(160) NOT NULL,
			PRIMARY KEY (txid, idx)
		)
;
CREATE TABLE `services` (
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
		)
;
CREATE TABLE `components` (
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
		)
;
CREATE TABLE `monitors` (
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
		)
;
CREATE TABLE `monitor_versions` (
			monitor_id VARCHAR(96) NOT NULL,
			version BIGINT UNSIGNED NOT NULL,
			txid CHAR(64) NOT NULL,
			definition BLOB NOT NULL,
			created_at BIGINT NOT NULL,
			PRIMARY KEY (monitor_id, version)
		)
;
CREATE TABLE `schedules` (
			id VARCHAR(96) PRIMARY KEY,
			service_id VARCHAR(96) NOT NULL,
			name VARCHAR(96) NOT NULL,
			timezone VARCHAR(64) NOT NULL,
			version BIGINT UNSIGNED NOT NULL,
			definition BLOB NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL
		)
;
CREATE TABLE `objectives` (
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
		)
;
CREATE TABLE `samples` (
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
		)
;
CREATE TABLE `buckets` (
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
		)
;
CREATE TABLE `reading_windows` (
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
		)
;
CREATE TABLE `incidents` (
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
		)
;
CREATE TABLE `incident_updates` (
			id VARCHAR(96) PRIMARY KEY,
			incident_id VARCHAR(96) NOT NULL,
			status VARCHAR(24) NOT NULL,
			body VARCHAR(4096) NOT NULL,
			author_sub VARCHAR(160) NOT NULL,
			author_display VARCHAR(160) NOT NULL,
			author_role VARCHAR(64) NOT NULL,
			created_at BIGINT NOT NULL,
			txid CHAR(64) NOT NULL
		)
;
CREATE TABLE `maintenance_windows` (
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
		)
;
CREATE TABLE `secrets_meta` (
			name VARCHAR(96) PRIMARY KEY,
			hosts VARCHAR(1024) NOT NULL,
			description VARCHAR(512) NOT NULL,
			fingerprint CHAR(64) NOT NULL,
			created_at BIGINT NOT NULL,
			rotated_at BIGINT NOT NULL,
			destroyed_at BIGINT NOT NULL,
			used_at BIGINT NOT NULL
		)
;
CREATE TABLE `alerts` (
			id VARCHAR(96) PRIMARY KEY,
			service_id VARCHAR(96) NOT NULL,
			event_type VARCHAR(48) NOT NULL,
			subject VARCHAR(96) NOT NULL,
			dedup_key VARCHAR(160) NOT NULL,
			payload BLOB NOT NULL,
			created_at BIGINT NOT NULL,
			ledger_root CHAR(64) NOT NULL,
			ledger_version BIGINT UNSIGNED NOT NULL
		)
;
CREATE TABLE `alert_deliveries` (
			id VARCHAR(96) PRIMARY KEY,
			alert_id VARCHAR(96) NOT NULL,
			attempt INT NOT NULL,
			url VARCHAR(512) NOT NULL,
			status INT NOT NULL,
			duration_ms INT NOT NULL,
			error VARCHAR(512) NOT NULL,
			delivered BOOLEAN NOT NULL,
			created_at BIGINT NOT NULL
		)
;
CREATE TABLE `reports` (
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
		)
;
CREATE TABLE `runtime_events` (
			id VARCHAR(96) PRIMARY KEY,
			kind VARCHAR(32) NOT NULL,
			at_time BIGINT NOT NULL,
			detail VARCHAR(1024) NOT NULL,
			image_digest VARCHAR(160) NOT NULL
		)
;
CREATE TABLE `states` (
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
		)
;
CREATE TABLE `prune_marks` (
			txid CHAR(64) NOT NULL,
			idx INT UNSIGNED NOT NULL,
			scope VARCHAR(32) NOT NULL,
			from_time BIGINT NOT NULL,
			to_time BIGINT NOT NULL,
			rows_removed BIGINT NOT NULL,
			policy VARCHAR(64) NOT NULL,
			created_at BIGINT NOT NULL,
			PRIMARY KEY (txid, idx)
		)
;
CREATE TABLE `registry` (
			k VARCHAR(96) PRIMARY KEY,
			v VARBINARY(8192) NOT NULL,
			updated_at BIGINT NOT NULL
		)
;
CREATE TABLE `clock_readings` (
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
		)
;
CREATE TABLE `clock_incidents` (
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
		)
;
CREATE TABLE `clock_actions` (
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
		)
;
CREATE TABLE `clock_enclaves` (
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
		)
;
CREATE TABLE `clock_vault_alerts` (
			enclave_id VARCHAR(96) PRIMARY KEY,
			name VARCHAR(160) NOT NULL,
			alert_event VARCHAR(48) NOT NULL,
			reason VARCHAR(255) NOT NULL,
			reading_id VARCHAR(96) NOT NULL,
			raised_ms BIGINT NOT NULL,
			updated_ms BIGINT NOT NULL
		)
