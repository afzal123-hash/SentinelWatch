-- ============================================================================
-- V2: Scale ingestion (manual migration for pre-existing deployments)
-- ============================================================================
-- Purpose: bring a database created from the original schema.sql up to parity
-- with the current schema.sql. Apply once via psql (DO $$ blocks and dollar
-- quoting require a real SQL client, not Spring's ScriptUtils):
--
--   psql "$SENTINELWATCH_DB_URL" -f V2__scale_ingestion.sql
--
-- Every statement is guarded and idempotent, so it is safe to run repeatedly.
-- It never rewrites application data: it drops the log_events ->
-- ip_threat_profiles FK (section 3 rationale), adds columns/tables, installs
-- the FOREIGN KEY and CHECK constraints (guarded by name), creates the archive
-- tables and retention function, and builds the new indexes.
-- ============================================================================

BEGIN;

-- 1. log_events: drop inbound FK to ip_threat_profiles -----------------------
-- ip_threat_profiles is a denormalized aggregate upserted from events; the FK
-- forced an upsert-before-insert ordering and could drop events on profile
-- failure. Profile rows remain fully independent.
ALTER TABLE log_events DROP CONSTRAINT IF EXISTS log_events_client_ip_fkey;

-- 2. log_events: classifier output columns + ingestion linkage ---------------
ALTER TABLE log_events ADD COLUMN IF NOT EXISTS attack_type VARCHAR(100);
ALTER TABLE log_events ADD COLUMN IF NOT EXISTS confidence_score INT;
ALTER TABLE log_events ADD COLUMN IF NOT EXISTS mitre_technique VARCHAR(20);
ALTER TABLE log_events ADD COLUMN IF NOT EXISTS ingestion_session_id UUID;

-- 3. New tables (identical to schema.sql) -------------------------------------
CREATE TABLE IF NOT EXISTS log_ingestion_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source VARCHAR(100) NOT NULL,
    filename TEXT,
    started_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMP WITH TIME ZONE,
    events_received INT NOT NULL DEFAULT 0,
    events_persisted INT NOT NULL DEFAULT 0,
    events_deduped INT NOT NULL DEFAULT 0,
    events_failed INT NOT NULL DEFAULT 0,
    status VARCHAR(20) NOT NULL DEFAULT 'RUNNING',
    CONSTRAINT log_ingestion_sessions_status_check
        CHECK (status IN ('RUNNING', 'COMPLETED', 'FAILED'))
);

CREATE TABLE IF NOT EXISTS matched_rules (
    id BIGSERIAL PRIMARY KEY,
    log_event_id VARCHAR(64) NOT NULL
        CONSTRAINT matched_rules_log_event_fk
        REFERENCES log_events(id) ON DELETE CASCADE,
    rule_id VARCHAR(20) NOT NULL,
    rule_name VARCHAR(255) NOT NULL,
    attack_type VARCHAR(100),
    category VARCHAR(50),
    severity VARCHAR(20),
    pattern_matched TEXT,
    confidence_score INT,
    mitre_technique VARCHAR(20),
    description TEXT,
    mitigation TEXT,
    heuristic BOOLEAN NOT NULL DEFAULT FALSE,
    rule_order INT NOT NULL DEFAULT 0,
    CONSTRAINT matched_rules_event_rule_uniq UNIQUE (log_event_id, rule_id)
);

CREATE TABLE IF NOT EXISTS alert_rules (
    id BIGSERIAL PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    description TEXT,
    category_filter VARCHAR(50),
    severity_filter VARCHAR(20),
    threshold_count INT NOT NULL DEFAULT 1,
    time_window_minutes INT NOT NULL DEFAULT 10,
    action VARCHAR(30) NOT NULL DEFAULT 'NOTIFY_SOC',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT alert_rules_threshold_check CHECK (threshold_count >= 1),
    CONSTRAINT alert_rules_window_check CHECK (time_window_minutes >= 1),
    CONSTRAINT alert_rules_action_check
        CHECK (action IN ('NOTIFY_SOC', 'AUTO_BLOCK_IP', 'LOG_ONLY')),
    CONSTRAINT alert_rules_uniq
        UNIQUE (name, category_filter, threshold_count, time_window_minutes)
);

-- 4. Guarded FOREIGN KEY adds (pre-existing log_events/triggered_alerts) ------
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'log_events_ingestion_session_fk'
          AND conrelid = 'log_events'::regclass
    ) THEN
        ALTER TABLE log_events ADD CONSTRAINT log_events_ingestion_session_fk
            FOREIGN KEY (ingestion_session_id)
            REFERENCES log_ingestion_sessions(id) ON DELETE SET NULL;
    END IF;
END $$;

ALTER TABLE triggered_alerts ADD COLUMN IF NOT EXISTS alert_rule_id BIGINT;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'triggered_alerts_alert_rule_fk'
          AND conrelid = 'triggered_alerts'::regclass
    ) THEN
        ALTER TABLE triggered_alerts ADD CONSTRAINT triggered_alerts_alert_rule_fk
            FOREIGN KEY (alert_rule_id)
            REFERENCES alert_rules(id) ON DELETE SET NULL;
    END IF;
END $$;

-- 5. Guarded CHECK constraints (pre-existing tables) --------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conname = 'log_events_status_code_check'
                     AND conrelid = 'log_events'::regclass) THEN
        ALTER TABLE log_events ADD CONSTRAINT log_events_status_code_check
            CHECK (status_code BETWEEN 100 AND 599);
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conname = 'log_events_severity_check'
                     AND conrelid = 'log_events'::regclass) THEN
        ALTER TABLE log_events ADD CONSTRAINT log_events_severity_check
            CHECK (severity IN ('BENIGN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'));
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conname = 'log_events_risk_score_check'
                     AND conrelid = 'log_events'::regclass) THEN
        ALTER TABLE log_events ADD CONSTRAINT log_events_risk_score_check
            CHECK (risk_score BETWEEN 0 AND 100);
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conname = 'log_events_confidence_score_check'
                     AND conrelid = 'log_events'::regclass) THEN
        ALTER TABLE log_events ADD CONSTRAINT log_events_confidence_score_check
            CHECK (confidence_score BETWEEN 0 AND 100);
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conname = 'ip_threat_profiles_risk_score_check'
                     AND conrelid = 'ip_threat_profiles'::regclass) THEN
        ALTER TABLE ip_threat_profiles ADD CONSTRAINT ip_threat_profiles_risk_score_check
            CHECK (risk_score BETWEEN 0 AND 100);
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conname = 'ip_threat_profiles_status_check'
                     AND conrelid = 'ip_threat_profiles'::regclass) THEN
        ALTER TABLE ip_threat_profiles ADD CONSTRAINT ip_threat_profiles_status_check
            CHECK (status IN ('INVESTIGATING', 'ACTIVE_ATTACKER', 'BLOCKED',
                              'WHITELISTED', 'MONITORING'));
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conname = 'triggered_alerts_status_check'
                     AND conrelid = 'triggered_alerts'::regclass) THEN
        ALTER TABLE triggered_alerts ADD CONSTRAINT triggered_alerts_status_check
            CHECK (status IN ('NEW', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'));
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conname = 'triggered_alerts_severity_check'
                     AND conrelid = 'triggered_alerts'::regclass) THEN
        ALTER TABLE triggered_alerts ADD CONSTRAINT triggered_alerts_severity_check
            CHECK (severity IN ('BENIGN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'));
    END IF;
END $$;

-- 6. Archive tables + retention function --------------------------------------
CREATE TABLE IF NOT EXISTS log_events_archive (
    id VARCHAR(64) PRIMARY KEY,
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    client_ip VARCHAR(45),
    http_method VARCHAR(10) NOT NULL,
    uri TEXT NOT NULL,
    query_string TEXT,
    request_body TEXT,
    status_code INT NOT NULL,
    waf_action VARCHAR(20) NOT NULL,
    response_size INT DEFAULT 0,
    user_agent TEXT,
    attack_category VARCHAR(50) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    risk_score INT NOT NULL,
    log_format VARCHAR(30) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    attack_type VARCHAR(100),
    confidence_score INT,
    mitre_technique VARCHAR(20),
    ingestion_session_id UUID
);

CREATE TABLE IF NOT EXISTS matched_rules_archive (
    id BIGSERIAL PRIMARY KEY,
    log_event_id VARCHAR(64) NOT NULL,
    rule_id VARCHAR(20) NOT NULL,
    rule_name VARCHAR(255) NOT NULL,
    attack_type VARCHAR(100),
    category VARCHAR(50),
    severity VARCHAR(20),
    pattern_matched TEXT,
    confidence_score INT,
    mitre_technique VARCHAR(20),
    description TEXT,
    mitigation TEXT,
    heuristic BOOLEAN NOT NULL DEFAULT FALSE,
    rule_order INT NOT NULL DEFAULT 0
);

CREATE OR REPLACE FUNCTION retention_delete_old_log_events(retention_hours integer)
RETURNS bigint
LANGUAGE sql
AS $$
    WITH cutoff AS (
        SELECT CURRENT_TIMESTAMP - make_interval(hours => retention_hours) AS t
        WHERE retention_hours IS NOT NULL AND retention_hours >= 1
    ),
    arch_events AS (
        INSERT INTO log_events_archive
        SELECT le.*
        FROM log_events le
        CROSS JOIN cutoff c
        WHERE le.timestamp < c.t
    ),
    arch_rules AS (
        INSERT INTO matched_rules_archive
        SELECT mr.*
        FROM matched_rules mr
        JOIN log_events le ON le.id = mr.log_event_id
        CROSS JOIN cutoff c
        WHERE le.timestamp < c.t
    ),
    del AS (
        DELETE FROM log_events le
        USING cutoff c
        WHERE le.timestamp < c.t
        RETURNING le.id
    )
    SELECT COUNT(*)::bigint AS archived FROM del
$$;

-- 7. Indexes ------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_log_events_ts_cat
    ON log_events (timestamp DESC, attack_category);
CREATE INDEX IF NOT EXISTS idx_log_events_ts_action
    ON log_events (timestamp DESC, waf_action);
CREATE INDEX IF NOT EXISTS idx_log_events_ts_blocked_partial
    ON log_events (timestamp DESC)
    WHERE waf_action = 'BLOCKED' AND attack_category <> 'Benign';
CREATE INDEX IF NOT EXISTS idx_log_events_session ON log_events (ingestion_session_id);
CREATE INDEX IF NOT EXISTS idx_ip_profiles_last_seen
    ON ip_threat_profiles (last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_ip_profiles_attack_count
    ON ip_threat_profiles (attack_count DESC);
CREATE INDEX IF NOT EXISTS idx_ip_profiles_risk_score
    ON ip_threat_profiles (risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_triggered_alerts_triggered_at
    ON triggered_alerts (triggered_at DESC);
CREATE INDEX IF NOT EXISTS idx_matched_rules_rule_id ON matched_rules (rule_id);
CREATE INDEX IF NOT EXISTS user_roles_role_id_idx ON user_roles (role_id);
CREATE INDEX IF NOT EXISTS idx_ingestion_sessions_started_at
    ON log_ingestion_sessions (started_at DESC);
CREATE INDEX IF NOT EXISTS idx_log_events_archive_ts
    ON log_events_archive (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_matched_rules_archive_event
    ON matched_rules_archive (log_event_id);

COMMIT;
