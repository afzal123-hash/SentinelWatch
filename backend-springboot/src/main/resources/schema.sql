-- ============================================================================
-- SentinelWatch PostgreSQL Relational Schema (single source of truth)
-- ============================================================================
-- Boot contract (application.yml: spring.sql.init.mode=always):
--   * Runs on every application startup.
--   * FULLY IDEMPOTENT and parseable by Spring's ScriptUtils: every statement
--     is a single self-contained SQL statement (CREATE TABLE/INDEX IF NOT
--     EXISTS, ADD COLUMN IF NOT EXISTS, DROP CONSTRAINT IF EXISTS, CREATE OR
--     REPLACE FUNCTION). No anonymous DO $$ blocks — ScriptUtils splits on ';'
--     and would truncate them.
--   * Additive-only against pre-existing databases — never rewrites data.
--
-- Pre-existing deployments: apply db/migration/V2__scale_ingestion.sql once
-- (via psql) to add the guarded FOREIGN KEY and CHECK constraints and to bring
-- old tables to parity with the inline definitions below.
-- ============================================================================

-- ---------------------------------------------------------------------------
-- 1. Roles
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS roles (
    id BIGSERIAL PRIMARY KEY,
    name VARCHAR(50) UNIQUE NOT NULL
);

INSERT INTO roles (name) VALUES ('ROLE_ADMIN'), ('ROLE_ANALYST'), ('ROLE_AUDITOR')
ON CONFLICT (name) DO NOTHING;

-- ---------------------------------------------------------------------------
-- 2. Users (BCrypt password hashes)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    username VARCHAR(100) UNIQUE NOT NULL,
    email VARCHAR(150) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    enabled BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- ---------------------------------------------------------------------------
-- 3. User roles (many-to-many)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS user_roles (
    user_id BIGINT CONSTRAINT user_roles_user_fk REFERENCES users(id) ON DELETE CASCADE,
    role_id BIGINT CONSTRAINT user_roles_role_fk REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);

-- ---------------------------------------------------------------------------
-- 4. IP threat profiles (denormalized per-IP aggregate, upserted from events)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ip_threat_profiles (
    ip VARCHAR(45) PRIMARY KEY,
    country VARCHAR(100),
    country_code VARCHAR(10),
    city VARCHAR(100),
    isp VARCHAR(255),
    asn VARCHAR(50),
    risk_score INT DEFAULT 0,
    total_requests INT DEFAULT 0,
    blocked_requests INT DEFAULT 0,
    attack_count INT DEFAULT 0,
    status VARCHAR(30) DEFAULT 'INVESTIGATING',
    first_seen TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT ip_threat_profiles_risk_score_check CHECK (risk_score BETWEEN 0 AND 100),
    CONSTRAINT ip_threat_profiles_status_check
        CHECK (status IN ('INVESTIGATING', 'ACTIVE_ATTACKER', 'BLOCKED',
                          'WHITELISTED', 'MONITORING'))
);

-- ---------------------------------------------------------------------------
-- 5. Ingestion sessions (batch traceability / idempotent reprocessing)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS log_ingestion_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),  -- PG13+ built-in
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

-- ---------------------------------------------------------------------------
-- 6. Core WAF log events
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS log_events (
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
    -- Classifier output persisted per event (added by the V2 delta on old DBs)
    attack_type VARCHAR(100),
    confidence_score INT,
    mitre_technique VARCHAR(20),
    ingestion_session_id UUID
        CONSTRAINT log_events_ingestion_session_fk
        REFERENCES log_ingestion_sessions(id) ON DELETE SET NULL,
    CONSTRAINT log_events_status_code_check CHECK (status_code BETWEEN 100 AND 599),
    CONSTRAINT log_events_severity_check
        CHECK (severity IN ('BENIGN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    CONSTRAINT log_events_risk_score_check CHECK (risk_score BETWEEN 0 AND 100),
    CONSTRAINT log_events_confidence_score_check CHECK (confidence_score BETWEEN 0 AND 100)
);

-- ---------------------------------------------------------------------------
-- 7. Matched WAF rule detail rows (0..N per log event)
-- ---------------------------------------------------------------------------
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

-- ---------------------------------------------------------------------------
-- 8. Alert rule catalog (stable key backing triggered_alerts.rule_id)
-- ---------------------------------------------------------------------------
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

-- ---------------------------------------------------------------------------
-- 9. Triggered security alerts
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS triggered_alerts (
    id VARCHAR(64) PRIMARY KEY,
    rule_id VARCHAR(64) NOT NULL,
    rule_name VARCHAR(255) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    client_ip VARCHAR(45)
        CONSTRAINT triggered_alerts_ip_fk REFERENCES ip_threat_profiles(ip),
    message TEXT NOT NULL,
    matched_events_count INT DEFAULT 1,
    status VARCHAR(30) DEFAULT 'NEW',
    notes TEXT,
    triggered_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    -- Nullable link to the rule catalog (added by the V2 delta on old DBs)
    alert_rule_id BIGINT
        CONSTRAINT triggered_alerts_alert_rule_fk
        REFERENCES alert_rules(id) ON DELETE SET NULL,
    CONSTRAINT triggered_alerts_status_check
        CHECK (status IN ('NEW', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE')),
    CONSTRAINT triggered_alerts_severity_check
        CHECK (severity IN ('BENIGN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'))
);

-- ============================================================================
-- DELTA — guarded, single-statement ALTERs for pre-existing databases.
-- ============================================================================

-- 10. log_events: drop inbound FK to ip_threat_profiles.
--   ip_threat_profiles is a denormalized aggregate upserted from events; the
--   FK forced an upsert-before-insert ordering and could drop events on profile
--   failure. With it gone, ingestion is a pure batch insert + independent
--   profile upsert. (No-op on fresh databases.)
ALTER TABLE log_events DROP CONSTRAINT IF EXISTS log_events_client_ip_fkey;

-- 11. log_events: classifier output columns + ingestion linkage.
--   No-op on fresh databases (columns are already inline above). Old databases
--   also need the log_events_ingestion_session_fk constraint — that guarded
--   add lives in V2__scale_ingestion.sql because it requires a DO block.
ALTER TABLE log_events ADD COLUMN IF NOT EXISTS attack_type VARCHAR(100);
ALTER TABLE log_events ADD COLUMN IF NOT EXISTS confidence_score INT;
ALTER TABLE log_events ADD COLUMN IF NOT EXISTS mitre_technique VARCHAR(20);
ALTER TABLE log_events ADD COLUMN IF NOT EXISTS ingestion_session_id UUID;

-- 12. triggered_alerts: nullable link to the rule catalog (existing rows kept).
ALTER TABLE triggered_alerts ADD COLUMN IF NOT EXISTS alert_rule_id BIGINT;

-- ---------------------------------------------------------------------------
-- 13. Archive tables (hot/cold split; no FKs keeps COPY fast)
-- ---------------------------------------------------------------------------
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

-- ---------------------------------------------------------------------------
-- 14. Retention / archival maintenance.
--   SELECT retention_delete_old_log_events(retention_hours);
--   Single-statement SQL body so Spring's ScriptUtils can parse it. Returns
--   the number of log_events rows archived+removed. Invalid retention_hours
--   (< 1) archives nothing. Call from a scheduler or ops tooling.
-- ---------------------------------------------------------------------------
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

-- ============================================================================
-- High-Performance Indexes (dashboard time-window + threat ranking)
-- ============================================================================
CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON log_events (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_logs_category ON log_events (attack_category);
CREATE INDEX IF NOT EXISTS idx_logs_ip ON log_events (client_ip);
CREATE INDEX IF NOT EXISTS idx_logs_action ON log_events (waf_action);
CREATE INDEX IF NOT EXISTS idx_ip_status ON ip_threat_profiles (status);

-- Composite time-bucketed scans for the analytics dashboard
CREATE INDEX IF NOT EXISTS idx_log_events_ts_cat
    ON log_events (timestamp DESC, attack_category);
CREATE INDEX IF NOT EXISTS idx_log_events_ts_action
    ON log_events (timestamp DESC, waf_action);

-- Partial index so BLOCKED-only dashboard scans touch a fraction of the table
CREATE INDEX IF NOT EXISTS idx_log_events_ts_blocked_partial
    ON log_events (timestamp DESC)
    WHERE waf_action = 'BLOCKED' AND attack_category <> 'Benign';

-- Ingestion session → events traversal
CREATE INDEX IF NOT EXISTS idx_log_events_session ON log_events (ingestion_session_id);

-- IP profile ranking / recency
CREATE INDEX IF NOT EXISTS idx_ip_profiles_last_seen
    ON ip_threat_profiles (last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_ip_profiles_attack_count
    ON ip_threat_profiles (attack_count DESC);
CREATE INDEX IF NOT EXISTS idx_ip_profiles_risk_score
    ON ip_threat_profiles (risk_score DESC);

-- Alert listing
CREATE INDEX IF NOT EXISTS idx_triggered_alerts_triggered_at
    ON triggered_alerts (triggered_at DESC);

-- Join support
CREATE INDEX IF NOT EXISTS idx_matched_rules_rule_id ON matched_rules (rule_id);
CREATE INDEX IF NOT EXISTS user_roles_role_id_idx ON user_roles (role_id);
CREATE INDEX IF NOT EXISTS idx_ingestion_sessions_started_at
    ON log_ingestion_sessions (started_at DESC);

-- Archive scans
CREATE INDEX IF NOT EXISTS idx_log_events_archive_ts
    ON log_events_archive (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_matched_rules_archive_event
    ON matched_rules_archive (log_event_id);
