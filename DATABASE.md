# SentinelWatch — Database

This document describes the PostgreSQL 16 schema for the SentinelWatch backend:
tables, relationships, constraints, indexes, lifecycle, and schema-management
conventions.

- [Schema management](#schema-management)
- [Entity relationship diagram](#entity-relationship-diagram)
- [Tables](#tables)
- [Indexes](#indexes)
- [Data flow & lifecycle](#data-flow--lifecycle)
- [Retention & archival](#retention--archival)
- [Performance notes](#performance-notes)

---

## Schema management

- **Single source of truth:** `backend-springboot/src/main/resources/schema.sql`.
  It runs on **every** application startup
  (`spring.sql.init.mode: always`) and is **fully idempotent** — every
  statement is a single self-contained SQL statement (`IF NOT EXISTS`,
  `ADD COLUMN IF NOT EXISTS`, `DROP CONSTRAINT IF EXISTS`, `CREATE OR REPLACE
  FUNCTION`). No anonymous `DO $$` blocks, because Spring's `ScriptUtils`
  splits on `;`.
- **`ddl-auto: none`** — Hibernate never modifies the schema; all DDL comes
  from `schema.sql`.
- **Migration for pre-existing databases:** databases created from an earlier
  version are brought to parity by applying
  `backend-springboot/db/migration/V2__scale_ingestion.sql` once via `psql`
  (it uses `DO $$` blocks and dollar quoting that `ScriptUtils` cannot parse):

  ```bash
  psql "$SENTINELWATCH_DB_URL" -f db/migration/V2__scale_ingestion.sql
  ```

  The migration is guarded and idempotent: it drops the legacy
  `log_events → ip_threat_profiles` foreign key, adds classifier columns and
  guarded constraints, creates the archive tables/retention function, and
  builds the new indexes. It never rewrites application data.

---

## Entity relationship diagram

```mermaid
erDiagram
    users ||--o{ user_roles : "user_id"
    roles ||--o{ user_roles : "role_id"

    log_ingestion_sessions ||--o{ log_events : "ingestion_session_id (SET NULL)"

    log_events ||--o{ matched_rules : "log_event_id (CASCADE)"

    ip_threat_profiles ||--o{ triggered_alerts : "client_ip"
    alert_rules ||--o{ triggered_alerts : "alert_rule_id (SET NULL)"

    log_events ||--o| log_events_archive : "archived rows"
    matched_rules ||--o| matched_rules_archive : "archived rows"

    users {
        bigserial id PK
        varchar(100) username UK
        varchar(150) email UK
        varchar(255) password_hash
        boolean enabled
        timestamptz created_at
    }
    roles {
        bigserial id PK
        varchar(50) name UK
    }
    user_roles {
        bigint user_id PK, FK
        bigint role_id PK, FK
    }
    ip_threat_profiles {
        varchar(45) ip PK
        varchar(100) country
        varchar(10) country_code
        varchar(100) city
        varchar(255) isp
        varchar(50) asn
        int risk_score
        int total_requests
        int blocked_requests
        int attack_count
        varchar(30) status
        timestamptz first_seen
        timestamptz last_seen
    }
    log_ingestion_sessions {
        uuid id PK
        varchar(100) source
        text filename
        int events_received
        int events_persisted
        int events_deduped
        int events_failed
        varchar(20) status
    }
    log_events {
        varchar(64) id PK
        timestamptz timestamp
        varchar(45) client_ip
        varchar(10) http_method
        text uri
        text query_string
        text request_body
        int status_code
        varchar(20) waf_action
        int response_size
        text user_agent
        varchar(50) attack_category
        varchar(20) severity
        int risk_score
        varchar(30) log_format
        timestamptz created_at
        varchar(100) attack_type
        int confidence_score
        varchar(20) mitre_technique
        uuid ingestion_session_id FK
    }
    matched_rules {
        bigserial id PK
        varchar(64) log_event_id FK
        varchar(20) rule_id
        varchar(255) rule_name
        varchar(100) attack_type
        varchar(50) category
        varchar(20) severity
        text pattern_matched
        int confidence_score
        varchar(20) mitre_technique
        text description
        text mitigation
        boolean heuristic
        int rule_order
    }
    alert_rules {
        bigserial id PK
        varchar(255) name
        text description
        varchar(50) category_filter
        varchar(20) severity_filter
        int threshold_count
        int time_window_minutes
        varchar(30) action
        boolean enabled
        timestamptz created_at
    }
    triggered_alerts {
        varchar(64) id PK
        varchar(64) rule_id
        varchar(255) rule_name
        varchar(20) severity
        varchar(45) client_ip FK
        text message
        int matched_events_count
        varchar(30) status
        text notes
        timestamptz triggered_at
        bigint alert_rule_id FK
    }
    log_events_archive {
        varchar(64) id PK
        timestamptz timestamp
        varchar(45) client_ip
        varchar(10) http_method
        text uri
        text query_string
        text request_body
        int status_code
        varchar(20) waf_action
        int response_size
        text user_agent
        varchar(50) attack_category
        varchar(20) severity
        int risk_score
        varchar(30) log_format
        timestamptz created_at
        varchar(100) attack_type
        int confidence_score
        varchar(20) mitre_technique
        uuid ingestion_session_id
    }
    matched_rules_archive {
        bigserial id PK
        varchar(64) log_event_id
        varchar(20) rule_id
        varchar(255) rule_name
        varchar(100) attack_type
        varchar(50) category
        varchar(20) severity
        text pattern_matched
        int confidence_score
        varchar(20) mitre_technique
        text description
        text mitigation
        boolean heuristic
        int rule_order
    }
```

---

## Tables

### Identity & authorization

**`roles`** — role catalog.

| Column | Type | Constraints |
|---|---|---|
| `id` | `bigserial` | PK |
| `name` | `varchar(50)` | UNIQUE, NOT NULL |

Seeded on startup: `ROLE_ADMIN`, `ROLE_ANALYST`, `ROLE_AUDITOR`
(`INSERT ... ON CONFLICT (name) DO NOTHING`).

**`users`** — application accounts (BCrypt password hashes).

| Column | Type | Constraints |
|---|---|---|
| `id` | `bigserial` | PK |
| `username` | `varchar(100)` | UNIQUE, NOT NULL |
| `email` | `varchar(150)` | UNIQUE, NOT NULL |
| `password_hash` | `varchar(255)` | NOT NULL |
| `enabled` | `boolean` | default `TRUE` |
| `created_at` | `timestamptz` | default `CURRENT_TIMESTAMP` |

**`user_roles`** — many-to-many join.

| Column | Type | Constraints |
|---|---|---|
| `user_id` | `bigint` | PK, FK → `users.id` ON DELETE CASCADE |
| `role_id` | `bigint` | PK, FK → `roles.id` ON DELETE CASCADE |

### Threat & ingestion core

**`ip_threat_profiles`** — denormalized per-IP aggregate, upserted from
ingested events.

| Column | Type | Constraints |
|---|---|---|
| `ip` | `varchar(45)` | PK |
| `country` / `country_code` / `city` / `isp` / `asn` | varchar | nullable enrichment fields |
| `risk_score` | `int` | default 0, CHECK `0–100` |
| `total_requests` / `blocked_requests` / `attack_count` | `int` | default 0 |
| `status` | `varchar(30)` | default `INVESTIGATING`, CHECK in (`INVESTIGATING`, `ACTIVE_ATTACKER`, `BLOCKED`, `WHITELISTED`, `MONITORING`) |
| `first_seen` / `last_seen` | `timestamptz` | default `CURRENT_TIMESTAMP` |

> **No foreign key from `log_events` to this table** — by design. The profile
> is an aggregate derived from events; the FK was dropped so ingestion is a
> pure batch insert plus an independent upsert (see V2 migration §1).

**`log_ingestion_sessions`** — batch traceability and idempotent reprocessing.

| Column | Type | Constraints |
|---|---|---|
| `id` | `uuid` | PK, default `gen_random_uuid()` |
| `source` | `varchar(100)` | NOT NULL |
| `filename` | `text` | nullable |
| `started_at` | `timestamptz` | default `CURRENT_TIMESTAMP`, NOT NULL |
| `completed_at` | `timestamptz` | nullable |
| `events_received` / `events_persisted` / `events_deduped` / `events_failed` | `int` | default 0, NOT NULL |
| `status` | `varchar(20)` | default `RUNNING`, CHECK in (`RUNNING`, `COMPLETED`, `FAILED`) |

**`log_events`** — the core WAF event table.

| Column | Type | Constraints |
|---|---|---|
| `id` | `varchar(64)` | PK — SHA-256 content digest from `IngestionIdGenerator` |
| `timestamp` | `timestamptz` | NOT NULL |
| `client_ip` | `varchar(45)` | nullable |
| `http_method` | `varchar(10)` | NOT NULL |
| `uri` | `text` | NOT NULL |
| `query_string` / `request_body` | `text` | nullable |
| `status_code` | `int` | NOT NULL, CHECK `100–599` |
| `waf_action` | `varchar(20)` | NOT NULL |
| `response_size` | `int` | default 0 |
| `user_agent` | `text` | nullable |
| `attack_category` | `varchar(50)` | NOT NULL |
| `severity` | `varchar(20)` | NOT NULL, CHECK in (`BENIGN`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) |
| `risk_score` | `int` | NOT NULL, CHECK `0–100` |
| `log_format` | `varchar(30)` | NOT NULL |
| `created_at` | `timestamptz` | default `CURRENT_TIMESTAMP` |
| `attack_type` | `varchar(100)` | classifier output |
| `confidence_score` | `int` | CHECK `0–100` |
| `mitre_technique` | `varchar(20)` | classifier output |
| `ingestion_session_id` | `uuid` | FK → `log_ingestion_sessions.id` ON DELETE SET NULL |

**`matched_rules`** — matched rule details, 0..N per event.

| Column | Type | Constraints |
|---|---|---|
| `id` | `bigserial` | PK |
| `log_event_id` | `varchar(64)` | NOT NULL, FK → `log_events.id` ON DELETE CASCADE |
| `rule_id` | `varchar(20)` | NOT NULL |
| `rule_name` | `varchar(255)` | NOT NULL |
| `attack_type` / `category` / `severity` | varchar | nullable |
| `pattern_matched` | `text` | nullable |
| `confidence_score` | `int` | nullable |
| `mitre_technique` | `varchar(20)` | nullable |
| `description` / `mitigation` | `text` | nullable |
| `heuristic` | `boolean` | default `FALSE` |
| `rule_order` | `int` | default 0 — deterministic ranking position |
| — | — | UNIQUE (`log_event_id`, `rule_id`) |

### Alerts

**`alert_rules`** — the alert-rule catalog (stable key for
`triggered_alerts.rule_id`).

| Column | Type | Constraints |
|---|---|---|
| `id` | `bigserial` | PK |
| `name` | `varchar(255)` | NOT NULL |
| `description` | `text` | nullable |
| `category_filter` | `varchar(50)` | nullable |
| `severity_filter` | `varchar(20)` | nullable |
| `threshold_count` | `int` | NOT NULL default 1, CHECK `>= 1` |
| `time_window_minutes` | `int` | NOT NULL default 10, CHECK `>= 1` |
| `action` | `varchar(30)` | default `NOTIFY_SOC`, CHECK in (`NOTIFY_SOC`, `AUTO_BLOCK_IP`, `LOG_ONLY`) |
| `enabled` | `boolean` | default `TRUE` |
| `created_at` | `timestamptz` | default `CURRENT_TIMESTAMP` |
| — | — | UNIQUE (`name`, `category_filter`, `threshold_count`, `time_window_minutes`) |

**`triggered_alerts`** — fired security alerts with a triage workflow.

| Column | Type | Constraints |
|---|---|---|
| `id` | `varchar(64)` | PK |
| `rule_id` | `varchar(64)` | NOT NULL |
| `rule_name` | `varchar(255)` | NOT NULL |
| `severity` | `varchar(20)` | NOT NULL, CHECK in (`BENIGN`…`CRITICAL`) |
| `client_ip` | `varchar(45)` | FK → `ip_threat_profiles.ip` |
| `message` | `text` | NOT NULL |
| `matched_events_count` | `int` | default 1 |
| `status` | `varchar(30)` | default `NEW`, CHECK in (`NEW`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`) |
| `notes` | `text` | nullable |
| `triggered_at` | `timestamptz` | default `CURRENT_TIMESTAMP` |
| `alert_rule_id` | `bigint` | nullable FK → `alert_rules.id` ON DELETE SET NULL |

> **Note:** `alert_rules` and `triggered_alerts` exist in the schema and
> entity layer, but the backend currently has **no service code** writing to
> them — alert behavior is implemented client-side. Wiring a backend-driven
> alerting/analytics API is planned future work.

### Archive

**`log_events_archive`** / **`matched_rules_archive`** — hot/cold split for
retention. Structurally identical to their live counterparts **without**
foreign keys, keeping archival `COPY`-style inserts fast.

---

## Indexes

| Index | Table | Columns | Purpose |
|---|---|---|---|
| `idx_logs_timestamp` | `log_events` | `timestamp DESC` | Time-window scans |
| `idx_logs_category` | `log_events` | `attack_category` | Category drill-downs |
| `idx_logs_ip` | `log_events` | `client_ip` | Per-IP lookups |
| `idx_logs_action` | `log_events` | `waf_action` | Blocked/allowed filters |
| `idx_log_events_ts_cat` | `log_events` | `timestamp DESC, attack_category` | Time-bucketed category aggregation |
| `idx_log_events_ts_action` | `log_events` | `timestamp DESC, waf_action` | Time-bucketed mitigation ratio |
| `idx_log_events_ts_blocked_partial` | `log_events` | `timestamp DESC` **WHERE** `waf_action='BLOCKED' AND attack_category<>'Benign'` | BLOCKED-only dashboard scans |
| `idx_log_events_session` | `log_events` | `ingestion_session_id` | Session → events traversal |
| `idx_ip_status` | `ip_threat_profiles` | `status` | Status filtering |
| `idx_ip_profiles_last_seen` | `ip_threat_profiles` | `last_seen DESC` | Recency ranking |
| `idx_ip_profiles_attack_count` | `ip_threat_profiles` | `attack_count DESC` | Top-attacker queries |
| `idx_ip_profiles_risk_score` | `ip_threat_profiles` | `risk_score DESC` | Risk ranking |
| `idx_triggered_alerts_triggered_at` | `triggered_alerts` | `triggered_at DESC` | Alert listing |
| `idx_matched_rules_rule_id` | `matched_rules` | `rule_id` | Rule-frequency analytics |
| `user_roles_role_id_idx` | `user_roles` | `role_id` | Role lookups |
| `idx_ingestion_sessions_started_at` | `log_ingestion_sessions` | `started_at DESC` | Session audit trail |
| `idx_log_events_archive_ts` | `log_events_archive` | `timestamp DESC` | Archive scans |
| `idx_matched_rules_archive_event` | `matched_rules_archive` | `log_event_id` | Archive joins |

---

## Data flow & lifecycle

```mermaid
flowchart LR
    ING["POST /api/v1/admin/ingest"] --> SESS["log_ingestion_sessions<br/>(RUNNING)"]
    SESS --> EV["log_events<br/>(ON CONFLICT id → dedup)"]
    EV --> MR["matched_rules"]
    EV --> IP["ip_threat_profiles<br/>(upsert only inserted)"]
    SESS -->|"completed"| SESS2["status = COMPLETED/FAILED"]
```

1. An ingestion request creates a session row (`RUNNING`).
2. Each entry is classified, assigned a content-addressed SHA-256 ID, and
   flushed in batched transactions.
3. Inserted events write their `matched_rules` rows and accumulate per-IP
   counters; deduped rows contribute to **nothing**.
4. The session row is finalized with received/persisted/deduped/failed counts
   (`COMPLETED`) or marked `FAILED` on an uncommittable batch.

---

## Retention & archival

`retention_delete_old_log_events(retention_hours integer)` — a single-statement
SQL function that:

1. Archives `log_events` older than the cutoff into `log_events_archive`.
2. Archives their `matched_rules` rows into `matched_rules_archive`.
3. Deletes the archived live rows.

Returns the number of deleted events. Invalid input (`NULL` or `< 1`) archives
nothing. Call it from a scheduler or ops tooling:

```sql
SELECT retention_delete_old_log_events(720);  -- archive everything older than 30 days
```

---

## Performance notes

- Batch inserts use Hibernate JDBC batching (batch size 50, `order_inserts` /
  `order_updates` enabled) layered over explicit JDBC flush batches of
  `SENTINELWATCH_INGEST_BATCH_SIZE` (default 5000) rows per transaction.
- Partial and composite indexes are tuned for the dashboard's time-bucketed,
  category-grouped, BLOCKED-only scans.
- Measured throughput (v2.4.0 QA, local PostgreSQL): **~1.08k events/s** in a
  single 100k-row request; **~5.2k events/s** aggregate across 6 concurrent
  ingestion requests.
