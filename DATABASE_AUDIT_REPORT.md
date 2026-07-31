# SentinelWatch Database Audit Report

**Audit scope:** PostgreSQL layer of the Spring Boot backend (`D:\sentinelwatch\backend-springboot`)
**Target:** High-volume WAF log ingestion + analytics on PostgreSQL 18.4 (`localhost:5432`)
**Date:** 2026-07-31
**Status:** Audit performed, schema remediated, and the full ingest pipeline verified end-to-end against a live PostgreSQL instance (login → batch ingest → dedup → profile aggregation).

---

## 1. Database Issues Found

| # | Severity | Issue | Resolution |
|---|----------|-------|------------|
| 1 | **Critical (boot-breaking)** | `schema.sql` used `DO $$ ... $$` anonymous blocks. Spring Boot's `ScriptUtils` splits on `;` and **truncated every DO block**, producing `Unterminated dollar quote` at startup. The app could not boot against a clean database. | `schema.sql` rewritten to be fully ScriptUtils-parseable: single self-contained statements only (inline named constraints, `CREATE OR REPLACE FUNCTION` with a single-statement body). DO-block-dependent FK/CHECK adds moved to `db/migration/V2__scale_ingestion.sql` (applied via psql). Verified by a full clean boot. |
| 2 | **Critical (boot-breaking)** | `retention_delete_old_log_events(retention_hours integer)` declared `RETURNS bigint` but ended in a bare `DELETE`. PostgreSQL rejects SQL-language functions whose final statement is not `SELECT` or DML `RETURNING` (`return type mismatch ... final statement must be SELECT or INSERT/UPDATE/DELETE/MERGE RETURNING`). | Rewritten to a single `WITH` statement: archive + delete CTEs with `RETURNING`, final `SELECT COUNT(*)::bigint`. |
| 3 | **High (design error)** | `log_events.client_ip` had a foreign key to `ip_threat_profiles(ip)`. Direction is wrong: profiles are a **denormalized aggregate upserted from** events, so the FK forced an upsert-before-insert ordering and a failed profile upsert could orphan or drop events. | FK dropped (`DROP CONSTRAINT IF EXISTS log_events_client_ip_fkey`, user-approved). Ingestion is now a pure batch insert + independent profile upsert. |
| 4 | **High (schema drift)** | The live legacy DB `sentinelwatch_db` contained tables the app never used (`alerts`, `audit_logs`, `investigation_notes`, `refresh_tokens`) and lacked the app's actual model (`roles`, `users`, `user_roles`, `ip_threat_profiles`, `log_events`, `triggered_alerts`). Schema and codebase had diverged. | Fresh `sentinelwatch` DB created matching the entity model exactly; `schema.sql` is the single source of truth; V2 migration brings old DBs to parity. |
| 5 | **Medium (data integrity)** | Re-ingesting the same log file produced duplicate rows — no dedup strategy existed at the persistence layer. | Content-addressed deterministic IDs (`SHA-256` over scheme/clientIp/timestamp/method/uri/content → 64-char PK) + `INSERT ... ON CONFLICT (id) DO NOTHING`. Verified: re-sending a payload yields `persisted=0, deduped=3`. |
| 6 | **Medium (integrity)** | `matched_rules` had no uniqueness guarantee per event/rule → duplicate rule rows on retry. | `UNIQUE (log_event_id, rule_id)` + `ON CONFLICT DO NOTHING`. |
| 7 | **Medium (completeness)** | The classifier already derives `attack_type`, `confidence_score`, and `mitre_technique` at parse time, but these were never persisted on `log_events`. No linkage existed between a batch of logs and its ingestion session. | New columns `attack_type`, `confidence_score`, `mitre_technique`, `ingestion_session_id` (UUID FK → `log_ingestion_sessions(id) ON DELETE SET NULL`); added by `ALTER ... ADD COLUMN IF NOT EXISTS` on old DBs. |
| 8 | **Low (validation)** | Numeric/enum columns had no range guards → out-of-band values could silently enter analytics. | Inline `CHECK` constraints: `status_code BETWEEN 100 AND 599`, `risk_score`/`confidence_score BETWEEN 0 AND 100`, `severity`/`status` enum checks on `log_events`, `triggered_alerts`, `alert_rules`, `ip_threat_profiles`, `log_ingestion_sessions`. |
| 9 | **Low (ops)** | No batch traceability: an admin ingest of 100k lines had no record of what ran, when, and with how much dedup/failure. | `log_ingestion_sessions` with `status` lifecycle (`RUNNING → COMPLETED/FAILED`) and `events_received/persisted/deduped/failed` counters. |
| 10 | **Low (security)** | Bootstrap admin ships with a known default password (`ChangeMe123!`). | Documented in technical debt; `DataInitializer` logs a rotation warning on every boot. |

---

## 2. Schema Improvements

- **Single source of truth**: `src/main/resources/schema.sql` is now a fully idempotent, additive, ScriptUtils-safe script (`CREATE TABLE IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS`, `DROP CONSTRAINT IF EXISTS`, `CREATE INDEX IF NOT EXISTS`). Safe to run on every boot against a fresh or pre-existing DB.
- **New tables added** for ingestion and analytics:
  - `log_ingestion_sessions` — batch traceability / idempotent reprocessing.
  - `matched_rules` — 0..N classifier rule matches per event (FK → `log_events`, `ON DELETE CASCADE`, `UNIQUE (log_event_id, rule_id)`).
  - `alert_rules` — stable alert-rule catalog backing `triggered_alerts.rule_id` (dedupe key + threshold/window/action CHECKs).
  - `log_events_archive`, `matched_rules_archive` — hot/cold split for retention (no FKs keeps `COPY` fast).
- **`log_events` enriched** with classifier output (`attack_type`, `confidence_score`, `mitre_technique`) and `ingestion_session_id`.
- **`triggered_alerts`** gained nullable `alert_rule_id` → `alert_rules(id) ON DELETE SET NULL`.
- **Migration path for pre-existing deployments**: `db/migration/V2__scale_ingestion.sql` (psql, guarded/rerunnable) adds the same tables/columns/function/indexes plus the DO-block FK/CHECK constraints that ScriptUtils cannot parse.

---

## 3. Indexes Added or Optimized

**`log_events` (hot table)**
- `idx_logs_timestamp` (`timestamp DESC`) — time-window scans.
- `idx_logs_category` (`attack_category`) — category drill-down.
- `idx_logs_ip` (`client_ip`) — per-IP lookups.
- `idx_logs_action` (`waf_action`) — allowed/blocked filtering.
- `idx_log_events_ts_cat` (`timestamp DESC, attack_category`) — time-bucketed category analytics in one index.
- `idx_log_events_ts_action` (`timestamp DESC, waf_action`) — time-bucketed action analytics.
- `idx_log_events_ts_blocked_partial` — **partial index** `WHERE waf_action = 'BLOCKED' AND attack_category <> 'Benign'`, so blocked-only dashboard scans touch a fraction of the table.
- `idx_log_events_session` (`ingestion_session_id`) — session → events traversal.

**`ip_threat_profiles`**
- `idx_ip_status` (`status`), `idx_ip_profiles_last_seen` (`last_seen DESC`), `idx_ip_profiles_attack_count` (`attack_count DESC`), `idx_ip_profiles_risk_score` (`risk_score DESC`) — threat leaderboard ordering.

**Others**
- `idx_triggered_alerts_triggered_at` (`triggered_at DESC`), `idx_matched_rules_rule_id` (`rule_id`), `user_roles_role_id_idx` (`role_id`), `idx_ingestion_sessions_started_at` (`started_at DESC`), archive timestamp/event indexes.

---

## 4. Query Optimizations

- **`LogAnalyticsRepository.getCategoryThreatAnalyticsSummary`**: added a time-bounded overload `(Instant start, Instant end)` so dashboard queries scan only the requested window, served by the composite `(timestamp, attack_category)` index instead of a full-table aggregate.
- **`LogAnalyticsRepository.getTopAttackingIpProfiles`**: rewritten from a per-query `log_events` aggregation to reading the denormalized `ip_threat_profiles` counters (`attack_count`, `blocked_requests`), same output shape (`ip, country, isp, riskScore, totalAttacks, totalBlocked`). Top-attacker queries are now O(rows in profiles) with an index-backed `ORDER BY attack_count DESC`, independent of `log_events` volume.
- **Retention**: a single `WITH` statement archives `log_events` → `log_events_archive` (and matching `matched_rules`), then deletes, all under one shared cutoff snapshot; returns the archived count. `retention_hours < 1` is a no-op guard.

---

## 5. Performance Improvements

- **Batched JDBC persistence** (`JdbcLogIngestionRepository`) with `INSERT ... ON CONFLICT` statements; batch size configurable via `sentinelwatch.ingest.batch-size` (default 5000, env `SENTINELWATCH_INGEST_BATCH_SIZE`).
- **Per-batch transactions** (`LogIngestionPersistenceService`): events → inserted-only matched rules → aggregated IP profile upserts flushed per batch; a failing batch leaves no partial state and the session is marked `FAILED`.
- **Aggregation-in-memory**: per-batch `ProfileAccumulator` reduces many events into one `ON CONFLICT (ip) DO UPDATE` upsert (additive counters, greatest risk, latest `last_seen`) — no row-per-event update on `ip_threat_profiles`.
- **Idempotent dedup via PK conflicts** — re-delivered files cost only a failed unique-index probe per row, not a query.
- **Measured:** 50-entry batch round-trip **115 ms** end-to-end (HTTP → classify → persist); re-ingest fully deduped. Full pipeline verified on live PostgreSQL (login, ingest, dedup, profile counters exact to the entry).

---

## 6. Data Integrity Improvements

- Deterministic content-addressed PKs + `ON CONFLICT (id) DO NOTHING` → no duplicate events on retry or concurrent delivery.
- `matched_rules` `UNIQUE (log_event_id, rule_id)` + `ON CONFLICT DO NOTHING` → no duplicate rule rows.
- `ip_threat_profiles` `ON CONFLICT (ip) DO UPDATE` → counters strictly additive, risk monotone up to 100, `last_seen` refreshed; never creates duplicate or stale-reset profiles.
- Explicit FK semantics: `matched_rules` cascade-deletes with its event; `ingestion_session_id` `SET NULL` if a session is purged; `alert_rule_id` `SET NULL` if a catalog rule is removed.
- CHECK constraints bound all numeric risk/severity/status domains at the database layer.
- Retention archives before deleting; the hot/cold split means purging old events never destroys forensic detail.

---

## 7. Remaining Technical Debt

- **No retention scheduler yet** — `retention_delete_old_log_events(retention_hours)` is defined and correct but nothing calls it on a cron; wire it to a scheduled job/ops tooling.
- **No partitioning** on `log_events` — the index + archive split covers moderate volume; for very high ingest rates, declarative partition-by-range (month) on `timestamp` is the next step.
- **`LogAnalyticsRepository` old projections are still unused** — no analytics/alert controllers exist yet, so the optimized queries are exercised only by tests/ops until the API layer lands.
- **Frontend is fully localStorage-backed** (`src/services/api.ts`) — the backend DB remains unintegrated with the UI.
- **V2 migration is manual (psql)** — the project has no Flyway/Liquibase; `schema.sql` guarantees fresh DBs, but a pre-existing DB needs a one-time manual migration.
- **Default admin password** `ChangeMe123!` must be rotated in any non-dev deployment (startup log warns).
- **Profile rebuild path** — `ip_threat_profiles` is denormalized; if counters ever drift, a rebuild job from `log_events` is needed (not yet written).
- **No refresh-token/audit persistence** in this backend (the legacy DB referenced `refresh_tokens`/`audit_logs`; not implemented here).

---

## 8. Overall Database Quality Score

**7 / 10**

**What earned the score:** the schema is now idempotent, ScriptUtils-safe, and boot-verified against live PostgreSQL; ingestion is batched, transactional, content-addressed for dedup, and aggregated into denormalized profile counters; the analytics queries and indexes are aligned to time-window dashboard access patterns; data integrity (FKs, CHECKs, upserts, archive-before-delete) is enforced at the database rather than the app layer.

**What kept it from higher:** the two production-boot defects (DO-block parsing, function return-type mismatch) demonstrate the schema was not previously exercised end-to-end; retention has no scheduler; `log_events` is not yet partitioned; parts of the analytics surface remain unimplemented; and the manual (non-Flyway) migration path plus a hardcoded bootstrap admin password need production attention.
