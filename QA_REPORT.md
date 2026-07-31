# SentinelWatch QA Audit Report — v2.4.0-stable

**Audit date:** 2026-07-31
**Artifacts audited:**
- `backend-springboot/` — Spring Boot 3.2 / Java 21 REST API (`sentinelwatch-backend-2.4.0.jar`)
- `src/` (repo root) — React 19 + Vite frontend (client-side WAF demo engine)
- `docker-compose.yml`, `deploy/`, `server.ts` (Express + Gemini proxy)

---

## 1. Executive Summary

A full end-to-end QA pass was executed against a live QA database
(`sentinelwatch_qa` on local PostgreSQL 18) with a real backend boot, a
84-check HTTP API test suite, a 55-check client-engine test harness, a
42-check browser E2E suite (Playwright driving system Edge), the existing
19 JUnit unit tests, a production-bundle smoke test, and DB-outage
resilience testing.

**Result: the application is functionally sound and ready for production
deployment under the conditions listed in §10.**

- Backend API suite: **84/84 passed** (auth, refresh rotation, RBAC, ingest
  validation, classification, dedup/idempotency, 100k scale, concurrency,
  HTTP semantics).
- Frontend engine harness: **55/55 passed**.
- Browser E2E: **42/42 passed** (all tabs, search, AI fallback, payload
  inspector, replay sandbox, upload/ingest, export, reload persistence,
  zero console/HTTP errors).
- JUnit unit tests: **19/19 passed** (JaCoCo now wired into the build).
- Production bundle: boots, serves SPA, JSON 404 for unknown `/api/*`,
  graceful Gemini fallback without a key.
- **5 genuine defects found and fixed during QA** (§8) — 2 backend bugs
  (refresh-token 500, `/me` 401) plus ingest validation gaps, and 3 frontend
  bugs (broken combined-log parser, inconsistent log ordering, wrong page
  title).
- DB outage behaviour verified: fail-fast at startup (by design), health
  `503` during outage, automatic recovery.

**Quality score: 8/10** (§9). **Recommendation: APPROVE for production**
with the deployment requirements in §10.

---

## 2. Scope & Environment

| Item | Value |
|---|---|
| OS / shell | Windows, PowerShell 5.1 |
| Database | PostgreSQL 18 local service, `sentinelwatch_qa` DB, schema auto-created (11 tables) |
| Backend under test | `target/sentinelwatch-backend-2.4.0.jar` on `127.0.0.1:18080` |
| Env overrides used | `SENTINELWATCH_JWT_SECRET`, `SENTINELWATCH_ADMIN_PASSWORD`, DB URL/creds, `SENTINELWATCH_PORT=18080` |
| Test users | `admin` (ROLE_ADMIN), `analyst` (ROLE_ANALYST), `auditor` (ROLE_AUDITOR) — BCrypt-hashed |
| Frontend under test | Vite dev server (E2E) on `:3000`; production bundle on `:3100` |
| Browser | System Microsoft Edge via Playwright (headless, fresh profile per run) |
| Node | v24.11.0; Maven 3.9.16; JDK 21 |

Scope was **verification, bug-finding and fixing genuine defects** — no new
features were added. All fixes were made to the backend API (contract
preserving) and three small frontend correctness fixes.

---

## 3. Methodology & Test Inventory

| Suite | Tooling | Location | Coverage |
|---|---|---|---|
| Backend API (84 checks) | Node `fetch` + `node:crypto` HS256 minting | `C:\Users\afzal\AppData\Local\Temp\opencode\qa\qa-backend-tests.mjs` | auth, refresh, `/me`, RBAC, ingest validation, classification/MITRE, dedup, 100k scale, 6×5k concurrency, 405/415/401 semantics |
| Client engine (55 checks) | esbuild bundle of `src/services/api.ts` + stub `localStorage` | `qa-frontend-engine.mjs` | state, filters, parser, reset, IP status, rules, alerts, replay, live sim cap, AI fallback, persistence |
| Browser E2E (42 checks) | Playwright `playwright-core` + Edge | `qa-frontend-e2e.mjs` | load, tabs, logs search, AI drawer, payload inspector, simulate, IP block, rule creation, replay verdicts, file upload ingest, export download, reload persistence, console/network errors |
| JUnit (19 tests) | Maven Surefire | `backend-springboot/src/test` | `IngestionIdGeneratorTest`, `JwtServiceTest`, `LogIngestionServiceTest` |
| Resilience | psql + HTTP probes | `qa-db-*.ps1` | DB outage → 503, recovery, fail-fast startup |
| Performance | timed HTTP probes | `qa-latency.mjs` | §7 |
| Production smoke | built `dist/server.cjs` on `:3100` | `qa-prod-smoke.ps1` | health, SPA, API 404 JSON, Gemini fallback |

---

## 4. Functional Results

### 4.1 Backend API — 84/84
- **Auth:** login 200 with access+refresh pair, `expiresIn` ≈ 900s, wrong
  password 401 (no detail leak), unknown user 401, missing fields 400,
  malformed JSON 400.
- **Refresh:** valid refresh issues a new pair; tampered / expired / wrong
  type / wrong secret / access-as-refresh all → **401** (was 500 before fix).
- **`/me`:** no token 401, valid token 200 with username + roles, invalid /
  expired access → 401 (was 401-with-valid-token before fix).
- **RBAC:** ingest requires ADMIN (analyst/auditor → 403), `/api/v1/analyst/**`
  allows ADMIN+ANALYST (auditor → 403), forged `ROLE_ADMIN` claim on an
  analyst user → 403, authenticated unknown route → 404, unauthenticated →
  401.
- **Ingest validation:** empty/missing entries, blank fields, null element,
  entries-as-string, `statusCode` 700, `method` >10 chars, `clientIp` >45
  chars, `source` >100 → 400. Invalid timestamps tolerated.
- **Classification:** SQLi, XSS, Path Traversal, Command Injection, SSRF,
  Scanner/Bot, Benign all persisted with correct categories; MITRE ATT&CK
  technique mapped; matched rules persisted; benign produces no rules;
  severity HIGH/CRITICAL populated; IP aggregate correct.
- **Dedup/idempotency:** 25 rows → re-ingest 0 persisted / 25 deduped;
  mixed batch 5 persisted + 10 deduped; DB row count exactly consistent;
  3 sessions, all COMPLETED.
- **Scale:** 100k events in a single request → 200, exactly 100k persisted
  (~92.7s, ~1.08k events/s).
- **Concurrency:** 6 × 5k concurrent requests all 200, each exactly 5000
  persisted, 0 cross-request dedup errors, DB total exactly 30k (5.8s,
  ~5.2k events/s aggregate).
- **HTTP semantics:** GET on `/login` → 405, `text/plain` to JSON endpoint →
  4xx (never 500), health 200 UP with no secrets.

### 4.2 Frontend engine — 55/55
All state, filtering, parsing, reset, IP status updates, alert-rule CRUD,
triggered-alert status, replay blocking/allowing, live-simulation cap
(200), AI fallback, and localStorage persistence behave correctly.

### 4.3 Browser E2E — 42/42
All six tabs render and navigate; log search narrows results; AI analyst
drawer produces a fallback analysis; payload inspector opens/closes;
"Simulate Attack" increments the live count and toasts; IP block updates
status; alert rule creation appears in list; replay sandbox blocks SQLi
(942100 matched, 403) and allows benign (200); file upload ingests a
combined-log line and the IP becomes searchable; Markdown export downloads;
state persists across reload; **zero console errors and zero failed HTTP
responses**.

### 4.4 Unit tests — 19/19
`mvn test` green. JaCoCo added to the build (`pom.xml`) so coverage is now
generated on every `test` run.

---

## 5. Security, Authentication & RBAC Findings

| # | Finding | Status |
|---|---|---|
| 1 | JWT expiry, issuer, signature, token-type and role claims all enforced; forged-role replay rejected | PASS |
| 2 | Refresh-token abuse vectors (tampered/expired/wrong-claim/wrong-secret) → 401, no stack traces leaked | PASS |
| 3 | RBAC separation admin vs analyst vs auditor verified end-to-end | PASS |
| 4 | Login error responses are generic ("Invalid username or password") — no user-enumeration detail | PASS |
| 5 | **Hardcoded dev JWT secret and admin password defaults** in `application.yml`/`docker-compose.yml` (`dev-only-secret-change-me-…`, `ChangeMe123!`). Documented as overridable, but any production deployment that forgets `SENTINELWATCH_JWT_SECRET` / `SENTINELWATCH_ADMIN_PASSWORD` is forgeable and instantly admin-takeoverable | **Must override in prod (§10)** |
| 6 | **No rate limiting / lockout** on `/login` or `/ingest`. BCrypt cost 12 makes each login ≈500 ms (see §7) | Gap — recommend ingress rate limit |
| 7 | **Refresh tokens are stateless JWTs**: rotation issues a new pair but does not server-side invalidate the old token (no revocation store); a stolen refresh token stays valid until 7-day expiry | Known limitation |
| 8 | Frontend "JWT Auth" modal is a **client-side role demo**; it does not call the real backend. The real backend auth is independent and verified in §4.1 | Documented behaviour |
| 9 | Ingest payloads contain no secret material; error responses omit internal details (verified) | PASS |

---

## 6. Resilience & Error Handling

- **DB down at startup:** Hikari `initialization-fail-timeout=1s` → the app
  **fails fast** and does not boot with a half-broken pool (verified with a
  bad-credential instance — clean stack trace, process exits). Container
  orchestrator will crash-loop; `docker-compose` declares a DB healthcheck
  dependency.
- **DB down while running:** health probe returns **503** after Hikari's
  connection timeout, then **recovers automatically** to 200 UP once the
  database accepts connections again (verified live by revoking/re-granting
  DB access and terminating live pool connections).
  - ⚠️ **Observation:** the 503 arrives only after the Hikari
    `connection-timeout` elapses — **30 s** with defaults. This is
    env-configurable (`SENTINELWATCH_DB_CONN_TIMEOUT`); **recommend 5000
    ms** for production so health checks fail fast (§10).
- **HTTP semantics:** method-not-allowed → 405, unsupported media type →
  415, malformed/overflowing input → 400 (all were 500 before the fix in §8).
- **Graceful shutdown:** `SIGTERM`/`SIGINT` drain and force-exit after 15 s
  (`server.ts` and Spring `timeout-per-shutdown-phase: 30s`).

---

## 7. Performance & Resource Observations

| Measurement | Result |
|---|---|
| `GET /api/health` | min 3.4 ms / median 4.8 ms / max 34 ms |
| `POST /api/v1/auth/login` | min 424 ms / median 499 ms / max 545 ms (BCrypt cost 12 — by design) |
| `GET /api/v1/auth/me` | 5.6–11 ms |
| `POST /api/v1/admin/ingest` (50 events) | 41–59 ms |
| Ingest throughput, single request | ~1.08k events/s (100k in ~92.7 s) |
| Ingest throughput, 6 concurrent | ~5.2k events/s aggregate (30k in 5.8 s) |
| Backend RSS (default JVM ergonomics) | ~1.7 GB working set — no `-Xmx` cap in the local run |
| Frontend build | `index` 283 kB (88.3 kB gzip); `DashboardOverview` 421 kB (121.6 kB gzip, Recharts — lazy-loaded); total ~9.6 s build |

Notes:
- BCrypt strength 12 is the deliberate security/performance trade-off
  (≈500 ms/login). Fine for a SOC tool; pair with rate limiting (§5.6).
- The Docker image runs `java $JAVA_OPTS -jar app.jar`, so a heap cap is a
  one-line deploy setting (e.g. `JAVA_OPTS=-Xmx512m -XX:+UseContainerSupport`).
- 100k-row single ingest is the practical ceiling for a one-shot demo load;
  the API also handles the realistic per-request batch sizes (50–5k) with
  comfortable headroom.

---

## 8. Defects Found & Fixed During QA

### Backend (all fixed in `backend-springboot`, rebuild verified 84/84)

| # | Severity | Defect | Evidence (before → after) | Fix |
|---|---|---|---|---|
| B1 | High | Invalid / tampered / expired **refresh tokens returned HTTP 500** instead of 401 (JJWT `JwtException` hit the catch-all handler) | `qa-backend-tests`: 7 refresh checks failed → all 401 | `GlobalExceptionHandler.java`: added `JwtException` → 401 handler |
| B2 | High | `GET /api/v1/auth/me` returned **401 even with a valid token** — `permitAll("/api/v1/auth/**")` skipped the JWT filter for `/me` | `/me` valid-token check failed → 200 | `SecurityConfig.java`: only `login`/`refresh` permitAll; `/me` authenticated; `JwtAuthenticationFilter.shouldNotFilter` now exact-matches only login/refresh; route table javadoc updated |
| B3 | Medium | Ingest validation gaps: `statusCode` 700 hit a DB CHECK → 409, `method`>10 / `clientIp`>45 passed validation, null entry element → 500 | `statusCode 700`/`method>10`/`clientIp>45`/`null element` checks failed → all 400 | `IngestRequest.java` (`List<@NotNull …> entries`) + `IngestLogEntry.java` (`@Size` on method/ip/action/logFormat/uri, `@Min(0)@Max(599)` on statusCode) |
| B4 | Low | Method-not-allowed and unsupported media type returned 500 | `GET /login` 405 check, `text/plain` 4xx check failed → pass | `GlobalExceptionHandler.java`: `HttpRequestMethodNotSupportedException` → 405, `HttpMediaTypeNotSupportedException` → 415 |
| B5 | Info | No coverage instrumentation in the build | — | Added `jacoco-maven-plugin` 0.8.12 to `pom.xml` (unit coverage now generated per `mvn test`) |

### Frontend (fixed, verified 55/55 engine + 42/42 E2E + `npm run lint` clean)

| # | Severity | Defect | Evidence | Fix |
|---|---|---|---|---|
| F1 | Medium | **NGINX/Apache combined-log lines never parsed.** Regex used `(\A-Z+)?` (a literal `A-Z+` in JS, not a method group), so every combined line fell through to the generic parser — real status codes lost (always 403), benign requests mislabelled BLOCKED, format misreported as ModSecurity | `parser-probe`: `/health` 200 line ingested as 403/BLOCKED, `logFormat: ModSecurity` | `src/utils/parser.ts:178`: `(\A-Z+)?` → `([A-Z]+)?`; regression checks assert `NGINX_Combined` format, real status 200, action ALLOWED |
| F2 | Low | `api.getLogs()` returned **unsorted** results when called without filters but sorted when filtered (the dashboard/export consumed raw order while the log view was sorted) | engine "logs sorted newest first" failed → pass | `src/services/api.ts`: shared `sortNewestFirst` applied on both paths |
| F3 | Low | Browser tab title was leftover boilerplate **"My Google AI Studio App"** | E2E title check failed | `index.html`: `<title>SentinelWatch - WAF Event Analyzer & SOC Threat Intelligence</title>` |

---

## 9. Known Limitations & Residual Risks (not fixed)

1. **No server-side token revocation** — stateless refresh tokens (§5.7).
2. **No rate limiting / lockout** on auth or ingest (§5.6).
3. **Frontend is a self-contained localStorage demo.** The real backend
   exposes auth + ingest + health only. Backend tables `alert_rules`,
   `triggered_alerts`, and the `LogAnalyticsRepository` have **no service
   code behind them** (dead code); alert/analytics behaviour lives entirely
   client-side. If a backend-driven alerting/analytics API is a product
   requirement, that is future work, not a regression.
4. **Health probe latency on DB outage** defaults to 30 s (Hikari
   connection timeout) — fix via `SENTINELWATCH_DB_CONN_TIMEOUT=5000`.
5. **Prod secrets have dev defaults** — must be overridden (§10).
6. **No committed automated test suite** for the frontend (QA harnesses were
   run from the temp directory); only the backend has checked-in JUnit tests.
   Recommend promoting the engine harness + E2E into the repo.
7. **localStorage quota**: live simulation is capped at 200 events, but
   arbitrary file ingestion is unbounded and will silently stop persisting
   past ~5 MB (engine already swallows quota errors — safe but silent).
8. **Backend ingestion is write-only** — there is no paginated read API for
   `log_events`; the DB-backed engine is not browsable via REST yet.
9. **100k single-request ingest** took ~93 s; a very large production
   backfill should be batched.

---

## 10. Quality Score & Production Release Recommendation

### Quality score: 8/10

| Dimension | Score | Notes |
|---|---|---|
| Functional correctness | 9/10 | All suites green after fixes |
| Security / auth | 8/10 | Solid RBAC/JWT; gaps: revocation, rate limiting, prod secrets |
| Resilience | 8/10 | Fail-fast + auto-recovery verified; health latency caveat |
| Performance | 8/10 | Good headroom; heap cap and login rate limit advised |
| Test coverage | 7/10 | 19 JUnit (40% line / 46% instruction; service 66%, ingest 89%); controllers/exception paths covered by the API suite; no committed frontend tests |
| Documentation / operability | 8/10 | `.env.example`, compose healthchecks, graceful shutdown documented |

### Recommendation: **APPROVE for production deployment**

Release-blocking requirements (must be set in the deployed environment):

1. `SENTINELWATCH_JWT_SECRET` — generate with `openssl rand -base64 48`
   (never the dev default).
2. `SENTINELWATCH_ADMIN_PASSWORD` — strong, unique bootstrap password.
3. Production DB credentials via `SENTINELWATCH_DB_*`.
4. `SENTINELWATCH_DB_CONN_TIMEOUT=5000` for fast health-failure detection.

Strongly recommended before wide rollout:

5. Cap JVM heap via `JAVA_OPTS` (e.g. `-Xmx512m -XX:+UseContainerSupport`).
6. Ingress rate limiting on `/api/v1/auth/login` and `/api/v1/admin/ingest`.
7. Promote the QA engine + E2E harnesses into the repo as the committed
   frontend test suite, and add controller-level backend integration tests
   (raise unit coverage toward 60%+).
8. Optionally prune `log_events` retention (no retention job today).

### Reproduce

```powershell
# Backend (against a fresh sentinelwatch_qa DB)
$env:SENTINELWATCH_PORT="18080"
$env:SENTINELWATCH_DB_URL="jdbc:postgresql://localhost:5432/sentinelwatch_qa"
$env:SENTINELWATCH_JWT_SECRET="<64-hex-secret>"
$env:SENTINELWATCH_ADMIN_PASSWORD="<strong-password>"
mvn -q package
java -jar target/sentinelwatch-backend-2.4.0.jar
node qa-backend-tests.mjs            # 84/84
node qa-frontend-engine.mjs          # 55/55
node qa-frontend-e2e.mjs             # 42/42 (frontend on :3000)
mvn test                             # 19/19 + JaCoCo report
```

All QA tooling referenced above lives in `C:\Users\afzal\AppData\Local\Temp\opencode\qa\`.
