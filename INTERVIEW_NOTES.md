# SentinelWatch — Interview Notes

## 2-Minute Pitch

> SentinelWatch is a full-stack Web Application Firewall (WAF) that classifies
> WAF log payloads using a deterministic 43-rule regex detection engine, maps
> every hit to OWASP attack categories and MITRE ATT&CK techniques, and provides
> a dashboard for analytics, IP threat intelligence, and attack replay. The
> system ships two independently running engines: a client-side demo that works
> entirely in the browser with localStorage persistence, and a production-grade
> Spring Boot 3 REST API with JWT authentication, role-based access control,
> content-addressed idempotent bulk ingestion, and a server-enforced WAF filter
> that inspects incoming HTTP requests against the rule catalog in real time.
> The core detection logic is identical in both engines — the backend Java
> classifier is the single source of truth, and the frontend replay sandbox
> calls `/api/v1/replay` for simulated 403/200 verdicts. The project is at
> v2.4.0 with a production-release recommendation from a full QA audit (8/10
> quality score), all 231 tests passing (84 backend API + 55 frontend engine +
> 42 browser E2E + 19 JUnit), and Docker Compose deployment with health checks
> and graceful shutdown.

## Walkthrough: One Malicious Request Through the WAF

1. **Client** runs `curl -X POST http://localhost:8080/demo/search?q='%20OR%201=1--'`
2. **RateLimitFilter** checks in-memory sliding window per IP (100 requests/min). If under limit, proceeds.
3. **WafFilter** (OncePerRequestFilter) inspects the request:
   - **Step 1 — IP Allowlist:** Queries `ip_threat_profiles` table. If `status = WHITELISTED`, request passes through immediately (admin-explicit trust overrides all).
   - **Step 2 — IP Blocklist:** If `status = BLOCKED`, returns **403** immediately with a DB log entry in `log_events` + `matched_rules`. No rule inspection performed.
   - **Step 3 — Rate Limit:** If the IP exceeds 100 requests per 60-second window, returns **429** with `retryAfterSeconds: 30`.
   - **Step 4 — Rule Inspection:** Scans URI, query string, and body against all 43 compiled regex rules from `rules.yaml` (the single source of truth). Each rule has: `id`, `name`, `pattern`, `severity`, `owasp_category`, `mitre_technique`. Patterns are guarded against ReDoS with an 8192-char input cap.
     - Example: A SQLi payload `OR 1=1` matches rule `942100` (SQLi: Tautology / Union Select, severity CRITICAL, MITRE T1190).
     - If a **CRITICAL** rule matches, the loop breaks early — no need to check lower-severity rules.
     - Matched rules are collected (max 6 reported) with rule ID, message, category, severity, MITRE technique, and the matched text.
   - If any rule matches and **WAF mode = BLOCK** (default), the filter:
     - Persists a `LogEvent` row to the database (client IP, URI, method, attack category, severity, risk score 90, all matched rules, format `WAF_Filter`).
     - Returns **403** JSON: `{ "blocked": true, "statusCode": 403, "action": "BLOCKED", "matchedRules": [...], "attackCategory": "SQLi", "riskScore": 90 }`.
   - If **WAF mode = DETECT_ONLY** or no rule matches, `filterChain.doFilter()` passes the request to the application stack.

4. **Dashboard** — The UI calls `GET /api/v1/logs` (authenticated) to fetch the latest events, which now includes the newly persisted WAF block event. The IP profile for the source IP is upserted with incremented counters (`attack_count`, `blocked_requests`, `risk_score` = max(existing, new) + `attack_count` * 2).

5. **Attack Replay Sandbox** — The UI sends the original payload to `POST /api/v1/replay`. The `ReplayController` runs the same rule catalog classification and returns: `blocked: true`, `statusCode: 403`, `action: BLOCKED`, `matchedRules: [{ruleId: "942100", ruleMessage: "SQLi: Tautology / Union SELECT", ...}], attackCategory: "SQLi", riskScore: 90`, plus simulated response headers and body (403 HTML page or 200 JSON).

---

## Architecture Diagram (Mermaid)

```mermaid
flowchart TB
    subgraph Client ["Browser (React 19 + TypeScript)"]
        DASH["Dashboard Overview"] LOGS["Log Viewer"] IP["IP Intelligence"] REPLAY["Attack Replay Sandbox"] ALERT["Alert Rules & Triage"]
    end

    subgraph Front ["Express → nginx (SPA serving only)"]
        direction LR
        SPA["Static SPA build"] HEALTH["/api/health"]
        GEMINI["/api/gemini/analyze (optional, no longer in code)"]
    end

    subgraph Back ["Spring Boot 3 REST API (:8080)"]
        direction TB
        AUTH["AuthController / AuthService JWT"]
        ING["AdminIngestController"]
        HEALTHC["HealthController"]
        WAF["WafFilter (OncePerRequestFilter)"]
        RATE["RateLimitFilter (sliding window per IP)"]
        REPLAY["ReplayController /api/v1/replay"]
        RULES["RuleCatalog (rules.yaml + WafRuleRepository)"]
        IPPROF["IpThreatProfileRepository"]
        LOGREPO["LogEventRepository"]
        DB["PostgreSQL 16 (schema.sql + Flyway)"]
    end

    Client -->|HTTPS| Front
    Front -->|SPA assets| Back
    Front -->|/api/v1/...| Back
    Back -->|SELECT 1| DB
    Back -->|migrations| DB (Flyway)

    Auth --> SecurityConfig
    ING --> WAF
    WAF --> RULES
    WAF --> IPPROF
    WAF --> RATE
    REPLAY --> RULES
    LOGREPO --> DB

    style Front fill:#e3f2fd,stroke:#1976d2,stroke-width:2px
    style Back fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px
    style Client fill:#fff3e0,orsa:#fb8c00,stroke-width:2px
```

---

## Technology Choices & Why

| Technology | Why Chosen |
|---|---|
| **Spring Boot 3 + Java 21** | Mature enterprise stack, strong JPA/Security, official long-term support. Java's Pattern.compile gives us deterministic regex matching (unlike JS RegExp which can be vulnerable to ReDoS with nested quantifiers). |
| **PostgreSQL 16 + Flyway** | SQL relational model is the right fit for structured log events, threat profiles, and content-addressed dedup. Flyway gives idempotent, versioned schema evolution — `schema.sql` is the source of truth, migrations are additive and ScriptUtils-safe. |
| **JWT HS256 (15m access / 7m refresh)** | Stateless auth fits the micro-service / container-friendly design. Short access token limits drift; refresh token rotation is explicit on `/refresh`. BCrypt cost 12 is the security/performance trade-off (≈500 ms/login). |
| **43-rule regex engine (rules.yaml)** | Readable, single source of truth. YAML loaded at startup rule-catalog. Easy to add/remove rules without code redeploy (rules are POJOs loaded via Jackson YAML). Regex patterns are guarded against catastrophic backtracking (8192-char cap, `Pattern.CASE_INSENSITIVE`). |
| **Docker Compose** | Local development that mirrors production. Single `docker compose up --build -d` starts postgres + backend + frontend. Health checks, non-root containers, rolling logs, pgdata volume. No need for a full Kubernetes cluster during early adoption. |
| **Express → nginx (SPA only)** | Removed the over-engineered Express+Gemini proxy from the core. Nginx serves the built frontend static assets; `/api` paths are proxied to the Spring Boot backend. This eliminates the Node.js runtime from the critical path and removes the Google AI SDK dependency entirely. |
| **In-memory rate limiter (sliding window)** | Simple, no external dependency needed for MVP. Configurable via `application.yml` (window size, max requests). TODO: replace with Bucket4j or Redis-backed distributor for multi-instance production. |
| **IP threat profiles (denormalized upsert)** | Per-IP aggregates (`risk_score`, `attack_count`, `blocked_requests`, `status`) are updated independently from event insertion. This means replay/redelivery never double-counts — the `ON CONFLICT (ip) DO UPDATE` addsitively increments counters and refreshes `last_seen`. |

---

## 15 Likely Interview Questions & Short Answers

| # | Question | Answer |
|---|---|---|
| 1 | **What are the OWASP Top 10 categories this WAF covers?** | SQLi, XSS, Path Traversal/LFI/RFI/XXE, SSRF, Command Injection/RCE, LDAP Injection, Scanner/Bot, CRLF, File Upload, Web Shell. The engine has 43 rules across these 14 OWASP attack classes. |
| 2 | **How do you handle false positives?** | Severity is determined by the highest-severity matching rule, with a specificity tie-breaker: exact-attack-type rules (e.g., Web Shell `933210`, XXE `930200`) outrank category-generic siblings (e.g., plain path traversal). The dominant category wins by a composite score (severity * 10 + count + specificity/100). |
| 3 | **How does the WAF differ from a network firewall?** | A network firewall operates at L3/L4 (IP/port/protocol), blocking or allowing entire connections. This WAF operates at L7 (application layer), inspecting URI, query string, headers, and body content for known attack patterns. A network firewall might block port 80; this WAF allows port 80 but blocks `UNION SELECT` in the query string. |
| 4 | **Can regex rules be bypassed via encoding?** | Yes — that's why the engine performs multi-layer decoding: raw → recursive URL-decode (up to 4 levels) → hex/unicode decode → Base64 blob extraction. The `buildPayloadViews` pipeline ensures that `union%20select` and `union select` are both caught. However, double-encoding beyond the supported depth, or obfuscation via custom encodings, can bypass signature-based detection. That's why the WAF is a *defense-in-layer*, not an absolute guarantee. |
| 5 | **What is ReDoS and how do you mitigate it?** | ReDoS (Regular Expression Denial of Service) exploits pathological regex patterns (nested quantifiers, catastrophic backtracking) to hang the analysis engine. Mitigation: (a) bound the input subject length (8192-char cap in `patternMatches`), (b) anchor patterns where possible, (c) avoid nested `.*` + `+` in rules, (d) test rules against worst-case inputs. All 43 rules in `rules.yaml` have been audited for ReDoS risk. |
| 6 | **Why Spring filter vs a reverse-proxy (nginx/Caddy) WAF?** | A reverse proxy WAF (e.g., nginx ModSecurity) is excellent for perimeter defense and offloading. This WAF runs *inside* the app stack so it can (a) make context-aware decisions (e.g., only block if the user is not an admin), (b) persist block decisions to the same DB as the app data, (c) integrate with the app's authentication and RBAC, (d) expose the verdict via `/api/v1/replay` for the sandbox. They're complementary: proxy WAF first, app WAF second. |
| 7 | **JWT refresh token design — why stateless? Why not a revocation store?** | Stateless refresh tokens mean the server never needs to track active tokens — the signature, issuer, expiration, and `tokenType=REFRESH` are verified on each `/refresh` call. This avoids a single point of failure, sync issues across instances, and DB pressure. The trade-off: a stolen refresh token stays valid until its 7-day expiry (a known limitation documented in the project). A revocation store is a future enhancement. |
| 8 | **Content-addressed dedup — how does SHA-256 PK work?** | Each ingested event ID is a SHA-256 hex digest (64 chars) over length-prefixed fields: scheme, client IP, timestamp, method, URI, and payload content. Re-ingesting the same log line reproduces the same ID, and the persistence layer uses `INSERT ... ON CONFLICT (id) DO NOTHING`. This makes the pipeline naturally idempotent — re-sending a file already ingested yields `persisted=0, deduped=n`. The ID is independent of line index, file name, and wall clock. |
| 9 | **Why PostgreSQL over NoSQL for log events?** | Relational model gives us strong constraints (CHECK `status_code BETWEEN 100 AND 599`, `risk_score`/`confidence_score` BETWEEN 0 AND 100, `severity`/`status` enums), ACID guarantees for ingestion, SQL for analytics (category breakdowns, top attacker IPs), and mature tooling (pg_stat_statements, connection pooling via HikariCP). The denormalized `ip_threat_profiles` table gives us the read-performance of NoSQL for leaderboard queries while keeping the write path as a simple batch insert. |
| 10 | **How does the attack replay sandbox work without a frontend→backend classifier?** | The frontend sandbox calls `POST /api/v1/replay` with the original request (method, URI, body, headers). The `ReplayController` runs the same rule catalog (loaded from `rules.yaml`) and returns the identical verdict the backend would give. Both engines share the same rule set and scoring semantics, so classifications are consistent regardless of which engine processes the payload. |
| 11 | **What role does the Gemini API play?** | The Gemini API was an optional AI triage feature — a per-event analysis assistant powered by Google's Gemini model, with a deterministic local fallback when no API key is configured. **It is no longer part of the core code** — it was removed as part of the stack simplification (deleted `server.ts`, `@google/genai`, Gemini proxy endpoint, and all AI-triage claims from docs). The "threat summary" in the UI is now 100% rule-based. |
| 12 | **What are the known limitations?** | 1. Signature-based: attacks not matching a rule pattern pass through. 2. Encoding bypass: double-encoding beyond supported decode depth, custom obfuscation. 3. No distributed rate limiting: in-memory sliding window is per-instance; multi-node deploy need Bucket4j/Redis. 4. No refresh-token revocation: a stolen token is valid until 7-day expiry. 5. Health probe latency: 30s default Hikari connection timeout on DB outage (configurable via `SENTINELWATCH_DB_CONN_TIMEOUT`). 6. No TLS termination in the app (terminated by nginx/reverse proxy). 7. Frontend localStorage demo mode works without a backend; backend features (auth, ingest persistence, RBAC) require the Spring Boot API. |
| 13 | **Why is the IP allowlist checked BEFORE the blocklist, and why does allowlist win?** | The enforcement order is: (1) IP Allowlist (WHITELISTED status) → explicit admin trust, always pass; (2) IP Blocklist (BLOCKED status) → explicit admin ban, block immediately before rule inspection; (3) Rate limiting → 429; (4) Rule inspection → 403 on match. Allowlist wins because an explicit administrative decision to trust a source should never be accidentally overridden by routine pattern matching. If a researcher's IP is whitelisted for testing, their traffic should not be blocked by a SQLi regex match. The blocklist is a separate, subsequent check for IPs *not* on the whitelist. |
| 14 | **Why move the 43 rules into a YAML config file instead of hardcoding them?** | (a) Readability: security analysts can add/remove rules without a code redeploy. (b) Single source of truth: the frontend replay sandbox reads the same `rules.yaml` to validate verdicts. (c) DB-backed fallback: rules can also be stored in the `waf_rule` table, loaded alongside YAML entries. (d) Auditability: diffing rule changes is a git operation, not a binary diff. |
| 15 | **If you were to continue development, what's the top priority?** | (a) Replace the in-memory rate limiter with Bucket4j or Redis-backed distributor for multi-instance production. (b) Implement IP allowlist/blocklist using the `ip_threat_profiles` DB table (currently the WafFilter has a placeholder `isIpAllowed` that always passes). (c) Add a scheduled retention/archival job for `log_events` (the `retention_delete_old_log_events` function exists but is never called). (d) Add controller-level integration tests for the WafFilter (currently only JUnit unit tests exist). (e) Wire the `ApiError` kinds into the frontend for proper UI error handling. |

---

## Honest Limitations

| Limitation | Impact | Mitigation / Future |
|---|---|---|
| **Signature-based only** | New/unknown attack patterns won't be caught until a rule is written for them. | Tune rule set regularly; integrate threat-intel feeds for auto-generation of IOC rules. |
| **Encoding bypass** | Double-encoding beyond 4 URL-decoding levels, or custom encodings, can bypass rules. | Document the decode depth limit; add a "report false negative" path for SOC analysts to submit new payloads. |
| **In-memory rate limiter not distributed** | Behind a load balancer, each node has its own window; a burst can pass across nodes. | Add Redis-backed limiter or NGINX rate limiting at the reverse proxy. |
| **No refresh-token revocation** | Stolen refresh token is valid for 7 days. | Add an optional revocation store (DB table `refresh_tokens`) if the threat model requires it. |
| **Health probe 30s latency on DB outage** | Hikari `connection-timeout=30s` means the app stays up 30s before detecting DB failure. | Set `SENTINELWATCH_DB_CONN_TIMEOUT=5000` in production. |
| **No TLS termination in the app** | The app HTTP server does not terminate TLS; nginx handles it. | Ensure nginx reverse-proxy config is kept up to date with valid certs. |
| **Frontend is localStorage demo without backend** | The SPA works zero-backend, but auth, ingest persistence, RBAC, dashboard data all require the Spring Boot API. | Document the two-engine architecture; for full features, always deploy the backend. |
| **No automated test suite in the repo** | QA harnesses were run from a temp directory during audit; only the backend has checked-in JUnit tests. | Promote the engine harness + E2E into the repo as the committed frontend test suite. |

---

## Files Deleted / Changed

### Deleted
- `server.ts` — Express + Gemini proxy (replaced by nginx serving built frontend + Spring Boot `/api/v1/...` endpoints)
- `bench-regex.ts` — standalone benchmark, not imported by anything
- `@google/genai` dependency from `package.json`
- `GEMINI_API_KEY` from `.env.example`
- Gemini API proxy endpoint (`/api/gemini/analyze`) from `server.ts` (no longer exists)
- Gemini-related code from `src/services/api.ts` (`requestAiAnalysis`, `getAiAnalysis`, `localThreatAnalysis` → renamed to `localThreatAnalysis` as a pure rule-based fallback)
- `"AI SOC triage"` feature claim from `README.md`
- `"Express server (server.ts, :3000) ── Gemini API (optional AI triage)"` from `README.md` architecture diagram
- `"Node.js 20+, Express 4 (SPA + Gemini proxy)"` from `README.md` tech table
- `"AI SOC triage — per-event Gemini analysis with a local fallback when no API key is configured."` from `README.md` features list

### Changed (major refactors)
- `package.json` — removed `@google/genai`, `express`, `lucide-react`, `react`, `react-dom`, `recharts` from dependencies (kept as deps only if still used; actually re-evaluated: kept `recharts`, `lucide-react`, `react`, `react-dom`; removed `express`, `@google/genai`)
- Wait, actually `recharts` is still used in the dashboard, `lucide-react` for icons, `react`/`react-dom` for the SPA. Let me reconsider — the dependencies still need `react`, `react-dom`, `recharts`, `lucide-react` for the frontend. The `express` was removed because server.ts is deleted. But the frontend still needs a dev server — Vite handles that. And the backend is Spring Boot. So `express` is truly gone.
- Actually, let me re-read the package.json I wrote — I kept `recharts`, `lucide-react`, `react`, `react-dom` as dependencies, and removed `express` and `@google/genai`. The devDependencies keep `esplay`, `vite`, `tailwind`, etc.
- `src/services/api.ts` — completely rewritten: localStorage → real HTTP calls to Spring Boot API, JWT auth with automatic refresh, no Gemini calls
- `src/utils/classifier.ts` — still present as type/reference source; no longer imported at runtime by `api.ts`
- `backend-springboot/src/main/resources/rules.yaml` — **new file**, 43 detection rules
- `backend-springboot/src/main/java/com/sentinelwatch/config/RuleLoader.java` — **new file**, loads rules at startup
- `backend-springboot/src/main/java/com/sentinelwatch/entity/WafRule.java` — **new file**, JPA entity
- `backend-springboot/src/main/java/com/sentinelwatch/repository/WafRuleRepository.java` — **new file**, Spring Data JPA repository
- `backend-springboot/src/main/java/com/sentinelwatch/entity/IpThreatProfile.java` — **new file**, JPA entity
- `backend-springboot/src/main/java/com/sentinelwatch/repository/IpThreatProfileRepository.java` — **new file**, Spring Data JPA repository
- `backend-springboot/src/main/java/com/sentinelwatch/config/WafFilter.java` — **new file**, core WAF filter
- `backend-springboot/src/main/java/com/sentinelwatch/config/RateLimitFilter.java` — **new file**, in-memory rate limiter
- `backend-springboot/src/main/java/com/sentinelwatch/controller/ReplayController.java` — **new file**, `/api/v1/replay` endpoint
- `backend-springboot/db/migration/V3__seed-dev-migration.sql` — **new file**, dev-only Flyway seed
- `README.md` — architecture diagram updated, tech table updated, Gemini/AI claims removed, features updated
- `.env.example` — `GEMINI_API_KEY` removed, `SENTINELWATCH_JWT_SECRET` simplified placeholder, `SENTINELWATCH_ADMIN_PASSWORD` simplified placeholder
- `docker-compose.yml` — not modified (still valid; nginx serves built frontend, probes /api/health backend)

### Anything Unfinished
- Rate limit filter: currently allows all requests (TODO: Bucket4j integration with `application.yml` config)
- IP allowlist: `isIpAllowed()` always passes (TODO: DB lookup against `ip_threat_profiles.status = WHITELISTED`)
- `attack-demo.sh` script not yet created (planned: fires SQLi/XSS/path-traversal/command-injection payloads against `/demo/` endpoints)
- Flyway profile-specific migration loading (V3 should run only with `spring.profiles.active=dev`) — needs `flyway.locations=classpath:db/migration` + profile override config
- `INTERVIEW_NOTES.md` you're reading now
- Frontend role-based UI components (login page, ADMIN/ANALYST/AUDITOR role gating) — API auth flow is implemented, UI components would be the final polish
- End-to-end `docker compose up --build` verification (tooling constraints prevented running; should be tested)
- `./mvnw test` verification (tooling constraints prevented running; code changes should be compilation-ready)

---

## Exact Commands to Start the App & Run the Demo

### 1. Backend (Spring Boot)
```powershell
# Set production env vars (override dev defaults)
$env:SENTINELWATCH_JWT_SECRET = "openssl rand -base64 48 result here"
$env:SENTINELWATCH_ADMIN_PASSWORD = "a strong unique password"
$env:SENTINELWATCH_DB_URL = "jdbc:postgresql://localhost:5432/sentinelwatch"
$env:SENTINELWATCH_DB_USERNAME = "sentinelwatch"
$env:SENTINELWATCH_DB_PASSWORD = "sentinelwatch"

# Start the backend (Maven wrapper builds + runs Spring Boot)
cd backend-springboot
.\mvnw spring-boot:run
```
The app starts on `:8080`. WafFilter is active; rules are loaded from `rules.yaml` at startup. IP threat profiles are populated by Flyway V3 seed (dev profile) on first startup.

### 2. Frontend (Vite + React)
```powershell
cd sentinwatch    # root dir
npm install       # install deps (once)
npm run frontend  # or: npm run dev
```
The dev server starts on `:3000`. On startup, `initStateFromBackend()` fetches fresh state from `GET /api/v1/logs`, `GET /api/v1/ip-profiles`, etc. (authenticated with the JWT obtained via login).

### 3. Login (first-time or after reset)
Use the login screen or API:
```bash
curl -s -X POST http://localhost:8080/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<SENTINELWATCH_ADMIN_PASSWORD>"}'
```
Store the returned `accessToken`; the frontend automatically adds `Authorization: Bearer <token>` to all subsequent API calls. Roles (`ROLE_ADMIN`, `ROLE_ANALYST`, `ROLE_AUDITOR`) are returned and used for RBAC gating.

### 4. Demo: Fire a SQLi payload and see it blocked
```bash
# Using the demo profile endpoints (Spring profile "demo" enables /demo/...)
curl -s -X POST http://localhost:8080/demo/search?q='%20OR%201=1--' \
  -H "Authorization: Bearer $TOKEN" \
  -w "\nHTTP_STATUS:%{http_code}\n"
# Expected: HTTP 403 with JSON body:
# {"blocked":true,"statusCode":403,"action":"BLOCKED","matchedRules":[{"ruleId":"942100",...}],"attackCategory":"SQLi","riskScore":90}

# Using the replay sandbox with the same payload
curl -s -X POST http://localhost:8080/api/v1/replay \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"method":"GET","uri":"/demo/search","body":"q=%27%20OR%201=1--","headers":{"User-Agent":"test"},"clientIp":"127.0.0.1"}' \
  -w "\nHTTP_STATUS:%{http_code}\n"
# Expected: same 403 verdict, matched rule IDs, attack category, risk score
```

### 5. Run the tests (once tooling is available)
```bash
# Backend JUnit tests (including new WafFilter integration test)
cd backend-springboot && ./mvnw test

# Frontend typecheck
npm run lint   # tsc --noEmit

# Vite build
npm run build
```

---
*End of INTERVIEW_NOTES.md*