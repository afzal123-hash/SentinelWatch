# SentinelWatch — Architecture

This document describes the high-level system design, components, and the
core data flows (authentication, log ingestion, classification, and alerting)
for SentinelWatch v2.4.0.

- [High-level overview](#high-level-overview)
- [Repository components](#repository-components)
- [Frontend architecture](#frontend-architecture)
- [Backend architecture](#backend-architecture)
- [Data model](#data-model)
- [Authentication flow](#authentication-flow)
- [Ingestion & classification pipeline](#ingestion--classification-pipeline)
- [Detection engine](#detection-engine)
- [Alerting & reporting](#alerting--reporting)
- [Deployment topology](#deployment-topology)

---

## High-level overview

SentinelWatch ships two independently running engines that share the same
43-rule detection logic:

1. **Client-side demo engine** — a React SPA that classifies and analyzes WAF
   log data entirely in the browser. State is persisted to `localStorage`, so
   the whole product works with zero backend.
2. **Backend REST API** — a Spring Boot service that authenticates users with
   JWT, enforces role-based access control, and bulk-ingests WAF events into
   PostgreSQL with content-addressed idempotent deduplication.

An optional Express server serves the built SPA and proxies AI-analysis
requests to the Gemini API.

```mermaid
flowchart TB
    subgraph User["Analyst / SOC Operator"]
        B["Browser (React SPA)"]
    end

    B -->|"SPA + Gemini proxy"| EX["Express 4 (server.ts) — :3000"]
    EX -->|"POST /api/gemini/analyze (optional)"| GM["Gemini API"]

    subgraph ClientEngine["Client-side engine (in-browser)"]
        CL["classifier.ts — 43-rule engine"]
        LS["localStorage persistence"]
    end

    B --> CL
    B --> LS

    subgraph Backend["Spring Boot REST API — :8080"]
        SEC["SecurityConfig + JWT filter"]
        AUTH["AuthController / AuthService"]
        ING["AdminIngestController"]
        HEALTH["HealthController"]
    end

    B -->|"POST /api/v1/auth/login"| AUTH
    B -->|"POST /api/v1/admin/ingest (JWT, ROLE_ADMIN)"| ING
    B -->|"GET /api/health"| HEALTH

    AUTH --> SEC
    ING --> SEC
    SEC --> USR[("users / roles")]
    ING --> LOG[(PostgreSQL 16<br/>schema.sql + Flyway delta)]

    CL -.->|"same rule set / scoring"| ING
```

The two engines use the **same detection rule set and scoring semantics** —
backend `LogIngestionService.java` and frontend `classifier.ts` both implement
the 43-rule pipeline so verdicts are consistent regardless of which engine
processed the payload.

---

## Repository components

| Path | Role |
|---|---|
| `src/` | React 19 + TypeScript SPA (Vite 6) |
| `src/utils/classifier.ts` | 43-rule regex detection engine (OWASP/MITRE mapping) |
| `src/utils/parser.ts` | WAF log format parsers |
| `src/services/api.ts` | Client-side data layer + `localStorage` persistence |
| `server.ts` | Express server: SPA serving + Gemini proxy + `/api/health` |
| `backend-springboot/` | Java 21 / Spring Boot 3.5 REST API |
| `backend-springboot/db/migration/` | Manual Flyway-style SQL delta for pre-existing DBs |
| `docker-compose.yml` | `postgres` + `backend` + `frontend` stack |
| `deploy/nginx.conf.example` | Reverse proxy / TLS reference |
| `.github/workflows/` | CI and GHCR image-publish pipelines |

---

## Frontend architecture

```mermaid
flowchart LR
    subgraph Components["React components"]
        DASH["DashboardOverview<br/>(Attack Timeline & Analytics)"]
        LOGS["LogViewer<br/>(WAF Log Stream)"]
        IP["IpIntelligence"]
        REPLAY["AttackReplay<br/>(Sandbox)"]
        ALERT["AlertRules & Triage"]
        ARCH["ArchitectureShowcase"]
    end

    API["services/api.ts"]
    CLS["classifier.ts"]
    PARSER["parser.ts"]
    SAMP["data/sampleLogs.ts"]
    STORE[("localStorage<br/>sentinelwatch_*_v1")]

    DASH --> API
    LOGS --> API
    IP --> API
    REPLAY --> CLS
    ALERT --> API
    ARCH --> API

    API --> PARSER
    API --> CLS
    API --> SAMP
    API --> STORE
```

**Application tabs** (header navigation):

| Tab | Purpose |
|---|---|
| Attack Timeline & Analytics | Dashboard: KPI cards, category breakdown, hourly mitigation ratio, top attacker IPs |
| WAF Log Stream | Filterable/searchable log table with payload inspector |
| IP Threat Intelligence | Per-IP profiles, risk scoring, block/whitelist actions |
| Attack Replay Sandbox | Replay a payload against the engine and inspect simulated WAF verdicts |
| Alert Rules & Triage | Threshold-based alert rules and triggered-alert workflow |
| Java 21 & SQL Architecture | Code showcase + live SQL-query console over the in-browser dataset |

### Client data layer (`src/services/api.ts`)

- State is held in memory and mirrored to `localStorage` under keys
  `sentinelwatch_logs_v1`, `sentinelwatch_ips_v1`,
  `sentinelwatch_rules_v1`, `sentinelwatch_alerts_v1`.
- `recalculateIpProfiles()` derives `IpProfile` aggregates from the current
  event set after every mutation (ingest, reset, live simulation).
- Live simulation caps the dataset at 200 events.
- `ApiError` carries a stable `kind` (`validation | storage | network |
  unknown`) so UI code can branch on failure mode.

### Log parsers (`src/utils/parser.ts`)

| Format | Detected by | Notes |
|---|---|---|
| JSON array | `[` first non-whitespace char | Structured WAF events |
| AWS WAF JSON | `"` first char + `webaclId`/`httpRequest` fields | AWS WAF 1.0/2.0 shape |
| NGINX/Apache combined | combined-log regex | Real status codes and `ALLOWED` actions preserved |
| ModSecurity / generic | fallback | Raw line → conservative classification |

---

## Backend architecture

```mermaid
flowchart TB
    subgraph Web["Spring Web"]
        AC["AuthController<br/>/api/v1/auth"]
        IC["AdminIngestController<br/>/api/v1/admin/ingest"]
        HC["HealthController<br/>/api/health"]
    end

    subgraph Security["Spring Security 6"]
        SC["SecurityConfig"]
        JF["JwtAuthenticationFilter"]
        JS["JwtService (HS256)"]
        UDS["UserDetailsServiceImpl"]
    end

    subgraph Services["Service layer"]
        AS["AuthService"]
        LIS["LogIngestionService<br/>43-rule classifier"]
        LPS["LogIngestionPersistenceService<br/>classify → dedup → persist"]
    end

    subgraph Repos["Persistence"]
        UR["UserRepository (JPA)"]
        RR["RoleRepository (JPA)"]
        JR["JdbcLogIngestionRepository (JDBC batch)"]
        AR["LogAnalyticsRepository (native SQL)"]
    end

    subgraph Data["PostgreSQL 16"]
        DB[("schema.sql<br/>11 tables + archive + indexes")]
    end

    AC --> AS
    AS --> UDS
    AS --> JS
    IC --> LPS
    LPS --> LIS
    LPS --> JR
    HC --> JR

    SC -.->|"authorizeHttpRequests"| Web
    JF --> JS
    JR --> DB
    UR --> DB
    RR --> DB
    AR --> DB
```

### Security model

| Concern | Implementation |
|---|---|
| Password hashing | BCrypt, strength 12 (`BCryptPasswordEncoder`) |
| Session | Stateless — no HTTP session, JWT in `Authorization: Bearer` header |
| Access token | HS256, `sub` = username, `iss` = `sentinelwatch`, `tokenType=ACCESS`, TTL 15 min |
| Refresh token | Same signing, `tokenType=REFRESH`, TTL 7 days, rotation on `/refresh` |
| Role claims | `roles` claim (`ROLE_ADMIN`, `ROLE_ANALYST`, `ROLE_AUDITOR`) |
| Route rules | `/api/v1/auth/login`, `/api/v1/auth/refresh`, `/api/health` public; `/api/v1/admin/**` → `ROLE_ADMIN`; `/api/v1/analyst/**` → `ROLE_ADMIN`/`ROLE_ANALYST`; everything else authenticated |
| Error handling | `GlobalExceptionHandler` — `JwtException` → 401, method-not-allowed → 405, unsupported media → 415, validation → 400, no stack-trace leakage |

### Resilience

- **Fail-fast startup** — Hikari `initialization-fail-timeout` (default 1 s)
  aborts boot when PostgreSQL is unreachable instead of retrying forever.
- **Health probe** — `GET /api/health` runs `SELECT 1`; returns `200 UP` or
  `503 DOWN` with a live DB check, and recovers automatically.
- **Graceful shutdown** — `server.shutdown=graceful`, drains in-flight
  requests up to `timeout-per-shutdown-phase` (30 s) before exit.
- **Trusted proxies** — `forward-headers-strategy=native` honors
  `X-Forwarded-For`/`X-Forwarded-Proto` from nginx/Cloud Run.

---

## Data model

Full details in [DATABASE.md](DATABASE.md). The relational core:

```mermaid
erDiagram
    users ||--o{ user_roles : "has"
    roles ||--o{ user_roles : "assigned to"
    log_ingestion_sessions ||--o{ log_events : "ingested by"
    log_events ||--o{ matched_rules : "matched"
    ip_threat_profiles ||--o{ triggered_alerts : "targets"
    alert_rules ||--o{ triggered_alerts : "catalog link"

    users {
        bigserial id PK
        varchar username UK
        varchar email UK
        varchar password_hash
        boolean enabled
    }
    roles {
        bigserial id PK
        varchar name UK
    }
    log_ingestion_sessions {
        uuid id PK
        varchar source
        text filename
        int events_received
        int events_persisted
        int events_deduped
        varchar status
    }
    log_events {
        varchar id PK
        timestamptz timestamp
        varchar client_ip
        varchar http_method
        text uri
        int status_code
        varchar waf_action
        varchar attack_category
        varchar severity
        int risk_score
        varchar mitre_technique
        uuid ingestion_session_id FK
    }
    matched_rules {
        bigserial id PK
        varchar log_event_id FK
        varchar rule_id
        varchar rule_name
        int confidence_score
        int rule_order
    }
    ip_threat_profiles {
        varchar ip PK
        varchar status
        int risk_score
        int attack_count
        int blocked_requests
    }
    alert_rules {
        bigserial id PK
        varchar name
        varchar category_filter
        int threshold_count
        int time_window_minutes
    }
    triggered_alerts {
        varchar id PK
        varchar rule_name
        varchar client_ip FK
        varchar status
    }
```

Note: `log_events` has **no** foreign key to `ip_threat_profiles` by design —
the profile table is a denormalized aggregate upserted from events, so
ingestion stays a pure batch insert plus an independent profile upsert.

---

## Authentication flow

```mermaid
sequenceDiagram
    participant C as Client
    participant AC as AuthController
    participant AS as AuthService
    participant AM as AuthenticationManager
    participant JS as JwtService
    participant DB as PostgreSQL

    C->>AC: POST /api/v1/auth/login {username, password}
    AC->>AS: authenticate(request)
    AS->>AM: authenticate(username, password)
    AM->>DB: load user + BCrypt verify
    DB-->>AM: user + roles
    AM-->>AS: authenticated principal
    AS->>JS: generate access (15m) + refresh (7d)
    JS-->>AS: token pair
    AS-->>AC: AuthResponse {accessToken, refreshToken, tokenType, username, roles, expiresIn}
    AC-->>C: 200

    C->>AC: GET /api/v1/auth/me (Bearer access)
    AC-->>C: 200 {username, email, roles}

    C->>AC: POST /api/v1/auth/refresh {refreshToken}
    AC->>AS: refresh(request)
    AS->>JS: extractRefreshTokenUsername (verify iss/sig/type/exp)
    AS->>JS: issue new pair (rotation)
    AC-->>C: 200 new token pair

    Note over JS: Invalid signature / expired / wrong tokenType /<br/>wrong issuer → JwtException → 401
```

---

## Ingestion & classification pipeline

```mermaid
flowchart LR
    RAW["POST /api/v1/admin/ingest<br/>{source, filename, entries[]}"]
    VAL["Bean Validation<br/>@Size / @Min / @Max / @NotNull"]
    CLS["LogIngestionService.classifyPayload<br/>(43 rules)"]
    ID["IngestionIdGenerator.generate<br/>SHA-256 content-addressed ID"]
    BATCH{"batch of<br/>batchSize rows?"}
    TX["flush: one transaction<br/>insert events → insert matched_rules<br/>→ upsert ip_threat_profiles"]
    SESS["log_ingestion_sessions<br/>RUNNING → COMPLETED/FAILED"]
    DEDUP["INSERT ... ON CONFLICT (id)<br/>DO NOTHING → dedup"]

    RAW --> VAL --> CLS --> ID --> BATCH
    BATCH -->|yes| TX
    BATCH -->|no| DEDUP
    TX --> DEDUP --> SESS
```

Key properties:

- **Content-addressed IDs** — `IngestionIdGenerator` produces a SHA-256 hex
  digest (64 chars) over length-prefixed fields: scheme, client IP, timestamp,
  method, URI and payload. Re-ingesting the same log line reproduces the same
  ID, making the pipeline naturally idempotent via
  `ON CONFLICT (id) DO NOTHING`. The ID is deliberately independent of line
  index, file name and wall clock.
- **Batched transactions** — rows are flushed in `SENTINELWATCH_INGEST_BATCH_SIZE`
  (default 5000) units, each committing its own transaction so a crash mid-file
  keeps everything persisted so far.
- **Per-IP aggregation** — `ip_threat_profiles` is upserted only from events
  that were actually inserted (never from deduped rows), so replay never
  double-counts.
- **Session auditability** — every request creates a `log_ingestion_sessions`
  row tracking received / persisted / deduped / failed counts and status.
- **Unclassifiable entries** are counted as failed and skipped rather than
  aborting the batch.

### Batch ingestion performance (verified in QA, v2.4.0)

| Scenario | Result |
|---|---|
| 100k events, single request | 200 OK, ~92.7 s (~1.08k events/s) |
| 6 × 5k concurrent requests | all 200, exactly 30k rows, ~5.2k events/s aggregate |

---

## Detection engine

The classifier is a deterministic multi-stage pipeline over
`uri + queryString + requestBody`:

```mermaid
flowchart TD
    A["Raw payload"] --> B["Multi-layer URL-decode<br/>+ base64 blob views"]
    B --> C["Match 43 regex rules<br/>(OWASP CRS-style IDs)"]
    C --> D["Confidence scoring"]
    D --> E["Rank by specificity<br/>(deterministic tie-break)"]
    E --> F["Dedup by rule"]
    F --> G["attackCategory + severity + riskScore<br/>+ MITRE technique + rule details"]
```

- Rules are identified by OWASP CRS-style IDs (e.g. `942100` SQLi tautology,
  `933210` web shell, `930100` path traversal) across 14 OWASP attack classes.
- Severity buckets: `CRITICAL / HIGH / MEDIUM / LOW / BENIGN`.
- Risk score `0–100`; the top-scoring category wins and drives the WAF
  verdict in the replay sandbox (`riskScore >= 50` → `BLOCKED`, 403).
- Every classification carries the matched `MITRE ATT&CK` technique (e.g.
  `T1190`, `T1059.007`).

---

## Alerting & reporting

- **Alert rules & triage are implemented client-side.** `AlertRule` objects
  combine a `categoryFilter`, severity filter, `thresholdCount`, and
  `timeWindowMinutes`; matching events produce `TriggeredAlert` rows with a
  workflow status (`NEW → INVESTIGATING → RESOLVED / FALSE_POSITIVE`).
- The backend exposes **auth + ingest + health** endpoints only. The
  `alert_rules`, `triggered_alerts`, and `LogAnalyticsRepository` tables/class
  exist in the database and entity layer, but have **no service code behind
  them** — wiring a backend-driven alerting/analytics API is future work.
- **Reporting** is client-side: the dashboard computes category summaries,
  top attacker IPs, and hourly mitigation ratios (SQL console in the
  Architecture tab mirrors the PostgreSQL aggregate queries), and the log view
  supports Markdown export.

---

## Deployment topology

```mermaid
flowchart LR
    CLI["Client"] -->|"HTTPS :443"| NGINX["nginx (TLS termination)"]
    NGINX --> FE["frontend:3000<br/>(Express + SPA)"]
    NGINX --> BE["backend:8080<br/>(Spring Boot)"]
    BE --> PG[("postgres:5432")]
    FE --> GM["Gemini API"]

    subgraph docker["docker compose (sentinelwatch network)"]
        FE
        BE
        PG
    end
```

- **Docker Compose** wires `postgres:16-alpine`, the backend, and the
  frontend with health-gated startup (`depends_on: condition: service_healthy`),
  non-root containers, memory limits, and a persistent `pgdata` volume.
- **CI** (`.github/workflows/ci.yml`) runs backend tests against a throwaway
  Postgres service, type-checks and builds the frontend, and uploads both
  artifacts.
- **Images** (`.github/workflows/build-images.yml`) publish
  `ghcr.io/<owner>/sentinelwatch-{backend,frontend}:latest` and version tags on
  every push to `main` / `v*` tags.

See **[DEPLOYMENT.md](DEPLOYMENT.md)** for environment variables, production
hardening, and troubleshooting.
