# SentinelWatch

<div align="center">

**Web Application Firewall Event Analyzer, OWASP Attack Pattern Dashboard & Attack Replay Tool**

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Java](https://img.shields.io/badge/Java-21-orange)](https://www.oracle.com/java/technologies/downloads/)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-3.5-brightgreen)](https://spring.io/projects/spring-boot)
[![React](https://img.shields.io/badge/React-19-61dafb)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-3178c6)](https://www.typescriptlang.org/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-336791)](https://www.postgresql.org/)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ed)](https://www.docker.com/)

</div>

SentinelWatch is a security-operations dashboard that ingests WAF log data,
classifies attack payloads with a 43-rule regex detection engine, and maps
every hit to **OWASP attack categories** and **MITRE ATT&CK techniques**. It
ships as two complementary engines:

- A **fully client-side demo engine** (React 19 + TypeScript) that runs
  entirely in the browser with `localStorage` persistence — no backend
  required.
- A **real backend API** (Java 21 + Spring Boot 3, PostgreSQL) with JWT
  authentication, role-based access control, and validated bulk log
  ingestion for production-scale data.

The client features a live **Attack Replay Sandbox** (evaluate payloads
against the detection engine with simulated WAF verdicts) that queries
the backend `/api/v1/replay` endpoint for verdicts and matched rule IDs.

---

## Features

- **43-rule regex detection engine** across 14 OWASP attack classes — SQLi,
  XSS, Path Traversal/LFI/RFI/XXE, SSRF, Command Injection/RCE, LDAP,
  Scanner/Bot, CRLF, File Upload, Web Shell and more.
- **MITRE ATT&CK technique mapping** on every classification (e.g.
  `T1190` — Exploit Public-Facing Application, `T1059.007` — JavaScript
  Command).
- **Risk scoring** (`0–100`) with severity buckets (`CRITICAL`/`HIGH`/
  `MEDIUM`/`LOW`/`BENIGN`) and deterministic rule ranking.
- **WAF log ingestion** from four formats: JSON array, AWS WAF JSON,
  NGINX/Apache combined log, and ModSecurity/generic.
- **Attack Timeline & Analytics** dashboard with hourly mitigation ratios and
  category breakdowns (Recharts).
- **IP Threat Intelligence** — per-source profiles with risk score, attack
  count, geo/ASN metadata, and block/whitelist lifecycle.
- **Attack Replay Sandbox** — replay payloads against the engine and get
  simulated 403/200 responses with matched rule IDs.
- **Alert Rules & Triage** — threshold-based custom alert rules with
  triggered-alert workflow (new / investigating / resolved / false positive).
- **Threat summary** — per-event deterministic rule-based analysis (no external
  AI required); a local fallback is always available.
- **Production-grade backend** — JWT access/refresh tokens, BCrypt (cost 12),
  RBAC (`ADMIN` / `ANALYST` / `AUDITOR`), idempotent batch ingestion,
  graceful shutdown, health checks, and Docker/CI/CD.

---

## Architecture

```
Browser (React SPA, TypeScript)
   │  classification engine (43 rules, MITRE mapping)
   │  localStorage persistence
   ▼
Express server — SPA serving only (nginx serves built frontend)
   │
   └─── (optional) ──► Spring Boot REST API (:8080)
                          │  JWT auth + RBAC
                          ▼
                       PostgreSQL 16 (schema.sql, Flyway migrations)
```

| Layer | Technology |
|---|---|
| Frontend | React 19, TypeScript 5.8, Vite 6, Tailwind CSS 4, Recharts, lucide-react |
| Frontend server | Vite + React 19 (SPA, built output served by nginx) |
| Backend | Java 21, Spring Boot 3.5, Spring Security 6, Spring Data JPA/JDBC |
| Database | PostgreSQL 16 (`schema.sql` as source of truth, Flyway migrations) |
| Auth | JWT (HS256, 15 min access / 7 day refresh), BCrypt password hashing |
| Delivery | Docker / docker-compose, GitHub Actions CI + GHCR image publish |

See **[ARCHITECTURE.md](ARCHITECTURE.md)** for the full component, auth-flow,
and ingestion-pipeline diagrams.

---

## Repository layout

```
.
├── src/                       # React 19 frontend
│   ├── components/            # Dashboard, Log Viewer, IP Intel, Replay, Alerts, Architecture
│   ├── utils/
│   │   ├── classifier.ts      # 43-rule regex detection engine (MITRE/OWASP mapping)
│   │   └── parser.ts          # WAF log format parsers
│   ├── services/api.ts        # Client-side engine + localStorage persistence
│   ├── data/sampleLogs.ts     # Initial demo dataset
│   └── types.ts               # Shared TypeScript types
├── backend-springboot/        # Java 21 / Spring Boot 3 REST API
│   ├── src/main/java/com/sentinelwatch/
│   │   ├── controller/        # Auth, Ingest, Health controllers
│   │   ├── service/           # LogIngestionService (43-rule engine), AuthService
│   │   ├── security/          # JWT, SecurityConfig, UserDetails
│   │   └── repository/        # Spring Data JPA repositories
│   ├── src/main/resources/    # application.yml, schema.sql, Flyway migrations
│   └── src/test/              # JUnit 5 unit tests
├── server.ts                  # Express: SPA serving + /api/gemini/analyze proxy
├── docker-compose.yml         # postgres + backend + frontend stack
├── deploy/nginx.conf.example  # Reverse-proxy / TLS example
├── .github/workflows/         # CI and GHCR image publish pipelines
├── README.md                  # Project overview (this file)
├── ARCHITECTURE.md / API.md / DATABASE.md / DEPLOYMENT.md
├── CONTRIBUTING.md
└── LICENSE                    # MIT
```

---

## Getting started

### Prerequisites

- **Frontend:** Node.js 20+ and npm
- **Backend:** JDK 21 and Maven (the Maven wrapper is included)
- **Full stack:** Docker with Compose

### Option A — Frontend only (client-side demo, no backend)

The browser engine is fully functional standalone.

```bash
npm install
npm run dev          # http://localhost:3000
```

The Express server also exposes `POST /api/gemini/analyze` for AI triage.
Without a `GEMINI_API_KEY`, the client falls back to a built-in local
analysis.

### Option B — Backend API (Spring Boot)

Requires a reachable PostgreSQL instance; the schema is created
automatically from `schema.sql` on startup.

```powershell
# Windows
$env:SENTINELWATCH_DB_URL="jdbc:postgresql://localhost:5432/sentinelwatch"
$env:SENTINELWATCH_DB_USERNAME="sentinelwatch"
$env:SENTINELWATCH_DB_PASSWORD="sentinelwatch"
cd backend-springboot
.\mvnw.cmd spring-boot:run
```

```bash
# Linux / macOS
SENTINELWATCH_DB_URL=jdbc:postgresql://localhost:5432/sentinelwatch \
SENTINELWATCH_DB_USERNAME=sentinelwatch \
SENTINELWATCH_DB_PASSWORD=sentinelwatch \
./mvnw spring-boot:run
```

Health check: `curl http://localhost:8080/api/health`.

### Option C — Full stack with Docker (recommended)

```bash
cp .env.example .env
docker compose up --build -d
```

Then open **http://localhost:3000** and log in to the backend API
(`POST /api/v1/auth/login`) using `SENTINELWATCH_ADMIN_USERNAME` /
`SENTINELWATCH_ADMIN_PASSWORD` (default `admin` / `ChangeMe123!` — **change in
production**).

The stack runs PostgreSQL 16 with health-gated startup, a non-root backend,
graceful shutdown, and rolling log files under `backend-springboot/logs/`.
Stop with `docker compose down` (add `-v` to also remove the `pgdata`
volume).

> **Production:** always override `SENTINELWATCH_JWT_SECRET`
> (`openssl rand -base64 48`) and `SENTINELWATCH_ADMIN_PASSWORD`, and set
> production database credentials. See **[DEPLOYMENT.md](DEPLOYMENT.md)**.

---

## Environment variables

See `.env.example` for the full template. Key variables:

| Variable | Default | Purpose |
|---|---|---|
| `SENTINELWATCH_JWT_SECRET` | dev-only default | JWT signing secret (≥ 32 bytes) |
| `SENTINELWATCH_ADMIN_USERNAME` | `admin` | Bootstrap admin username |
| `SENTINELWATCH_ADMIN_PASSWORD` | `ChangeMe123!` | Bootstrap admin password |
| `SENTINELWATCH_DB_URL` / `_USERNAME` / `_PASSWORD` | local Postgres | Backend datasource |
| `SENTINELWATCH_PORT` | `8080` | Backend HTTP port |
| `SENTINELWATCH_ACCESS_TOKEN_TTL` | `15m` | JWT access-token lifetime |
| `SENTINELWATCH_REFRESH_TOKEN_TTL` | `7d` | JWT refresh-token lifetime |
| `SENTINELWATCH_INGEST_BATCH_SIZE` | `5000` | Rows per ingest transaction |
| `GEMINI_API_KEY` | empty | AI triage (falls back locally when unset) |
| `APP_URL` | `http://localhost:3000` | Reserved; accepted by compose but not yet consumed by the app |
| `LOG_DIR` / `LOG_LEVEL` | `logs` / `INFO` | Backend logback settings |

---

## API overview

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/api/v1/auth/login` | public | Exchange credentials for access + refresh tokens |
| `POST` | `/api/v1/auth/refresh` | refresh token | Rotate for a new token pair |
| `GET` | `/api/v1/auth/me` | access token | Current user + roles |
| `POST` | `/api/v1/admin/ingest` | ADMIN | Bulk-ingest WAF log events (idempotent) |
| `GET` | `/api/health` | public | Liveness/readiness probe (200 UP / 503 during DB outage) |

The frontend demo engine mirrors these operations client-side via
`src/services/api.ts`; full request/response shapes, validation rules, error
codes, and the JWT/RBAC contract are documented in **[API.md](API.md)**.

---

## Detection engine

The 43-rule engine lives in two places that share the same rule set and
scoring logic:

- **Backend:** `backend-springboot/.../service/LogIngestionService.java`
- **Frontend:** `src/utils/classifier.ts`

Classification is a deterministic pipeline:

1. Multi-layer URL-decode + base64-blob views of `uri`, `queryString`, and
   `requestBody`.
2. Match against 43 regex rules (OWASP CRS-style rule IDs, e.g. `942100` for
   SQLi, `933210` for web shells).
3. Score matches (confidence), rank by specificity for deterministic
   tie-breaking, and dedup by rule.
4. Derive `attackCategory`, `severity`, `riskScore`, and the winning MITRE
   technique.

Payloads are replayed interactively in the **Attack Replay Sandbox** tab.

---

## Testing

| Suite | Count | How to run |
|---|---|---|
| Backend API contract (auth, RBAC, ingest, dedup, scale, concurrency) | 84 | QA harness (see QA_REPORT.md) |
| Frontend client engine | 55 | QA harness (see QA_REPORT.md) |
| Browser E2E (all tabs, upload, replay, persistence) | 42 | Playwright QA harness (see QA_REPORT.md) |
| JUnit unit tests | 19 | `cd backend-springboot && ./mvnw test` |
| Frontend typecheck | — | `npm run lint` |

The current audit (v2.4.0, 2026-07-31) reports **all suites green** with a
production-release recommendation. See **[QA_REPORT.md](QA_REPORT.md)**.

---

## Documentation

| Document | Contents |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | System design, component and data-flow diagrams |
| [API.md](API.md) | REST contracts, DTOs, validation, error codes |
| [DATABASE.md](DATABASE.md) | Schema, entity relationships, indexes |
| [DEPLOYMENT.md](DEPLOYMENT.md) | Local, Docker, production, reverse proxy, troubleshooting |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development workflow and standards |

---

## Roadmap

- Server-side alert evaluation + paginated analytics/read APIs for the
  backend tables (today backend-driven alerting/analytics is not wired).
- Refresh-token revocation store and login/ingest rate limiting.
- Committed frontend test suite (promote the QA harnesses into the repo).
- Additional log formats (Splunk, CloudFront, HAProxy) and CSV export.
- `log_events` retention/archival job.

---

## Contributing

Contributions are welcome. Please read **[CONTRIBUTING.md](CONTRIBUTING.md)**
before opening an issue or pull request.

---

## License

This project is open-source software licensed under the
[MIT License](LICENSE). Copyright (c) 2026 Afzal.
