# SentinelWatch — Deployment

This document covers running SentinelWatch locally, in Docker, and in
production: prerequisites, environment variables, hardening, reverse-proxy/TLS,
CI/CD, and troubleshooting.

- [Deployment options](#deployment-options)
- [Prerequisites](#prerequisites)
- [Option 1 — Local development](#option-1--local-development)
- [Option 2 — Docker Compose (full stack)](#option-2--docker-compose-full-stack)
- [Option 3 — Bare metal / VM](#option-3--bare-metal--vm)
- [Environment variables](#environment-variables)
- [Production hardening](#production-hardening)
- [Reverse proxy & TLS](#reverse-proxy--tls)
- [CI / CD](#ci--cd)
- [Health checks & orchestration](#health-checks--orchestration)
- [Troubleshooting](#troubleshooting)

---

## Deployment options

| Option | Use when | Services |
|---|---|---|
| Local development | Daily work, browser-only demo | Frontend only, or frontend + backend + Postgres |
| Docker Compose | Self-hosted, reproducible stack | `postgres` + `backend` + `frontend` |
| Bare metal / VM | Existing infra without containers | Java 21 process + Node process + Postgres |
| CI / CD | Automation | GitHub Actions CI + GHCR images |

All container images are multi-stage, run as **non-root users**, and include
**health checks**.

---

## Prerequisites

- **Frontend:** Node.js 20+ and npm
- **Backend:** JDK 21 and Maven (Maven wrapper included in
  `backend-springboot/`)
- **Database:** PostgreSQL 14+ (schema uses `gen_random_uuid()`, `BIGSERIAL`,
  `timestamptz`; tested against 16 and 18)
- **Containers:** Docker with Compose (Docker Desktop or a Linux host)

---

## Option 1 — Local development

### Frontend only (client-side demo)

The entire threat-analysis product works without any backend — state is kept
in the browser (`localStorage`).

```bash
npm install
npm run dev        # http://localhost:3000
```

`npm run dev` starts `server.ts`, which serves the Vite dev server (HMR) plus:

- `GET /api/health` — frontend liveness probe
- `POST /api/gemini/analyze` — AI triage via Gemini (falls back to the local
  engine without `GEMINI_API_KEY`)
- `GET /api/ip-enrich/:ip` — IP geolocation enrichment proxy to `ip-api.com`

### Frontend + backend

Start a PostgreSQL instance (or use Docker for just the DB):

```bash
docker run --name sentinelwatch-db -e POSTGRES_DB=sentinelwatch \
  -e POSTGRES_USER=sentinelwatch -e POSTGRES_PASSWORD=sentinelwatch \
  -p 5432:5432 -d postgres:16-alpine
```

Then run the backend:

```powershell
# PowerShell (Windows)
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

The backend listens on `:8080` (override with `SENTINELWATCH_PORT`). The schema
auto-initializes from `schema.sql` on startup. Verify:

```bash
curl http://localhost:8080/api/health   # {"status":"UP",...}
```

Build a runnable jar (also runs the 19 JUnit tests):

```bash
cd backend-springboot
./mvnw package
java -jar target/sentinelwatch-backend-2.4.0.jar
```

---

## Option 2 — Docker Compose (full stack)

The recommended path for a self-hosted deployment.

```bash
cp .env.example .env     # then edit secrets (see Production hardening)
docker compose up --build -d
```

Services:

| Service | Image | Exposed port | Health check |
|---|---|---|---|
| `db` | `postgres:16-alpine` | `5433` → `5432` (avoid local Postgres collisions) | `pg_isready` |
| `backend` | built from `backend-springboot/Dockerfile` | `8080` → `8080` | `curl /api/health` |
| `frontend` | built from `Dockerfile` | `3000` → `3000` | `wget /api/health` |

Behavior worth knowing:

- **Startup ordering is health-gated** — `backend` waits for `db` to be
  `service_healthy`, so the backend's fail-fast DB check does not abort a
  legitimate cold start.
- **Data persists** in the named `pgdata` volume. `docker compose down` keeps
  it; `docker compose down -v` removes it.
- **Logs:** backend writes rolling files under `LOG_DIR` (mounted as
  `/app/logs` in the container, which is a directory in the image by default).
- **Non-root + hardened:** `no-new-privileges:true`, explicit memory limits
  (512M db / 768M backend / 512M frontend), non-root users in both images.

Open **http://localhost:3000**. The default login is
`admin` / `ChangeMe123!` (`SENTINELWATCH_ADMIN_USERNAME` /
`SENTINELWATCH_ADMIN_PASSWORD`) — change it for anything non-local.

---

## Option 3 — Bare metal / VM

### Backend (Java 21)

```bash
cd backend-springboot
./mvnw package
java $JAVA_OPTS -jar target/sentinelwatch-backend-2.4.0.jar
```

Configuration is environment-driven — see the variable table below. Requires a
reachable PostgreSQL; the schema auto-initializes.

### Frontend (Node)

```bash
npm ci && npm run build
NODE_ENV=production PORT=3000 node dist/server.cjs
```

Production mode serves the built SPA from `dist/` (unknown `/api/*` routes
return JSON 404; unknown non-API routes fall back to the SPA). Graceful
shutdown drains in-flight requests and force-exits after 15 s.

---

## Environment variables

### Frontend (`server.ts`)

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `3000` | HTTP port |
| `NODE_ENV` | — | `production` serves the built SPA instead of Vite middleware |
| `GEMINI_API_KEY` | empty | Enables AI SOC triage; without it the client uses the local fallback |
| `MAX_BODY_SIZE` | `5mb` | JSON body limit for Express |

`APP_URL` is accepted by the compose stack (documented as the public URL) but
is not currently referenced by the frontend code.

### Backend (`application.yml` / compose)

| Variable | Default | Purpose |
|---|---|---|
| `SENTINELWATCH_PORT` | `8080` | HTTP port |
| `SENTINELWATCH_DB_URL` | `jdbc:postgresql://localhost:5432/sentinelwatch` | JDBC URL |
| `SENTINELWATCH_DB_USERNAME` / `SENTINELWATCH_DB_PASSWORD` | `sentinelwatch` | DB credentials |
| `SENTINELWATCH_DB_POOL_SIZE` | `10` | Hikari max pool size |
| `SENTINELWATCH_DB_POOL_MIN_IDLE` | `2` | Hikari min idle |
| `SENTINELWATCH_DB_CONN_TIMEOUT` | `30000` | Hikari connection timeout (ms) — see hardening |
| `SENTINELWATCH_DB_INIT_FAIL_TIMEOUT` | `1000` | Fail-fast startup when DB is unreachable (ms) |
| `SENTINELWATCH_JWT_SECRET` | dev-only default | HS256 signing secret, **min 32 bytes** |
| `SENTINELWATCH_JWT_ISSUER` | `sentinelwatch` | JWT `iss` claim |
| `SENTINELWATCH_ACCESS_TOKEN_TTL` | `15m` | Access-token lifetime |
| `SENTINELWATCH_REFRESH_TOKEN_TTL` | `7d` | Refresh-token lifetime |
| `SENTINELWATCH_ADMIN_USERNAME` | `admin` | Bootstrap admin username |
| `SENTINELWATCH_ADMIN_PASSWORD` | `ChangeMe123!` | Bootstrap admin password |
| `SENTINELWATCH_INGEST_BATCH_SIZE` | `5000` | Rows per ingest transaction |
| `SENTINELWATCH_SHUTDOWN` | `graceful` | Graceful shutdown on SIGTERM |
| `SENTINELWATCH_SHUTDOWN_TIMEOUT` | `30s` | Drain time before exit |
| `SENTINELWATCH_FORWARD_HEADERS` | `native` | Honor `X-Forwarded-For/Proto` from a trusted proxy |
| `LOG_DIR` | `logs` | Rolling log file directory |
| `LOG_LEVEL` | `INFO` | Backend log level |
| `JAVA_OPTS` | `-XX:MaxRAMPercentage=75.0 -XX:+ExitOnOutOfMemoryError` | JVM flags (image default) |

### PostgreSQL (compose only)

| Variable | Default | Purpose |
|---|---|---|
| `POSTGRES_DB` | `sentinelwatch` | Database name |
| `POSTGRES_USER` | `sentinelwatch` | DB user |
| `POSTGRES_PASSWORD` | `sentinelwatch` | DB password |
| `POSTGRES_PORT` | `5433` | Host port for the DB |

---

## Production hardening

The v2.4.0 QA audit (see [QA_REPORT.md](QA_REPORT.md)) lists these as
**release-blocking** for any non-local deployment:

1. **`SENTINELWATCH_JWT_SECRET`** — must be a random value ≥ 32 bytes. The dev
   default `dev-only-secret-change-me-…` makes all tokens forgeable.
   ```bash
   openssl rand -base64 48
   ```
2. **`SENTINELWATCH_ADMIN_PASSWORD`** — strong, unique bootstrap password (the
   default `ChangeMe123!` allows instant admin takeover).
3. **Production DB credentials** — never the `sentinelwatch/sentinelwatch`
   defaults.
4. **`SENTINELWATCH_DB_CONN_TIMEOUT=5000`** — the default 30 s health latency
   during a DB outage delays load-balancer draining; 5 s is recommended so
   `GET /api/health` returns 503 fast.

Strongly recommended before wide rollout:

5. **Cap the JVM heap** — the image runs `java $JAVA_OPTS -jar app.jar`;
   set e.g. `JAVA_OPTS=-Xmx512m -XX:+UseContainerSupport`.
6. **Rate limiting** — there is no built-in login/ingest rate limit or lockout.
   Add ingress-level limiting (nginx `limit_req`, Cloud Armor, etc.) on
   `/api/v1/auth/login` and `/api/v1/admin/ingest`. BCrypt cost 12 already
   makes each login ≈500 ms.
7. **HTTPS** — terminate TLS at the reverse proxy (see below).
8. **Backup the `pgdata` volume / database**; the schema self-heals on boot
   but data does not.

Known limitations to plan around:

- Refresh tokens are stateless JWTs; rotation issues a new pair but does not
  revoke the old token server-side until expiry.
- Backend ingestion is write-only (no paginated read API yet); analytics and
  alerts are computed client-side.
- There is no `log_events` retention job by default — use the
  `retention_delete_old_log_events(hours)` function (see DATABASE.md) or a
  scheduler.

---

## Reverse proxy & TLS

A working nginx example is provided at `deploy/nginx.conf.example`:

- HTTP → HTTPS redirect.
- TLS termination (Let's Encrypt paths shown as a placeholder).
- Hardening headers (`X-Content-Type-Options`, `X-Frame-Options`,
  `Referrer-Policy`) and gzip for text responses.
- `/api/v1/` → backend (`:8080`); everything else → frontend (`:3000`).
- Sets `X-Forwarded-For` / `X-Forwarded-Proto` so the backend sees the real
  client IP (`forward-headers-strategy: native`).

```bash
cp deploy/nginx.conf.example /etc/nginx/sites-available/sentinelwatch
# edit the ssl_certificate paths and server_name, then enable + reload
```

---

## CI / CD

### `ci.yml` — on every push to `main` and every PR

| Job | Steps |
|---|---|
| `backend` | JDK 21 (Temurin), Maven `test` against a throwaway `postgres:16-alpine` service, `package`, upload jar artifact |
| `frontend` | Node 22, `npm ci` (lockfile-exact), `npm run lint` (typecheck), `npm run build`, upload `dist/` artifact |

### `build-images.yml` — on push to `main`, `v*` tags, manual dispatch

Publishes to GitHub Container Registry:

```
ghcr.io/<owner>/sentinelwatch-backend:{latest,<ref>}
ghcr.io/<owner>/sentinelwatch-frontend:{latest,<ref>}
```

---

## Health checks & orchestration

| Probe | Endpoint | Healthy when |
|---|---|---|
| Frontend (Express) | `GET /api/health` | `200` |
| Backend (Spring Boot) | `GET /api/health` | `200` + `"status":"UP"` |
| Database | `pg_isready -U <user> -d <db>` | exit 0 |

Backend behavior:

- **DB down at startup** → the app **fails fast** (Hikari
  `initialization-fail-timeout`) rather than booting half-broken. In
  Kubernetes this manifests as a crash-loop; compose avoids it via the DB
  health-gated `depends_on`.
- **DB down while running** → `GET /api/health` returns `503 DOWN` after
  `SENTINELWATCH_DB_CONN_TIMEOUT`, then recovers automatically.
- **Graceful shutdown** — both services drain in-flight requests on
  `SIGTERM`/`SIGINT` (backend: 30 s budget; frontend: force-exit after 15 s).

---

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Backend exits immediately on `docker compose up` | DB not ready at boot — compose health-gating handles this; on bare metal, confirm `SENTINELWATCH_DB_URL` and credentials, and that the DB is reachable (fail-fast is by design). |
| `401 Invalid or expired token` after restart | Access/refresh tokens were signed with the previous `SENTINELWATCH_JWT_SECRET`. Keep the secret stable across restarts. |
| Health probe reports `DOWN` | PostgreSQL unreachable; check the DB container/logs and network. Expect up to `SENTINELWATCH_DB_CONN_TIMEOUT` before the 503. |
| Login is slow (~500 ms) | Expected — BCrypt cost 12. Not a bug. |
| AI analysis returns fallback text | `GEMINI_API_KEY` is unset or the request failed; the client gracefully falls back. Check `server.ts` logs. |
| Port conflicts (`5433`, `8080`, `3000`) | Override via `.env` (`POSTGRES_PORT`, `BACKEND_PORT`, `FRONTEND_PORT`). |
| Large ingest is slow | Throughput is ~1k–5k events/s; for huge backfills, batch requests (100k per request is the ceiling) and expect ~90 s for 100k rows. |
| Schema drift / missing constraints | Apply the V2 delta for pre-existing databases (see DATABASE.md). Fresh databases get everything from `schema.sql`. |
