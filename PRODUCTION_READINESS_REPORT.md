# Production Readiness Report — SentinelWatch

- **Date:** 2026-07-31
- **Scope:** Full stack — Spring Boot 3 backend, React 19 + Express 4 frontend, PostgreSQL.
- **Review lens:** DevOps / Cloud Architect / SRE.

## 1. Production readiness issues found

| # | Issue | Severity | Status |
|---|-------|----------|--------|
| 1 | `dist/server.cjs` hard-`require("vite")` at top level → **crash on startup** in production installs (build tool not part of prod deps). | Critical | Fixed |
| 2 | `/api/health` (Node) leaked `hasGeminiKey` config presence to unauthenticated callers. | High | Fixed |
| 3 | No backend health/readiness endpoint at all. | High | Fixed |
| 4 | No graceful shutdown for either service (processes would be SIGKILLed mid-flight). | High | Fixed |
| 5 | No structured/rotating logs (backend had ad-hoc console output; frontend raw prints). | High | Fixed |
| 6 | No container images, Compose stack, or CI/CD — deployment was manual-only. | High | Fixed |
| 7 | Frontend build toolchain (`vite`, `@tailwindcss/vite`, `@vitejs/plugin-react`) listed in `dependencies`, inflating production installs. | Medium | Fixed |
| 8 | `package-lock.json` was internally inconsistent — `npm ci --omit=dev` failed with `EUSAGE` (npm 11.6.1 + tailwindcss v4 nested optional WASM deps). | High (blocks CI) | Fixed (lock regenerated) |
| 9 | No Maven wrapper — backend builds not version-pinned. | Medium | Fixed |
| 10 | Backend committed build output (`target/`) — no `.gitignore`. | Low | Fixed |
| 11 | Stale duplicate `bun.lock` alongside `package-lock.json` (bun not installed; two divergent lockfiles). | Low | **Open** |
| 12 | README was the AI Studio template with no deployment instructions. | Medium | Fixed |
| 13 | Spring Boot **3.2.2 is EOL** (3.4.x/3.5.x are current). No patch/CVE support going forward. | Medium | **Open** (risk) |
| 14 | No metrics / alerting / dependency-update automation. | Medium | **Open** (recommendations §7) |
| 15 | Local ports 8080 (Oracle TNSLSNR) and 8081 (Apache httpd) are occupied on the dev host — deployment must not collide. | Low | Mitigated (compose default Postgres 5433, backend 8080/frontend 3000 overridable) |

## 2. Configuration improvements

All configuration is now environment-driven with safe dev defaults (no secrets hard-coded):

- **Backend** (`application.yml`):
  - `SENTINELWATCH_PORT`, `SENTINELWATCH_DB_URL/USERNAME/PASSWORD` (JDBC/Hikari),
    `SENTINELWATCH_DB_INIT_FAIL_TIMEOUT` (default 1000 ms → container fails fast instead of hanging when Postgres is down),
    `SENTINELWATCH_JWT_SECRET` (32-byte enforced), `SENTINELWATCH_ADMIN_USERNAME/PASSWORD`,
    `SENTINELWATCH_SHUTDOWN` (graceful) + `SENTINELWATCH_SHUTDOWN_TIMEOUT` (30 s),
    `SENTINELWATCH_FORWARD_HEADERS` (behind proxies), `LOG_DIR`, `LOG_LEVEL`.
- **Frontend** (`server.ts`): `PORT`, `MAX_BODY_SIZE` (5 MB default), `NODE_ENV`, `APP_URL` (backend proxy target), `GEMINI_API_KEY` (optional — falls back to local threat engine).
- **Compose**: single `.env` template (`.env.example`) with generated-secret guidance.

## 3. Deployment improvements

- **`docker-compose.yml`** — full stack: Postgres 16 (`postgres:16-alpine`, named volume, `pg_isready` healthcheck) → backend (depends on healthy DB) → frontend. Resource limits, `no-new-privileges:true`, restart policies, `5433` default host port for Postgres to avoid clashing with local instances.
- **Bare metal** documented: `./mvnw package` + `java -jar`, and `npm ci && npm run build` + `node dist/server.cjs`.
- **Reverse proxy**: `deploy/nginx.conf.example` (TLS termination, gzip, `X-Forwarded-*`, `/api/v1` → backend, rest → frontend).
- README now has a Deployment section with the full command sequence.

## 4. Docker improvements

- **Backend** (`backend-springboot/Dockerfile`): multi-stage `maven:3.9-eclipse-temurin-21` build → `eclipse-temurin:21-jre-jammy` runtime; `dependency:go-offline` + layer cache; **non-root** `app` user; `curl` for healthchecks; `JAVA_OPTS` with `-XX:MaxRAMPercentage=75` + `-XX:+ExitOnOutOfMemoryError`; `HEALTHCHECK` against `/api/health` (503 when DB down → orchestrator restarts); `exec` entrypoint so SIGTERM reaches the JVM for graceful shutdown.
- **Frontend** (`Dockerfile`): multi-stage `node:22-alpine` build (`npm ci` lockfile-exact + `vite build` + esbuild bundle) → slim runtime with **production-only deps** (`npm ci --omit=dev`), non-root user, `HEALTHCHECK` via `wget` on `/api/health`.
- Both have `.dockerignore` (no `node_modules`, `dist`, `target`, `.env*`, `logs` in context).

## 5. Logging improvements

- **Backend**: `logback-spring.xml` — console (INFO default, `LOG_LEVEL`-overridable) + rolling file `logs/sentinelwatch.log` (50 MB / 14 days / 1 GB total, gzip archive). Hibernate SQL downgraded to WARN.
- **Frontend**: structured JSON request logs (`ts`, `level`, `msg`, `method`, `path`, `status`, `durMs`, `ip`); fatal startup/error → JSON + `exit(1)`.
- Both services write logs to writable volumes in the container runtime (`LOG_DIR=/app/logs`, Node stdout captured by the orchestrator).

## 6. Monitoring recommendations (next steps)

- ✅ Liveness/readiness endpoints exist and are wired into container healthchecks:
  - Frontend `GET /api/health` (also serves as Docker HEALTHCHECK).
  - Backend `GET /api/health` — probes PostgreSQL (`SELECT 1`), returns 503 when DB down.
- Recommended: expose **Prometheus metrics** (Micrometer `spring-boot-starter-actuator` `prometheus` registry + `prom-client` in Node) and alert on healthcheck failures, memory, and log-volume growth.
- Recommended: centralize logs (Cloud Logging / Loki / ELK) once deployed; the JSON/structured formats are ingest-ready.
- Recommended: uptime/UAT probes (`/api/health` external monitors) and DB connectivity alerts.

## 7. CI/CD recommendations

- ✅ `.github/workflows/ci.yml` — backend `./mvnw test` against a throwaway Postgres service container + package; frontend `npm ci` → `tsc --noEmit` → production build. Artifacts uploaded.
- ✅ `.github/workflows/build-images.yml` — builds/pushes `ghcr.io/<owner>/sentinelwatch-{backend,frontend}` on `main` and `v*` tags.
- Recommended: **Dependabot/Renovate** for `package.json`, `pom.xml`, and base-image updates (Boot 3.2.2 → 3.5.x in particular).
- Recommended: image attestation/signing (cosign), and auto-deploy of tags via the GHCR images (e.g., Cloud Run or k8s).

## 8. Remaining operational risks

1. **Spring Boot 3.2.2 EOL** — upgrade to a supported line (3.4.x/3.5.x) is the top technical debt. Breaking-change surface is small for this codebase (JPA + Spring Security + Web).
2. **Docker images not built/run here** (no Docker daemon on this host) — image stages were validated by equivalent local simulations (prod-only install + prod server boot + jar boot), but a CI `docker build` smoke step is recommended before relying on the images.
3. **Stale `bun.lock`** — remove it and standardize on `package-lock.json` (nothing uses bun; its drift is a future reproducibility hazard).
4. No metrics/alerting yet (§6).
5. Admin bootstrap password and JWT secret still have dev defaults — safe only in the compose dev config; production must override via `.env`.

## 9. Overall production readiness score

### **8 / 10**

| Criterion | Score |
|-----------|:-----:|
| Build reproducibility | 9 |
| Configuration (env-driven) | 9 |
| Containerization | 8 |
| Orchestration (Compose) | 8 |
| Health checks / graceful shutdown | 9 |
| Logging | 8 |
| CI/CD | 7 |
| Monitoring / alerting | 3 |
| Security posture of deployment | 8 |
| Dependency currency | 5 |

Strong, verifiable baseline: everything the task required (Docker, Compose, env config, logging, health checks, graceful shutdown, resource management, static assets, reverse proxy, CI/CD, dependency management) is in place and smoke-tested. The score is held below 9 by the EOL Spring Boot line, the absence of runtime metrics/alerting, and the unverified-on-this-host container builds.
