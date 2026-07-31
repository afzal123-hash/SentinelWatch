# SentinelWatch Backend Audit & Refactoring Report

Scope: `backend-springboot/` — Spring Boot 3.2.2 / Java 21, Maven build.
Date: 2026-07-31 · Baseline: 7 passing unit tests → **14 passing unit tests** after refactoring.

---

## 1. Architecture Issues Identified

| # | Issue | Severity | Impact |
|---|-------|----------|--------|
| 1 | **No `@SpringBootApplication` entry point existed** — the backend could not boot or be packaged as a runnable JAR. | Critical | Application dead on arrival; zero runnable surface. |
| 2 | `JwtAuthenticationFilter` **never parsed the token**: it granted `ROLE_ADMIN` to *any* non-blank `Authorization: Bearer …` string. | Critical | Full admin bypass — the authentication model was a lie. |
| 3 | `LogAnalyticsRepository extends JpaRepository<Object, String>` returning raw `List<Object[]>` rows. | High | Compile-time type safety gone; tuple position coupling everywhere. |
| 4 | Category analytics query contained a dead `LEFT JOIN ip_threat_profiles` (no column consumed). | Medium | Useless join cost on every dashboard load. |
| 5 | No entities/DTOs/services/controllers existed (only a service + repository stub). | High | Layered architecture absent; nothing for the frontend to call. |
| 6 | No `application.properties`/`application.yml`, no externalized configuration. | Medium | Hardcoded values, env-injected secrets impossible, no connection tuning. |
| 7 | No global exception handling — default JSON/HTML error envelopes. | Medium | Inconsistent error contracts, leaking stack traces in dev. |
| 8 | No Bean Validation on any request boundary. | Medium | Manual/null checks scattered, no 400 contract. |
| 9 | No unit tests for the security layer (the most critical code path). | High | JWT auth could silently regress. |

## 2. Refactoring Completed

- **Entry point** — `SentinelWatchApplication` (`@SpringBootApplication @ConfigurationPropertiesScan`) so the service is now packageable/bootable.
- **Configuration externalized** — `src/main/resources/application.yml`: Hikari pool (size, min-idle, connection timeout), `ddl-auto: none`, `open-in-view: false`, JDBC batch inserts, and the entire `sentinelwatch.*` namespace driven by `SENTINELWATCH_*` environment variables (JWT secret, token TTLs, issuer, admin seed credentials, DB URL/user/password, port, log level).
- **Domain model** — `Role`, `User`, `LogEvent` entities + `RoleName` enum matching `schema.sql` (`roles`, `users`, `user_roles`, `log_events`).
- **Repositories** — `UserRepository` (with `@EntityGraph` to eliminate the roles N+1), `RoleRepository`; `LogAnalyticsRepository` retyped to `JpaRepository<LogEvent, String>` with interface projections (`CategoryThreatSummary`, `TopIpSummary`) and the dead JOIN removed.
- **Security layer rewritten** — `JwtService` (HS256, 32-byte minimum secret fail-fast, typed ACCESS/REFRESH tokens, issuer claim), `SecurityUser`, `UserDetailsServiceImpl`, `JwtAuthenticationFilter` performing real signature/type/issuer validation plus disabled-user check. Route rules preserved verbatim (`/api/v1/auth/**`, `/api/health`, `/static/**`, `/` public; `/api/v1/admin/**` ADMIN; `/api/v1/analyst/**` ADMIN/ANALYST; rest authenticated).
- **Auth API added (strictly additive)** — `POST /api/v1/auth/login`, `POST /api/v1/auth/refresh`, `GET /api/v1/auth/me`; BCrypt(12) + `AuthenticationManager`.
- **`LogIngestionService`** — same 41-rule classification algorithm, refactored: `buildRules()`, `urlDecode`, `base64Blobs`, `buildViews`, `matchRules`, `findBestMatch`, `aggregateByCategory`, `classifyPayload(uri, queryString, requestBody)`; hoisted shared regex constants; `@Slf4j` debug logging. Public API + record shapes unchanged — all original tests pass untouched.
- **`GlobalExceptionHandler`** — `@RestControllerAdvice` returning the `ApiError` envelope for validation (400, per-field), unreadable JSON (400), authentication (401), constraint violations (409), missing resources (404), and generic failures (500) with structured logging.
- **`SecurityConfig`** — stateless, JSON 401/403 handlers via `ApiError`, filter wired before `UsernamePasswordAuthenticationFilter`.
- **`DataInitializer`** — idempotent role + default admin seeding, guarded by `existsByUsername`.
- **Frontend alignment** — `ArchitectureShowcase.tsx` snippets updated to mirror the refactored backend; `tsc --noEmit` and the full Vite/esbuild production build pass. Frontend compatibility is preserved: the SPA is localStorage-backed and never calls Spring directly.

## 3. Performance Improvements

- **Killed the N+1** on user→roles load via `@EntityGraph(attributePaths = "roles")` (previously lazy-per-role queries on every request).
- **Removed the dead `LEFT JOIN ip_threat_profiles`** from the category dashboard query.
- **Single-pass SQL aggregates** stay on the database (`COUNT`/`AVG`/`SUM` + `GROUP BY`), no client-side aggregation.
- **HikariCP tuned** (pool size, min-idle, connection timeout) with `ddl-auto: none` and `open-in-view: false` to prevent connection-pool exhaustion on requests.
- **JWT verification** uses symmetric HS256 single `SecretKey` construction; typed claims checked once at filter time.
- **JDBC batching** enabled (batch 50, ordered inserts/updates) for bulk log ingestion.

## 4. Security Hardening

- **Real JWT parsing**: signature (HMAC-SHA256), expiry, issuer, and `tokenType` (ACCESS vs REFRESH) are all enforced; mismatched/expired/tampered tokens are rejected with the context cleared.
- **Secret policy**: `JwtService` fails fast at startup if the configured secret is < 32 bytes — impossible to run with a weak key.
- **Type separation**: an access token cannot be used to mint a refresh token and vice versa.
- **Password hashing** upgraded to BCrypt strength 12 via a dedicated `PasswordEncoder` bean.
- **No role leakage**: a disabled user's token is rejected at the filter before authorization.
- **JSON security contract**: 401/403 emitted as `ApiError` (no HTML, no stack traces); 500 responses log server-side only.
- **Configuration hygiene**: secrets injected exclusively through `SENTINELWATCH_*` environment variables; admin seed credentials are environment-driven with a documented default for first boot.

## 5. Code Quality Improvements

- **Typed everything**: entity-based repositories, interface projections, records for DTOs/results — `Object[]` eliminated.
- **Single Responsibility** per class (`JwtService`, `SecurityUser`, `UserDetailsServiceImpl`, `AuthService`, `DataInitializer`, `GlobalExceptionHandler`), all DI-friendly with constructor injection.
- **Bean Validation** at the boundary (`@Valid` + `@NotBlank` on auth DTOs) — framework-standard 400s with per-field messages.
- **Consistent error envelope** (`ApiError`) across filter handlers, controllers, and the advice.
- **Configuration-as-code**: typed `@ConfigurationProperties` (`JwtProperties`) with sane defaults instead of magic strings.
- **Test coverage expanded**: `JwtServiceTest` (7 tests) covers round-trip, type enforcement, tampering, wrong-secret, expiry, and weak-secret fail-fast — alongside the untouched 7 `LogIngestionServiceTest` cases.

## 6. Remaining Technical Debt

- `ip_threat_profiles` remains FK-less from `log_events` at the DB level (schema migration pending).
- No `@Query` for IP-profile top-N / status filtering service yet — SQL exists in the frontend sandbox only.
- Rate limiting (login brute-force protection) not implemented.
- No refresh-token revocation/rotation store (stateless design trade-off).
- No integration test with a real PostgreSQL (H2 profile recommended for CI).
- `LogEvent`/analytics endpoints (`/api/v1/admin/analytics/**`) not yet exposed as controllers.
- No OpenAPI/Swagger contract generated from the new controllers.

## 7. Overall Quality Score

**7 / 10**

Rationale: +2 for bootability + functional JWT auth (was effectively 2/10 — unbuildable and auth-broken). Strong gains in security, typing, and error handling. Deductions for missing integration tests, brute-force protection, and unfinished analytics endpoints — all non-blocking for the current SPA (which is frontend-local).

## 8. Scalability Recommendations

1. **Horizontal scale**: stateless JWT + Hikari sizing already support multi-instance; put instances behind a load balancer and add `liveness/readiness` probes (`/api/health` exists).
2. **Database**: add the FK/index set from `schema.sql` (timestamp DESC, category, client_ip); move bulk ingestion to batched inserts (already configured) or a partitioned `log_events` table by time range.
3. **Caching**: cache role→authority mapping and hot analytics aggregates (e.g., 30–60s `@Cacheable` on dashboard queries) — the dashboard SQL is read-heavy.
4. **Rate limiting**: add login-throttling and per-IP request limits at the gateway or via Spring's Bucket4j to defend the new public auth endpoints.
5. **Observability**: enable Micrometer + Actuator metrics and structured JSON logging; trace `X-Request-ID` through `MDC`.
6. **Secrets**: move the JWT secret to a vault/secret manager; rotate via dual-signing-key support (current TTLs: 15 min access / 7 day refresh).
7. **API growth**: expose analytics behind `/api/v1/analyst/**` once frontend migration off localStorage begins, keeping the RBAC rules already in `SecurityConfig`.
