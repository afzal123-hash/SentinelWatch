# SentinelWatch — REST API

This document describes the Spring Boot REST API (`backend-springboot`,
v2.4.0). It covers every endpoint, the exact request/response shapes, JWT and
RBAC semantics, validation rules, and error behavior.

- [General conventions](#general-conventions)
- [Error envelope](#error-envelope)
- [Authentication](#authentication)
- [Ingestion](#ingestion)
- [Health](#health)
- [JWT & RBAC](#jwt--rbac)
- [HTTP status semantics](#http-status-semantics)
- [Client-side mirror API](#client-side-mirror-api)
- [Examples](#examples)

---

## General conventions

- **Base URL:** `http://<host>:8080` (configurable via `SENTINELWATCH_PORT`).
- **Content type:** `application/json` for all request bodies and responses.
  Non-JSON bodies receive `415`; unsupported methods receive `405`.
- **Auth header:** `Authorization: Bearer <accessToken>` for protected
  endpoints.
- **Timestamps:** serialized as ISO-8601 / RFC-3339 (`Instant`/`OffsetDateTime`).
- **Null omission:** responses omit `null` fields
  (`spring.jackson.default-property-inclusion: non_null`).
- **Endpoint summary:**

| Method | Path | Public | Role |
|---|---|---|---|
| `POST` | `/api/v1/auth/login` | yes | — |
| `POST` | `/api/v1/auth/refresh` | yes (requires valid refresh token) | — |
| `GET` | `/api/v1/auth/me` | no | authenticated |
| `POST` | `/api/v1/admin/ingest` | no | `ROLE_ADMIN` |
| `GET` | `/api/health` | yes | — |

---

## Error envelope

Every non-2xx response uses the same shape (`ApiError`):

```json
{
  "timestamp": "2026-07-31T12:00:00Z",
  "status": 400,
  "error": "Bad Request",
  "message": "Validation failed",
  "path": "/api/v1/admin/ingest",
  "fieldErrors": {
    "entries[0].clientIp": "clientIp is required"
  }
}
```

| Field | Type | Description |
|---|---|---|
| `timestamp` | string | When the error occurred (ISO-8601) |
| `status` | int | HTTP status code |
| `error` | string | HTTP reason phrase |
| `message` | string | Human-readable summary |
| `path` | string | Request URI that produced the error |
| `fieldErrors` | object | Present only for validation failures; field → message |

Server-side exceptions are logged but never leaked to the client (the generic
handler returns `"An unexpected error occurred"`).

---

## Authentication

### `POST /api/v1/auth/login`

Authenticate with username/password and receive a JWT token pair.

**Request**

```json
{
  "username": "admin",
  "password": "ChangeMe123!"
}
```

Validation: `username` and `password` are `@NotBlank`.

**Response — `200 OK`**

```json
{
  "accessToken": "<hs256-jwt>",
  "refreshToken": "<hs256-jwt>",
  "tokenType": "Bearer",
  "username": "admin",
  "roles": ["ROLE_ADMIN"],
  "expiresIn": 900
}
```

| Field | Type | Description |
|---|---|---|
| `accessToken` | string | Short-lived bearer token (default 15 min) |
| `refreshToken` | string | Long-lived rotation token (default 7 days) |
| `tokenType` | string | Always `Bearer` |
| `username` | string | Authenticated subject |
| `roles` | string[] | Granted authorities (e.g. `ROLE_ADMIN`) |
| `expiresIn` | number | Access-token lifetime in seconds |

**Errors**

| Status | Message | When |
|---|---|---|
| `400` | `Validation failed` + field errors | Missing/blank fields |
| `401` | `Invalid username or password` | Bad credentials or disabled user — deliberately generic (no user enumeration) |

### `POST /api/v1/auth/refresh`

Rotate a refresh token into a fresh pair.

**Request**

```json
{
  "refreshToken": "<hs256-jwt>"
}
```

Validation: `refreshToken` is `@NotBlank`.

**Response — `200 OK`**: identical shape to login (`accessToken`,
`refreshToken`, `tokenType`, `username`, `roles`, `expiresIn`).

**Errors**

| Status | Message | When |
|---|---|---|
| `401` | `Invalid or expired token` | Tampered signature, expired, wrong issuer, wrong `tokenType`, or an access token used as a refresh token |

### `GET /api/v1/auth/me`

Return the profile of the authenticated user.

**Headers:** `Authorization: Bearer <accessToken>`

**Response — `200 OK`**

```json
{
  "username": "admin",
  "email": "admin@sentinelwatch.local",
  "roles": ["ROLE_ADMIN"]
}
```

**Errors**

| Status | Message | When |
|---|---|---|
| `401` | `Authentication required` | Missing/invalid/expired access token |

---

## Ingestion

### `POST /api/v1/admin/ingest`

Bulk-ingest raw WAF log events. Requires `ROLE_ADMIN`. The endpoint is
**idempotent**: event IDs are SHA-256 content digests, so re-sending the same
entries produces no duplicate rows (see
[Ingestion & classification pipeline](ARCHITECTURE.md#ingestion--classification-pipeline)).

**Request**

```json
{
  "source": "ModSecurity",
  "filename": "modsec_2026-07-31.log",
  "entries": [
    {
      "timestamp": "2026-07-31T10:15:30Z",
      "clientIp": "185.220.101.5",
      "method": "POST",
      "uri": "/api/v1/auth/login",
      "queryString": "",
      "requestBody": "{\"user\":\"admin' OR 1=1--\",\"pass\":\"x\"}",
      "statusCode": 403,
      "action": "BLOCKED",
      "responseSize": 512,
      "userAgent": "curl/8.5.0",
      "logFormat": "ModSecurity"
    }
  ]
}
```

**Field constraints (`IngestRequest` / `IngestLogEntry`):**

| Field | Constraint |
|---|---|
| `source` | optional, max 100 chars |
| `filename` | optional, free text |
| `entries` | required, non-empty, max 100,000 elements, no `null` elements |
| `entries[].timestamp` | optional, ISO-8601 or RFC-3339; invalid/unparseable values fall back to `now` |
| `entries[].clientIp` | required, max 45 chars |
| `entries[].method` | required, max 10 chars |
| `entries[].uri` | required |
| `entries[].queryString` | optional |
| `entries[].requestBody` | optional |
| `entries[].statusCode` | `0` (unset) or `100–599`; `0` is stored as `200` |
| `entries[].action` | optional, max 20 chars; blank → `LOGGED` |
| `entries[].responseSize` | optional int |
| `entries[].userAgent` | optional |
| `entries[].logFormat` | optional, max 30 chars; blank → `api` |

**Response — `200 OK`** (`IngestionSummary`)

```json
{
  "sessionId": "8b9f4c2e-4c5d-4e1a-8f3a-2a1c9b6d7e8f",
  "source": "ModSecurity",
  "filename": "modsec_2026-07-31.log",
  "received": 1,
  "persisted": 1,
  "deduped": 0,
  "failed": 0,
  "completedAt": "2026-07-31T10:15:31.123Z"
}
```

| Field | Type | Description |
|---|---|---|
| `sessionId` | UUID | Tracking row in `log_ingestion_sessions` |
| `source` | string | Normalized source scheme |
| `filename` | string/null | Source file name |
| `received` | int | Entries accepted into the pipeline |
| `persisted` | int | Rows actually inserted |
| `deduped` | int | Rows skipped via content-addressed primary key |
| `failed` | int | Entries that failed classification/persistence |
| `completedAt` | string | Session completion timestamp |

The classifier derives `attackCategory`, `severity`, `riskScore`, `attackType`,
`confidenceScore`, `mitreTechnique` and matched-rule rows server-side; none are
accepted from the client.

**Errors**

| Status | Message | When |
|---|---|---|
| `400` | `Validation failed` + field errors | Missing/blank/oversized fields, empty `entries`, `null` element |
| `400` | `Malformed request body` | Invalid JSON |
| `401` | `Authentication required` | Missing/invalid token |
| `403` | `Access denied` | Authenticated but not `ROLE_ADMIN` |
| `409` | `Resource already exists or violates a uniqueness constraint` | DB constraint conflict (e.g. duplicated within a race) |

---

## Health

### `GET /api/health`

Liveness/readiness probe. Runs `SELECT 1` against PostgreSQL.

**Response — `200 OK`** (healthy)

```json
{
  "status": "UP",
  "database": "UP",
  "timestamp": "2026-07-31T12:00:00Z"
}
```

**Response — `503`** (database unreachable)

```json
{
  "status": "DOWN",
  "database": "DOWN",
  "timestamp": "2026-07-31T12:00:00Z"
}
```

No secret material is ever included. On startup, an unreachable database fails
the application fast (`SENTINELWATCH_DB_INIT_FAIL_TIMEOUT`); while running, the
probe recovers automatically once the database accepts connections again.

---

## JWT & RBAC

### Token structure (HS256)

Both tokens are signed JWTs with identical claims; the `tokenType` claim
distinguishes them:

```json
{
  "sub": "admin",
  "iss": "sentinelwatch",
  "tokenType": "ACCESS",
  "roles": ["ROLE_ADMIN"],
  "iat": 1722400000,
  "exp": 1722400900
}
```

- **Enforced on every parse:** signature, issuer, expiration, and `tokenType`.
- **Access token:** default 15 min (`SENTINELWATCH_ACCESS_TOKEN_TTL`).
- **Refresh token:** default 7 days (`SENTINELWATCH_REFRESH_TOKEN_TTL`).
- **Secret:** `SENTINELWATCH_JWT_SECRET`, minimum 32 bytes. A shorter secret
  aborts startup.

### Role matrix

| Role | Can |
|---|---|
| `ROLE_ADMIN` | Everything: auth, `/api/v1/admin/**` (ingest), `/api/v1/analyst/**` |
| `ROLE_ANALYST` | `/api/v1/analyst/**`, authenticated endpoints |
| `ROLE_AUDITOR` | Authenticated endpoints only; **no** ingest, **no** `/analyst/**` |

Roles are read from the token `roles` claim (validated against the user in the
database at login); a forged `ROLE_ADMIN` claim on a non-admin user is rejected.

---

## HTTP status semantics

| Status | Meaning |
|---|---|
| `200` | Success |
| `400` | Validation or malformed JSON body |
| `401` | Missing/invalid/expired token, bad credentials, invalid refresh token |
| `403` | Authenticated but insufficient role |
| `404` | Unknown route (authenticated routes only; `permitAll` routes fall through to the SPA) |
| `405` | Method not allowed on an existing route |
| `409` | Data-integrity conflict |
| `415` | Unsupported media type |
| `500` | Unexpected server error (details logged, never leaked) |

---

## Client-side mirror API

The React SPA ships a self-contained client engine
(`src/services/api.ts`) that mirrors the same operations in the browser with
`localStorage` persistence. It does **not** call the backend — the two engines
are independent implementations of the same model:

| Client method | Backend equivalent | Persistence |
|---|---|---|
| `getLogs(filters)` | — (no read API yet) | `sentinelwatch_logs_v1` |
| `ingestLogFile(content, filename)` | `POST /api/v1/admin/ingest` | `sentinelwatch_logs_v1` |
| `getIpProfiles()` | — | `sentinelwatch_ips_v1` |
| `updateIpStatus(ip, status)` | — | `sentinelwatch_ips_v1` |
| `getAlertRules()` / `createAlertRule()` / `toggleAlertRule()` | — | `sentinelwatch_rules_v1` |
| `getTriggeredAlerts()` / `updateAlertStatus()` | — | `sentinelwatch_alerts_v1` |
| `replayAttack(request)` | (classification engine) | — |
| `getAiAnalysis(logEvent)` | `POST /api/gemini/analyze` (Express proxy) | — |

> The backend ingestion is currently **write-only**: there is no paginated
> read API for `log_events` yet. Dashboard, analytics, alerts, and reporting
> are computed client-side from the in-browser dataset.

---

## Examples

```bash
# 1. Login
curl -s -X POST http://localhost:8080/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"ChangeMe123!"}'

# 2. Ingest (capture token into $TOKEN first)
curl -s -X POST http://localhost:8080/api/v1/admin/ingest \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "source": "demo",
    "entries": [{
      "clientIp": "185.220.101.5",
      "method": "POST",
      "uri": "/login",
      "requestBody": "user=admin%27%20OR%201=1--",
      "statusCode": 403,
      "action": "BLOCKED"
    }]
  }'

# 3. Health
curl -s http://localhost:8080/api/health
```
