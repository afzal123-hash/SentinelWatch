# Contributing to SentinelWatch

Thanks for taking the time to contribute. SentinelWatch is a dual-engine WAF
analyzer (React/TypeScript frontend + Spring Boot backend), and both sides
welcome fixes, tests, and documentation improvements.

- [Code of conduct](#code-of-conduct)
- [Getting started](#getting-started)
- [Project structure](#project-structure)
- [Development workflow](#development-workflow)
- [Conventions](#conventions)
- [Testing](#testing)
- [Commit conventions](#commit-conventions)
- [Pull request process](#pull-request-process)
- [Reporting issues](#reporting-issues)
- [Security disclosures](#security-disclosures)

---

## Code of conduct

Be respectful and constructive. This project is a learning/open-source
portfolio; contributors of all experience levels are welcome. Harassment of
any kind is not tolerated.

## Getting started

1. **Fork and clone** the repository.
2. Install prerequisites:
   - Node.js 20+ and npm (frontend)
   - JDK 21 and Maven — or use the included Maven wrapper (backend)
   - PostgreSQL 16 (optional, for backend work)
3. Install frontend dependencies:

   ```bash
   npm install
   ```

4. Start the frontend (client-side demo works with no backend):

   ```bash
   npm run dev        # http://localhost:3000
   ```

5. For backend work, point the app at a local PostgreSQL and run via
   `./mvnw spring-boot:run` — see [DEPLOYMENT.md](DEPLOYMENT.md).

## Project structure

```
src/                      React 19 + TypeScript SPA
  utils/classifier.ts     43-rule detection engine (OWASP/MITRE)
  utils/parser.ts         WAF log format parsers
  services/api.ts         client data layer + localStorage persistence
  components/             UI tabs and widgets
backend-springboot/       Java 21 / Spring Boot 3.2 REST API
  src/main/java/...       controllers, services, security, repositories
  src/main/resources/     application.yml, schema.sql
  src/test/java/...       JUnit 5 tests
server.ts                 Express: SPA + Gemini proxy
docker-compose.yml        postgres + backend + frontend
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design.

## Development workflow

- **Branch from `main`.** Use short, descriptive branch names
  (`fix/parser-regex`, `feat/rate-limit`, `docs/api-contract`).
- **Keep the engines in sync.** The frontend `classifier.ts` and the backend
  `LogIngestionService.java` implement the **same** rule set and scoring
  semantics. A detection change must land in both engines (plus their tests),
  or document why they intentionally diverge.
- **Additive schema only.** The backend initializes its schema from
  `schema.sql`, which runs on every boot and must stay idempotent. Prefer
  `ADD COLUMN IF NOT EXISTS` / `CREATE TABLE IF NOT EXISTS` / guarded
  constraints. For pre-existing databases, mirror structural changes in
  `db/migration/`.
- **No secrets.** Never commit `.env`, real API keys, or production
  credentials. Use `.env.example` as the template.
- **Docs stay accurate.** If you change an endpoint, a DTO, an environment
  variable, or a default, update `README.md`, `API.md`, `ARCHITECTURE.md`,
  `DATABASE.md`, and `DEPLOYMENT.md` accordingly. Do not introduce placeholders
  or fabricated facts.

## Conventions

### Frontend

- TypeScript checked with `tsc --noEmit`; run `npm run lint` before
  committing (strict-mode flags are not currently enabled in `tsconfig.json`).
  Prefer existing patterns: function components, lucide-react icons,
  Tailwind utility classes, the `api` service for data access.
- Keep the classification engine pure and deterministic (no wall-clock or
  random input to rule matching).

### Backend

- Java 21, Spring Boot 3.x idioms: records for DTOs, constructor injection,
  interfaces for repositories.
- Validation in DTOs (`jakarta.validation`) mirroring `schema.sql` column
  limits — invalid input must surface as `400`, never a DB-level `500`/`409`.
- Error paths go through `GlobalExceptionHandler` → `ApiError` envelope.
- Javadoc on public classes/methods where it adds clarity; avoid commenting
  obvious code.

## Testing

| Layer | Command | Notes |
|---|---|---|
| Backend unit tests | `cd backend-springboot && ./mvnw test` | 19 tests; JaCoCo coverage report generated per run |
| Frontend typecheck | `npm run lint` | `tsc --noEmit` |
| Frontend engine harness | `npm run test:engine` | 55 checks against the bundled classification engine |
| Frontend E2E suite | `npm run test:e2e` | 42 checks; Edge (Playwright) against `http://localhost:3000` |
| Full build | `cd backend-springboot && ./mvnw package` + `npm run build` | |

A change is "done" when its test layer is green. If you add a rule or a
classifier change, add/extend unit tests on **both** engines where feasible.

> Note: the frontend harness and E2E suite live in `qa/`; the E2E run is
> documented in QA_REPORT.md.

## Commit conventions

Use conventional, imperative messages:

```
feat: add backend alert-evaluation service
fix(parser): correct combined-log method group regex
docs(api): document refresh-token rotation errors
test(backend): cover refresh-token tamper cases
refactor(ingest): share profile accumulator across batches
```

Keep commits focused and reviewable; a PR may contain several.

## Pull request process

1. Push your branch and open a PR against `main`.
2. Fill in the PR template if one exists; otherwise summarize the change,
   motivation, and how it was verified.
3. CI runs automatically: backend `mvnw test` against a throwaway PostgreSQL,
   frontend `npm run lint` + production build.
4. Keep the PR small enough to review; split unrelated changes into separate
   PRs.
5. After approval, prefer **squash merge** with the commit message matching
   the convention above.

## Reporting issues

Open an issue and include:

- **What you expected** and **what happened** (with logs/console output).
- **Environment:** Node/npm versions, JDK/Maven versions, OS, browser, Docker
  images, and any `SENTINELWATCH_*` overrides.
- **How to reproduce**, ideally with a minimal log file or API payload.
- Which engine is affected: client-side (`classifier.ts`/`parser.ts`) or
  backend (`/api/v1/...`).

## Security disclosures

Do **not** open a public issue for a security vulnerability. Report it
privately to the maintainer (see `LICENSE`/README for contact context).
Examples: JWT/replay weaknesses, auth bypass, secret handling, or injection
through the ingest pipeline. Include the affected version and a reproducer.

---

Thank you for contributing to SentinelWatch.
