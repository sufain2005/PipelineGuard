# PipelineGuard Progress & Implementation Checklist

**Last Updated:** 2026-12-04
**Current Status:** Core Platform Implemented, Built, and Unit-Tested; Awaiting Local PostgreSQL `.env` Credentials for Live Migration, Seed & Acceptance Demo Run

---

## Session Handoff Notes
- **Environment:** Windows, Node.js `v24.20.0`, npm `11.19.0`, Git `2.55.0`, Flutter/Dart SDK at `C:\src\flutter\bin\`, PostgreSQL 18 running on `localhost:5432` (password required). Docker is not installed locally.
- **Verified Checks in This Session:**
  - `npx prisma generate --schema=packages/db/prisma/schema.prisma`: **Passed**
  - `npm run typecheck` (all 5 workspaces: `web`, `worker`, `db`, `security`, `shared`): **Passed**
  - `npm run test` (`web`: 3 tests, `worker`: 3 tests, `security`: 7 tests, `shared`: 6 tests — 19 tests total): **Passed**
  - `npm run build` (`shared`, `db`, `security`, `worker`, and `next build` for `web` across 24 routes): **Passed**
- **Not Yet Run (Blocked on Local PostgreSQL Password / `.env`):**
  - `npm run db:migrate`, `least_privilege_setup.sql`, `npm run db:seed`, and `npx tsx scripts/acceptance-demo.ts` (live PostgreSQL + end-to-end Acceptance Demo).

---

## Prioritised Implementation Checklist

### Milestone 0 — Foundation Docs & Monorepo Skeleton
- [x] Inspect workspace and verify local runtime tools
- [x] Create `ARCHITECTURE.md` with trust boundaries, RBAC matrix, and verified scanner licences/gaps
- [x] Create `PROGRESS.md` with session handoff and prioritised checklist
- [x] Create root `package.json` workspaces, `tsconfig.base.json`, `.gitignore`, `.env.example`, `docker-compose.yml`

### Milestone 1 — Phase 2 Identity, Multi-Tenancy & PostgreSQL Schema
- [x] Define `packages/shared`: explicit RBAC permission matrix (`ORG_ADMIN`, `MAINTAINER`, `ANALYST`, `VIEWER`), domain enums, Zod schemas, safe structured logger (with secret redaction)
- [x] Define `packages/db`: complete Prisma schema + `0001_init` and `0002_audit_immutability_and_constraints` migrations + `least_privilege_setup.sql` + `seed.ts`
- [x] Configure Better Auth with Admin TOTP MFA, hashed backup recovery codes, secure session cookies, and rate limiting
- [x] Create backend auth/RBAC guard middleware enforcing org & project membership + Admin MFA on every API route

### Milestone 2 — Phase 1 Responsive Foundation UI
- [x] Build accessible responsive shell (semantic `<nav>`, mobile menu, `aria-current="page"`, dark high-contrast palette, `:focus-visible`)
- [x] Build Sign-in, Sign-up, Admin MFA Enrollment/Challenge, and Safe Recovery (`/auth`)
- [x] Build all core pages with loading, empty, error, unavailable states, and explicit Demo Data badges:
  1. Overview (`/`)
  2. Projects & Repositories (`/projects`)
  3. Pull Requests & Commits (`/changes`)
  4. Scan Runs & SBOM (`/scans`)
  5. Findings & Remediation (`/findings` with native `<dialog>` modal)
  6. Policies & Exceptions (`/policies`)
  7. Release & Deployment Evidence (`/releases`)
  8. Integrations (`/integrations`)
  9. Operational Health (`/health`)
  10. Audit History (`/audit`)

### Milestone 3 — Phase 3 & 5 Security Scanners, Parsers, Redaction & Normalisation
- [x] Implement strict report validator (max payload size + JSON nesting depth limits)
- [x] Implement secret redactor before DB persistence
- [x] Implement parsers & normalisers (SARIF 2.1.0, Gitleaks JSON, Trivy JSON, CycloneDX JSON SBOM, `dart analyze --format=json`, `dart pub outdated --json`)
- [x] Implement deterministic finding fingerprinting and comparable-scan lifecycle transitions (`NEW`, `EXISTING`, `RESOLVED`, `REOPENED`, `ACCEPTED_RISK`, `FALSE_POSITIVE`)

### Milestone 4 — Phase 4 GitHub App, Hardened Actions Templates & Durable Worker
- [x] Implement `/api/webhooks/github` (timing-safe HMAC-SHA256 + `X-GitHub-Delivery` dedup + installation verification)
- [x] Separate `/api/scans/import-demo` (`DEMO_IMPORT`) from `/api/ci/ingest` (`VERIFIED_CI`)
- [x] Build `apps/worker` durable PostgreSQL job processor (exponential backoff, dead-letter queue, heartbeats, graceful shutdown)
- [x] Create SHA-pinned GitHub Actions templates (`pipelineguard-js-ts.yml`, `pipelineguard-flutter.yml`, `pipelineguard-release-gate.yml`)

### Milestone 5 — Phase 6, 7 & 8 Policies, Remediation & Release Evidence
- [x] Implement versioned Policy-as-Code YAML evaluator (`PASS`, `FAIL`, `ERROR`, `INCOMPLETE`, `NOT_APPLICABLE`) with PR tamper guard & exception expiry
- [x] Implement developer triage, comments, due dates, and human-reviewed candidate patch diffs
- [x] Implement Release & Deployment Evidence gate (`/api/releases/verify`) bound to exact commit SHA + artifact SHA-256 digest

### Milestone 6 — Phase 9 & 10 Operations, Testing, Guides & Acceptance Demo
- [x] Implement AES-256-GCM encrypted integration secrets with key versioning/rotation
- [x] Implement append-only hash-chained `AuditLog` + export + retention preview + optional isolated Sentinel Desk exporter
- [x] Write beginner, GitHub, BusYaavaga, threat model, and backup/restore/upgrade guides in `docs/`
- [x] Write automated unit test suite (19 tests passing across `shared`, `security`, `worker`, `web`)
- [ ] **Next:** Configure `.env` with local PostgreSQL credentials, run `npm run db:migrate && npm run db:seed`, and run `npx tsx scripts/acceptance-demo.ts` + live UI walkthrough.
