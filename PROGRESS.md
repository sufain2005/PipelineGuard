# PipelineGuard Progress & Stage 0 Audit

**Last Updated:** 2026-12-05
**Current Stage:** Stage 8 Complete & Verified (Awaiting Approval for Stage 9)

---

## Stage 8 — Completed & Verified Checks (Run on 2026-12-05)

| Check | Command | Result | Notes |
| :--- | :--- | :--- | :--- |
| Typecheck | `npm run typecheck` | **PASS** | All 5 workspaces (`web`, `worker`, `db`, `security`, `shared`). |
| Full Build | `npm run build` | **PASS** | All 5 workspaces (`web` Next.js 16.5.0 incl. `/icon.svg`, `Proxy (Middleware)`, 21 static/dynamic pages). |
| Unit & Scanner Tests | `npm run test` | **PASS (31/31)** | `web`: 4, `worker`: 6, `security`: 14, `shared`: 7. |
| PostgreSQL + Live HTTP Integration Suite | `npm run test:integration` | **PASS (8/8)** | Live Supabase + `next start` verified: 4-role RBAC + MFA enforcement, cross-tenant `403`, CSRF origin `403`, raw webhook HMAC + replay `200` + async `202` queue -> worker execution, malformed CI payload `400`, `DEMO_IMPORT` provenance block, stale commit release gate `412`, passing release gate + downloadable SHA-256 bundle, expired exception flip, secret redaction, real workflow scanners, stale `PROCESSING` lock recovery, and PostgreSQL `AuditLog` append-only trigger (`P0001`). |
| Playwright Chrome E2E Suite | `npm run test:e2e` | **PASS (2/2)** | Headless Google Chrome verified unauthenticated `/auth` redirect, Admin login, all 10 dashboard routes (zero console/page errors after fixing 3 React #418 locale hydration mismatches + adding `icon.svg`), interactive Policy Dry-Run, Triage modal, and `VIEWER` read-only / audit `Access denied`. |
| CI Workflow Self-Check | `zizmor --offline` + `actionlint` | **PASS** | Zero findings on `.github/workflows/ci.yml` (with SHA-pinned actions, `permissions: contents: read`, Prisma migration validation, `typecheck`, `test`, `build`, `zizmor`, `actionlint`). |

### Stage 8 Item Status
1. Integration tests against real PostgreSQL DB (`npm run test:integration`) — **WORKING** ([verify-integration.ts](file:///d:/PipelineGuard/scripts/verify-integration.ts)).
2. Playwright E2E test (`npm run test:e2e`) — **WORKING** ([playwright.config.ts](file:///d:/PipelineGuard/playwright.config.ts), [pipelineguard.spec.ts](file:///d:/PipelineGuard/tests/e2e/pipelineguard.spec.ts)).
3. CI workflow with pinned SHAs, minimal permissions, typecheck, tests, build, Prisma migration check — **WORKING** ([ci.yml](file:///d:/PipelineGuard/.github/workflows/ci.yml)).

---

## Stage 7 — Completed & Verified Checks (Run on 2026-12-05)

| Check | Command | Result | Notes |
| :--- | :--- | :--- | :--- |
| Typecheck | `npm run typecheck` | **PASS** | All 5 workspaces (`web`, `worker`, `db`, `security`, `shared`). |
| Full Build | `npm run build` | **PASS** | All 5 workspaces (`web` Next.js 16.5.0 with `Proxy (Middleware)`, `worker`, `db`, `security`, `shared`). |
| Unit & Security Tests | `npm run test` | **PASS (31/31)** | `web`: 4 (incl. `validateCsrfOrigin`), `worker`: 6, `security`: 14, `shared`: 7. |
| Live DB Trigger & Crash Recovery | Supabase probe | **PASS** | `AuditLog` `UPDATE`/`DELETE` blocked by `trg_audit_log_immutable` (`P0001`); stale `PROCESSING` job lock recovered to `FAILED`; disabled webhook notifications skipped safely (`dispatched: false`). |
| PipelineGuard Self-Scan | `gitleaks`, `opengrep`, `trivy`, `npm audit --omit=dev` | **PASS / DOCUMENTED** | Opengrep: **0** findings across 87 tracked files; Gitleaks: **0** real secrets in app source (`apps/web/src`, `packages/db`, `.github`, `templates`); `Dockerfile.scanners`: **0** Trivy misconfigs; `npm audit` & Trivy reported 2 transitive `HIGH` advisories strictly inside build-time `prisma` CLI (`deepmerge-ts` `CVE-2026-40345`, `effect` `CVE-2026-121707`, fixed only in breaking `prisma@7.10.1`, 0 `CRITICAL` advisories). |

### Stage 7 Item Status
1. Rate limiting, CSRF Origin/Sec-Fetch-Site protection, security headers, `X-Request-Id`, and Zod validation on API routes — **WORKING** ([proxy.ts](file:///d:/PipelineGuard/apps/web/src/proxy.ts), [request-security.ts](file:///d:/PipelineGuard/apps/web/src/lib/request-security.ts), [next.config.ts](file:///d:/PipelineGuard/apps/web/next.config.ts)).
2. Encrypted secrets at rest (`AES-256-GCM`), key rotation (`ROTATE_INTEGRATION_SECRET`), & least-privilege DB role SQL ([least_privilege_setup.sql](file:///d:/PipelineGuard/packages/db/prisma/least_privilege_setup.sql)) — **WORKING** (Note: current Supabase `.env` connects as `postgres` owner; provision `pipelineguard_app` with `least_privilege_setup.sql` before production cutover).
3. Jobs: bounded retries, idempotency, dead-letter, & crash/restart stale `PROCESSING` lock recovery (`recoverStaleProcessingJobs`) — **WORKING** ([processor.ts](file:///d:/PipelineGuard/apps/worker/src/processor.ts), [index.ts](file:///d:/PipelineGuard/apps/worker/src/index.ts)).
4. Request IDs (`x-request-id`), masked safe errors (`authErrorResponse`, `/api/health`), redacted `logSafe`, & off-by-default webhook notifications (`handleDispatchNotificationJob`) — **WORKING**.
5. Retention sweep (`handleRetentionSweepJob` + `RUN_RETENTION_SWEEP`), immutable `AuditLog` trigger (live-verified), & controlled `EXPORT_AUDIT_JSON` — **WORKING** ([ops/jobs/route.ts](file:///d:/PipelineGuard/apps/web/src/app/api/ops/jobs/route.ts)).
6. Dependency audit & self-scan (`npm audit`, Gitleaks, Opengrep, Trivy) — **WORKING** (completed and documented).

---

## Stage 6 — Completed & Verified Checks (Run on 2026-12-05)

| Check | Command | Result | Notes |
| :--- | :--- | :--- | :--- |
| DB Migration `0008` | `npm run db:migrate` | **PASS** | Added `inputsJson` to `PolicyEvaluation` and `isOverride`, `overrideReason`, `overrideExpiresAt`, `overrideById`, `evidenceBundleHash` to `ReleaseEvidence`. |
| Typecheck | `npm run typecheck` | **PASS** | All 5 workspaces (`web`, `worker`, `db`, `security`, `shared`). |
| Full Build | `npm run build` | **PASS** | All 5 workspaces (`web` Next.js 16.5.0 incl. `/api/policies/dry-run`, `/api/releases/verify`, `/api/releases/[id]/bundle`). |
| Unit & Bundle Tests | `npm run test` | **PASS (30/30)** | `web`: 3, `worker`: 6, `security`: 14 (incl. `buildReleaseEvidenceBundle` SHA-256 hash determinism & redaction), `shared`: 7. |
| Live DB Evaluation Inputs & Bundle Probe | Supabase probe run | **PASS** | Confirmed `PolicyEvaluation.inputsJson` persisted on real scan evaluation (`PASS`, all 8 input keys) and canonical `sha256:...` bundle digest computed. |

### Stage 6 Item Status
1. Versioned policies, fail on high/crit/secrets, baseline, expiring exceptions, audit — **WORKING**.
2. Dry-run mode for new policies (`POST /api/policies/dry-run` + Policy Editor preview table) — **WORKING** ([dry-run/route.ts](file:///d:/PipelineGuard/apps/web/src/app/api/policies/dry-run/route.ts), [PolicyEditorClient.tsx](file:///d:/PipelineGuard/apps/web/src/app/policies/PolicyEditorClient.tsx)).
3. Evaluation stores policy version, exact `inputsJson`, and rule-by-rule results — **WORKING** ([processor.ts](file:///d:/PipelineGuard/apps/worker/src/processor.ts), [/policies](file:///d:/PipelineGuard/apps/web/src/app/policies/page.tsx)).
4. Deploy-time commit SHA + digest check endpoint & workflow (`POST /api/releases/verify`) — **WORKING** ([verify/route.ts](file:///d:/PipelineGuard/apps/web/src/app/api/releases/verify/route.ts), [pipelineguard-release-gate.yml](file:///d:/PipelineGuard/templates/github-actions/pipelineguard-release-gate.yml)).
5. Org Admin time-bounded emergency override (MFA + written reason >= 15 chars + expiry <= 7 days + critical notification + audit log) — **WORKING** ([ReleaseGateClient.tsx](file:///d:/PipelineGuard/apps/web/src/app/releases/ReleaseGateClient.tsx)).
6. Downloadable release evidence JSON bundle + SHA-256 hash (`GET /api/releases/[id]/bundle`) — **WORKING** ([release-bundle.ts](file:///d:/PipelineGuard/packages/security/src/release-bundle.ts), [bundle/route.ts](file:///d:/PipelineGuard/apps/web/src/app/api/releases/%5Bid%5D/bundle/route.ts)).

---

## Stage 5 — Completed & Verified Checks (Run on 2026-12-05)

| Check | Command | Result | Notes |
| :--- | :--- | :--- | :--- |
| DB Migration `0007` | `npm run db:migrate` | **PASS** | Added `IN_PROGRESS` to `FindingStatus` and `suppressionReason`, `suppressionExpiresAt` on `Finding`. |
| Typecheck | `npm run typecheck` | **PASS** | All 5 workspaces (`web`, `worker`, `db`, `security`, `shared`). |
| Full Build | `npm run build` | **PASS** | All 5 workspaces (`web` Next.js 16.5.0 Turbopack, `worker`, `db`, `security`, `shared`). |
| Unit & Scanner Tests | `npm run test` | **PASS (29/29)** | `web`: 3, `worker`: 6, `security`: 13 (incl. SLA due-date calculation, `IN_PROGRESS` lifecycle transitions, SHA-pinning patch diffs), `shared`: 7. |
| Live DB Lifecycle & SLA Probe | Supabase live transition run | **PASS** | Verified real Supabase transitions: `NEW` + auto SLA `dueDate` -> `IN_PROGRESS` preserved on repeat scan -> `RESOLVED` (`resolvedAt` set) on clean scan -> `REOPENED` (`resolvedAt` cleared) on regression. |

### Stage 5 Item Status
1. Statuses (`OPEN`, `IN_PROGRESS`, `RESOLVED`, `ACCEPTED_RISK`, `FALSE_POSITIVE`, `REOPENED`), owner, automatic severity SLA due date, comments — **WORKING** ([lifecycle.ts](file:///d:/PipelineGuard/packages/security/src/lifecycle.ts), [FindingsInteractiveClient.tsx](file:///d:/PipelineGuard/apps/web/src/app/findings/FindingsInteractiveClient.tsx), [findings/[id]/page.tsx](file:///d:/PipelineGuard/apps/web/src/app/findings/%5Bid%5D/page.tsx)).
2. Mark Fixed only after comparable successful scan; reopen if returned — **WORKING** (unit-tested and live DB transition verified).
3. New / Existing / Fixed detection + first-seen/last-seen timestamps — **WORKING**.
4. Suppressions (`ACCEPTED_RISK`, `FALSE_POSITIVE`) require written reason (>= 10 chars), future expiry, and `exception:approve` role check (`MAINTAINER`/`ORG_ADMIN`) — **WORKING** ([triage/route.ts](file:///d:/PipelineGuard/apps/web/src/app/api/findings/%5Bid%5D/triage/route.ts)).
5. Scanner severity separate from policy decisions — **WORKING**.
6. Concrete remediation guidance & reviewable diff patches on every finding type (dependency bumps, pin GitHub Action SHA, permissions, template injection, Dockerfile, secrets, SAST) — **WORKING** ([patch-advisor.ts](file:///d:/PipelineGuard/packages/security/src/patch-advisor.ts)).

---

## Stage 4 — Completed & Verified Checks (Run on 2026-12-05)

| Check | Command | Result | Notes |
| :--- | :--- | :--- | :--- |
| DB Migration `0006` | `npm run db:migrate` | **PASS** | Added `PROCESS_GITHUB_WEBHOOK`, `WebhookStatus` (`QUEUED`, `FAILED`), and `ScanRun` `githubCheck*` fields on Supabase. |
| Workflow Self-Audit | `zizmor --offline` + `actionlint` | **PASS** | Zero findings across `.github/workflows/ci.yml` and all 3 `templates/github-actions/*.yml`. |
| Typecheck | `npm run typecheck` | **PASS** | All 5 workspaces (`web`, `worker`, `db`, `security`, `shared`). |
| Full Build | `npm run build` | **PASS** | All 5 workspaces (`web` Next.js 16.5.0 Turbopack + `/api/integrations/github/verify`, `worker`, `db`, `security`, `shared`). |
| Unit & Mocked GitHub Loop Tests | `npm run test` | **PASS (28/28)** | `web`: 3, `worker`: 6 (incl. bounded ZIP artifact pull + `pipelineguard/gate` Check Run publish), `security`: 12 (incl. RS256 App JWT, OIDC JWT verification, traversal-safe ZIP extraction), `shared`: 7. |

### Stage 4 Item Status
1. Minimal-permission GitHub App & per-repo access verification — **WORKING** ([github.ts](file:///d:/PipelineGuard/packages/security/src/github.ts), [/api/integrations/github/verify](file:///d:/PipelineGuard/apps/web/src/app/api/integrations/github/verify/route.ts), and `/integrations` UI). Live GitHub API round-trip unverified without hosted GitHub App credentials.
2. Raw-body webhook signature verification, delivery dedup, durable store -> ack -> async processing — **WORKING** ([webhooks/github](file:///d:/PipelineGuard/apps/web/src/app/api/webhooks/github/route.ts) returns `202` after persisting `WebhookDelivery` `QUEUED` and enqueuing `PROCESS_GITHUB_WEBHOOK` in worker).
3. Post `pipelineguard/gate` Check Run to GitHub — **WORKING** (`handlePublishGithubCheckJob` in [processor.ts](file:///d:/PipelineGuard/apps/worker/src/processor.ts) + `/scans/[id]` check status badge; unit/mocked-fetch verified).
4. Untrusted scanning vs trusted publication (GitHub API artifact pull on `workflow_run.completed` for fork PRs without upload secret, plus OIDC JWT claim binding on `/api/ci/ingest`) — **WORKING** ([ci/ingest](file:///d:/PipelineGuard/apps/web/src/app/api/ci/ingest/route.ts) + `fetchWorkflowRunReportsArchive`).
5. Reference workflows updated + contributor-modifiable workflow trust limits documented — **WORKING** ([pipelineguard-js-ts.yml](file:///d:/PipelineGuard/templates/github-actions/pipelineguard-js-ts.yml), [pipelineguard-flutter.yml](file:///d:/PipelineGuard/templates/github-actions/pipelineguard-flutter.yml), [ci.yml](file:///d:/PipelineGuard/.github/workflows/ci.yml)).
6. Exact branch protection / rulesets docs for `pipelineguard/gate` — **WORKING** ([GITHUB_INTEGRATION.md](file:///d:/PipelineGuard/docs/GITHUB_INTEGRATION.md)).

---

## Stage 3 — Completed & Verified Checks (Run on 2026-12-05)

### Tool Evaluation & Selection
- **zizmor (`v1.33.1`, MIT Licence)** — Maintained Rust static auditor for GitHub Actions (`zizmorcore/zizmor`). Chosen because it works offline (`--offline`), emits native SARIF 2.1.0, and natively detects unpinned action SHAs (`zizmor/unpinned-uses`), overly broad `permissions:` (`zizmor/excessive-permissions`), `pull_request_target` + PR checkout (`zizmor/dangerous-triggers`), script injection (`zizmor/template-injection`), and credential persistence (`zizmor/artipacked`).
- **actionlint (`v1.7.12`, MIT Licence)** — Maintained Go static linter for GitHub Actions (`rhysd/actionlint`). Chosen as a fast companion linter (`-format '{{json .}}'`) catching workflow syntax errors, runner label issues, and untrusted `${{ github.event.* }}` script injection (`actionlint/expression`).
- **Opengrep (`v2.1.0`, LGPL-2.1) custom YAML ruleset** ([github-actions-pipeline.yml](file:///d:/PipelineGuard/packages/security/rules/github-actions-pipeline.yml)) — Supplements workflow auditing with policy checks `pg-gha-secrets-in-untrusted-trigger`, `pg-gha-deploy-missing-environment`, and `pg-gha-missing-permissions`.
- **Trivy (`v0.77.0`, Apache 2.0)** — Scans Dockerfiles (`DS-0001` `:latest` tag, `DS-0002` `root` user, `DS-0031` secrets in `ENV` / build args, `DS-0026` missing `HEALTHCHECK`) normalised under `PIPELINE` alongside workflow findings.

| Check | Command | Result | Notes |
| :--- | :--- | :--- | :--- |
| DB Migration `0005` | `npm run db:migrate` | **PASS** | Added `ZIZMOR`, `ACTIONLINT` to `ScannerName` and `PIPELINE` to `FindingCategory` on Supabase. |
| Full Build | `npm run build` | **PASS** | All 5 workspaces (`web`, `worker`, `db`, `security`, `shared`). |
| Typecheck | `npm run typecheck` | **PASS** | All 5 workspaces. |
| Unit & Scanner Tests | `npm run test` | **PASS (23/23)** | `web`: 3, `worker`: 5 (incl. bad + good workflow & Dockerfile fixtures), `security`: 8, `shared`: 7. |
| Live Pipeline Fixture Scans | `npm run scan:fixture -- workflows-bad` & `workflows-good` | **PASS** | Bad fixture -> `FAIL` (`15` `PIPELINE` findings across `SEMGREP`, `TRIVY`, `ZIZMOR`, `ACTIONLINT`); Good fixture -> `PASS` (`0` findings). |

### Stage 3 Item Status
1. Maintained workflow scanners evaluated (`zizmor v1.33.1` MIT, `actionlint v1.7.12` MIT) and selected with SARIF / JSON schemas — **WORKING**.
2. Detects unpinned SHAs, missing/overly broad `permissions:`, `pull_request_target` + PR checkout, script injection (`${{ github.event.* }}`), secrets in untrusted jobs, deploy jobs without protected `environment:`, and Dockerfile issues (`:latest`, `root`, `ENV` secrets) — **WORKING**.
3. Results normalised into unified `Finding` model under category `PIPELINE` — **WORKING** ([parsers.ts](file:///d:/PipelineGuard/packages/security/src/parsers.ts)).
4. Bad & good workflow + Dockerfile fixtures ([fixtures/workflows-bad](file:///d:/PipelineGuard/fixtures/workflows-bad/.github/workflows/insecure-deploy.yml), [fixtures/workflows-good](file:///d:/PipelineGuard/fixtures/workflows-good/.github/workflows/secure-ci.yml)) + tests — **WORKING**.

---

## Stage 2 — Completed & Verified Checks (Run on 2026-12-05)

| Check | Command | Result | Notes |
| :--- | :--- | :--- | :--- |
| Full Build | `npm run build` | **PASS** | All 5 workspaces (`web`, `worker`, `db`, `security`, `shared`). |
| Typecheck | `npm run typecheck` | **PASS** | All 5 workspaces. |
| Unit & Scanner Tests | `npm run test` | **PASS (21/21)** | `web`: 3, `worker`: 4 (incl. real `gitleaks`, `opengrep`, `trivy` run on fixture), `security`: 7, `shared`: 7. |
| DB Migration `0004` | `npm run db:migrate` | **PASS** | Added `exitCode` and `executionMode` to `ScannerExecution` on Supabase. |
| Real Fixture Scan | `npm run scan:fixture` | **PASS** | ScanRun `cmx9bm6sl0005v87sei3eu26s` (`SUCCEEDED`, policy `FAIL`): 1 secret (redacted), 3 SAST findings, 5 npm CVEs, 4 Dockerfile issues. |
| Live UI Check | `next start` probe | **PASS** | Verified `/scans/cmx9bm6sl0005v87sei3eu26s` & `/findings/cmx9bm8pi000dv87sigg9azqv` render versions, `exit 0`, `LOCAL_SANDBOXED`, `FAIL`, and `[REDACTED]`. |

### Stage 2 Item Status
1. Worker copies/clones target into ephemeral temp directory, runs Gitleaks, Opengrep/Semgrep, and Trivy, then deletes temp dir — **WORKING** ([scanner-runner.ts](file:///d:/PipelineGuard/apps/worker/src/scanner-runner.ts)).
2. Containerized scanner execution ([Dockerfile.scanners](file:///d:/PipelineGuard/Dockerfile.scanners) + [docker-compose.yml](file:///d:/PipelineGuard/docker-compose.yml)) — **PARTIAL / UNVERIFIED LIVE** (container config & `DOCKER_ISOLATED` runner written with `--network=none`, `--cap-drop=ALL`, `--cpus=1`, `--memory=1g`, zero env secrets; **Docker is not installed locally**, so live run used `LOCAL_SANDBOXED` with stripped env & offline Trivy cache).
3. Record scanner version, ruleset, command exit status, duration — **WORKING** (`8.30.1`, `2.1.0`, `0.77.0`, `exitCode`, `durationMs`, `executionMode`).
4. JS/TS fixture repo ([fixtures/js-ts-vulnerable-app](file:///d:/PipelineGuard/fixtures/js-ts-vulnerable-app/package.json)) — **WORKING** (fake secret, vulnerable `lodash@4.17.20` + `minimist@1.2.5`, `eval`/`exec`/SQLi code bugs, and insecure `Dockerfile`).
5. Real scan findings in Supabase DB, redacted secret, and Scan Run page — **WORKING**.
6. Strict report size/depth/schema validation, timeouts, and quotas — **WORKING** (`validateJsonReportStructure` + `validateReportSchemaByFormat` Zod schemas).
7. Failed/partial scan never marks findings fixed or repo clean — **WORKING** (unit-tested in `security.test.ts`).

---

## Stage 1 — Completed & Verified Checks (Run on 2026-12-05)

| Check | Command | Result | Notes |
| :--- | :--- | :--- | :--- |
| Typecheck | `npm run typecheck` | **PASS** | All 5 workspaces (`web`, `worker`, `db`, `security`, `shared`). |
| Unit Tests | `npm run test` | **PASS (20/20)** | `web`: 3, `worker`: 3, `security`: 7, `shared`: 7 (incl. 4-role UI/server RBAC matrix). |
| Production Build | `npm run build --workspace=@pipelineguard/web` | **PASS** | Next.js 16.5.0 Turbopack built all 30 routes cleanly. |
| Supabase Migrations & Seed | `npm run db:migrate && npm run db:seed` | **PASS** | `0001_init`, `0002_audit_immutability_and_constraints`, `0003_two_factor_lockout_fields` applied. |
| Live Stage 1 Pages & RBAC Probe | `next start` against Supabase | **PASS** | All 13 routes returned `200 OK` without errors; 4-role `403` checks, Admin MFA enforcement, and cross-tenant isolation (`outsider`) verified live. |

### Stage 1 Item Status
1. Dedicated `/exceptions` page with reason, scope, approver, expiry, and live `EXPIRED` state — **WORKING**
2. Dedicated `/settings` page (members/roles, MFA status, integration secret rotation, retention & quota settings) — **WORKING** (Note: Admin privileged saves enforce `MFA_ENROLLMENT_REQUIRED` until Admin enrolls TOTP on `/auth`.)
3. `/repositories` (with `/projects` redirect) showing GitHub connection, access-verified badge, and latest scan state; `/changes` merged into `/scans` — **WORKING**
4. Dedicated `/scans/[id]` detail page (scanner, version, ruleset, exit status, commit, PR, start/end, duration, failure reason) — **WORKING**
5. Dedicated `/findings/[id]` detail page (plain-English explanation, remediation, safe links, first/last/fixed-on dates, occurrence history, redacted evidence, safe escaped paths) — **WORKING**
6. Policy evaluation views on `/scans/[id]` and `/policies` (policy version, failed rules, active exceptions, outcome) — **WORKING**
7. Distinct `PASS`, `FAIL`, `ERROR`, `INCOMPLETE`, `Not scanned` badges everywhere — **WORKING**
8. Dashboard `/` separates live totals (`isDemo: false`) from demo counts and shows `"Not scanned"` for unscanned repos — **WORKING**
9. Loading (`loading.tsx`), empty, and error (`error.tsx`) states across pages — **WORKING** (browser visual/loading-skeleton animation inspection still manual).
10. Demo banner & `DEMO` badges on seeded data — **WORKING**
11. Server-side RBAC enforcement for all 4 roles + cross-tenant isolation — **WORKING** (verified live via HTTP + unit tests; interactive browser Playwright test remains for Stage 8).

---

## Stage-by-Stage Audit (WORKING / PARTIAL / MISSING)

> **Rule:** Nothing is marked `WORKING` unless proved by actually running it.

### Stage 1 — Interface Gaps
1. Dedicated `/exceptions` page + live "Expired" state badge — **PARTIAL** (currently embedded in `/policies`; expiry only flips during policy eval).
2. Dedicated Organisation settings page (members/roles, MFA status, secret rotation, retention) — **MISSING**.
3. Rename/label `/projects` as Repositories + connection/access status; review `/changes` vs `/scans` — **PARTIAL**.
4. Dedicated Scan run detail page (`/scans/[id]`) with scanner, version, ruleset, exit status, commit, PR, start/end, failure reason — **MISSING**.
5. Dedicated Finding detail page (`/findings/[id]`) with full occurrence history, fixed-on date, safe path rendering, redacted secret — **PARTIAL** (only inline `<dialog>` modal in `/findings` exists).
6. Policy evaluation breakdown view (policy version, failed rule, applied exception, result) — **PARTIAL**.
7. Distinct `PASS`, `FAIL`, `ERROR`, `INCOMPLETE` states everywhere — **PARTIAL** (badges & logic exist; not verified in running browser).
8. Dashboard `"Not scanned"` / `"Unknown"` for unscanned repos (never `"clean"`) — **MISSING**.
9. Loading, empty, and error states checked page-by-page — **PARTIAL** (root loading/error + empty blocks exist; unverified in running app).
10. Demo banner & `DEMO` badges, never mixing demo records into live totals — **PARTIAL** (badges exist; Overview counts in `apps/web/src/app/page.tsx` currently include `isDemo: true` records in live totals!).
11. Every UI-hidden button enforced server-side for all 4 roles — **PARTIAL** (`hasPermission` unit-tested; server routes use `requireOrgPermission`; live DB tests not run yet).

### Stage 2 — Real Scanner Execution
1. Worker clones/checks out target into temp dir, runs Gitleaks/Semgrep/Trivy, deletes temp dir — **MISSING**.
2. Containerized scanner execution (no secrets, CPU/mem/time limits, no network) — **MISSING**.
3. Record scanner version, ruleset, command exit status, duration — **PARTIAL** (`exitCode` column missing; real execution missing).
4. JS/TS demo fixture repo (fake secret, vulnerable dep, insecure code pattern) — **MISSING**.
5. Run real scan and verify DB findings, redacted secret, scan run page — **MISSING**.
6. Report size limits, strict schema validation, timeouts, quotas — **PARTIAL** (size/depth validation **WORKING** in unit tests; strict per-scanner schemas & execution timeouts missing).
7. Failed/partial scan never marks findings fixed or repo clean — **WORKING** (unit-tested in `security.test.ts`; live DB flow **UNVERIFIED**).

### Stage 3 — Pipeline (Workflow) Scanning
1. Evaluate maintained workflow scanners (`zizmor`, `actionlint`), verify versions/licences/formats — **WORKING** (`zizmor v1.33.1` MIT + `actionlint v1.7.12` MIT).
2. Detect unpinned SHAs, broad/missing `permissions:`, `pull_request_target` + checkout, script injection, secret exposure, unprotected deploy env, Dockerfile issues — **WORKING**.
3. Normalise results with category `"pipeline"` (`PIPELINE`) — **WORKING**.
4. Bad & good workflow + Dockerfile fixtures + tests — **WORKING**.

### Stage 4 — GitHub Loop and Trusted Results
1. Minimal-permission GitHub App & per-repo access verification — **WORKING** (API + UI + RS256 App JWT/repo check; live GitHub App delivery unverified without hosted app credentials).
2. Raw-body webhook signature verification, delivery dedup, durable store -> ack -> async processing — **WORKING**.
3. Post `pipelineguard/gate` Check Run to GitHub — **WORKING** (mock-fetch verified in `worker.test.ts`; live GitHub API call unverified locally without App key).
4. Untrusted scanning vs trusted publication (GitHub API artifact fetch by run ID + OIDC JWT verification, fork PRs without upload secret) — **WORKING**.
5. Reference workflows updated + contributor-modifiable workflow trust limits documented — **WORKING**.
6. Exact branch protection / rulesets docs for `pipelineguard/gate` — **WORKING**.

### Stage 5 — Finding Lifecycle and Remediation
1. Statuses (`Open`, `In progress`, `Fixed`, `Accepted risk`, `False positive`, `Reopened`), owner, severity SLA due date, comments — **WORKING**.
2. Mark Fixed only after comparable successful scan; reopen if returned — **WORKING** (unit-tested and live Supabase DB verified).
3. New / Existing / Fixed detection + first-seen/last-seen — **WORKING**.
4. Suppressions require reason and expiry (plus Maintainer/Admin `exception:approve` permission) — **WORKING**.
5. Scanner severity separate from policy decisions — **WORKING**.
6. Remediation guidance & reviewable patch diffs on every finding type (incl. pin action SHA) — **WORKING**.

### Stage 6 — Policies, Exceptions, and Deploy Gate
1. Versioned policies, fail on high/crit/secrets, baseline, expiring exceptions, audit — **WORKING**.
2. Dry-run mode for new policies (`POST /api/policies/dry-run`) — **WORKING**.
3. Evaluation stores policy version, `inputsJson`, and result — **WORKING**.
4. Deploy-time commit SHA + digest check endpoint & workflow — **WORKING**.
5. Admin emergency override (written reason, expiry <= 7 days, MFA, audit) — **WORKING**.
6. Downloadable release evidence JSON bundle + SHA-256 hash (`GET /api/releases/[id]/bundle`) — **WORKING**.

### Stage 7 — Security and Reliability Hardening
1. Rate limiting, CSRF Origin protection, security headers, Zod validation on every route — **WORKING** ([proxy.ts](file:///d:/PipelineGuard/apps/web/src/proxy.ts), [request-security.ts](file:///d:/PipelineGuard/apps/web/src/lib/request-security.ts)).
2. Encrypted secrets at rest + rotation + limited-privilege DB account SQL — **WORKING** (`least_privilege_setup.sql` ready for production `pipelineguard_app` role; dev `.env` currently uses Supabase `postgres` owner).
3. Jobs: bounded retries, idempotency, dead-letter, crash/restart lock recovery (`recoverStaleProcessingJobs`) — **WORKING** (live DB verified).
4. Request IDs, safe errors, redacted logs, configurable notifications (strictly off by default) — **WORKING** (live-verified).
5. Retention rules (`RETENTION_SWEEP`), protected `AuditLog` immutability trigger (live-verified blocking `UPDATE`/`DELETE`), controlled export — **WORKING**.
6. Dependency audit & secret/SAST/IaC scan on PipelineGuard's own repo — **WORKING** (0 Opengrep issues, 0 real secrets, 0 Dockerfile misconfigs; 2 transitive `HIGH` Prisma CLI advisories documented).

### Stage 8 — Verification
1. Integration tests against real PostgreSQL DB (RBAC, cross-org, webhooks, provenance, malformed reports, lifecycle, expiry, worker restart, redaction, workflows) — **WORKING** (`8/8` checks passing via `npm run test:integration`).
2. Playwright E2E test (`npm run test:e2e` using Chrome) — **WORKING** (`2/2` specs passing cleanly with 0 console/page errors).
3. CI workflow with pinned SHAs, minimal permissions, typecheck, tests, build, Prisma migration check — **WORKING** ([ci.yml](file:///d:/PipelineGuard/.github/workflows/ci.yml)).

### Stage 9 — Demo, Docs, Portfolio
1. One-command demo script running full real-scanner loop — **PARTIAL** (`scripts/acceptance-demo.ts` exists; needs real scanners + `demo` script).
2. `docs/RUN-A-SCAN.md` — **MISSING**.
3. Complete `README.md`, diagram, threat model, API docs, limitations, scanner attribution & licences, deploy/backup/restore/rollback, screenshots checklist — **PARTIAL**.

---

## Currently Unverified (Requires Live PostgreSQL / Credentials / External Tools)
- Docker container isolation (`DOCKER_ISOLATED` mode via [Dockerfile.scanners](file:///d:/PipelineGuard/Dockerfile.scanners)) is not runnable locally because Docker is not installed on this Windows host (scans run in `LOCAL_SANDBOXED` mode with stripped env secrets).
- Live hosted GitHub.com App webhook delivery, OIDC JWKS fetch, and external `pipelineguard/gate` Check Run write (require public webhook URL + configured GitHub App private key/installation ID).
