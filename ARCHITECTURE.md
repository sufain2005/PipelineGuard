# PipelineGuard Architecture

PipelineGuard is a DevSecOps platform designed for **JavaScript/TypeScript** (Next.js, Node.js, APIs) and **Flutter/Dart** repositories (such as BusYaavaga's passenger/driver apps, owner/admin portals, and Node.js + PostgreSQL backend).

---

## 1. Core Architectural Separation & Trust Boundaries

PipelineGuard strictly separates **four layers** so that untrusted repository code or malformed scanner reports can never compromise the web application, database credentials, or merge decisions:

```
┌───────────────────────────────────────────────────────────────────────────┐
│ 1. Untrusted Execution Zone (GitHub Actions / Isolated CI Runners)        │
│    - Runs Gitleaks, Semgrep CE, Trivy, dart analyze, npm/pub checks       │
│    - Untrusted PR jobs have NO PipelineGuard secrets & read-only tokens   │
│    - Produces SARIF / JSON / CycloneDX SBOM artifacts                     │
└──────────────────────────────────┬────────────────────────────────────────┘
                                   │ OIDC / Signed Upload / Verified GitHub Run
                                   ▼
┌───────────────────────────────────────────────────────────────────────────┐
│ 2. Web Control Plane (apps/web — Next.js App Router + Tailwind CSS)       │
│    - Never runs `npm install`, repository builds, or scanner CLIs         │
│    - Authenticates users (Better Auth + Admin TOTP MFA + Rate Limiting)   │
│    - Verifies GitHub App webhook HMAC-SHA256 signatures & delivery IDs    │
│    - Enforces Organisation/Project RBAC on every API route & Server Action│
│    - Queues durable jobs in PostgreSQL (`DurableJob` table)               │
└──────────────────────────────────┬────────────────────────────────────────┘
                                   │ PostgreSQL Durable Job Queue
                                   ▼
┌───────────────────────────────────────────────────────────────────────────┐
│ 3. Durable Worker Process (apps/worker — Separate Node.js/TS Process)     │
│    - Claims jobs idempotently with bounded retries & dead-letter recovery │
│    - Validates, size/depth-checks, redacts, and normalises reports        │
│    - Infers finding lifecycle (NEW, EXISTING, RESOLVED, REOPENED, etc.)   │
│    - Evaluates versioned Policy-as-Code rules & expires stale exceptions  │
│    - Publishes verified GitHub Check Runs (separate from untrusted PRs)   │
│    - Dispatches notifications & optional Sentinel Desk exports            │
└──────────────────────────────────┬────────────────────────────────────────┘
                                   │ Least-Privilege PostgreSQL Roles
                                   ▼
┌───────────────────────────────────────────────────────────────────────────┐
│ 4. Persistence Layer (PostgreSQL 18 + Prisma)                             │
│    - Append-only / protected AuditLog records                             │
│    - Encrypted integration secrets (AES-256-GCM with key versioning)      │
│    - Strict multi-tenant isolation keyed by organisationId & projectId    │
└───────────────────────────────────────────────────────────────────────────┘
```

### Key Security Invariants
1. **No Code Execution in Request Handlers:** `apps/web` never clones repositories, runs `npm install`, executes `build_runner`, or spawns scanner binaries.
2. **Untrusted Uploads vs. Verified CI Provenance:**
   - **Demo / Manual Imports (`DEMO_IMPORT`):** Clearly labelled as unverified demonstration data; **never** eligible to satisfy branch-protection policies or release gates.
   - **Verified CI Results (`VERIFIED_CI`):** Bound to a verified GitHub App installation, repository ID, workflow run ID, commit SHA, PR number (if applicable), and scanner identity.
3. **Secret Redaction Before Persistence:** Raw secret values are redacted in memory during report parsing before any database write or UI render.
4. **Safe Text Rendering:** Untrusted SARIF/scanner strings are validated with strict size/depth limits and rendered strictly as escaped text in React—never via `dangerouslySetInnerHTML` or `innerHTML`.
5. **Isolated Server-Side Scanning (Optional):** Trusted CI scanning in GitHub Actions is the primary recommended mode. If local/server-side scanning is invoked via an optional ephemeral runner, it runs without database/app secrets, without Docker socket mounts, as non-root with strict CPU/memory/timeout/output limits. Ordinary containers alone do **not** guarantee isolation against hostile code (kernel/VM isolation such as Firecracker/gVisor is required for multi-tenant untrusted execution).

---

## 2. Monorepo Structure

```text
PipelineGuard/
├── apps/
│   ├── web/            # Next.js App Router UI, Auth, RBAC APIs, GitHub webhooks
│   └── worker/         # Durable background worker (report ingestion, policy eval, notifications)
├── packages/
│   ├── db/             # Prisma schema, migrations, seed data, least-privilege client helpers
│   ├── security/       # Parsers (SARIF/Gitleaks/Trivy/CycloneDX/Dart), redactor, fingerprinter, policy engine, crypto
│   └── shared/         # RBAC permission matrix, Zod schemas, shared domain types, safe logger
├── templates/
│   └── github-actions/ # Hardened CI workflow templates (JS/TS, Flutter/Dart, Release Gate)
├── docs/               # Beginner guide, threat model, GitHub App guide, BusYaavaga integration guide
├── docker-compose.yml  # Reproducible local PostgreSQL + app/worker runtime
├── ARCHITECTURE.md
└── PROGRESS.md
```

---

## 3. Identity, Multi-Tenancy, and RBAC

### Roles & Permission Matrix

| Capability | Org Admin | Maintainer | Analyst | Viewer |
| :--- | :---: | :---: | :---: | :---: |
| View dashboards, scans, findings, release evidence | Yes | Yes | Yes | Yes |
| View audit history | Yes | Yes | Yes | No |
| Connect / edit repositories & project settings | Yes | Yes | No | No |
| Trigger / import demo reports & rerun evaluation | Yes | Yes | Yes | No |
| Triage findings (assign, comment, due date, false positive) | Yes | Yes | Yes | No |
| Request / approve risk exceptions (with expiry) | Yes (Approve) | Yes (Approve) | Request only | No |
| Edit & publish versioned security policies / baselines | Yes | Yes | No | No |
| Approve production release gates | Yes | Yes | No | No |
| Manage integrations, secrets, org members, MFA policy | Yes | No | No | No |
| Manage retention, data exports, & deletion | Yes | No | No | No |

### Authentication & Session Security
- Powered by **Better Auth** with Prisma + PostgreSQL adapter.
- Passwords hashed with strong adaptive hashing (`scrypt` via Better Auth).
- **Administrator MFA:** Organisation Admins are required to enroll in TOTP 2FA (`twoFactor` plugin) with single-use hashed backup recovery codes before performing privileged admin mutations.
- **Sessions:** `HttpOnly`, `SameSite=Lax`, `Secure` (in production) session cookies with configurable expiry and server-side revocation.
- **Rate Limiting:** Sliding-window/token-bucket rate limits on sign-in, MFA verification, webhook endpoints, and report uploads.

---

## 4. Scanner Coverage, Licences & Documented Gaps

| Category | Tool Selected | Licence | Ecosystems Covered | Documented Limitations / Gaps |
| :--- | :--- | :--- | :--- | :--- |
| **Secret Detection** | **Gitleaks** (CLI) | MIT | All text/git files (JS/TS, Dart, `.env`, config) | Uses regex + entropy; may miss novel/custom token formats without custom `gitleaks.toml` rules. Note: `gitleaks-action` has commercial terms for orgs, so templates invoke the MIT CLI directly. |
| **Static Analysis (SAST)** | **Semgrep CE** | Engine: LGPL-2.1<br>Rules: Semgrep Rules License v1.0 | JavaScript, TypeScript, JSX/TSX, YAML, Dockerfile | CE performs single-file & intra-file taint analysis (no cross-file taint). **No Dart parser in Semgrep CE.** Ruleset licence permits internal CI use, not competing SaaS resale. |
| **Dependencies / Containers / IaC / SBOM / Licences** | **Trivy** | Apache 2.0 | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `pubspec.lock`, Dockerfiles, Terraform/K8s/Helm, CycloneDX SBOM | Vulnerability accuracy depends on Aqua vulnerability DB freshness; licence detection is heuristic inventory, **not legal advice**. |
| **Dart / Flutter Analysis** | **`dart analyze`** & **`dart pub outdated`** | BSD-3-Clause (Dart SDK) | Dart & Flutter packages (`pubspec.yaml` / `pubspec.lock`) | `dart analyze` reports compiler/linter/type diagnostics, **not dedicated security taint SAST**. Tagged explicitly as `LINT_ANALYSIS` vs `SECURITY_FINDING`. Does not cover native Android (Kotlin/Java/Gradle) or iOS (Swift/ObjC/Xcode signing) binary/runtime mobile security. |

### Policy Outcomes
Policy evaluation always emits one of five explicit states:
- `PASS` — All required scanners ran cleanly and no policy rules failed.
- `FAIL` — One or more blocking rules failed (e.g., detected secret, new critical/high finding, expired exception).
- `ERROR` — Scanner execution or report parsing encountered an internal/tool error.
- `INCOMPLETE` — Required scanner coverage is missing, partial, or timed out. **Never treated as `PASS`.**
- `NOT_APPLICABLE` — Repository/target has no applicable artifacts for a specific scanner (e.g., no `Dockerfile` when container check is optional).

---

## 5. Comparable Scan Resolution Logic

PipelineGuard only marks a previously `OPEN` finding as `RESOLVED` when:
1. A new `VERIFIED_CI` (or matching `DEMO_IMPORT` in demo scope) scan completes with status `SUCCEEDED` for the **same repository, branch/target, and scanner + scan scope**.
2. The finding's stable `fingerprint` is absent from the new comparable scan.
3. Failed (`FAILED`), partial (`INCOMPLETE`), or narrower-scope scans **never** auto-resolve existing findings.
4. If a previously `RESOLVED` finding reappears in a later comparable scan, its lifecycle transitions to `REOPENED` and audit history records the transition.

---

## 6. External Services & Low-Cost Local Development

| Service | Local Development | Production / Optional | Cost Notes |
| :--- | :--- | :--- | :--- |
| **PostgreSQL 18** | Local installation or Docker Compose | Managed PostgreSQL (e.g., Neon/Supabase/RDS) | \$0 locally |
| **GitHub App** | Optional (webhooks testable via signed local simulator) | Free GitHub App on your GitHub account/org | \$0 for public & standard private repo usage within GitHub Actions free tier |
| **GitHub Actions** | Templates included | Runs on GitHub-hosted runners | 2,000 free mins/month on GitHub Free for private repos; unlimited on public repos |
| **Sentinel Desk** | Optional HTTP webhook mock / disabled by default | Separate scoped API key | Optional; export failure never alters scan verdicts |
