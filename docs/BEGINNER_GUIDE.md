# PipelineGuard Beginner Operating Guide

Welcome to PipelineGuard! This guide explains in plain English how PipelineGuard works and how to run it step-by-step on your computer.

---

## What PipelineGuard Does

PipelineGuard watches your code repositories (websites, Node.js APIs, and Flutter apps) and helps you catch security problems **before** they reach your users:

1. **Secrets Detection (Gitleaks):** Catches accidentally committed API keys, passwords, and database URLs — and masks/redacts them before storing anything.
2. **Static Code Analysis (Semgrep CE for JS/TS):** Finds dangerous coding patterns (like SQL injection or unsafe HTML rendering) in your JavaScript and TypeScript files.
3. **Dependency, Container & Config Checks (Trivy):** Checks `package-lock.json`, `pubspec.lock`, and `Dockerfile`s for known CVEs, risky configurations, and creates a software inventory (SBOM + licence flags).
4. **Flutter / Dart Checks (`dart analyze` & `dart pub outdated`):** Reports Dart compiler/linter warnings separately from security vulnerabilities so you never confuse "no lint errors" with "mobile security".

---

## Step 1: Prepare Your Environment File

1. Copy `.env.example` to `.env` in the `PipelineGuard` folder.
2. Generate two random 64-character secrets using Node.js:
   ```powershell
   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
   ```
3. Paste those generated values into `.env` for:
   - `BETTER_AUTH_SECRET`
   - `ENCRYPTION_KEY_V1`
   - `CI_INGEST_HMAC_SECRET`
4. Set `DATABASE_URL` and `DIRECT_MIGRATION_URL` in `.env` to point to your PostgreSQL 18 database (`pipelineguard`).

---

## Step 2: Create the Database & Seed Demo Data

Run these commands from the root `PipelineGuard` folder:

```powershell
npm run db:generate
npm run db:migrate
npm run db:seed
```

- `db:migrate` creates all tables and locks down the `AuditLog` table so old audit records cannot be edited or deleted.
- `db:seed` creates **synthetic demo projects** modeled after BusYaavaga (labelled `DEMO DATA`) so you can explore the dashboard immediately.

---

## Step 3: Start the Web App and Worker

PipelineGuard runs in **two separate processes** for safety:
1. **Terminal 1 (Web Dashboard & APIs):**
   ```powershell
   npm run dev
   ```
   Open [http://localhost:3000](http://localhost:3000) in your browser.

2. **Terminal 2 (Background Durable Worker):**
   ```powershell
   npm run dev:worker
   ```
   The worker processes uploaded reports, checks policies, and updates the Health page heartbeat.

---

## Step 4: Sign In & Turn On Admin MFA

1. Open `http://localhost:3000/auth`.
2. Sign in with the seeded Organisation Admin demo account:
   - Email: `admin@busyaavaga.local`
   - Password: `PipelineGuard!Demo2026`
3. Stay on `/auth` and follow **Enroll TOTP Authenticator**:
   - Scan or paste the setup URI into an authenticator app (Google Authenticator, 1Password, Authy).
   - Save the 8 backup recovery codes somewhere safe.
   - Enter the 6-digit code to activate MFA.
   - *Why?* PipelineGuard blocks Organisation Admins from editing integration secrets or retrying failed jobs until MFA is enabled.

---

## Step 5: Explore the 9 Pages in Plain English

- **Overview:** Shows real counts from your database (open criticals, verified passing scans, active exceptions).
- **Projects & Repos:** Add your real JS/TS or Flutter repositories here.
- **PRs & Commits:** Shows pull requests and commits sent by GitHub webhooks (including whether a PR came from an external fork).
- **Scan Runs:** Shows every scan, whether it came from **Verified CI** or a **Demo Import**, plus SBOM licence flags. You can also test uploading a sample JSON report here.
- **Findings:** Lists every security issue and Dart lint warning. Click **Inspect & Remediate** to assign a developer, set a due date, write comments, or generate a reviewable patch diff.
- **Policies & Exceptions:** Edit your YAML security rules (e.g., "fail on secrets and new CRITICAL/HIGH bugs") and approve temporary expiring exceptions.
- **Releases:** Verify that a release tag + file SHA-256 checksum matches a passing scan on the exact commit before approving a production deploy.
- **Integrations:** Store encrypted GitHub App or Sentinel Desk keys.
- **Health & Audit History:** Monitor the background worker, retry failed jobs, and inspect or export the tamper-evident audit log.
