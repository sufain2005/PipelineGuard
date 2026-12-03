# Integrating PipelineGuard with BusYaavaga (Node.js, Next.js & Flutter)

This guide shows how to connect your real **BusYaavaga** repositories to PipelineGuard without changing your application code unless you choose to add the CI workflow files.

---

## 1. BusYaavaga Node.js + PostgreSQL Backend

1. In PipelineGuard (`/projects`), create a project:
   - **Name:** `BusYaavaga Backend API`
   - **Ecosystem:** `JS_TS`
   - **Repository:** `<your-github-username>/busyaavaga-backend`
2. In your backend repository, copy `templates/github-actions/pipelineguard-js-ts.yml` to `.github/workflows/pipelineguard.yml`.
3. Add repository variable `PIPELINEGUARD_URL` and repository secret `PIPELINEGUARD_INGEST_SECRET` (matching `CI_INGEST_HMAC_SECRET` in PipelineGuard `.env`).
4. What gets scanned:
   - **Gitleaks:** Catches leaked PostgreSQL passwords, JWT secrets, or payment keys in commits.
   - **Semgrep CE:** Checks Express/Fastify routes, SQL query concatenation, and SSRF/XSS patterns.
   - **Trivy:** Checks `package-lock.json` and any `Dockerfile` (e.g., running Node as root).

---

## 2. BusYaavaga Owner & Admin Portal (Next.js)

1. Connect `BusYaavaga Owner Portal` as `JS_TS` in `/projects`.
2. Reuse `templates/github-actions/pipelineguard-js-ts.yml`.
3. Add a strict Policy-as-Code rule requiring `GITLEAKS`, `SEMGREP`, and `TRIVY` on `main`.
4. Before deploying a portal build, run `templates/github-actions/pipelineguard-release-gate.yml` with the Docker image or build tarball SHA-256 digest (`sha256sum portal.tar.gz`).

---

## 3. BusYaavaga Passenger & Driver Apps (Flutter / Dart)

1. Connect each app (`busyaavaga-passenger`, `busyaavaga-driver`) in `/projects` with **Ecosystem:** `FLUTTER_DART`.
2. Copy `templates/github-actions/pipelineguard-flutter.yml` to `.github/workflows/pipelineguard.yml`.
3. Understand what is covered vs. gaps:
   - **Covered:** Leaked Firebase/Maps/API keys (Gitleaks), `pubspec.lock` CVEs & licences (Trivy), Dart static lints (`dart analyze`, tagged `LINT_ANALYSIS`), and outdated packages (`dart pub outdated`).
   - **Explicitly Not Covered:** Semgrep CE does not parse Dart; native Android (`android/` Kotlin/Gradle) and iOS (`ios/` Swift/Xcode signing/Entitlements) runtime mobile security require dedicated mobile scanners (e.g., MobSF or platform-specific Gradle/Xcode analyzers).
