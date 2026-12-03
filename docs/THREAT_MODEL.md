# PipelineGuard Threat Model & Security Limitations

## 1. Trust Boundaries

1. **Browser -> Web App (`apps/web`):**
   - Protected by Better Auth `HttpOnly`, `SameSite=Lax` sessions, rate limiting, and Admin TOTP MFA enforcement.
   - All backend routes verify organisation membership (`requireOrgPermission`), preventing cross-tenant IDOR.
   - Security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `CORP: same-origin`).
2. **Untrusted PR Code -> GitHub Runners -> PipelineGuard:**
   - PipelineGuard **never** runs `npm install`, `flutter pub get`, or scanner binaries inside Next.js request handlers.
   - Untrusted fork PRs run with `contents: read` and zero PipelineGuard ingestion secrets.
   - Demo uploads (`/api/scans/import-demo`) are strictly tagged `DEMO_IMPORT` and cannot pass enforcement policies or release gates.
3. **Webhooks & CI Uploads -> Durable Worker (`apps/worker`):**
   - Webhooks require valid HMAC-SHA256 (`X-Hub-Signature-256`) and unique `X-GitHub-Delivery` deduplication.
   - CI ingestion requires valid `X-PipelineGuard-Signature` bound to a registered repository and 40-char commit SHA.
   - Report payloads are validated for byte size (5–10 MiB max) and JSON nesting depth (32–40 max) before parsing.
4. **Database (`PostgreSQL`):**
   - Secrets (`IntegrationConfig`) encrypted with AES-256-GCM (`ENCRYPTION_KEY_V1`, versioned for rotation).
   - `AuditLog` protected by hash-chaining (`prevHash` -> `entryHash`), PostgreSQL `BEFORE UPDATE OR DELETE` trigger, and least-privilege `pipelineguard_app` grants (`REVOKE UPDATE, DELETE, TRUNCATE`).

---

## 2. Explicit Security Limitations

- **Container Isolation Warning:** Ordinary Docker containers share the host Linux kernel and do **not** guarantee isolation against malicious build scripts or hostile code. Therefore PipelineGuard defaults to **Trusted CI Scanning** on isolated GitHub runners; if server-side scanning is added later for untrusted code, use microVM/sandbox isolation (e.g., Firecracker or gVisor).
- **Dashboard Merge Blocking:** The PipelineGuard UI alone cannot stop a developer from clicking "Merge" on GitHub. You **must** enable GitHub Branch Protection / Repository Rulesets requiring PipelineGuard checks.
- **Licence Inventory:** Trivy/CycloneDX licence flags highlight copyleft or unknown licences for human review and **do not** constitute legal advice.
- **Mobile Static Coverage:** `dart analyze` checks Dart types/lints only; it does not audit native Android/iOS platform code, keystores, or runtime behaviour.
- **In-Memory API Rate Limiter:** Default rate limiter is per-instance in-memory; for multi-replica production deployments, back `rate-limit.ts` with Redis or PostgreSQL.
