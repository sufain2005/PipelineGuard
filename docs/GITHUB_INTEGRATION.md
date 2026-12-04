# GitHub App, Trusted CI, & Branch Protection Guide

PipelineGuard follows the **Trusted CI Scanning & Out-of-Band Publication** model: GitHub Actions runs static scanners in ephemeral GitHub runners, and PipelineGuard verifies, normalises, enforces policies, and publishes the commit check run **`pipelineguard/gate`**.

---

## 1. Two Trusted Publication Paths (No Secrets in Fork PRs!)

1. **GitHub App Artifact Pull (Recommended for ALL PRs including Forks)**
   - Pull request jobs (`pull_request`) run only static scanners with `permissions: contents: read` and **zero upload secrets** (`PIPELINEGUARD_INGEST_SECRET` is never exposed to PR code).
   - The workflow uploads `.pipelineguard-reports/*` as a GitHub Actions artifact (`pipelineguard-reports` or `pipelineguard-flutter-reports`).
   - GitHub delivers a signed `workflow_run` webhook to `POST /api/webhooks/github`.
   - PipelineGuard verifies the `X-Hub-Signature-256` HMAC over the raw body, stores and deduplicates the `X-GitHub-Delivery` ID, queues `PROCESS_GITHUB_WEBHOOK`, fetches the artifact ZIP via the GitHub App installation token (`GET /repos/{owner}/{repo}/actions/runs/{run_id}/artifacts`), schema-validates reports, evaluates policy, and posts the **`pipelineguard/gate`** Check Run to the commit SHA.
2. **GitHub Actions OIDC (`Authorization: Bearer <jwt>`) on Trusted Pushes**
   - On `push` to protected branches (`main`), the workflow can authenticate directly to `POST /api/ci/ingest` using GitHub Actions OIDC (`id-token: write`, verified against `https://token.actions.githubusercontent.com/.well-known/jwks`).
   - PipelineGuard strictly requires the signed JWT claims (`repository`, `sha`, `run_id`) to match the ingested JSON body so no workflow can spoof results for another repository or commit.

---

## 2. Contributor-Modifiable Workflow Trust Limits

> **Security Warning:** On `pull_request` events, GitHub runs the workflow file from the PR merge commit (contributor-editable!). A contributor **cannot** steal `CI_INGEST_HMAC_SECRET` or spoof another commit SHA via OIDC because:
> - No secrets are exposed to PR jobs.
> - OIDC claims (`repository`, `sha`, `run_id`) are signed by GitHub's identity provider, not controlled by repository YAML.
> - However, a PR contributor *could* alter a PR workflow step to suppress scanner findings or emit an empty report!
>
> **Mandatory Mitigation:**
> 1. Enable **Zizmor + Actionlint + Opengrep Pipeline Scanning** (`category: PIPELINE`) to flag workflow edits immediately.
> 2. Protect `.github/workflows/*` with **`CODEOWNERS`** + GitHub Branch Rulesets requiring Code Owner review before merging any workflow modification.
> 3. Do **not** trigger `pull_request_target` with PR code checkout.

---

## 3. Minimal-Permission GitHub App Setup

1. Create a GitHub App (**Settings -> Developer settings -> GitHub Apps -> New GitHub App**):
   - **Webhook URL:** `https://<your-pipelineguard-host>/api/webhooks/github`
   - **Webhook secret:** Strong random secret -> set `GITHUB_WEBHOOK_SECRET` in `.env`
   - **Minimal Repository Permissions:**
     - **Checks:** Read & write (to publish `pipelineguard/gate`)
     - **Actions:** Read-only (to download `pipelineguard-reports` artifacts for `workflow_run`)
     - **Contents:** Read-only
     - **Metadata:** Read-only
     - **Pull requests:** Read-only
   - **Subscribe to events:** `Push`, `Pull request`, `Workflow run`, `Installation`, `Installation repositories`
2. Store the App ID, Installation ID, and private key encrypted in `/integrations` (`GITHUB_APP`), or set `GITHUB_APP_ID` and `GITHUB_APP_PRIVATE_KEY_BASE64` in `.env`.
3. Click **Verify GitHub App & Repo Access** on `/integrations` to confirm live API permissions (`webhookVerified: true`) before trusting events.

---

## 4. Exact Branch Protection / Rulesets for `pipelineguard/gate`

> The PipelineGuard dashboard alone cannot block a GitHub merge. GitHub enforces merges through Branch Protection / Rulesets.

1. Open repository **Settings -> Rules -> Rulesets** (or **Branches -> Branch protection rules**).
2. Target `main` and `release/*`.
3. Enable:
   - **Require a pull request before merging**
   - **Require review from Code Owners** (protecting `.github/workflows/*`)
   - **Require status checks to pass** -> Require **`pipelineguard/gate`** (GitHub App check)
   - **Do not allow bypassing the above settings**
