# GitHub App & Hardened GitHub Actions Integration Guide

PipelineGuard follows the **Trusted CI Scanning** model: GitHub Actions runs the security scanners inside GitHub's isolated runners, and PipelineGuard verifies, stores, normalises, and enforces policies on those results.

---

## 1. Why Trusted CI + Minimal GitHub App?

- **No untrusted code on your server:** PipelineGuard's web server never clones repositories or runs `npm install` / `flutter pub get` from pull requests.
- **Fork Pull Request Safety:** Untrusted PRs from forks run only the `scan` job with `permissions: contents: read` and **zero secrets**.
- **Commit-SHA Pinned Actions:** All templates in `templates/github-actions/` pin third-party actions to full 40-character commit SHAs to prevent supply-chain tag hijacking.
- **No Shell Injection:** Templates never write `${{ github.event.pull_request.title }}` or branch names inside `run:` shell scripts.

---

## 2. Setting Up a Minimally Privileged GitHub App

1. In GitHub: **Settings → Developer settings → GitHub Apps → New GitHub App**.
2. Set **Webhook URL** to `https://<your-pipelineguard-host>/api/webhooks/github`.
3. Set a strong **Webhook secret** and copy it to `GITHUB_WEBHOOK_SECRET` in `.env`.
4. Grant **only** the minimal repository permissions needed:
   - **Checks:** Read & write (to publish PipelineGuard check verdicts)
   - **Contents:** Read-only
   - **Metadata:** Read-only
   - **Pull requests:** Read-only
5. Subscribe to events: `Push`, `Pull request`, `Check suite` / `Installation`.
6. Install the App **only** on the specific repositories you want PipelineGuard to monitor (never "All repositories" unless intended).

---

## 3. Enabling GitHub Branch Protection / Rulesets

> **Important:** The PipelineGuard web dashboard **cannot** block a GitHub merge by itself. You must configure GitHub Branch Protection or Repository Rulesets.

1. In your GitHub repository, open **Settings → Branches → Branch protection rules** (or **Rules → Rulesets**).
2. Protect `main` (and `release/*`).
3. Enable **Require a pull request before merging**.
4. Enable **Require status checks to pass before merging**.
5. Search for and require the PipelineGuard check name (e.g. `Static Security Scan (Untrusted Isolation)` / `PipelineGuard Check`).
6. Enable **Do not allow bypassing the above settings** for production branches.
