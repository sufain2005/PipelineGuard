export interface ProposedPatchInput {
  category: string;
  filePath?: string | null;
  packageName?: string | null;
  packageVersion?: string | null;
  fixedVersion?: string | null;
  ruleId: string;
}

export interface ProposedPatchResult {
  branchName: string;
  diffText: string;
  safetyNotice: string;
}

/**
 * Generates a reviewable candidate diff or concrete template fix per finding category.
 * Never auto-commits, never auto-merges, and requires isolated CI verification + human approval.
 */
export function buildReviewablePatchSuggestion(
  findingId: string,
  input: ProposedPatchInput,
): ProposedPatchResult {
  const safeId = findingId.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 12);
  const branchName = `pipelineguard/fix-${safeId}`;
  const targetFile = input.filePath || 'unknown';
  const ruleLower = input.ruleId.toLowerCase();

  if (input.category === 'DEPENDENCY_VULN' && input.packageName && input.fixedVersion) {
    const isPub = targetFile.endsWith('pubspec.yaml') || targetFile.endsWith('pubspec.lock');
    const diffText = isPub
      ? [
          `--- a/pubspec.yaml`,
          `+++ b/pubspec.yaml`,
          `@@ dependency update for ${input.ruleId} @@`,
          `-  ${input.packageName}: ^${input.packageVersion ?? 'current'}`,
          `+  ${input.packageName}: ^${input.fixedVersion}`,
        ].join('\n')
      : [
          `--- a/package.json`,
          `+++ b/package.json`,
          `@@ dependency update for ${input.ruleId} @@`,
          `-    "${input.packageName}": "${input.packageVersion ?? 'current'}"`,
          `+    "${input.packageName}": "^${input.fixedVersion}"`,
        ].join('\n');

    return {
      branchName,
      diffText,
      safetyNotice:
        'Candidate dependency upgrade patch only. Run your full test suite in an isolated PR branch and require human review before merging.',
    };
  }

  if (input.category === 'PIPELINE') {
    if (ruleLower.includes('unpinned-uses')) {
      return {
        branchName,
        diffText: [
          `--- a/${targetFile}`,
          `+++ b/${targetFile}`,
          `@@ Pin GitHub Action to full 40-char commit SHA (${input.ruleId}) @@`,
          `-      - uses: <owner>/<action>@<tag>`,
          `+      # Verify commit SHA on the upstream release tag before committing:`,
          `+      - uses: <owner>/<action>@<40-char-commit-sha> # pinned release`,
          `+      # Example: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2`,
        ].join('\n'),
        safetyNotice:
          'Verify the 40-character commit SHA against the official upstream tag release before committing.',
      };
    }

    if (ruleLower.includes('excessive-permissions') || ruleLower.includes('missing-permissions')) {
      return {
        branchName,
        diffText: [
          `--- a/${targetFile}`,
          `+++ b/${targetFile}`,
          `@@ Restrict GITHUB_TOKEN to least privilege (${input.ruleId}) @@`,
          `-permissions: write-all`,
          `+permissions: {}`,
          `+jobs:`,
          `+  <job>:`,
          `+    permissions:`,
          `+      contents: read`,
        ].join('\n'),
        safetyNotice:
          'Restrict top-level workflow permissions to `{}` and grant only required per-job scopes.',
      };
    }

    if (ruleLower.includes('template-injection') || ruleLower.includes('expression')) {
      return {
        branchName,
        diffText: [
          `--- a/${targetFile}`,
          `+++ b/${targetFile}`,
          `@@ Pass untrusted event expression through env (${input.ruleId}) @@`,
          `-        run: echo "\${{ github.event.pull_request.title }}"`,
          `+        env:`,
          `+          PR_TITLE: \${{ github.event.pull_request.title }}`,
          `+        run: echo "$PR_TITLE"`,
        ].join('\n'),
        safetyNotice:
          'Move all untrusted github.event.* expressions into `env:` and double-quote `"$VAR"` in shell scripts.',
      };
    }

    if (ruleLower.includes('dangerous-triggers') || ruleLower.includes('secrets-in-untrusted-trigger')) {
      return {
        branchName,
        diffText: [
          `--- a/${targetFile}`,
          `+++ b/${targetFile}`,
          `@@ Replace pull_request_target and remove secrets from PR jobs (${input.ruleId}) @@`,
          `-  pull_request_target:`,
          `+  pull_request:`,
          `       - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2`,
          `         with:`,
          `+          persist-credentials: false`,
        ].join('\n'),
        safetyNotice:
          'Never check out untrusted PR code or expose secrets inside `pull_request_target` workflows.',
      };
    }

    if (ruleLower.includes('deploy-missing-environment')) {
      return {
        branchName,
        diffText: [
          `--- a/${targetFile}`,
          `+++ b/${targetFile}`,
          `@@ Add protected GitHub environment gate (${input.ruleId}) @@`,
          `   deploy-prod:`,
          `     runs-on: ubuntu-24.04`,
          `+    environment: production`,
        ].join('\n'),
        safetyNotice:
          'Configure `environment: production` with required human reviewers in GitHub repository settings.',
      };
    }

    if (targetFile.toLowerCase().includes('dockerfile') || ruleLower.startsWith('ds-')) {
      return {
        branchName,
        diffText: [
          `--- a/${targetFile}`,
          `+++ b/${targetFile}`,
          `@@ Harden container image (${input.ruleId}) @@`,
          `-FROM node:latest`,
          `+FROM node:22.14.0-alpine3.21`,
          `+# Remove any hardcoded secrets from ENV / ARG; inject via runtime secret store`,
          `+USER node`,
        ].join('\n'),
        safetyNotice:
          'Pin image tag/digest, run as a non-root user, and remove secrets from Dockerfile ENV/ARG lines.',
      };
    }
  }

  if (input.category === 'SECRET') {
    return {
      branchName,
      diffText: [
        `--- a/${targetFile}`,
        `+++ b/${targetFile}`,
        `@@ Remove leaked credential and read from environment (${input.ruleId}) @@`,
        `-const secret = "<REDACTED_CREDENTIAL>";`,
        `+const secret = process.env.REQUIRED_SECRET_NAME ?? '';`,
        `+// 1. Revoke/rotate the exposed credential immediately`,
        `+// 2. Purge or expire old copies in secret storage`,
      ].join('\n'),
      safetyNotice:
        'Removing the secret from source is NOT enough: revoke and rotate the exposed credential immediately.',
    };
  }

  return {
    branchName,
    diffText: [
      `--- a/${targetFile}`,
      `+++ b/${targetFile}`,
      `@@ Manual remediation required for ${input.ruleId} @@`,
      `# Review flagged location in ${targetFile} and apply parameterized / least-privilege pattern.`,
      `# Automatic AST rewriting is disabled to prevent silent behavioural regressions.`,
    ].join('\n'),
    safetyNotice:
      'Manual remediation diff template generated. Human engineering review and CI verification are mandatory.',
  };
}
