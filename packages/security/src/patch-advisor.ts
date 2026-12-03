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
 * Generates a reviewable candidate diff for deterministic fixes (e.g. dependency bumps).
 * Never auto-commits, never auto-merges, and requires isolated CI verification + human approval.
 */
export function buildReviewablePatchSuggestion(
  findingId: string,
  input: ProposedPatchInput,
): ProposedPatchResult {
  const safeId = findingId.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 12);
  const branchName = `pipelineguard/fix-${safeId}`;

  if (input.category === 'DEPENDENCY_VULN' && input.packageName && input.fixedVersion) {
    const file = input.filePath || 'package.json';
    const isPub = file.endsWith('pubspec.yaml') || file.endsWith('pubspec.lock');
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

  return {
    branchName,
    diffText: [
      `# Suggested remediation checklist for ${input.ruleId}`,
      `# Target file: ${input.filePath ?? 'unknown'}`,
      `# Manual code review required — automatic AST rewriting disabled for safety.`,
    ].join('\n'),
    safetyNotice:
      'Manual remediation diff template generated. Human engineering review and CI verification are mandatory.',
  };
}
