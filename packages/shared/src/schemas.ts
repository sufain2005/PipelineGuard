import { z } from 'zod';

export const EcosystemSchema = z.enum(['JS_TS', 'FLUTTER_DART', 'MIXED']);
export type Ecosystem = z.infer<typeof EcosystemSchema>;

export const ProvenanceSchema = z.enum(['VERIFIED_CI', 'DEMO_IMPORT', 'LOCAL_ISOLATED']);
export type Provenance = z.infer<typeof ProvenanceSchema>;

export const PolicyOutcomeSchema = z.enum(['PASS', 'FAIL', 'ERROR', 'INCOMPLETE', 'NOT_APPLICABLE']);
export type PolicyOutcome = z.infer<typeof PolicyOutcomeSchema>;

export const SeveritySchema = z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);
export type Severity = z.infer<typeof SeveritySchema>;

export const FindingCategorySchema = z.enum([
  'SECRET',
  'SAST',
  'DEPENDENCY_VULN',
  'CONTAINER_IAC',
  'PIPELINE',
  'LICENSE_REVIEW',
  'LINT_ANALYSIS',
]);
export type FindingCategory = z.infer<typeof FindingCategorySchema>;

export const FindingLifecycleSchema = z.enum([
  'NEW',
  'EXISTING',
  'RESOLVED',
  'REOPENED',
  'ACCEPTED_RISK',
  'FALSE_POSITIVE',
]);
export type FindingLifecycle = z.infer<typeof FindingLifecycleSchema>;

export const FindingStatusSchema = z.enum([
  'OPEN',
  'IN_PROGRESS',
  'RESOLVED',
  'REOPENED',
  'ACCEPTED_RISK',
  'FALSE_POSITIVE',
]);
export type FindingStatus = z.infer<typeof FindingStatusSchema>;

export const ScannerNameSchema = z.enum([
  'GITLEAKS',
  'SEMGREP',
  'TRIVY',
  'ZIZMOR',
  'ACTIONLINT',
  'DART_ANALYZE',
  'DART_PUB',
  'CYCLONEDX',
]);
export type ScannerName = z.infer<typeof ScannerNameSchema>;

export const PolicyRuleConfigSchema = z.object({
  version: z.number().int().positive().default(1),
  name: z.string().min(2).max(120),
  failOnNewSeverities: z.array(SeveritySchema).default(['CRITICAL', 'HIGH']),
  failOnSecrets: z.boolean().default(true),
  maxAcceptedFindingAgeDays: z.number().int().positive().max(3650).nullable().default(30),
  requiredScanners: z.array(ScannerNameSchema).default(['GITLEAKS', 'TRIVY']),
  allowDemoReportsForEnforcement: z.literal(false).default(false),
  requireFixAvailableToFailDeps: z.boolean().default(false),
  flaggedLicenses: z.array(z.string().min(1).max(64)).default(['GPL-3.0', 'AGPL-3.0', 'GPL-2.0']),
});
export type PolicyRuleConfig = z.infer<typeof PolicyRuleConfigSchema>;

export const CreateProjectInputSchema = z.object({
  name: z.string().trim().min(2).max(80),
  slug: z
    .string()
    .trim()
    .min(2)
    .max(64)
    .regex(/^[a-z0-9-]+$/, 'Slug must be lowercase alphanumeric with hyphens'),
  ecosystem: EcosystemSchema,
  description: z.string().trim().max(500).optional(),
  defaultBranch: z.string().trim().min(1).max(120).default('main'),
  repoFullName: z
    .string()
    .trim()
    .regex(/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/, 'Repository must be in owner/name format')
    .optional(),
});

export const TriageFindingInputSchema = z.object({
  status: FindingStatusSchema.optional(),
  assigneeId: z.string().trim().min(1).nullable().optional(),
  dueDate: z.string().datetime().nullable().optional(),
  comment: z.string().trim().min(1).max(2000).optional(),
  suppressionReason: z.string().trim().min(10).max(1000).optional(),
  suppressionExpiresAt: z.string().datetime().optional(),
});

export const RequestExceptionInputSchema = z.object({
  findingId: z.string().trim().min(1).optional(),
  ruleId: z.string().trim().min(1).max(120).optional(),
  scope: z.enum(['FINDING', 'RULE', 'PATH']),
  scopeValue: z.string().trim().min(1).max(300),
  reason: z.string().trim().min(10).max(1000),
  expiresAt: z.string().datetime(),
});
