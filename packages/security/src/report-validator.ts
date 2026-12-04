import { z } from 'zod';

export interface ReportValidationOptions {
  maxBytes?: number;
  maxDepth?: number;
  maxArrayLength?: number;
}

const DEFAULT_MAX_BYTES = 5 * 1024 * 1024; // 5 MiB
const DEFAULT_MAX_DEPTH = 32;
const DEFAULT_MAX_ARRAY = 25000;

export class ReportValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ReportValidationError';
  }
}

export function validateJsonReportStructure(
  rawInput: string | Buffer,
  options: ReportValidationOptions = {},
): unknown {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  const maxArray = options.maxArrayLength ?? DEFAULT_MAX_ARRAY;

  const byteLen = typeof rawInput === 'string' ? Buffer.byteLength(rawInput, 'utf8') : rawInput.byteLength;
  if (byteLen === 0) {
    throw new ReportValidationError('Report payload is empty.');
  }
  if (byteLen > maxBytes) {
    throw new ReportValidationError(`Report payload exceeds maximum allowed size (${maxBytes} bytes).`);
  }

  let parsed: unknown;
  try {
    const rawText = typeof rawInput === 'string' ? rawInput : rawInput.toString('utf8');
    const text = rawText.replace(/^\uFEFF/, '');
    parsed = JSON.parse(text);
  } catch {
    throw new ReportValidationError('Report payload is not valid JSON.');
  }

  if (parsed === null || typeof parsed !== 'object') {
    throw new ReportValidationError('Report root must be a JSON object or array.');
  }

  // Iterative depth & size walk to avoid stack overflow on adversarial nesting
  const stack: Array<{ value: unknown; depth: number }> = [{ value: parsed, depth: 1 }];
  while (stack.length > 0) {
    const current = stack.pop()!;
    if (current.depth > maxDepth) {
      throw new ReportValidationError(`Report JSON exceeds maximum nesting depth (${maxDepth}).`);
    }
    const val = current.value;
    if (Array.isArray(val)) {
      if (val.length > maxArray) {
        throw new ReportValidationError(`Report array exceeds maximum length (${maxArray}).`);
      }
      for (let i = 0; i < val.length; i++) {
        const item = val[i];
        if (item && typeof item === 'object') {
          stack.push({ value: item, depth: current.depth + 1 });
        }
      }
    } else if (val && typeof val === 'object') {
      for (const child of Object.values(val as Record<string, unknown>)) {
        if (child && typeof child === 'object') {
          stack.push({ value: child, depth: current.depth + 1 });
        }
      }
    }
  }

  return parsed;
}

const GitleaksReportSchema = z.array(
  z.object({
    RuleID: z.string().min(1).optional(),
    ruleId: z.string().min(1).optional(),
    File: z.string().optional(),
    StartLine: z.number().int().nonnegative().optional(),
    EndLine: z.number().int().nonnegative().optional(),
    Description: z.string().optional(),
    Match: z.string().optional(),
    Secret: z.string().optional(),
  }).passthrough(),
);

const SarifReportSchema = z.object({
  version: z.string().optional(),
  runs: z.array(
    z.object({
      tool: z.object({
        driver: z.object({
          name: z.string().min(1),
          version: z.string().optional(),
          semanticVersion: z.string().optional(),
          rules: z.array(z.record(z.string(), z.unknown())).optional(),
        }).passthrough(),
      }).passthrough(),
      results: z.array(z.record(z.string(), z.unknown())).default([]),
    }).passthrough(),
  ),
}).passthrough();

const TrivyReportSchema = z.object({
  SchemaVersion: z.number().int().optional(),
  Results: z.array(
    z.object({
      Target: z.string().optional(),
      Type: z.string().optional(),
      Class: z.string().optional(),
      Vulnerabilities: z.array(z.record(z.string(), z.unknown())).optional(),
      Misconfigurations: z.array(z.record(z.string(), z.unknown())).optional(),
      Licenses: z.array(z.record(z.string(), z.unknown())).optional(),
    }).passthrough(),
  ).optional(),
}).passthrough();

const CycloneDxSchema = z.object({
  bomFormat: z.literal('CycloneDX'),
  specVersion: z.string().optional(),
  components: z.array(z.record(z.string(), z.unknown())).optional(),
}).passthrough();

const DartAnalyzeSchema = z.object({
  diagnostics: z.array(z.record(z.string(), z.unknown())),
}).passthrough();

const DartPubOutdatedSchema = z.object({
  packages: z.array(z.record(z.string(), z.unknown())),
}).passthrough();

const ActionlintReportSchema = z.array(
  z.object({
    message: z.string(),
    filepath: z.string(),
    line: z.number().int().nonnegative().optional(),
    column: z.number().int().nonnegative().optional(),
    kind: z.string().optional(),
  }).passthrough(),
);

export type StrictReportFormat =
  | 'GITLEAKS_JSON'
  | 'SARIF'
  | 'TRIVY_JSON'
  | 'CYCLONEDX_JSON'
  | 'DART_ANALYZE_JSON'
  | 'DART_PUB_OUTDATED_JSON'
  | 'ACTIONLINT_JSON';

export function validateReportSchemaByFormat(format: StrictReportFormat, parsed: unknown): void {
  const schemaMap: Record<StrictReportFormat, z.ZodTypeAny> = {
    GITLEAKS_JSON: GitleaksReportSchema,
    SARIF: SarifReportSchema,
    TRIVY_JSON: TrivyReportSchema,
    CYCLONEDX_JSON: CycloneDxSchema,
    DART_ANALYZE_JSON: DartAnalyzeSchema,
    DART_PUB_OUTDATED_JSON: DartPubOutdatedSchema,
    ACTIONLINT_JSON: ActionlintReportSchema,
  };
  const result = schemaMap[format].safeParse(parsed);
  if (!result.success) {
    throw new ReportValidationError(
      `Report does not match ${format} schema: ${result.error.issues[0]?.message ?? 'invalid structure'}`,
    );
  }
}
