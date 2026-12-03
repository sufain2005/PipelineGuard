import { describe, expect, it } from 'vitest';
import { parseReportByFormat } from '../processor.js';
import { ReportValidationError } from '@pipelineguard/security';

describe('Worker Report Parsing & Safety Boundaries', () => {
  it('parses and redacts Gitleaks JSON safely', () => {
    const out = parseReportByFormat(
      'GITLEAKS_JSON',
      [
        {
          RuleID: 'aws-access-token',
          Description: 'AWS Access Key',
          File: 'src/env.ts',
          StartLine: 4,
          Match: 'AKIAIOSFODNN7EXAMPLE',
          Secret: 'AKIAIOSFODNN7EXAMPLE',
        },
      ],
      'busyaavaga/backend-api',
    );
    expect(out.scannerName).toBe('GITLEAKS');
    expect(out.findings).toHaveLength(1);
    expect(JSON.stringify(out.findings[0])).not.toContain('AKIAIOSFODNN7EXAMPLE');
  });

  it('rejects malformed or oversized payloads cleanly', () => {
    expect(() =>
      parseReportByFormat('TRIVY_JSON', 'not-valid-json', 'busyaavaga/backend-api'),
    ).toThrow(ReportValidationError);
  });

  it('classifies dart analyze compiler diagnostics separately from security findings', () => {
    const out = parseReportByFormat(
      'DART_ANALYZE_JSON',
      {
        diagnostics: [
          {
            code: 'prefer_const_constructors',
            severity: 'INFO',
            problemMessage: 'Prefer const with constant constructors.',
            location: { file: 'lib/app.dart', range: { start: { line: 12 } } },
          },
        ],
      },
      'busyaavaga/passenger-flutter',
    );
    expect(out.findings[0]?.isSecurityFinding).toBe(false);
    expect(out.findings[0]?.category).toBe('LINT_ANALYSIS');
    expect(out.unsupportedNote).toContain('Android');
  });
});
