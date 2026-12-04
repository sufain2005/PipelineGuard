import { execFile } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';
import type { ScannerName } from '@pipelineguard/shared';
import {
  parseActionlintJson,
  parseGitleaksJson,
  parseSarifReport,
  parseTrivyJson,
  validateJsonReportStructure,
  validateReportSchemaByFormat,
  type NormalizedReportOutput,
} from '@pipelineguard/security';

const execFileAsync = promisify(execFile);

export interface ScannerExecutionOutput {
  scannerName: ScannerName;
  scannerVersion: string;
  rulesetVersion: string | null;
  vulnDbVersion: string | null;
  exitCode: number;
  executionMode: 'DOCKER_ISOLATED' | 'LOCAL_SANDBOXED';
  status: 'SUCCEEDED' | 'FAILED';
  durationMs: number;
  startedAt: Date;
  completedAt: Date;
  errorMessage?: string;
  normalized?: NormalizedReportOutput;
}

export interface RunScannersTarget {
  repositoryFullName: string;
  localPath?: string;
  gitUrl?: string;
  commitSha?: string;
  timeoutMs?: number;
}

function getSafeScannerEnv(trivyCacheDir: string, tempDir: string): NodeJS.ProcessEnv {
  // Strictly strip DATABASE_URL, BETTER_AUTH_SECRET, ENCRYPTION_KEY_*, CI_INGEST_HMAC_SECRET, GITHUB_*
  return {
    PATH: process.env.PATH ?? '',
    SYSTEMROOT: process.env.SYSTEMROOT ?? process.env.SystemRoot ?? 'C:\\Windows',
    TEMP: tempDir,
    TMP: tempDir,
    HOME: tempDir,
    USERPROFILE: tempDir,
    LOCALAPPDATA: trivyCacheDir,
    COMSPEC: process.env.COMSPEC ?? 'C:\\Windows\\System32\\cmd.exe',
  };
}

function findRepoRoot(): string {
  for (const candidate of [process.cwd(), resolve(process.cwd(), '../..')]) {
    if (existsSync(join(candidate, 'packages', 'security', 'rules', 'js-ts-sast.yml'))) {
      return candidate;
    }
  }
  return process.cwd();
}

function resolveToolBinary(repoRoot: string, relWin: string, fallbackCmd: string): string {
  const local = join(repoRoot, '.tools', relWin);
  return existsSync(local) ? local : fallbackCmd;
}

function findGitHubWorkflowRelPaths(rootDir: string): string[] {
  const wfDir = join(rootDir, '.github', 'workflows');
  if (!existsSync(wfDir)) return [];
  return readdirSync(wfDir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && /\.(ya?ml)$/i.test(entry.name))
    .map((entry) => `.github/workflows/${entry.name}`);
}

async function execBounded(
  cmd: string,
  args: string[],
  cwd: string,
  timeoutMs: number,
  env: NodeJS.ProcessEnv,
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  try {
    const res = await execFileAsync(cmd, args, {
      cwd,
      env,
      timeout: timeoutMs,
      maxBuffer: 10 * 1024 * 1024,
      windowsHide: true,
    });
    return { exitCode: 0, stdout: res.stdout, stderr: res.stderr };
  } catch (err: unknown) {
    const e = err as { code?: number | string; stdout?: string; stderr?: string; message?: string };
    return {
      exitCode: typeof e.code === 'number' ? e.code : 1,
      stdout: e.stdout ?? '',
      stderr: e.stderr ?? e.message ?? 'Scanner execution failed',
    };
  }
}

/**
 * Checks out or copies the target into a fresh temp workspace, executes Gitleaks, Opengrep/Semgrep,
 * and Trivy with stripped env secrets and strict timeouts, then ALWAYS deletes the temp directory.
 */
export async function executeIsolatedScans(
  target: RunScannersTarget,
): Promise<ScannerExecutionOutput[]> {
  const repoRoot = findRepoRoot();
  const timeoutMs = target.timeoutMs ?? 120_000;
  const baseTmp = join(repoRoot, '.scanner-tmp');
  mkdirSync(baseTmp, { recursive: true });
  const trivyCacheDir = join(repoRoot, '.tools', 'trivy-cache');
  const workDir = mkdtempSync(join(baseTmp, 'work-'));
  const outDir = mkdtempSync(join(baseTmp, 'out-'));
  const scannerEnv = getSafeScannerEnv(trivyCacheDir, outDir);
  const useDocker = process.env.PIPELINEGUARD_SCANNER_MODE === 'docker';
  const executionMode: 'DOCKER_ISOLATED' | 'LOCAL_SANDBOXED' = useDocker
    ? 'DOCKER_ISOLATED'
    : 'LOCAL_SANDBOXED';

  const results: ScannerExecutionOutput[] = [];

  try {
    if (target.localPath) {
      cpSync(target.localPath, workDir, { recursive: true });
    } else if (target.gitUrl) {
      const cloneRes = await execBounded(
        'git',
        ['clone', '--depth', '1', target.gitUrl, workDir],
        repoRoot,
        timeoutMs,
        scannerEnv,
      );
      if (cloneRes.exitCode !== 0) {
        throw new Error(`Git clone failed (exit ${cloneRes.exitCode}): ${cloneRes.stderr.slice(0, 300)}`);
      }
      if (target.commitSha) {
        await execBounded('git', ['checkout', '--detach', target.commitSha], workDir, timeoutMs, scannerEnv);
      }
    } else {
      throw new Error('Either localPath or gitUrl must be provided to executeIsolatedScans.');
    }

    // 1. Gitleaks (MIT)
    {
      const startedAt = new Date();
      const outPath = join(outDir, 'gitleaks.json');
      const bin = useDocker ? 'docker' : resolveToolBinary(repoRoot, 'gitleaks/gitleaks.exe', 'gitleaks');
      const args = useDocker
        ? [
            'run', '--rm', '--network=none', '--cap-drop=ALL', '--security-opt=no-new-privileges',
            '--cpus=1', '--memory=512m',
            '-v', `${workDir}:/workspace:ro`,
            '-v', `${outDir}:/out`,
            'pipelineguard-scanners:latest',
            'gitleaks', 'dir', '/workspace', '--report-format', 'json', '--report-path', '/out/gitleaks.json', '--redact', '--exit-code', '0',
          ]
        : ['dir', workDir, '--report-format', 'json', '--report-path', outPath, '--redact', '--exit-code', '0'];

      const verRes = await execBounded(
        useDocker ? 'docker' : bin,
        useDocker ? ['run', '--rm', 'pipelineguard-scanners:latest', 'gitleaks', 'version'] : ['version'],
        repoRoot,
        15_000,
        scannerEnv,
      );
      const scannerVersion = verRes.stdout.trim() || '8.30.1';

      const run = await execBounded(bin, args, workDir, timeoutMs, scannerEnv);
      const completedAt = new Date();
      const durationMs = completedAt.getTime() - startedAt.getTime();

      if (run.exitCode !== 0 || !existsSync(outPath)) {
        results.push({
          scannerName: 'GITLEAKS',
          scannerVersion,
          rulesetVersion: 'gitleaks-default',
          vulnDbVersion: null,
          exitCode: run.exitCode,
          executionMode,
          status: 'FAILED',
          durationMs,
          startedAt,
          completedAt,
          errorMessage: run.stderr.slice(0, 500) || 'Gitleaks produced no report.',
        });
      } else {
        const raw = readFileSync(outPath, 'utf8');
        const parsed = validateJsonReportStructure(raw);
        validateReportSchemaByFormat('GITLEAKS_JSON', parsed);
        const normalized = parseGitleaksJson(
          parsed,
          target.repositoryFullName,
          scannerVersion,
          useDocker ? '/workspace' : workDir,
        );
        normalized.coverageNote = `${normalized.coverageNote} Execution mode: ${executionMode}.`;
        results.push({
          scannerName: 'GITLEAKS',
          scannerVersion,
          rulesetVersion: normalized.rulesetVersion ?? 'gitleaks-default',
          vulnDbVersion: null,
          exitCode: run.exitCode,
          executionMode,
          status: 'SUCCEEDED',
          durationMs,
          startedAt,
          completedAt,
          normalized,
        });
      }
    }

    // 2. Opengrep / Semgrep CE (LGPL-2.1) — runs SAST + GitHub Actions pipeline rules
    {
      const startedAt = new Date();
      const outPath = join(outDir, 'opengrep.sarif');
      const rulesDirAbs = join(repoRoot, 'packages', 'security', 'rules');
      const bin = useDocker ? 'docker' : resolveToolBinary(repoRoot, 'opengrep/opengrep.exe', 'semgrep');
      const args = useDocker
        ? [
            'run', '--rm', '--network=none', '--cap-drop=ALL', '--security-opt=no-new-privileges',
            '--cpus=1', '--memory=1g',
            '-v', `${workDir}:/workspace:ro`,
            '-v', `${rulesDirAbs}:/rules:ro`,
            '-v', `${outDir}:/out`,
            'pipelineguard-scanners:latest',
            'opengrep', 'scan', '--no-git-ignore', '--config', '/rules', '--sarif', '--output', '/out/opengrep.sarif', '/workspace',
          ]
        : ['scan', '--no-git-ignore', '--config', rulesDirAbs, '--sarif', '--output', outPath, workDir];

      const verRes = await execBounded(
        useDocker ? 'docker' : bin,
        useDocker ? ['run', '--rm', 'pipelineguard-scanners:latest', 'opengrep', '--version'] : ['--version'],
        repoRoot,
        15_000,
        scannerEnv,
      );
      const scannerVersion = verRes.stdout.trim() || '2.1.0';

      const run = await execBounded(bin, args, workDir, timeoutMs, scannerEnv);
      const completedAt = new Date();
      const durationMs = completedAt.getTime() - startedAt.getTime();

      if (run.exitCode !== 0 || !existsSync(outPath)) {
        results.push({
          scannerName: 'SEMGREP',
          scannerVersion,
          rulesetVersion: 'pg-rules-v1',
          vulnDbVersion: null,
          exitCode: run.exitCode,
          executionMode,
          status: 'FAILED',
          durationMs,
          startedAt,
          completedAt,
          errorMessage: run.stderr.slice(0, 500) || 'Opengrep/Semgrep produced no SARIF report.',
        });
      } else {
        const raw = readFileSync(outPath, 'utf8');
        const parsed = validateJsonReportStructure(raw);
        validateReportSchemaByFormat('SARIF', parsed);
        const normalized = parseSarifReport(
          parsed,
          target.repositoryFullName,
          'SEMGREP',
          useDocker ? '/workspace' : workDir,
        );
        normalized.scannerVersion = scannerVersion;
        normalized.rulesetVersion = 'pg-rules-v1';
        normalized.coverageNote = `Opengrep (LGPL-2.1) offline SAST + GitHub Actions ruleset (${executionMode}).`;
        results.push({
          scannerName: 'SEMGREP',
          scannerVersion,
          rulesetVersion: 'pg-rules-v1',
          vulnDbVersion: null,
          exitCode: run.exitCode,
          executionMode,
          status: 'SUCCEEDED',
          durationMs,
          startedAt,
          completedAt,
          normalized,
        });
      }
    }

    // 3. Trivy (Apache 2.0) — Offline DB when cached, zero secrets in env
    {
      const startedAt = new Date();
      const outPath = join(outDir, 'trivy.json');
      const bin = useDocker ? 'docker' : resolveToolBinary(repoRoot, 'trivy/trivy.exe', 'trivy');
      const hasCachedDb =
        !useDocker &&
        existsSync(join(trivyCacheDir, 'db', 'trivy.db'));

      const trivyFlags = [
        'fs',
        '--cache-dir',
        useDocker ? '/tmp/trivy-cache' : trivyCacheDir,
        '--scanners',
        'vuln,misconfig,license',
        ...(hasCachedDb ? ['--skip-db-update', '--skip-check-update', '--offline-scan'] : []),
        '--format',
        'json',
        '--output',
        useDocker ? '/out/trivy.json' : outPath,
        useDocker ? '/workspace' : workDir,
      ];

      const args = useDocker
        ? [
            'run', '--rm', '--network=none', '--cap-drop=ALL', '--security-opt=no-new-privileges',
            '--cpus=1', '--memory=1g',
            '-v', `${workDir}:/workspace:ro`,
            '-v', `${outDir}:/out`,
            'pipelineguard-scanners:latest',
            'trivy', ...trivyFlags,
          ]
        : trivyFlags;

      const verRes = await execBounded(
        useDocker ? 'docker' : bin,
        useDocker ? ['run', '--rm', 'pipelineguard-scanners:latest', 'trivy', '--version'] : ['--version'],
        repoRoot,
        15_000,
        scannerEnv,
      );
      const verMatch = verRes.stdout.match(/Version:\s*([^\s]+)/i);
      const scannerVersion = verMatch?.[1] ?? '0.77.0';

      const run = await execBounded(bin, args, workDir, timeoutMs, scannerEnv);
      const completedAt = new Date();
      const durationMs = completedAt.getTime() - startedAt.getTime();

      if (run.exitCode !== 0 || !existsSync(outPath)) {
        results.push({
          scannerName: 'TRIVY',
          scannerVersion,
          rulesetVersion: 'trivy-builtin',
          vulnDbVersion: null,
          exitCode: run.exitCode,
          executionMode,
          status: 'FAILED',
          durationMs,
          startedAt,
          completedAt,
          errorMessage: run.stderr.slice(0, 500) || 'Trivy produced no JSON report.',
        });
      } else {
        const raw = readFileSync(outPath, 'utf8');
        const parsed = validateJsonReportStructure(raw);
        validateReportSchemaByFormat('TRIVY_JSON', parsed);
        const normalized = parseTrivyJson(parsed, target.repositoryFullName, scannerVersion);
        normalized.coverageNote = `${normalized.coverageNote} Execution mode: ${executionMode}${hasCachedDb ? ' (offline cached DB)' : ''}.`;
        results.push({
          scannerName: 'TRIVY',
          scannerVersion,
          rulesetVersion: 'trivy-builtin',
          vulnDbVersion: normalized.vulnDbVersion ?? null,
          exitCode: run.exitCode,
          executionMode,
          status: 'SUCCEEDED',
          durationMs,
          startedAt,
          completedAt,
          normalized,
        });
      }
    }

    const workflowRelPaths = findGitHubWorkflowRelPaths(workDir);

    // 4. Zizmor (MIT) — GitHub Actions static security auditor (runs when workflows exist)
    if (workflowRelPaths.length > 0) {
      const startedAt = new Date();
      const bin = useDocker ? 'docker' : resolveToolBinary(repoRoot, 'zizmor/zizmor.exe', 'zizmor');
      const args = useDocker
        ? [
            'run', '--rm', '--network=none', '--cap-drop=ALL', '--security-opt=no-new-privileges',
            '--cpus=1', '--memory=512m',
            '-v', `${workDir}:/workspace:ro`,
            'pipelineguard-scanners:latest',
            'zizmor', '--offline', '--format=sarif', '/workspace',
          ]
        : ['--offline', '--format=sarif', '.'];

      const verRes = await execBounded(
        useDocker ? 'docker' : bin,
        useDocker ? ['run', '--rm', 'pipelineguard-scanners:latest', 'zizmor', '--version'] : ['--version'],
        repoRoot,
        15_000,
        scannerEnv,
      );
      const verMatch = verRes.stdout.match(/([0-9]+\.[0-9]+\.[0-9]+)/);
      const scannerVersion = verMatch?.[1] ?? '1.33.1';

      const run = await execBounded(bin, args, workDir, timeoutMs, scannerEnv);
      const completedAt = new Date();
      const durationMs = completedAt.getTime() - startedAt.getTime();
      const rawStdout = run.stdout.trim();

      try {
        if ((run.exitCode !== 0 && run.exitCode !== 1) || !rawStdout) {
          throw new Error(run.stderr.slice(0, 500) || `zizmor exited with code ${run.exitCode}`);
        }
        const parsed = validateJsonReportStructure(rawStdout);
        validateReportSchemaByFormat('SARIF', parsed);
        const normalized = parseSarifReport(
          parsed,
          target.repositoryFullName,
          'ZIZMOR',
          useDocker ? '/workspace' : workDir,
        );
        normalized.scannerVersion = scannerVersion;
        normalized.coverageNote = `Zizmor (MIT) offline GitHub Actions audit across ${workflowRelPaths.length} workflow file(s) (${executionMode}).`;
        results.push({
          scannerName: 'ZIZMOR',
          scannerVersion,
          rulesetVersion: normalized.rulesetVersion ?? 'zizmor-offline',
          vulnDbVersion: null,
          exitCode: run.exitCode,
          executionMode,
          status: 'SUCCEEDED',
          durationMs,
          startedAt,
          completedAt,
          normalized,
        });
      } catch (err) {
        results.push({
          scannerName: 'ZIZMOR',
          scannerVersion,
          rulesetVersion: 'zizmor-offline',
          vulnDbVersion: null,
          exitCode: run.exitCode,
          executionMode,
          status: 'FAILED',
          durationMs,
          startedAt,
          completedAt,
          errorMessage: err instanceof Error ? err.message : 'Zizmor produced no valid SARIF report.',
        });
      }
    }

    // 5. Actionlint (MIT) — GitHub Actions workflow syntax & expression injection check
    if (workflowRelPaths.length > 0) {
      const startedAt = new Date();
      const bin = useDocker ? 'docker' : resolveToolBinary(repoRoot, 'actionlint/actionlint.exe', 'actionlint');
      const args = useDocker
        ? [
            'run', '--rm', '--network=none', '--cap-drop=ALL', '--security-opt=no-new-privileges',
            '--cpus=1', '--memory=256m',
            '-v', `${workDir}:/workspace:ro`,
            'pipelineguard-scanners:latest',
            'actionlint', '-format', '{{json .}}', ...workflowRelPaths.map((p) => `/workspace/${p}`),
          ]
        : ['-format', '{{json .}}', ...workflowRelPaths];

      const verRes = await execBounded(
        useDocker ? 'docker' : bin,
        useDocker ? ['run', '--rm', 'pipelineguard-scanners:latest', 'actionlint', '-version'] : ['-version'],
        repoRoot,
        15_000,
        scannerEnv,
      );
      const verMatch = verRes.stdout.match(/([0-9]+\.[0-9]+\.[0-9]+)/);
      const scannerVersion = verMatch?.[1] ?? '1.7.12';

      const run = await execBounded(bin, args, workDir, timeoutMs, scannerEnv);
      const completedAt = new Date();
      const durationMs = completedAt.getTime() - startedAt.getTime();
      const rawStdout = run.stdout.trim();

      try {
        // actionlint exits 0 when no issues found, 1 when findings are reported as JSON, >=2 on error
        if ((run.exitCode !== 0 && run.exitCode !== 1) || !rawStdout) {
          throw new Error(run.stderr.slice(0, 500) || `actionlint exited with code ${run.exitCode}`);
        }
        const parsed = validateJsonReportStructure(rawStdout);
        validateReportSchemaByFormat('ACTIONLINT_JSON', parsed);
        const normalized = parseActionlintJson(
          parsed,
          target.repositoryFullName,
          scannerVersion,
          useDocker ? '/workspace' : workDir,
        );
        normalized.coverageNote = `Actionlint (MIT) syntax and expression check across ${workflowRelPaths.length} workflow file(s) (${executionMode}).`;
        results.push({
          scannerName: 'ACTIONLINT',
          scannerVersion,
          rulesetVersion: normalized.rulesetVersion ?? 'actionlint-default',
          vulnDbVersion: null,
          exitCode: run.exitCode,
          executionMode,
          status: 'SUCCEEDED',
          durationMs,
          startedAt,
          completedAt,
          normalized,
        });
      } catch (err) {
        results.push({
          scannerName: 'ACTIONLINT',
          scannerVersion,
          rulesetVersion: 'actionlint-default',
          vulnDbVersion: null,
          exitCode: run.exitCode,
          executionMode,
          status: 'FAILED',
          durationMs,
          startedAt,
          completedAt,
          errorMessage: err instanceof Error ? err.message : 'Actionlint produced no valid JSON report.',
        });
      }
    }
  } finally {
    // Always delete ephemeral checkout and output directories
    rmSync(workDir, { recursive: true, force: true });
    rmSync(outDir, { recursive: true, force: true });
  }

  return results;
}
