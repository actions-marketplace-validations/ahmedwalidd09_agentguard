import { existsSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  CORE_VERSION,
  PolicyConfigSchema,
  SeveritySchema,
  compareSeverity,
  formatJsonReport,
  formatMarkdownReport,
  formatSarifReport,
  getRegisteredRules,
  meetsSeverityThreshold,
  normalizeFilePath,
  scanFiles,
  validateLicenseKey,
  verifyDependenciesForSlopsquatting,
  type FetchLike,
  type Finding,
  type PackageRegistryVerifier,
  type PolicyConfig,
  type ScanReport,
  type Severity,
  type VirtualFile,
} from '@agentguard/core';
import { collectRepositoryFiles, loadPolicyConfig } from './fsScanner.js';
import { createPublicRegistryVerifier, type RegistryFetchFn } from './registryCheck.js';

export { collectRepositoryFiles, loadPolicyConfig } from './fsScanner.js';
export {
  createPublicRegistryVerifier,
  type RegistryFetchFn,
  type RegistryFetchResponse,
  type RegistryVerifierOptions,
} from './registryCheck.js';

export type OutputFormat = 'text' | 'json' | 'markdown' | 'sarif';

export interface CliIo {
  readonly cwd?: string;
  readonly env?: Record<string, string | undefined>;
  readonly stdout?: (text: string) => void;
  readonly stderr?: (text: string) => void;
  readonly licenseFetchFn?: FetchLike;
  readonly registryFetchFn?: RegistryFetchFn;
  readonly registryVerifier?: PackageRegistryVerifier;
  readonly registryMinIntervalMs?: number;
}

interface ParsedCliCommand {
  readonly command: 'scan' | 'init' | 'rules' | 'help' | 'version';
  readonly targetDir: string;
  readonly format: OutputFormat;
  readonly failOn?: Severity;
  readonly minSeverity?: Severity;
  readonly verifyRegistry: boolean;
  readonly configPath?: string;
  readonly licenseKey?: string;
  readonly force: boolean;
  readonly noColor: boolean;
}

const VALID_FORMATS = new Set<string>(['text', 'json', 'markdown', 'sarif']);

function printUsage(): string {
  return [
    'AgentGuard (agentguard-ci) â€” Deterministic zero-upload security guardrail',
    '',
    'Usage:',
    '  agentguard-ci scan [dir] [options]    Scan repository for MCP, GitHub Actions, secrets & dependency risks',
    '  agentguard-ci init [dir] [--force]    Create starter .agentguard.json policy configuration',
    '  agentguard-ci rules [--format text|json]  List all deterministic security rules',
    '',
    'Scan Options:',
    '  --format <text|json|markdown|sarif>   Output format (default: text; sarif requires Pro license key)',
    '  --fail-on <critical|high|medium|low>  Minimum severity to fail with exit code 1 (default: high)',
    '  --min-severity <critical|high|medium|low>  Filter out findings below severity',
    '  --verify-registry                     Check npm/PyPI package existence (package names only, zero code upload)',
    '  --config <path>                       Path to custom .agentguard.json policy file',
    '  --license-key <key>                   Override AGENTGUARD_LICENSE_KEY',
    '  --no-color                            Disable ANSI colors in text output',
    '  -h, --help                            Show this help message',
    '  -v, --version                         Show version',
  ].join('\n');
}

export function parseCliArgs(argv: readonly string[]): ParsedCliCommand {
  const args = [...argv];
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    return {
      command: 'help',
      targetDir: '.',
      format: 'text',
      verifyRegistry: false,
      force: false,
      noColor: false,
    };
  }

  if (args.includes('--version') || args.includes('-v')) {
    return {
      command: 'version',
      targetDir: '.',
      format: 'text',
      verifyRegistry: false,
      force: false,
      noColor: false,
    };
  }

  const first = args[0] ?? '';
  let command: 'scan' | 'init' | 'rules' = 'scan';
  let idx = 0;

  if (first === 'scan' || first === 'init' || first === 'rules') {
    command = first;
    idx = 1;
  } else if (first.startsWith('-')) {
    command = 'scan';
    idx = 0;
  } else {
    throw new Error(`Unknown command "${first}". Run "agentguard-ci --help" for usage.`);
  }

  let targetDir = '.';
  let positionalConsumed = false;
  let format: OutputFormat = 'text';
  let failOn: Severity | undefined;
  let minSeverity: Severity | undefined;
  let verifyRegistry = false;
  let configPath: string | undefined;
  let licenseKey: string | undefined;
  let force = false;
  let noColor = false;

  const takeValue = (flag: string): string => {
    const val = args[idx + 1];
    if (!val || val.startsWith('-')) {
      throw new Error(`Flag ${flag} requires a value.`);
    }
    idx += 1;
    return val;
  };

  for (; idx < args.length; idx++) {
    const token = args[idx] ?? '';
    if (!token) continue;

    if (token === '--format' || token === '-f') {
      const val = takeValue(token).toLowerCase();
      if (!VALID_FORMATS.has(val)) {
        throw new Error(`Invalid format "${val}". Expected one of: text, json, markdown, sarif.`);
      }
      format = val as OutputFormat;
    } else if (token.startsWith('--format=')) {
      const val = token.slice('--format='.length).toLowerCase();
      if (!VALID_FORMATS.has(val)) {
        throw new Error(`Invalid format "${val}". Expected one of: text, json, markdown, sarif.`);
      }
      format = val as OutputFormat;
    } else if (token === '--fail-on') {
      const val = takeValue(token).toLowerCase();
      const parsed = SeveritySchema.safeParse(val);
      if (!parsed.success) {
        throw new Error(`Invalid --fail-on value "${val}". Expected critical, high, medium, or low.`);
      }
      failOn = parsed.data;
    } else if (token.startsWith('--fail-on=')) {
      const val = token.slice('--fail-on='.length).toLowerCase();
      const parsed = SeveritySchema.safeParse(val);
      if (!parsed.success) {
        throw new Error(`Invalid --fail-on value "${val}". Expected critical, high, medium, or low.`);
      }
      failOn = parsed.data;
    } else if (token === '--min-severity') {
      const val = takeValue(token).toLowerCase();
      const parsed = SeveritySchema.safeParse(val);
      if (!parsed.success) {
        throw new Error(`Invalid --min-severity value "${val}". Expected critical, high, medium, or low.`);
      }
      minSeverity = parsed.data;
    } else if (token.startsWith('--min-severity=')) {
      const val = token.slice('--min-severity='.length).toLowerCase();
      const parsed = SeveritySchema.safeParse(val);
      if (!parsed.success) {
        throw new Error(`Invalid --min-severity value "${val}". Expected critical, high, medium, or low.`);
      }
      minSeverity = parsed.data;
    } else if (token === '--verify-registry') {
      verifyRegistry = true;
    } else if (token === '--config' || token === '-c') {
      configPath = takeValue(token);
    } else if (token.startsWith('--config=')) {
      configPath = token.slice('--config='.length);
    } else if (token === '--license-key') {
      licenseKey = takeValue(token);
    } else if (token.startsWith('--license-key=')) {
      licenseKey = token.slice('--license-key='.length);
    } else if (token === '--force') {
      force = true;
    } else if (token === '--no-color') {
      noColor = true;
    } else if (token.startsWith('-')) {
      throw new Error(`Unknown option "${token}". Run "agentguard-ci --help" for usage.`);
    } else if (!positionalConsumed && (command === 'scan' || command === 'init')) {
      targetDir = token;
      positionalConsumed = true;
    } else {
      throw new Error(`Unexpected argument "${token}". Run "agentguard-ci --help" for usage.`);
    }
  }

  return {
    command,
    targetDir,
    format,
    failOn,
    minSeverity,
    verifyRegistry,
    configPath,
    licenseKey,
    force,
    noColor,
  };
}

function globToRegExp(pattern: string): RegExp {
  const normalized = normalizeFilePath(pattern);
  let regexStr = '^';
  for (let i = 0; i < normalized.length; i++) {
    const ch = normalized[i] ?? '';
    if (ch === '*') {
      if (normalized[i + 1] === '*') {
        regexStr += '.*';
        i += 1;
        if (normalized[i + 1] === '/') i += 1;
      } else {
        regexStr += '[^/]*';
      }
    } else if (ch === '?') {
      regexStr += '[^/]';
    } else if ('\\^$.|+()[]{}'.includes(ch)) {
      regexStr += `\\${ch}`;
    } else {
      regexStr += ch;
    }
  }
  regexStr += '$';
  return new RegExp(regexStr);
}

function filterActiveFiles(files: readonly VirtualFile[], ignorePaths: readonly string[]): VirtualFile[] {
  if (ignorePaths.length === 0) return [...files];
  return files.filter((file) => {
    const normalized = normalizeFilePath(file.path);
    for (const pattern of ignorePaths) {
      const trimmed = pattern.trim();
      if (!trimmed) continue;
      if (trimmed.includes('*') || trimmed.includes('?')) {
        if (globToRegExp(trimmed).test(normalized)) return false;
      } else {
        const clean = normalizeFilePath(trimmed);
        if (normalized === clean || normalized.startsWith(`${clean}/`)) return false;
      }
    }
    return true;
  });
}

function mergeExtraFindings(
  baseReport: ScanReport,
  extraFindings: readonly Finding[],
  policy: PolicyConfig,
  minSeverity?: Severity,
  extraDurationMs = 0,
): ScanReport {
  if (extraFindings.length === 0 && extraDurationMs === 0) return baseReport;

  const disabledSet = new Set(policy.disabledRules);
  const filteredExtra: Finding[] = [];
  for (const finding of extraFindings) {
    if (disabledSet.has(finding.ruleId)) continue;
    const overridden = policy.severityOverrides[finding.ruleId] ?? finding.severity;
    if (minSeverity && !meetsSeverityThreshold(overridden, minSeverity)) continue;
    filteredExtra.push(
      overridden === finding.severity ? finding : { ...finding, severity: overridden },
    );
  }

  const combined = [...baseReport.findings, ...filteredExtra].sort((a, b) => {
    const sevDiff = compareSeverity(a.severity, b.severity);
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    if (a.line !== b.line) return a.line - b.line;
    return a.ruleId.localeCompare(b.ruleId);
  });

  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  for (const f of combined) {
    switch (f.severity) {
      case 'critical':
        critical += 1;
        break;
      case 'high':
        high += 1;
        break;
      case 'medium':
        medium += 1;
        break;
      case 'low':
        low += 1;
        break;
    }
  }

  const passed = !combined.some((f) => meetsSeverityThreshold(f.severity, policy.failOn));
  return {
    ...baseReport,
    durationMs: baseReport.durationMs + extraDurationMs,
    summary: {
      ...baseReport.summary,
      total: combined.length,
      critical,
      high,
      medium,
      low,
      passed,
    },
    findings: combined,
  };
}

export function formatTextReport(report: ScanReport, useColor = false): string {
  const c = {
    reset: useColor ? '\x1b[0m' : '',
    bold: useColor ? '\x1b[1m' : '',
    dim: useColor ? '\x1b[2m' : '',
    red: useColor ? '\x1b[31m' : '',
    yellow: useColor ? '\x1b[33m' : '',
    cyan: useColor ? '\x1b[36m' : '',
    green: useColor ? '\x1b[32m' : '',
  };

  const sevColor = (sev: Severity): string => {
    switch (sev) {
      case 'critical':
      case 'high':
        return c.red;
      case 'medium':
        return c.yellow;
      case 'low':
        return c.cyan;
    }
  };

  const lines: string[] = [];
  const status = report.summary.passed
    ? `${c.green}${c.bold}PASSED${c.reset}`
    : `${c.red}${c.bold}FAILED${c.reset}`;

  lines.push(
    `AgentGuard v${report.tool.version} â€” ${status} (${report.summary.filesScanned} file(s) scanned in ${report.durationMs}ms)`,
  );
  lines.push(
    `Summary: ${report.summary.total} finding(s) [${report.summary.critical} critical, ${report.summary.high} high, ${report.summary.medium} medium, ${report.summary.low} low]`,
  );

  if (report.findings.length === 0) {
    lines.push('No security issues detected.');
    return lines.join('\n');
  }

  lines.push('');
  for (const f of report.findings) {
    const loc = f.column !== undefined ? `${f.file}:${f.line}:${f.column}` : `${f.file}:${f.line}`;
    lines.push(
      `${sevColor(f.severity)}[${f.severity.toUpperCase()}]${c.reset} ${c.bold}${f.ruleId}${c.reset} ${loc} â€” ${f.title}`,
    );
    lines.push(`  Issue: ${f.message}`);
    lines.push(`  Fix:   ${f.suggestion}`);
  }

  return lines.join('\n');
}

function formatRulesText(): string {
  const rules = getRegisteredRules();
  const lines: string[] = [`AgentGuard Rules (${rules.length} deterministic checks):`, ''];
  for (const rule of rules) {
    lines.push(
      `${rule.id}  [${rule.severity.toUpperCase().padEnd(8)}] (${rule.category}) ${rule.title}`,
    );
    lines.push(`  ${rule.description}`);
    lines.push(`  Remediation: ${rule.remediation}`);
  }
  return lines.join('\n');
}

export async function runCli(argv: readonly string[], io: CliIo = {}): Promise<number> {
  const cwd = io.cwd ?? process.cwd();
  const env = io.env ?? process.env;
  const stdout = io.stdout ?? ((msg: string) => process.stdout.write(`${msg}\n`));
  const stderr = io.stderr ?? ((msg: string) => process.stderr.write(`${msg}\n`));

  let parsed: ParsedCliCommand;
  try {
    parsed = parseCliArgs(argv);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    stderr(`Error: ${msg}`);
    return 2;
  }

  if (parsed.command === 'help') {
    stdout(printUsage());
    return 0;
  }

  if (parsed.command === 'version') {
    stdout(`agentguard-ci v${CORE_VERSION}`);
    return 0;
  }

  if (parsed.command === 'rules') {
    const rules = getRegisteredRules();
    if (parsed.format === 'json') {
      stdout(JSON.stringify(rules, null, 2));
    } else if (parsed.format === 'markdown') {
      const lines = [
        '| Rule | Severity | Category | Title | Remediation |',
        '| :--- | :--- | :--- | :--- | :--- |',
        ...rules.map(
          (r) =>
            `| \`${r.id}\` | **${r.severity.toUpperCase()}** | ${r.category} | ${r.title} | ${r.remediation} |`,
        ),
      ];
      stdout(lines.join('\n'));
    } else {
      stdout(formatRulesText());
    }
    return 0;
  }

  if (parsed.command === 'init') {
    const targetRoot = resolve(cwd, parsed.targetDir);
    const outPath = resolve(targetRoot, '.agentguard.json');
    if (existsSync(outPath) && !parsed.force) {
      stderr(`Config already exists at ${outPath}. Use --force to overwrite.`);
      return 2;
    }

    const starterConfig = {
      failOn: 'high',
      disabledRules: [],
      severityOverrides: {},
      trustedActions: [],
      disallowedLicenses: ['GPL', 'AGPL', 'SSPL', 'LGPL'],
      allowedRemoteHosts: [],
      ignorePaths: [],
    };
    writeFileSync(outPath, `${JSON.stringify(starterConfig, null, 2)}\n`, 'utf8');
    stdout(`Created starter AgentGuard policy at ${outPath}`);
    return 0;
  }

  // `scan` command
  const targetRoot = resolve(cwd, parsed.targetDir);

  if (parsed.format === 'sarif') {
    const licenseKey = parsed.licenseKey ?? env['AGENTGUARD_LICENSE_KEY'];
    const licenseResult = await validateLicenseKey({
      licenseKey,
      organizationId: env['POLAR_ORGANIZATION_ID'],
      repoVisibility: 'local',
      requireProFeature: true,
      fetchFn: io.licenseFetchFn,
    });

    if (!licenseResult.entitlements.sarifExport) {
      stderr(`Pro license required for SARIF export: ${licenseResult.message}`);
      return 2;
    }
    if (licenseResult.warning) {
      stderr(`Warning: ${licenseResult.warning}`);
    }
  }

  let policyInput: Partial<PolicyConfig> = {};
  try {
    const loaded = loadPolicyConfig(targetRoot, parsed.configPath);
    policyInput = loaded.policy;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    stderr(`Error: ${msg}`);
    return 2;
  }

  const effectivePolicy = PolicyConfigSchema.parse({
    ...policyInput,
    ...(parsed.failOn ? { failOn: parsed.failOn } : {}),
  });

  let collected;
  try {
    collected = collectRepositoryFiles(targetRoot);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    stderr(`Error: ${msg}`);
    return 2;
  }

  let report = scanFiles(collected.files, {
    policy: effectivePolicy,
    minSeverity: parsed.minSeverity,
    toolVersion: CORE_VERSION,
  });

  if (parsed.verifyRegistry) {
    const activeFiles = filterActiveFiles(collected.files, effectivePolicy.ignorePaths);
    const verifier =
      io.registryVerifier ??
      createPublicRegistryVerifier({
        fetchFn: io.registryFetchFn,
        minIntervalMs: io.registryMinIntervalMs,
      });
    const regStart = Date.now();
    const slopFindings = await verifyDependenciesForSlopsquatting(activeFiles, verifier);
    const regElapsed = Math.max(0, Date.now() - regStart);
    report = mergeExtraFindings(
      report,
      slopFindings,
      effectivePolicy,
      parsed.minSeverity,
      regElapsed,
    );
  }

  switch (parsed.format) {
    case 'json':
      stdout(formatJsonReport(report));
      break;
    case 'markdown':
      stdout(formatMarkdownReport(report));
      break;
    case 'sarif':
      stdout(formatSarifReport(report, getRegisteredRules()));
      break;
    case 'text': {
      const useColor =
        !parsed.noColor && !env['NO_COLOR'] && Boolean(process.stdout.isTTY);
      stdout(formatTextReport(report, useColor));
      break;
    }
  }

  return report.summary.passed ? 0 : 1;
}
