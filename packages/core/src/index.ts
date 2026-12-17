import { z } from 'zod';
import {
  ACTION_LOCK_RULES,
  actionLockAnalyzer,
  generatePinnedDiff,
  type ActionShaLookup,
  type PinnedActionReplacement,
  type PinnedDiffResult,
} from './analyzers/actionLock.js';
import {
  DEPS_AND_LICENSE_RULES,
  depsAndLicenseAnalyzer,
  extractPackageSpecs,
  verifyDependenciesForSlopsquatting,
  type PackageDependencySpec,
  type PackageEcosystem,
  type PackageExistenceResult,
  type PackageRegistryVerifier,
  type SlopsquattingCheckOptions,
} from './analyzers/depsAndLicense.js';
import { MCP_RULES, mcpConfigAnalyzer } from './analyzers/mcpConfig.js';
import { SECRETS_RULES, secretsAndEnvAnalyzer } from './analyzers/secretsAndEnv.js';
import {
  PolicyConfigSchema,
  ScanOptionsSchema,
  ScanReportSchema,
  VirtualFileSchema,
  compareSeverity,
  meetsSeverityThreshold,
  normalizeFilePath,
  type Analyzer,
  type Finding,
  type PolicyConfig,
  type RuleDefinition,
  type ScanOptions,
  type ScanReport,
  type VirtualFile,
} from './types.js';

export const CORE_VERSION = '1.0.0';

export const DEFAULT_ANALYZERS: readonly Analyzer[] = [
  mcpConfigAnalyzer,
  actionLockAnalyzer,
  secretsAndEnvAnalyzer,
  depsAndLicenseAnalyzer,
];

export function getRegisteredRules(
  analyzers: readonly Analyzer[] = DEFAULT_ANALYZERS,
): readonly RuleDefinition[] {
  const seen = new Set<string>();
  const rules: RuleDefinition[] = [];
  for (const analyzer of analyzers) {
    for (const rule of analyzer.rules) {
      if (!seen.has(rule.id)) {
        seen.add(rule.id);
        rules.push(rule);
      }
    }
  }
  return rules;
}

export function getRuleById(
  ruleId: string,
  analyzers: readonly Analyzer[] = DEFAULT_ANALYZERS,
): RuleDefinition | undefined {
  return getRegisteredRules(analyzers).find((rule) => rule.id === ruleId);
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

function isPathIgnored(filePath: string, ignorePatterns: readonly string[]): boolean {
  if (ignorePatterns.length === 0) return false;
  const normalized = normalizeFilePath(filePath);
  for (const pattern of ignorePatterns) {
    const trimmed = pattern.trim();
    if (!trimmed) continue;
    if (trimmed.includes('*') || trimmed.includes('?')) {
      if (globToRegExp(trimmed).test(normalized)) return true;
    } else {
      const clean = normalizeFilePath(trimmed);
      if (normalized === clean || normalized.startsWith(`${clean}/`)) return true;
    }
  }
  return false;
}

function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const sevDiff = compareSeverity(a.severity, b.severity);
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    if (a.line !== b.line) return a.line - b.line;
    return a.ruleId.localeCompare(b.ruleId);
  });
}

export function scanFiles(
  files: readonly VirtualFile[],
  options: ScanOptions = {},
  analyzers: readonly Analyzer[] = DEFAULT_ANALYZERS,
): ScanReport {
  const startedAt = Date.now();

  const validatedFiles = z.array(VirtualFileSchema).parse(files);
  const validatedOptions = ScanOptionsSchema.parse(options);
  const policy: PolicyConfig = PolicyConfigSchema.parse(validatedOptions.policy ?? {});

  const activeFiles: VirtualFile[] = validatedFiles
    .map((f) => ({ path: normalizeFilePath(f.path), content: f.content }))
    .filter((f) => !isPathIgnored(f.path, policy.ignorePaths));

  const disabledSet = new Set(policy.disabledRules);
  const includeSet = validatedOptions.includeRules
    ? new Set(validatedOptions.includeRules)
    : null;

  const allRules = getRegisteredRules(analyzers);
  const evaluatedRules = allRules
    .map((r) => r.id)
    .filter((id) => !disabledSet.has(id) && (includeSet === null || includeSet.has(id)));

  const rawFindings: Finding[] = [];
  for (const analyzer of analyzers) {
    const analyzerFindings = analyzer.analyze(activeFiles, { policy });
    rawFindings.push(...analyzerFindings);
  }

  const filteredFindings: Finding[] = [];
  for (const finding of rawFindings) {
    if (disabledSet.has(finding.ruleId)) continue;
    if (includeSet !== null && !includeSet.has(finding.ruleId)) continue;

    const overriddenSeverity = policy.severityOverrides[finding.ruleId] ?? finding.severity;
    if (
      validatedOptions.minSeverity &&
      !meetsSeverityThreshold(overriddenSeverity, validatedOptions.minSeverity)
    ) {
      continue;
    }

    filteredFindings.push(
      overriddenSeverity === finding.severity
        ? finding
        : { ...finding, severity: overriddenSeverity },
    );
  }

  const sortedFindings = sortFindings(filteredFindings);

  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  for (const finding of sortedFindings) {
    switch (finding.severity) {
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

  const passed = !sortedFindings.some((f) => meetsSeverityThreshold(f.severity, policy.failOn));
  const durationMs = Math.max(0, Date.now() - startedAt);

  return ScanReportSchema.parse({
    tool: {
      name: 'agentguard',
      version: validatedOptions.toolVersion ?? CORE_VERSION,
    },
    timestamp: new Date().toISOString(),
    durationMs,
    summary: {
      total: sortedFindings.length,
      critical,
      high,
      medium,
      low,
      filesScanned: activeFiles.length,
      passed,
    },
    findings: sortedFindings,
    rulesEvaluated: evaluatedRules,
  });
}

export * from './types.js';
export { MCP_RULES, mcpConfigAnalyzer };
export {
  ACTION_LOCK_RULES,
  actionLockAnalyzer,
  generatePinnedDiff,
  type ActionShaLookup,
  type PinnedActionReplacement,
  type PinnedDiffResult,
};
export { SECRETS_RULES, secretsAndEnvAnalyzer };
export {
  DEPS_AND_LICENSE_RULES,
  depsAndLicenseAnalyzer,
  extractPackageSpecs,
  verifyDependenciesForSlopsquatting,
  type PackageDependencySpec,
  type PackageEcosystem,
  type PackageExistenceResult,
  type PackageRegistryVerifier,
  type SlopsquattingCheckOptions,
};
export { formatJsonReport } from './reporters/json.js';
export type { JsonReporterOptions } from './reporters/json.js';
export { formatMarkdownReport } from './reporters/markdown.js';
export type { MarkdownReporterOptions } from './reporters/markdown.js';
export { formatSarifReport, buildSarifLog } from './reporters/sarif.js';
export type { SarifLevel, SarifLog, SarifResult, SarifRuleDescriptor } from './reporters/sarif.js';
export { parseJsonWithLocations } from './utils/jsonLoc.js';
export {
  AGENTGUARD_UPGRADE_URL,
  DEFAULT_POLAR_ORGANIZATION_ID,
  POLAR_LICENSE_VALIDATE_URL,
  LicenseTierSchema,
  LicenseValidationStatusSchema,
  ProFeatureSchema,
  RepoVisibilitySchema,
  hasProFeature,
  validateLicenseKey,
  type FetchLike,
  type FetchResponseLike,
  type LicenseCheckResult,
  type LicenseEntitlements,
  type LicenseTier,
  type LicenseValidationStatus,
  type PolarLicenseApiResponse,
  type ProFeature,
  type RepoVisibility,
  type ValidateLicenseOptions,
} from './license.js';
