import type {
  Analyzer,
  AnalyzerContext,
  Finding,
  RuleDefinition,
  VirtualFile,
} from '../types.js';
import { normalizeFilePath } from '../types.js';
import {
  getObjectProperty,
  parseJsonWithLocations,
  type JsonAstNode,
  type JsonObjectNode,
} from '../utils/jsonLoc.js';

const HELP_BASE = 'https://github.com/ahmedwalidd09/agentguard#';

export const DEPS_AND_LICENSE_RULES: readonly RuleDefinition[] = [
  {
    id: 'AG-DEP-001',
    title: 'Suspicious install hook or unverified slopsquatting dependency',
    description:
      'Package manifest defines a lifecycle install script invoking shell downloaders/eval, or references a package name that does not exist on the public registry (potential AI slopsquatting vector).',
    severity: 'high',
    category: 'dependencies',
    remediation:
      'Remove shell-download/eval install scripts and verify every dependency name exists on npm/PyPI before installing.',
    helpUri: `${HELP_BASE}ag-dep-001`,
  },
  {
    id: 'AG-LIC-001',
    title: 'Disallowed copyleft license detected',
    description:
      'Package manifest or lockfile declares a dependency under a disallowed strong copyleft license (GPL, AGPL, SSPL by default; LGPL optional via policy).',
    severity: 'medium',
    category: 'license',
    remediation:
      'Replace the copyleft-licensed dependency with a permissive alternative (MIT, Apache-2.0, BSD-3-Clause, ISC) or explicitly allow it in policy.',
    helpUri: `${HELP_BASE}ag-lic-001`,
  },
] as const;

export type PackageEcosystem = 'npm' | 'pypi';

export interface PackageDependencySpec {
  readonly ecosystem: PackageEcosystem;
  readonly name: string;
  readonly versionSpec?: string;
  readonly file: string;
  readonly line: number;
  readonly column?: number;
  readonly section?: string;
}

export interface PackageExistenceResult {
  readonly exists: boolean;
  /** Non-empty when registry lookup failed transiently; treated as inconclusive (fail-open). */
  readonly error?: string;
}

export type PackageRegistryVerifier = (
  spec: PackageDependencySpec,
) => Promise<PackageExistenceResult>;

export interface SlopsquattingCheckOptions {
  readonly concurrency?: number;
  readonly ignorePackages?: readonly string[];
}

const INSTALL_HOOK_KEYS = new Set([
  'preinstall',
  'install',
  'postinstall',
  'preuninstall',
  'postuninstall',
]);

const SUSPICIOUS_SCRIPT_PATTERNS: readonly { readonly label: string; readonly regex: RegExp }[] = [
  { label: 'curl', regex: /\bcurl\b/i },
  { label: 'wget', regex: /\bwget\b/i },
  {
    label: 'PowerShell download/execution',
    regex: /\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|invoke-webrequest|iwr)\b/i,
  },
  { label: 'shell eval', regex: /\beval\b/i },
  { label: 'base64 decode pipe', regex: /\bbase64\b[^|]*\|\s*(?:sh|bash|zsh|node|python3?)\b/i },
  {
    label: 'remote shell pipe',
    regex: /https?:\/\/[^\s'"]+.*\|\s*(?:sh|bash|zsh|powershell|pwsh)\b/i,
  },
];

const NPM_DEPENDENCY_SECTIONS = [
  'dependencies',
  'devDependencies',
  'optionalDependencies',
  'peerDependencies',
] as const;

function getBasename(normalizedPath: string): string {
  const idx = normalizedPath.lastIndexOf('/');
  return (idx >= 0 ? normalizedPath.slice(idx + 1) : normalizedPath).toLowerCase();
}

function getDirname(normalizedPath: string): string {
  const idx = normalizedPath.lastIndexOf('/');
  return idx >= 0 ? normalizedPath.slice(0, idx) : '';
}

function isPackageJsonFile(normalizedPath: string): boolean {
  return getBasename(normalizedPath) === 'package.json';
}

function isLockfileJson(normalizedPath: string): boolean {
  const base = getBasename(normalizedPath);
  return base === 'package-lock.json' || base === 'npm-shrinkwrap.json';
}

function isRequirementsTxtFile(normalizedPath: string): boolean {
  const base = getBasename(normalizedPath);
  return (
    base === 'requirements.txt' ||
    base === 'constraints.txt' ||
    (base.startsWith('requirements') && base.endsWith('.txt'))
  );
}

function isPyprojectTomlFile(normalizedPath: string): boolean {
  return getBasename(normalizedPath) === 'pyproject.toml';
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function isNonRegistryNpmVersionSpec(versionSpec: string): boolean {
  const trimmed = versionSpec.trim().toLowerCase();
  return (
    trimmed.startsWith('workspace:') ||
    trimmed.startsWith('file:') ||
    trimmed.startsWith('link:') ||
    trimmed.startsWith('portal:') ||
    trimmed.startsWith('git+') ||
    trimmed.startsWith('git://') ||
    trimmed.startsWith('http://') ||
    trimmed.startsWith('https://') ||
    trimmed.startsWith('github:') ||
    trimmed.startsWith('gitlab:') ||
    trimmed.startsWith('bitbucket:') ||
    trimmed.startsWith('./') ||
    trimmed.startsWith('../') ||
    trimmed.startsWith('/')
  );
}

function resolveNpmSpecFromEntry(
  pkgKey: string,
  versionSpec: string,
): { name: string; versionSpec: string } | null {
  const trimmedSpec = versionSpec.trim();
  if (trimmedSpec.startsWith('npm:')) {
    const rest = trimmedSpec.slice(4);
    const atIdx = rest.startsWith('@') ? rest.indexOf('@', 1) : rest.indexOf('@');
    if (atIdx === -1) {
      return rest ? { name: rest, versionSpec: '*' } : null;
    }
    const targetName = rest.slice(0, atIdx).trim();
    const targetVer = rest.slice(atIdx + 1).trim();
    return targetName ? { name: targetName, versionSpec: targetVer || '*' } : null;
  }
  if (isNonRegistryNpmVersionSpec(trimmedSpec)) {
    return null;
  }
  return { name: pkgKey, versionSpec: trimmedSpec };
}

function parsePythonRequirementLine(
  rawLine: string,
): { name: string; versionSpec?: string } | null {
  // Strip inline comment (respecting whitespace before # or leading #)
  const commentIdx = rawLine.search(/(?:^|\s)#/);
  const withoutComment = (commentIdx >= 0 ? rawLine.slice(0, commentIdx) : rawLine).trim();
  if (!withoutComment) return null;

  // Skip pip options, editable installs, nested requirement files, URLs, local paths
  if (
    withoutComment.startsWith('-') ||
    withoutComment.startsWith('.') ||
    withoutComment.startsWith('/') ||
    /^(?:https?:\/\/|git\+|hg\+|svn\+|bzr\+|file:)/i.test(withoutComment)
  ) {
    return null;
  }

  // Strip environment markers (; python_version < "3.11")
  const semiIdx = withoutComment.indexOf(';');
  const reqPart = (semiIdx >= 0 ? withoutComment.slice(0, semiIdx) : withoutComment).trim();
  if (!reqPart) return null;

  // Handle PEP 508 direct URL (`pkg @ https://...`) or standard version operators
  const match =
    /^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:\[[^\]]*\])?\s*(.*)$/.exec(reqPart);
  if (!match) return null;

  const name = match[1];
  const rest = (match[2] ?? '').trim();
  if (!name) return null;

  // Skip if rest starts with unexpected path chars
  if (rest && !/^(?:===|==|~=|!=|>=|<=|>|<|@|,)/.test(rest)) {
    return null;
  }

  return {
    name,
    versionSpec: rest || undefined,
  };
}

function extractPyprojectSpecs(filePath: string, content: string): PackageDependencySpec[] {
  const specs: PackageDependencySpec[] = [];
  const lines = content.split(/\r?\n/);
  let currentSection = '';
  let inProjectDepsArray = false;

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i] ?? '';
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const sectionMatch = /^\[([^\]]+)\]$/.exec(trimmed);
    if (sectionMatch) {
      currentSection = sectionMatch[1]?.trim() ?? '';
      inProjectDepsArray = false;
      continue;
    }

    if (currentSection === 'project') {
      if (!inProjectDepsArray && /^dependencies\s*=\s*\[/.test(trimmed)) {
        const bracketOpen = trimmed.indexOf('[');
        const bracketClose = trimmed.lastIndexOf(']');
        const inlineContent =
          bracketClose > bracketOpen
            ? trimmed.slice(bracketOpen + 1, bracketClose)
            : trimmed.slice(bracketOpen + 1);
        for (const quoted of inlineContent.matchAll(/["']([^"']+)["']/g)) {
          const parsed = parsePythonRequirementLine(quoted[1] ?? '');
          if (parsed) {
            specs.push({
              ecosystem: 'pypi',
              name: parsed.name,
              versionSpec: parsed.versionSpec,
              file: filePath,
              line: i + 1,
              section: 'project.dependencies',
            });
          }
        }
        inProjectDepsArray = bracketClose <= bracketOpen;
        continue;
      }

      if (inProjectDepsArray) {
        if (trimmed.startsWith(']')) {
          inProjectDepsArray = false;
          continue;
        }
        for (const quoted of trimmed.matchAll(/["']([^"']+)["']/g)) {
          const parsed = parsePythonRequirementLine(quoted[1] ?? '');
          if (parsed) {
            specs.push({
              ecosystem: 'pypi',
              name: parsed.name,
              versionSpec: parsed.versionSpec,
              file: filePath,
              line: i + 1,
              section: 'project.dependencies',
            });
          }
        }
        if (trimmed.includes(']')) {
          inProjectDepsArray = false;
        }
      }
    } else if (currentSection === 'tool.poetry.dependencies') {
      const kvMatch = /^([A-Za-z0-9._-]+)\s*=\s*(.+)$/.exec(trimmed);
      if (kvMatch) {
        const pkgName = kvMatch[1] ?? '';
        if (pkgName && pkgName.toLowerCase() !== 'python') {
          specs.push({
            ecosystem: 'pypi',
            name: pkgName,
            file: filePath,
            line: i + 1,
            section: 'tool.poetry.dependencies',
          });
        }
      }
    }
  }

  return specs;
}

/**
 * Extracts external npm and PyPI package dependency declarations from
 * `package.json`, `requirements*.txt`, and `pyproject.toml` files without
 * performing any network I/O.
 */
export function extractPackageSpecs(files: readonly VirtualFile[]): PackageDependencySpec[] {
  const specs: PackageDependencySpec[] = [];

  for (const file of files) {
    const filePath = normalizeFilePath(file.path);

    if (isPackageJsonFile(filePath)) {
      const parsed = parseJsonWithLocations(file.content);
      if (!parsed.ok || !parsed.root || parsed.root.type !== 'object') continue;
      const root = parsed.root;

      for (const section of NPM_DEPENDENCY_SECTIONS) {
        const secProp = getObjectProperty(root, section);
        if (!secProp || secProp.value.type !== 'object') continue;

        for (const depProp of secProp.value.properties) {
          if (depProp.value.type !== 'string') continue;
          const resolved = resolveNpmSpecFromEntry(depProp.key, depProp.value.value);
          if (!resolved) continue;

          specs.push({
            ecosystem: 'npm',
            name: resolved.name,
            versionSpec: resolved.versionSpec,
            file: filePath,
            line: depProp.value.loc.line,
            column: depProp.value.loc.column,
            section,
          });
        }
      }
    } else if (isRequirementsTxtFile(filePath)) {
      const lines = file.content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const parsed = parsePythonRequirementLine(lines[i] ?? '');
        if (!parsed) continue;
        specs.push({
          ecosystem: 'pypi',
          name: parsed.name,
          versionSpec: parsed.versionSpec,
          file: filePath,
          line: i + 1,
          section: getBasename(filePath),
        });
      }
    } else if (isPyprojectTomlFile(filePath)) {
      specs.push(...extractPyprojectSpecs(filePath, file.content));
    }
  }

  return specs;
}

/**
 * Verifies extracted npm/PyPI dependencies against an injected async registry
 * existence verifier (e.g. npm/PyPI HEAD checks in the CLI) to catch AI
 * slopsquatting / hallucinated package names. Fails open on transient errors.
 */
export async function verifyDependenciesForSlopsquatting(
  files: readonly VirtualFile[],
  verifier: PackageRegistryVerifier,
  options: SlopsquattingCheckOptions = {},
): Promise<Finding[]> {
  const allSpecs = extractPackageSpecs(files);
  if (allSpecs.length === 0) return [];

  const ignoredSet = new Set(
    (options.ignorePackages ?? []).map((p) => p.trim().toLowerCase()),
  );

  // Deduplicate registry checks by (ecosystem, lowercase name)
  const uniqueByKey = new Map<string, PackageDependencySpec>();
  const specsByKey = new Map<string, PackageDependencySpec[]>();

  for (const spec of allSpecs) {
    const key = `${spec.ecosystem}:${spec.name.toLowerCase()}`;
    if (ignoredSet.has(spec.name.toLowerCase()) || ignoredSet.has(key)) continue;
    if (!uniqueByKey.has(key)) {
      uniqueByKey.set(key, spec);
      specsByKey.set(key, [spec]);
    } else {
      specsByKey.get(key)?.push(spec);
    }
  }

  const keys = [...uniqueByKey.keys()];
  if (keys.length === 0) return [];

  const concurrency = Math.max(1, Math.min(options.concurrency ?? 8, keys.length));
  const missingKeys: string[] = [];
  let cursor = 0;

  async function worker(): Promise<void> {
    while (cursor < keys.length) {
      const idx = cursor;
      cursor += 1;
      const key = keys[idx];
      if (!key) continue;
      const spec = uniqueByKey.get(key);
      if (!spec) continue;

      try {
        const result = await verifier(spec);
        // Fail open on transient/inconclusive errors
        if (result.error) continue;
        if (!result.exists) {
          missingKeys.push(key);
        }
      } catch {
        // Fail open if verifier throws
      }
    }
  }

  await Promise.all(Array.from({ length: concurrency }, () => worker()));

  const findings: Finding[] = [];
  for (const key of missingKeys) {
    const matchingSpecs = specsByKey.get(key) ?? [];
    for (const spec of matchingSpecs) {
      const registryLabel = spec.ecosystem === 'npm' ? 'npm' : 'PyPI';
      findings.push({
        ruleId: 'AG-DEP-001',
        severity: 'high',
        category: 'dependencies',
        file: spec.file,
        line: spec.line,
        column: spec.column,
        title: `Non-existent ${registryLabel} package (potential slopsquatting)`,
        message: `Dependency "${spec.name}" in ${spec.section ?? spec.file} was not found on the ${registryLabel} registry (hallucinated or slopsquatted package risk).`,
        suggestion: `Verify the spelling of "${spec.name}" on ${registryLabel} or remove the unverified dependency before running install.`,
        snippet: spec.versionSpec ? `"${spec.name}": "${spec.versionSpec}"` : spec.name,
      });
    }
  }

  return findings;
}

function inspectPackageJsonScripts(
  root: JsonObjectNode,
  filePath: string,
  findings: Finding[],
): void {
  const scriptsProp = getObjectProperty(root, 'scripts');
  if (!scriptsProp || scriptsProp.value.type !== 'object') return;

  for (const scriptProp of scriptsProp.value.properties) {
    if (!INSTALL_HOOK_KEYS.has(scriptProp.key)) continue;
    if (scriptProp.value.type !== 'string') continue;

    const scriptCmd = scriptProp.value.value;
    const matchedLabels: string[] = [];
    for (const pattern of SUSPICIOUS_SCRIPT_PATTERNS) {
      if (pattern.regex.test(scriptCmd)) {
        matchedLabels.push(pattern.label);
      }
    }

    if (matchedLabels.length > 0) {
      findings.push({
        ruleId: 'AG-DEP-001',
        severity: 'high',
        category: 'dependencies',
        file: filePath,
        line: scriptProp.value.loc.line,
        column: scriptProp.value.loc.column,
        endLine: scriptProp.value.loc.endLine,
        title: `Suspicious "${scriptProp.key}" install script`,
        message: `Lifecycle script "${scriptProp.key}" invokes suspicious shell/download command (${matchedLabels.join(', ')}).`,
        suggestion: `Remove remote download or eval logic from "${scriptProp.key}" and avoid executing untrusted scripts during npm install.`,
        snippet: `"${scriptProp.key}": ${JSON.stringify(scriptCmd)}`,
      });
    }
  }
}

function findDisallowedLicenseMatch(
  licenseExpr: string,
  disallowedLicenses: readonly string[],
): string | undefined {
  if (disallowedLicenses.length === 0) return undefined;
  const trimmed = licenseExpr.trim();
  if (!trimmed) return undefined;

  // Split SPDX expression into license identifiers (ignoring operators AND/OR/WITH)
  const tokens = trimmed
    .split(/[\s()]+/)
    .map((t) => t.trim())
    .filter((t) => t.length > 0 && !/^(?:AND|OR|WITH)$/i.test(t));

  for (const token of tokens) {
    const upperToken = token.toUpperCase();
    for (const disallowed of disallowedLicenses) {
      const upperDis = disallowed.trim().toUpperCase();
      if (!upperDis) continue;
      if (
        upperToken === upperDis ||
        upperToken.startsWith(`${upperDis}-`) ||
        upperToken.startsWith(`${upperDis}V`) ||
        new RegExp(`^${escapeRegExp(upperDis)}\\d`).test(upperToken)
      ) {
        return token;
      }
    }
  }

  return undefined;
}

function extractLicenseStrings(node: JsonAstNode): { value: string; loc: JsonAstNode['loc'] }[] {
  if (node.type === 'string') {
    return [{ value: node.value, loc: node.loc }];
  }
  if (node.type === 'object') {
    const typeProp = getObjectProperty(node, 'type');
    if (typeProp && typeProp.value.type === 'string') {
      return [{ value: typeProp.value.value, loc: typeProp.value.loc }];
    }
  }
  if (node.type === 'array') {
    const out: { value: string; loc: JsonAstNode['loc'] }[] = [];
    for (const elem of node.elements) {
      out.push(...extractLicenseStrings(elem));
    }
    return out;
  }
  return [];
}

function inspectPackageJsonLicenses(
  root: JsonObjectNode,
  filePath: string,
  disallowedLicenses: readonly string[],
  findings: Finding[],
): void {
  if (disallowedLicenses.length === 0) return;

  const pkgNameProp = getObjectProperty(root, 'name');
  const pkgName =
    pkgNameProp && pkgNameProp.value.type === 'string' ? pkgNameProp.value.value : filePath;

  for (const key of ['license', 'licenses'] as const) {
    const licProp = getObjectProperty(root, key);
    if (!licProp) continue;

    for (const entry of extractLicenseStrings(licProp.value)) {
      const matched = findDisallowedLicenseMatch(entry.value, disallowedLicenses);
      if (!matched) continue;

      findings.push({
        ruleId: 'AG-LIC-001',
        severity: 'medium',
        category: 'license',
        file: filePath,
        line: entry.loc.line,
        column: entry.loc.column,
        endLine: entry.loc.endLine,
        title: 'Disallowed copyleft license in package.json',
        message: `Package "${pkgName}" declares disallowed license "${entry.value}" (matched "${matched}").`,
        suggestion:
          'Verify license compatibility or replace with a permissive dependency (MIT, Apache-2.0, ISC, BSD-3-Clause).',
        snippet: `"${key}": ${JSON.stringify(entry.value)}`,
      });
    }
  }
}

function formatLockPkgLabel(pkgKey: string): string {
  const idx = pkgKey.lastIndexOf('node_modules/');
  if (idx >= 0) {
    return pkgKey.slice(idx + 'node_modules/'.length) || pkgKey;
  }
  return pkgKey || '(root)';
}

function inspectLockfileLicenses(
  root: JsonObjectNode,
  filePath: string,
  hasSiblingPackageJson: boolean,
  disallowedLicenses: readonly string[],
  findings: Finding[],
): void {
  if (disallowedLicenses.length === 0) return;

  // Lockfile v2 / v3 `packages` map
  const packagesProp = getObjectProperty(root, 'packages');
  if (packagesProp && packagesProp.value.type === 'object') {
    for (const pkgProp of packagesProp.value.properties) {
      if (pkgProp.key === '' && hasSiblingPackageJson) continue;
      if (pkgProp.value.type !== 'object') continue;

      const licProp = getObjectProperty(pkgProp.value, 'license');
      if (!licProp) continue;

      for (const entry of extractLicenseStrings(licProp.value)) {
        const matched = findDisallowedLicenseMatch(entry.value, disallowedLicenses);
        if (!matched) continue;

        const pkgLabel = formatLockPkgLabel(pkgProp.key);
        findings.push({
          ruleId: 'AG-LIC-001',
          severity: 'medium',
          category: 'license',
          file: filePath,
          line: entry.loc.line,
          column: entry.loc.column,
          endLine: entry.loc.endLine,
          title: 'Disallowed copyleft license in lockfile dependency',
          message: `Locked dependency "${pkgLabel}" has disallowed license "${entry.value}" (matched "${matched}").`,
          suggestion: `Replace "${pkgLabel}" with a permissively licensed alternative or configure policy.disallowedLicenses if approved.`,
          snippet: `"${pkgLabel}": "license": ${JSON.stringify(entry.value)}`,
        });
      }
    }
  }
}

export const depsAndLicenseAnalyzer: Analyzer = {
  id: 'deps-and-license',
  category: 'dependencies',
  rules: DEPS_AND_LICENSE_RULES,
  analyze(files: readonly VirtualFile[], context: AnalyzerContext): Finding[] {
    const findings: Finding[] = [];
    const packageJsonDirs = new Set<string>();

    for (const file of files) {
      const normalized = normalizeFilePath(file.path);
      if (isPackageJsonFile(normalized)) {
        packageJsonDirs.add(getDirname(normalized));
      }
    }

    for (const file of files) {
      const filePath = normalizeFilePath(file.path);
      if (isPackageJsonFile(filePath)) {
        const parsed = parseJsonWithLocations(file.content);
        if (!parsed.ok || !parsed.root || parsed.root.type !== 'object') continue;

        inspectPackageJsonScripts(parsed.root, filePath, findings);
        inspectPackageJsonLicenses(parsed.root, filePath, context.policy.disallowedLicenses, findings);
      } else if (isLockfileJson(filePath)) {
        const parsed = parseJsonWithLocations(file.content);
        if (!parsed.ok || !parsed.root || parsed.root.type !== 'object') continue;

        const hasSiblingPkg = packageJsonDirs.has(getDirname(filePath));
        inspectLockfileLicenses(
          parsed.root,
          filePath,
          hasSiblingPkg,
          context.policy.disallowedLicenses,
          findings,
        );
      }
    }

    return findings;
  },
};
