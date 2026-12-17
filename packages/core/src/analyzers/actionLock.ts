import {
  LineCounter,
  isMap,
  isPair,
  isScalar,
  isSeq,
  parseDocument,
  type Pair,
  type Scalar,
  type YAMLMap,
} from 'yaml';
import type {
  Analyzer,
  AnalyzerContext,
  Finding,
  RuleDefinition,
  VirtualFile,
} from '../types.js';
import { normalizeFilePath } from '../types.js';

const HELP_BASE = 'https://github.com/ahmedwalidd09/agentguard#';
const SHA40_RE = /^[0-9a-f]{40}$/i;
const SECRET_INTERP_RE =
  /\$\{\{\s*secrets(?:\.([A-Za-z0-9_]+)|\[['"]([^'"]+)['"]\])\s*\}\}/g;
const UNTRUSTED_PR_EXPR_RE =
  /\$\{\{\s*(github\.(?:event\.pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.[A-Za-z0-9_.]+)|event\.issue\.(?:title|body)|event\.(?:comment|review|review_comment)\.body|head_ref))\s*\}\}/g;
const UNTRUSTED_CHECKOUT_REF_RE =
  /(?:github\.event\.pull_request\.head(?:\.sha|\.ref)?|github\.head_ref|refs\/pull\/\$\{\{[^}]+\}\}\/merge)/i;

export const ACTION_LOCK_RULES: readonly RuleDefinition[] = [
  {
    id: 'AG-GHA-001',
    title: 'Unpinned third-party GitHub Action reference',
    description:
      'GitHub Actions workflow references a mutable tag or branch instead of an immutable 40-character commit SHA.',
    severity: 'high',
    category: 'github-actions',
    remediation:
      'Pin third-party actions to a full 40-character commit SHA with a version comment (e.g. "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2").',
    helpUri: `${HELP_BASE}ag-gha-001`,
  },
  {
    id: 'AG-GHA-002',
    title: 'Dangerous pull_request_target checkout or untrusted PR script injection',
    description:
      'Workflow uses pull_request_target with an untrusted PR head checkout or interpolates attacker-controlled PR/issue fields directly inside a run block.',
    severity: 'critical',
    category: 'github-actions',
    remediation:
      'Never checkout untrusted PR head code under pull_request_target, and pass untrusted github.event fields via env: bindings instead of inline ${{ ... }} inside run:.',
    helpUri: `${HELP_BASE}ag-gha-002`,
  },
  {
    id: 'AG-GHA-003',
    title: 'Missing or overly broad workflow GITHUB_TOKEN permissions',
    description:
      'GitHub Actions workflow is missing an explicit least-privilege permissions block or grants "permissions: write-all".',
    severity: 'high',
    category: 'github-actions',
    remediation:
      'Declare explicit least-privilege permissions at the workflow or job level (e.g. "permissions:\\n  contents: read").',
    helpUri: `${HELP_BASE}ag-gha-003`,
  },
  {
    id: 'AG-GHA-004',
    title: 'Secret interpolated directly into shell run command or URL',
    description:
      'Workflow interpolates ${{ secrets.* }} directly inside a shell run: script or curl/URL string instead of binding it through env:.',
    severity: 'medium',
    category: 'github-actions',
    remediation:
      'Bind secrets via step or job "env:" variables and reference them as "$SECRET_NAME" inside shell commands.',
    helpUri: `${HELP_BASE}ag-gha-004`,
  },
] as const;

export interface PinnedActionReplacement {
  readonly line: number;
  readonly uses: string;
  readonly pinnedUses: string;
  readonly originalLine: string;
  readonly updatedLine: string;
}

export interface PinnedDiffResult {
  readonly file: string;
  readonly changed: boolean;
  readonly diff: string;
  readonly patchedContent: string;
  readonly replacements: readonly PinnedActionReplacement[];
}

export type ActionShaLookup =
  | Readonly<Record<string, string>>
  | ReadonlyMap<string, string>;

interface SourcePos {
  readonly line: number;
  readonly column: number;
}

function isWorkflowFile(normalizedPath: string): boolean {
  return /^(?:.*\/)?\.github\/workflows\/[^/]+\.(?:ya?ml)$/i.test(normalizedPath);
}

function getPos(node: unknown, lineCounter: LineCounter): SourcePos {
  const range = (node as { range?: unknown } | null | undefined)?.range;
  if (!Array.isArray(range) || typeof range[0] !== 'number') {
    return { line: 1, column: 1 };
  }
  const pos = lineCounter.linePos(range[0]);
  return {
    line: Math.max(1, pos.line),
    column: Math.max(1, pos.col),
  };
}

function getMapPair(map: YAMLMap, keyName: string): Pair | undefined {
  for (const item of map.items) {
    if (!isPair(item)) continue;
    if (isScalar(item.key) && String(item.key.value) === keyName) {
      return item;
    }
  }
  return undefined;
}

function getScalarString(node: unknown): string | undefined {
  if (!isScalar(node)) return undefined;
  if (node.value === null || node.value === undefined) return undefined;
  return String(node.value);
}

function splitUsesReference(usesVal: string): { actionPath: string; ref: string; hasAt: boolean } {
  const atIndex = usesVal.lastIndexOf('@');
  if (atIndex === -1) {
    return { actionPath: usesVal.trim(), ref: '', hasAt: false };
  }
  return {
    actionPath: usesVal.slice(0, atIndex).trim(),
    ref: usesVal.slice(atIndex + 1).trim(),
    hasAt: true,
  };
}

function isLocalOrDockerAction(usesVal: string): boolean {
  const trimmed = usesVal.trim();
  return (
    trimmed.startsWith('./') ||
    trimmed.startsWith('../') ||
    trimmed.startsWith('docker://')
  );
}

function isTrustedAction(usesVal: string, trustedActions: readonly string[]): boolean {
  if (trustedActions.length === 0) return false;
  const trimmed = usesVal.trim();
  const { actionPath } = splitUsesReference(trimmed);
  for (const entry of trustedActions) {
    const pattern = entry.trim();
    if (!pattern) continue;
    if (pattern === trimmed || pattern === actionPath) return true;
    if (pattern.endsWith('/*')) {
      const prefix = pattern.slice(0, -1);
      if (actionPath.startsWith(prefix)) return true;
    } else if (!pattern.includes('@') && actionPath.startsWith(`${pattern}/`)) {
      return true;
    }
  }
  return false;
}

function hasPullRequestTargetTrigger(root: YAMLMap): boolean {
  const onPair = getMapPair(root, 'on');
  if (!onPair) return false;
  const val = onPair.value;
  if (isScalar(val)) {
    return String(val.value).trim() === 'pull_request_target';
  }
  if (isSeq(val)) {
    return val.items.some((item) => getScalarString(item)?.trim() === 'pull_request_target');
  }
  if (isMap(val)) {
    return Boolean(getMapPair(val, 'pull_request_target'));
  }
  return false;
}

function findMatchSourcePos(
  content: string,
  node: Scalar,
  matchText: string,
  searchFromOffset: number,
  lineCounter: LineCounter,
): { pos: SourcePos; nextOffset: number } {
  const range = node.range;
  if (range && typeof range[0] === 'number' && typeof range[1] === 'number') {
    const rawSlice = content.slice(range[0], range[1]);
    const localIdx = rawSlice.indexOf(matchText, Math.max(0, searchFromOffset - range[0]));
    if (localIdx >= 0) {
      const absOffset = range[0] + localIdx;
      const linePos = lineCounter.linePos(absOffset);
      return {
        pos: { line: Math.max(1, linePos.line), column: Math.max(1, linePos.col) },
        nextOffset: absOffset + matchText.length,
      };
    }
  }
  return {
    pos: getPos(node, lineCounter),
    nextOffset: searchFromOffset,
  };
}

function extractLines(content: string): string[] {
  return content.split(/\r?\n/);
}

function getLineSnippet(lines: readonly string[], lineNum: number): string | undefined {
  const line = lines[lineNum - 1];
  return line !== undefined ? line.trim() : undefined;
}

function inspectUsesValue(
  usesNode: Scalar,
  usesVal: string,
  filePath: string,
  lines: readonly string[],
  lineCounter: LineCounter,
  trustedActions: readonly string[],
  findings: Finding[],
): void {
  const trimmed = usesVal.trim();
  if (!trimmed || isLocalOrDockerAction(trimmed)) return;
  if (isTrustedAction(trimmed, trustedActions)) return;

  const { actionPath, ref } = splitUsesReference(trimmed);
  if (SHA40_RE.test(ref)) return;

  const pos = getPos(usesNode, lineCounter);
  const pinnedPlaceholder = `${actionPath}@<40-char-commit-sha>${ref ? ` # ${ref}` : ''}`;

  findings.push({
    ruleId: 'AG-GHA-001',
    severity: 'high',
    category: 'github-actions',
    file: filePath,
    line: pos.line,
    column: pos.column,
    title: 'Unpinned third-party GitHub Action reference',
    message: `Action "${trimmed}" uses a mutable reference instead of an immutable 40-character commit SHA.`,
    suggestion: `Pin to a full 40-char commit SHA: uses: ${pinnedPlaceholder}`,
    snippet: getLineSnippet(lines, pos.line),
  });
}

function toEnvVarName(secretName: string): string {
  const cleaned = secretName
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return cleaned || 'ACTION_SECRET';
}

function inspectRunBlock(
  runNode: Scalar,
  runText: string,
  hasPrTarget: boolean,
  filePath: string,
  content: string,
  lines: readonly string[],
  lineCounter: LineCounter,
  findings: Finding[],
): void {
  // AG-GHA-002: Untrusted PR / issue / comment fields interpolated in run:
  UNTRUSTED_PR_EXPR_RE.lastIndex = 0;
  let prSearchOffset = 0;
  const seenPrLines = new Set<string>();
  let prMatch: RegExpExecArray | null;
  while ((prMatch = UNTRUSTED_PR_EXPR_RE.exec(runText)) !== null) {
    const fullMatch = prMatch[0];
    const exprName = prMatch[1] ?? fullMatch;
    const { pos, nextOffset } = findMatchSourcePos(
      content,
      runNode,
      fullMatch,
      prSearchOffset,
      lineCounter,
    );
    prSearchOffset = nextOffset;
    const dedupeKey = `${pos.line}:${exprName}`;
    if (seenPrLines.has(dedupeKey)) continue;
    seenPrLines.add(dedupeKey);

    const triggerNote = hasPrTarget ? ' in a pull_request_target workflow' : '';
    findings.push({
      ruleId: 'AG-GHA-002',
      severity: 'critical',
      category: 'github-actions',
      file: filePath,
      line: pos.line,
      column: pos.column,
      title: 'Untrusted PR/event expression interpolated in run script',
      message: `Expression "\${{ ${exprName} }}" is interpolated directly inside a shell "run:" block${triggerNote}, enabling script injection.`,
      suggestion: `Bind "\${{ ${exprName} }}" to an "env:" variable on the step and reference "$UNTRUSTED_INPUT" safely in shell.`,
      snippet: getLineSnippet(lines, pos.line),
    });
  }

  // AG-GHA-004: ${{ secrets.* }} interpolated in run:
  SECRET_INTERP_RE.lastIndex = 0;
  let secSearchOffset = 0;
  const seenSecretLines = new Set<string>();
  let secMatch: RegExpExecArray | null;
  while ((secMatch = SECRET_INTERP_RE.exec(runText)) !== null) {
    const fullMatch = secMatch[0];
    const secretName = secMatch[1] ?? secMatch[2] ?? 'SECRET';
    const { pos, nextOffset } = findMatchSourcePos(
      content,
      runNode,
      fullMatch,
      secSearchOffset,
      lineCounter,
    );
    secSearchOffset = nextOffset;
    const dedupeKey = `${pos.line}:${secretName}`;
    if (seenSecretLines.has(dedupeKey)) continue;
    seenSecretLines.add(dedupeKey);

    const envVar = toEnvVarName(secretName);
    findings.push({
      ruleId: 'AG-GHA-004',
      severity: 'medium',
      category: 'github-actions',
      file: filePath,
      line: pos.line,
      column: pos.column,
      title: 'Secret interpolated directly into shell run command',
      message: `Secret "\${{ secrets.${secretName} }}" is interpolated directly in "run:", risking shell injection or argument leakage.`,
      suggestion: `Move "\${{ secrets.${secretName} }}" into step "env: { ${envVar}: \${{ secrets.${secretName} }} }" and use "$${envVar}".`,
      snippet: getLineSnippet(lines, pos.line),
    });
  }
}

function inspectCurlUrlSecretInterpolation(
  node: Scalar,
  text: string,
  filePath: string,
  lines: readonly string[],
  lineCounter: LineCounter,
  findings: Finding[],
): void {
  const hasUrlOrCurl = /\bcurl\b|https?:\/\//i.test(text);
  if (!hasUrlOrCurl) return;

  SECRET_INTERP_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  const seen = new Set<string>();
  while ((match = SECRET_INTERP_RE.exec(text)) !== null) {
    const secretName = match[1] ?? match[2] ?? 'SECRET';
    const pos = getPos(node, lineCounter);
    const dedupeKey = `${pos.line}:${secretName}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);

    const envVar = toEnvVarName(secretName);
    findings.push({
      ruleId: 'AG-GHA-004',
      severity: 'medium',
      category: 'github-actions',
      file: filePath,
      line: pos.line,
      column: pos.column,
      title: 'Secret interpolated directly into curl or URL string',
      message: `Secret "\${{ secrets.${secretName} }}" is interpolated directly inside a curl/URL argument.`,
      suggestion: `Bind "\${{ secrets.${secretName} }}" via "env:" (${envVar}) and pass it via header or environment variable.`,
      snippet: getLineSnippet(lines, pos.line),
    });
  }
}

function inspectWorkflowFile(
  file: VirtualFile,
  context: AnalyzerContext,
  findings: Finding[],
): void {
  const filePath = normalizeFilePath(file.path);
  const lineCounter = new LineCounter();
  const doc = parseDocument(file.content, { lineCounter });
  if (!doc.contents || !isMap(doc.contents)) {
    return;
  }

  const root = doc.contents;
  const lines = extractLines(file.content);
  const hasPrTarget = hasPullRequestTargetTrigger(root);

  // AG-GHA-003: Workflow-level permissions check
  const topPermissionsPair = getMapPair(root, 'permissions');
  const topPermissionsScalar = topPermissionsPair
    ? getScalarString(topPermissionsPair.value)?.trim().toLowerCase()
    : undefined;
  const hasTopLevelPermissions = Boolean(topPermissionsPair);

  if (topPermissionsPair && topPermissionsScalar === 'write-all') {
    const pos = getPos(topPermissionsPair.value ?? topPermissionsPair.key, lineCounter);
    findings.push({
      ruleId: 'AG-GHA-003',
      severity: 'high',
      category: 'github-actions',
      file: filePath,
      line: pos.line,
      column: pos.column,
      title: 'Overly broad "permissions: write-all" grant',
      message: 'Workflow grants "permissions: write-all" to GITHUB_TOKEN.',
      suggestion: 'Replace "permissions: write-all" with least-privilege scopes such as "permissions:\\n  contents: read".',
      snippet: getLineSnippet(lines, pos.line),
    });
  }

  const jobsPair = getMapPair(root, 'jobs');
  const jobsMap = jobsPair && isMap(jobsPair.value) ? jobsPair.value : undefined;
  const jobsMissingPermissions: string[] = [];

  if (jobsMap) {
    for (const jobItem of jobsMap.items) {
      if (!isPair(jobItem) || !isMap(jobItem.value)) continue;
      const jobId = getScalarString(jobItem.key) ?? 'unnamed';
      const jobMap = jobItem.value;

      const jobPermPair = getMapPair(jobMap, 'permissions');
      if (jobPermPair) {
        const jobPermScalar = getScalarString(jobPermPair.value)?.trim().toLowerCase();
        if (jobPermScalar === 'write-all') {
          const pos = getPos(jobPermPair.value ?? jobPermPair.key, lineCounter);
          findings.push({
            ruleId: 'AG-GHA-003',
            severity: 'high',
            category: 'github-actions',
            file: filePath,
            line: pos.line,
            column: pos.column,
            title: 'Overly broad job "permissions: write-all" grant',
            message: `Job "${jobId}" grants "permissions: write-all" to GITHUB_TOKEN.`,
            suggestion: `Replace "permissions: write-all" in job "${jobId}" with explicit least-privilege scopes (e.g. "contents: read").`,
            snippet: getLineSnippet(lines, pos.line),
          });
        }
      } else if (!hasTopLevelPermissions) {
        jobsMissingPermissions.push(jobId);
      }

      // Reusable workflow call: jobs.<job>.uses
      const jobUsesPair = getMapPair(jobMap, 'uses');
      if (jobUsesPair && isScalar(jobUsesPair.value)) {
        const usesVal = getScalarString(jobUsesPair.value);
        if (usesVal) {
          inspectUsesValue(
            jobUsesPair.value,
            usesVal,
            filePath,
            lines,
            lineCounter,
            context.policy.trustedActions,
            findings,
          );
        }
      }

      // Steps inspection
      const stepsPair = getMapPair(jobMap, 'steps');
      if (!stepsPair || !isSeq(stepsPair.value)) continue;

      for (const stepNode of stepsPair.value.items) {
        if (!isMap(stepNode)) continue;

        const stepUsesPair = getMapPair(stepNode, 'uses');
        const stepUsesVal =
          stepUsesPair && isScalar(stepUsesPair.value)
            ? getScalarString(stepUsesPair.value)
            : undefined;

        if (stepUsesPair && isScalar(stepUsesPair.value) && stepUsesVal) {
          inspectUsesValue(
            stepUsesPair.value,
            stepUsesVal,
            filePath,
            lines,
            lineCounter,
            context.policy.trustedActions,
            findings,
          );
        }

        const withPair = getMapPair(stepNode, 'with');
        const withMap = withPair && isMap(withPair.value) ? withPair.value : undefined;

        // AG-GHA-002: pull_request_target + actions/checkout checking out untrusted PR head ref
        if (
          hasPrTarget &&
          stepUsesVal &&
          /^actions\/checkout(?:@|$)/i.test(stepUsesVal.trim()) &&
          withMap
        ) {
          const refPair = getMapPair(withMap, 'ref');
          const refVal = refPair ? getScalarString(refPair.value) : undefined;
          if (refPair && refVal && UNTRUSTED_CHECKOUT_REF_RE.test(refVal)) {
            const pos = getPos(refPair.value ?? refPair.key, lineCounter);
            findings.push({
              ruleId: 'AG-GHA-002',
              severity: 'critical',
              category: 'github-actions',
              file: filePath,
              line: pos.line,
              column: pos.column,
              title: 'Untrusted PR head checkout in pull_request_target workflow',
              message: `Job "${jobId}" runs on "pull_request_target" and checks out untrusted PR head ref "${refVal.trim()}", exposing secrets and write tokens to PR code.`,
              suggestion:
                'Use "pull_request" for untrusted code builds, or avoid checking out the PR head ref in a "pull_request_target" workflow.',
              snippet: getLineSnippet(lines, pos.line),
            });
          }
        }

        // Check curl/URL secrets inside step `with:` arguments
        if (withMap) {
          for (const wItem of withMap.items) {
            if (!isPair(wItem) || !isScalar(wItem.value)) continue;
            const wVal = getScalarString(wItem.value);
            if (wVal) {
              inspectCurlUrlSecretInterpolation(
                wItem.value,
                wVal,
                filePath,
                lines,
                lineCounter,
                findings,
              );
            }
          }
        }

        // AG-GHA-002 & AG-GHA-004: inspect step `run:` scripts
        const runPair = getMapPair(stepNode, 'run');
        if (runPair && isScalar(runPair.value)) {
          const runText = getScalarString(runPair.value);
          if (runText) {
            inspectRunBlock(
              runPair.value,
              runText,
              hasPrTarget,
              filePath,
              file.content,
              lines,
              lineCounter,
              findings,
            );
          }
        }
      }
    }
  }

  if (!hasTopLevelPermissions && (jobsMissingPermissions.length > 0 || !jobsMap)) {
    const targetNode = jobsPair?.key ?? root;
    const pos = getPos(targetNode, lineCounter);
    const jobNote =
      jobsMissingPermissions.length > 0
        ? ` (jobs missing explicit permissions: ${jobsMissingPermissions.join(', ')})`
        : '';
    findings.push({
      ruleId: 'AG-GHA-003',
      severity: 'high',
      category: 'github-actions',
      file: filePath,
      line: pos.line,
      column: pos.column,
      title: 'Missing explicit workflow permissions block',
      message: `Workflow lacks a top-level "permissions:" block${jobNote}, falling back to repository default token permissions.`,
      suggestion:
        'Add top-level "permissions:\\n  contents: read" (or declare least-privilege "permissions:" on every job).',
      snippet: getLineSnippet(lines, pos.line),
    });
  }
}

function lookupResolvedSha(
  usesVal: string,
  actionPath: string,
  resolvedShas: ActionShaLookup | undefined,
): string | undefined {
  if (!resolvedShas) {
    return '<40-char-commit-sha>';
  }
  const getVal = (key: string): string | undefined =>
    resolvedShas instanceof Map
      ? resolvedShas.get(key)
      : (resolvedShas as Readonly<Record<string, string>>)[key];

  const candidate = getVal(usesVal) ?? getVal(actionPath);
  if (!candidate) return undefined;
  const trimmed = candidate.trim();
  return SHA40_RE.test(trimmed) ? trimmed : undefined;
}

function replaceUsesOnLine(originalLine: string, newUsesValue: string, versionRef: string): string {
  // Preserve leading indentation, optional "- ", "uses:", quotes, and existing trailing comment if present
  const match = /^(\s*(?:-\s*)?uses\s*:\s*)(['"]?)([^'"#\r\n]+?)(\2)(\s*(?:#.*)?)?$/.exec(
    originalLine,
  );
  if (!match) {
    return originalLine;
  }
  const prefix = match[1] ?? '';
  const quote = match[2] ?? '';
  const trailing = match[5] ?? '';
  const hasExistingComment = trailing.trimStart().startsWith('#');
  const commentSuffix =
    !hasExistingComment && versionRef ? ` # ${versionRef}` : trailing;
  return `${prefix}${quote}${newUsesValue}${quote}${commentSuffix}`;
}

/**
 * Deterministically computes a unified diff and patched YAML content pinning
 * mutable third-party `uses:` references to 40-character commit SHAs.
 *
 * When `resolvedShas` is omitted, uses `<40-char-commit-sha>` as a preview
 * placeholder. When `resolvedShas` is provided, only actions found in the
 * lookup with a valid 40-hex-character SHA are rewritten.
 */
export function generatePinnedDiff(
  filePath: string,
  content: string,
  resolvedShas?: ActionShaLookup,
): PinnedDiffResult {
  const normalizedPath = normalizeFilePath(filePath);
  const lineCounter = new LineCounter();
  const doc = parseDocument(content, { lineCounter });

  if (!doc.contents || !isMap(doc.contents)) {
    return {
      file: normalizedPath,
      changed: false,
      diff: '',
      patchedContent: content,
      replacements: [],
    };
  }

  const jobsPair = getMapPair(doc.contents, 'jobs');
  const jobsMap = jobsPair && isMap(jobsPair.value) ? jobsPair.value : undefined;
  if (!jobsMap) {
    return {
      file: normalizedPath,
      changed: false,
      diff: '',
      patchedContent: content,
      replacements: [],
    };
  }

  const usesNodes: Scalar[] = [];
  for (const jobItem of jobsMap.items) {
    if (!isPair(jobItem) || !isMap(jobItem.value)) continue;
    const jobMap = jobItem.value;
    const jobUses = getMapPair(jobMap, 'uses');
    if (jobUses && isScalar(jobUses.value)) {
      usesNodes.push(jobUses.value);
    }
    const stepsPair = getMapPair(jobMap, 'steps');
    if (stepsPair && isSeq(stepsPair.value)) {
      for (const stepNode of stepsPair.value.items) {
        if (!isMap(stepNode)) continue;
        const stepUses = getMapPair(stepNode, 'uses');
        if (stepUses && isScalar(stepUses.value)) {
          usesNodes.push(stepUses.value);
        }
      }
    }
  }

  const lineEnding = content.includes('\r\n') ? '\r\n' : '\n';
  const lines = content.split(/\r?\n/);
  const replacements: PinnedActionReplacement[] = [];

  for (const usesNode of usesNodes) {
    const usesVal = getScalarString(usesNode)?.trim();
    if (!usesVal || isLocalOrDockerAction(usesVal)) continue;

    const { actionPath, ref } = splitUsesReference(usesVal);
    if (SHA40_RE.test(ref)) continue;

    const resolvedSha = lookupResolvedSha(usesVal, actionPath, resolvedShas);
    if (!resolvedSha) continue;

    const pos = getPos(usesNode, lineCounter);
    const lineIdx = pos.line - 1;
    const originalLine = lines[lineIdx];
    if (originalLine === undefined) continue;

    const pinnedUses = `${actionPath}@${resolvedSha}`;
    const updatedLine = replaceUsesOnLine(originalLine, pinnedUses, ref);
    if (updatedLine === originalLine) continue;

    lines[lineIdx] = updatedLine;
    replacements.push({
      line: pos.line,
      uses: usesVal,
      pinnedUses: ref ? `${pinnedUses} # ${ref}` : pinnedUses,
      originalLine,
      updatedLine,
    });
  }

  if (replacements.length === 0) {
    return {
      file: normalizedPath,
      changed: false,
      diff: '',
      patchedContent: content,
      replacements: [],
    };
  }

  const hunks = replacements.map(
    (r) =>
      `@@ -${r.line},1 +${r.line},1 @@\n-${r.originalLine}\n+${r.updatedLine}`,
  );
  const diff = [`--- a/${normalizedPath}`, `+++ b/${normalizedPath}`, ...hunks].join('\n');

  return {
    file: normalizedPath,
    changed: true,
    diff,
    patchedContent: lines.join(lineEnding),
    replacements,
  };
}

export const actionLockAnalyzer: Analyzer = {
  id: 'action-lock',
  category: 'github-actions',
  rules: ACTION_LOCK_RULES,
  analyze(files: readonly VirtualFile[], context: AnalyzerContext): Finding[] {
    const findings: Finding[] = [];
    for (const file of files) {
      const normalized = normalizeFilePath(file.path);
      if (!isWorkflowFile(normalized)) continue;
      inspectWorkflowFile(file, context, findings);
    }
    return findings;
  },
};
