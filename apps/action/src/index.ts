import { appendFileSync, existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  CORE_VERSION,
  PolicyConfigSchema,
  SeveritySchema,
  compareSeverity,
  formatMarkdownReport,
  formatSarifReport,
  getRegisteredRules,
  meetsSeverityThreshold,
  scanFiles,
  validateLicenseKey,
  verifyDependenciesForSlopsquatting,
  type FetchLike,
  type Finding,
  type LicenseCheckResult,
  type PolicyConfig,
  type RepoVisibility,
  type ScanReport,
  type Severity,
} from '@agentguard/core';
import {
  collectRepositoryFiles,
  createPublicRegistryVerifier,
  loadPolicyConfig,
  type RegistryFetchFn,
} from 'agentguard-ci';

export const AGENTGUARD_STICKY_MARKER = 'agentguard-sticky-comment';
const STICKY_HTML_COMMENT = `<!-- ${AGENTGUARD_STICKY_MARKER} -->`;

export interface GitHubApiResponse {
  readonly ok: boolean;
  readonly status: number;
  json(): Promise<unknown>;
  text(): Promise<string>;
}

export type GitHubFetchFn = (
  url: string,
  init: {
    method: string;
    headers: Record<string, string>;
    body?: string;
  },
) => Promise<GitHubApiResponse>;

export interface StickyCommentParams {
  readonly owner: string;
  readonly repo: string;
  readonly prNumber: number;
  readonly token: string;
  readonly body: string;
  readonly apiBaseUrl?: string;
  readonly fetchFn?: GitHubFetchFn;
}

export interface StickyCommentResult {
  readonly action: 'created' | 'updated' | 'skipped';
  readonly commentId?: number;
  readonly reason?: string;
}

export interface ActionRunOptions {
  readonly env?: Record<string, string | undefined>;
  readonly cwd?: string;
  readonly githubFetchFn?: GitHubFetchFn;
  readonly licenseFetchFn?: FetchLike;
  readonly registryFetchFn?: RegistryFetchFn;
  readonly registryMinIntervalMs?: number;
  readonly log?: (msg: string) => void;
  readonly warn?: (msg: string) => void;
  readonly error?: (msg: string) => void;
}

export interface ActionRunResult {
  readonly exitCode: number;
  readonly report: ScanReport;
  readonly license: LicenseCheckResult;
  readonly commentResult: StickyCommentResult;
  readonly sarifWrittenPath?: string;
}

interface GitHubEventContext {
  readonly owner?: string;
  readonly repo?: string;
  readonly prNumber?: number;
  readonly repoVisibility: RepoVisibility;
}

function getActionInput(
  env: Record<string, string | undefined>,
  name: string,
  fallback = '',
): string {
  const exact = env[`INPUT_${name.toUpperCase()}`];
  if (exact !== undefined && exact.trim() !== '') return exact.trim();
  const underscored = env[`INPUT_${name.toUpperCase().replace(/-/g, '_')}`];
  if (underscored !== undefined && underscored.trim() !== '') return underscored.trim();
  return fallback;
}

function parseBooleanInput(raw: string, defaultValue: boolean): boolean {
  const normalized = raw.trim().toLowerCase();
  if (!normalized) return defaultValue;
  if (normalized === 'true' || normalized === '1' || normalized === 'yes') return true;
  if (normalized === 'false' || normalized === '0' || normalized === 'no') return false;
  return defaultValue;
}

function writeActionOutput(
  outputFilePath: string | undefined,
  outputs: Record<string, string>,
): void {
  if (!outputFilePath) return;
  const lines = Object.entries(outputs).map(([key, value]) => `${key}=${value}`);
  appendFileSync(outputFilePath, `${lines.join('\n')}\n`, 'utf8');
}

function readGitHubEventContext(env: Record<string, string | undefined>): GitHubEventContext {
  const fullRepo = env['GITHUB_REPOSITORY']?.trim() ?? '';
  const slashIdx = fullRepo.indexOf('/');
  const envOwner = slashIdx > 0 ? fullRepo.slice(0, slashIdx) : undefined;
  const envRepo = slashIdx > 0 ? fullRepo.slice(slashIdx + 1) : undefined;

  const eventPath = env['GITHUB_EVENT_PATH']?.trim();
  if (!eventPath || !existsSync(eventPath)) {
    return {
      owner: envOwner,
      repo: envRepo,
      repoVisibility: 'public',
    };
  }

  try {
    const raw = JSON.parse(readFileSync(eventPath, 'utf8')) as {
      pull_request?: { number?: unknown };
      number?: unknown;
      repository?: {
        private?: unknown;
        name?: unknown;
        owner?: { login?: unknown };
      };
    };

    const prNum =
      typeof raw.pull_request?.number === 'number'
        ? raw.pull_request.number
        : typeof raw.number === 'number'
          ? raw.number
          : undefined;

    const isPrivate = raw.repository?.private === true;
    const owner =
      envOwner ??
      (typeof raw.repository?.owner?.login === 'string'
        ? raw.repository.owner.login
        : undefined);
    const repo =
      envRepo ??
      (typeof raw.repository?.name === 'string' ? raw.repository.name : undefined);

    return {
      owner,
      repo,
      prNumber: prNum,
      repoVisibility: isPrivate ? 'private' : 'public',
    };
  } catch {
    return {
      owner: envOwner,
      repo: envRepo,
      repoVisibility: 'public',
    };
  }
}

export function buildPrCommentBody(
  report: ScanReport,
  license: LicenseCheckResult,
  repoVisibility: RepoVisibility,
): string {
  const baseMarkdown = formatMarkdownReport(report, {
    stickyMarker: AGENTGUARD_STICKY_MARKER,
  });

  const notices: string[] = [];
  if (repoVisibility === 'private' && !license.entitlements.privateCiBlocking) {
    notices.push(
      `> **AgentGuard Free Warn-Only Mode (Private Repo):** CI merge-blocking, SARIF export, and org policy overrides require \`AGENTGUARD_LICENSE_KEY\` ([Upgrade to Pro](${license.upgradeUrl})).`,
    );
  } else if (license.status === 'fail-open' && license.warning) {
    notices.push(`> **Notice:** ${license.warning}`);
  }

  if (notices.length === 0) return baseMarkdown;

  const separatorIdx = baseMarkdown.lastIndexOf('\n---\n');
  if (separatorIdx >= 0) {
    return (
      baseMarkdown.slice(0, separatorIdx) +
      '\n\n' +
      notices.join('\n') +
      baseMarkdown.slice(separatorIdx)
    );
  }
  return `${baseMarkdown}\n\n${notices.join('\n')}`;
}

export async function upsertStickyPrComment(
  params: StickyCommentParams,
): Promise<StickyCommentResult> {
  const fetchFn: GitHubFetchFn =
    params.fetchFn ??
    ((url, init) =>
      fetch(url, {
        method: init.method,
        headers: init.headers,
        body: init.body,
      }));

  const apiBase = (params.apiBaseUrl ?? 'https://api.github.com').replace(/\/+$/, '');
  const headers: Record<string, string> = {
    Authorization: `Bearer ${params.token}`,
    Accept: 'application/vnd.github+json',
    'Content-Type': 'application/json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': `agentguard-action/${CORE_VERSION}`,
  };

  let existingCommentId: number | undefined;

  for (let page = 1; page <= 5; page++) {
    const listUrl = `${apiBase}/repos/${encodeURIComponent(params.owner)}/${encodeURIComponent(
      params.repo,
    )}/issues/${params.prNumber}/comments?per_page=100&page=${page}`;

    const listRes = await fetchFn(listUrl, { method: 'GET', headers });
    if (!listRes.ok) {
      return {
        action: 'skipped',
        reason: `Failed to list PR comments (HTTP ${listRes.status})`,
      };
    }

    const comments = (await listRes.json()) as Array<{ id?: unknown; body?: unknown }>;
    if (!Array.isArray(comments) || comments.length === 0) break;

    for (const comment of comments) {
      if (
        typeof comment.id === 'number' &&
        typeof comment.body === 'string' &&
        comment.body.includes(STICKY_HTML_COMMENT)
      ) {
        existingCommentId = comment.id;
        break;
      }
    }

    if (existingCommentId !== undefined || comments.length < 100) {
      break;
    }
  }

  if (existingCommentId !== undefined) {
    const updateUrl = `${apiBase}/repos/${encodeURIComponent(params.owner)}/${encodeURIComponent(
      params.repo,
    )}/issues/comments/${existingCommentId}`;
    const patchRes = await fetchFn(updateUrl, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ body: params.body }),
    });
    if (!patchRes.ok) {
      return {
        action: 'skipped',
        reason: `Failed to update sticky PR comment (HTTP ${patchRes.status})`,
      };
    }
    return { action: 'updated', commentId: existingCommentId };
  }

  const createUrl = `${apiBase}/repos/${encodeURIComponent(params.owner)}/${encodeURIComponent(
    params.repo,
  )}/issues/${params.prNumber}/comments`;
  const createRes = await fetchFn(createUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify({ body: params.body }),
  });
  if (!createRes.ok) {
    return {
      action: 'skipped',
      reason: `Failed to create sticky PR comment (HTTP ${createRes.status})`,
    };
  }

  const created = (await createRes.json()) as { id?: unknown };
  return {
    action: 'created',
    commentId: typeof created.id === 'number' ? created.id : undefined,
  };
}

function mergeExtraFindings(
  baseReport: ScanReport,
  extraFindings: readonly Finding[],
  policy: PolicyConfig,
  extraDurationMs: number,
): ScanReport {
  if (extraFindings.length === 0 && extraDurationMs === 0) return baseReport;

  const disabledSet = new Set(policy.disabledRules);
  const filteredExtra: Finding[] = [];
  for (const finding of extraFindings) {
    if (disabledSet.has(finding.ruleId)) continue;
    const overridden = policy.severityOverrides[finding.ruleId] ?? finding.severity;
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

export async function runAction(options: ActionRunOptions = {}): Promise<ActionRunResult> {
  const env = options.env ?? process.env;
  const workspaceDir = options.cwd ?? env['GITHUB_WORKSPACE'] ?? process.cwd();
  const log = options.log ?? ((msg: string) => process.stdout.write(`${msg}\n`));
  const warn = options.warn ?? ((msg: string) => process.stdout.write(`::warning::${msg}\n`));
  const errorLog = options.error ?? ((msg: string) => process.stderr.write(`::error::${msg}\n`));

  const scanRelPath = getActionInput(env, 'path', '.');
  const failOnRaw = getActionInput(env, 'fail-on', '');
  const configInput = getActionInput(env, 'config', '');
  const verifyRegistry = parseBooleanInput(getActionInput(env, 'verify-registry', 'false'), false);
  const commentOnPr = parseBooleanInput(getActionInput(env, 'comment-on-pr', 'true'), true);
  const sarifFileInput = getActionInput(env, 'sarif-file', '');
  const licenseKey =
    getActionInput(env, 'license-key', '') || env['AGENTGUARD_LICENSE_KEY'] || '';
  const githubToken = getActionInput(env, 'github-token', '') || env['GITHUB_TOKEN'] || '';

  const eventCtx = readGitHubEventContext(env);
  const license = await validateLicenseKey({
    licenseKey,
    organizationId: env['POLAR_ORGANIZATION_ID'],
    repoVisibility: eventCtx.repoVisibility,
    requireProFeature: Boolean(sarifFileInput),
    fetchFn: options.licenseFetchFn,
  });

  if (license.warning) {
    warn(license.warning);
  } else {
    log(license.message);
  }

  const targetRoot = resolve(workspaceDir, scanRelPath);
  const loadedPolicy = loadPolicyConfig(targetRoot, configInput || undefined);
  let policyInput = loadedPolicy.policy;

  if (
    eventCtx.repoVisibility === 'private' &&
    !license.entitlements.customOrgPolicy &&
    ((policyInput.disabledRules?.length ?? 0) > 0 ||
      Object.keys(policyInput.severityOverrides ?? {}).length > 0)
  ) {
    warn(
      `Custom org rule overrides in private repositories require AgentGuard Pro (${license.upgradeUrl}). Ignoring disabledRules and severityOverrides.`,
    );
    policyInput = {
      ...policyInput,
      disabledRules: [],
      severityOverrides: {},
    };
  }

  const parsedFailOn = failOnRaw ? SeveritySchema.parse(failOnRaw.toLowerCase()) : undefined;
  const effectivePolicy = PolicyConfigSchema.parse({
    ...policyInput,
    ...(parsedFailOn ? { failOn: parsedFailOn } : {}),
  });

  const collected = collectRepositoryFiles(targetRoot);
  let report = scanFiles(collected.files, {
    policy: effectivePolicy,
    toolVersion: CORE_VERSION,
  });

  if (verifyRegistry) {
    const verifier = createPublicRegistryVerifier({
      fetchFn: options.registryFetchFn,
      minIntervalMs: options.registryMinIntervalMs,
    });
    const regStart = Date.now();
    const slopFindings = await verifyDependenciesForSlopsquatting(collected.files, verifier);
    report = mergeExtraFindings(
      report,
      slopFindings,
      effectivePolicy,
      Math.max(0, Date.now() - regStart),
    );
  }

  let sarifWrittenPath: string | undefined;
  if (sarifFileInput) {
    if (license.entitlements.sarifExport) {
      const resolvedSarif = resolve(workspaceDir, sarifFileInput);
      mkdirSync(dirname(resolvedSarif), { recursive: true });
      writeFileSync(resolvedSarif, formatSarifReport(report, getRegisteredRules()), 'utf8');
      sarifWrittenPath = resolvedSarif;
      log(`Wrote SARIF 2.1.0 report to ${resolvedSarif}`);
    } else {
      warn(
        `SARIF export skipped: requires AgentGuard Pro license (${license.upgradeUrl}).`,
      );
    }
  }

  const commentBody = buildPrCommentBody(report, license, eventCtx.repoVisibility);

  const summaryPath = env['GITHUB_STEP_SUMMARY'];
  if (summaryPath) {
    try {
      appendFileSync(summaryPath, `${commentBody}\n`, 'utf8');
    } catch {
      // Ignore non-writable step summary path
    }
  }

  let commentResult: StickyCommentResult = {
    action: 'skipped',
    reason: 'Not a pull request event or comment-on-pr disabled',
  };

  if (commentOnPr && eventCtx.prNumber !== undefined && eventCtx.owner && eventCtx.repo) {
    if (!githubToken) {
      commentResult = {
        action: 'skipped',
        reason: 'Missing github-token for PR comment',
      };
      warn(commentResult.reason ?? 'Missing github-token');
    } else {
      try {
        commentResult = await upsertStickyPrComment({
          owner: eventCtx.owner,
          repo: eventCtx.repo,
          prNumber: eventCtx.prNumber,
          token: githubToken,
          body: commentBody,
          apiBaseUrl: env['GITHUB_API_URL'],
          fetchFn: options.githubFetchFn,
        });
        if (commentResult.action === 'skipped' && commentResult.reason) {
          warn(commentResult.reason);
        } else {
          log(`Sticky PR comment ${commentResult.action} (id=${commentResult.commentId ?? 'n/a'}).`);
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        commentResult = { action: 'skipped', reason: msg };
        warn(`Unable to post sticky PR comment: ${msg}`);
      }
    }
  }

  writeActionOutput(env['GITHUB_OUTPUT'], {
    passed: String(report.summary.passed),
    'total-findings': String(report.summary.total),
    'critical-count': String(report.summary.critical),
    'high-count': String(report.summary.high),
    'medium-count': String(report.summary.medium),
    'low-count': String(report.summary.low),
    'sarif-file': sarifWrittenPath ?? '',
    'license-status': license.status,
  });

  log(
    `AgentGuard scanned ${report.summary.filesScanned} file(s) in ${report.durationMs}ms: ${report.summary.total} finding(s) (${report.summary.critical} critical, ${report.summary.high} high, ${report.summary.medium} medium, ${report.summary.low} low).`,
  );

  if (!report.summary.passed) {
    const canBlock =
      eventCtx.repoVisibility !== 'private' || license.entitlements.privateCiBlocking;
    if (canBlock) {
      errorLog(
        `AgentGuard detected ${report.summary.total} finding(s) breaching fail-on="${effectivePolicy.failOn}".`,
      );
      return { exitCode: 1, report, license, commentResult, sarifWrittenPath };
    }

    warn(
      `AgentGuard found issues breaching fail-on="${effectivePolicy.failOn}", running in Free warn-only mode on private repository. Set AGENTGUARD_LICENSE_KEY to enable CI blocking (${license.upgradeUrl}).`,
    );
  }

  return { exitCode: 0, report, license, commentResult, sarifWrittenPath };
}

function isDirectActionInvocation(): boolean {
  const entryArg = process.argv[1];
  if (!entryArg) return false;
  try {
    return realpathSync(entryArg) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isDirectActionInvocation()) {
  runAction()
    .then((result) => {
      process.exitCode = result.exitCode;
    })
    .catch((err) => {
      const msg = err instanceof Error ? err.message : String(err);
      process.stderr.write(`::error::AgentGuard Action failed: ${msg}\n`);
      process.exitCode = 2;
    });
}
