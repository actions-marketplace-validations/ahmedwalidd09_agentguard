import type {
  Analyzer,
  AnalyzerContext,
  Finding,
  RuleDefinition,
  VirtualFile,
} from '../types.js';
import { normalizeFilePath } from '../types.js';

const HELP_BASE = 'https://github.com/agentguard-ci/agentguard#';

export const SECRETS_RULES: readonly RuleDefinition[] = [
  {
    id: 'AG-SEC-001',
    title: 'Committed secret or private key detected',
    description:
      'File contains a high-confidence API token, cloud credential, or private key block outside an example/template file.',
    severity: 'critical',
    category: 'secrets',
    remediation:
      'Revoke and rotate the exposed credential immediately, remove it from Git history, and load it from environment variables (.env excluded from Git).',
    helpUri: `${HELP_BASE}ag-sec-001`,
  },
] as const;

interface SecretPatternSpec {
  readonly kind: string;
  readonly regex: RegExp;
  readonly prefixLength: number;
  readonly suggestionEnvVar: string;
}

const SECRET_PATTERNS: readonly SecretPatternSpec[] = [
  {
    kind: 'GitHub Fine-Grained Personal Access Token',
    regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
    prefixLength: 'github_pat_'.length,
    suggestionEnvVar: 'GITHUB_TOKEN',
  },
  {
    kind: 'GitHub Personal Access Token',
    regex: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g,
    prefixLength: 4,
    suggestionEnvVar: 'GITHUB_TOKEN',
  },
  {
    kind: 'AWS Access Key ID',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    prefixLength: 4,
    suggestionEnvVar: 'AWS_ACCESS_KEY_ID',
  },
  {
    kind: 'Stripe Live Secret Key',
    regex: /\b(?:sk_live|rk_live)_[A-Za-z0-9]{16,}\b/g,
    prefixLength: 'sk_live_'.length,
    suggestionEnvVar: 'STRIPE_SECRET_KEY',
  },
  {
    kind: 'Anthropic API Key',
    regex: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b/g,
    prefixLength: 'sk-ant-'.length,
    suggestionEnvVar: 'ANTHROPIC_API_KEY',
  },
  {
    kind: 'OpenAI API Key',
    regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g,
    prefixLength: 3,
    suggestionEnvVar: 'OPENAI_API_KEY',
  },
  {
    kind: 'Google / Gemini API Key',
    regex: /\bAIza[0-9A-Za-z_-]{35,}\b/g,
    prefixLength: 4,
    suggestionEnvVar: 'GEMINI_API_KEY',
  },
  {
    kind: 'Apify API Token',
    regex: /\bapify_api_[A-Za-z0-9]{20,}\b/g,
    prefixLength: 'apify_api_'.length,
    suggestionEnvVar: 'APIFY_TOKEN',
  },
  {
    kind: 'Polar API / OAuth Token',
    regex: /\bpolar_(?:oat_|at_)?[A-Za-z0-9_-]{16,}\b/g,
    prefixLength: 'polar_'.length,
    suggestionEnvVar: 'POLAR_ACCESS_TOKEN',
  },
  {
    kind: 'Telegram Bot Token',
    regex: /\b\d{8,12}:AA[A-Za-z0-9_-]{33}\b/g,
    prefixLength: 0,
    suggestionEnvVar: 'TELEGRAM_BOT_TOKEN',
  },
  {
    kind: 'Slack Token',
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    prefixLength: 5,
    suggestionEnvVar: 'SLACK_BOT_TOKEN',
  },
  {
    kind: 'GitLab Personal Access Token',
    regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/g,
    prefixLength: 'glpat-'.length,
    suggestionEnvVar: 'GITLAB_TOKEN',
  },
  {
    kind: 'npm Access Token',
    regex: /\bnpm_[A-Za-z0-9]{20,}\b/g,
    prefixLength: 4,
    suggestionEnvVar: 'NPM_TOKEN',
  },
  {
    kind: 'PEM Private Key',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g,
    prefixLength: 0,
    suggestionEnvVar: 'PRIVATE_KEY',
  },
];

const KNOWN_MCP_CONFIG_BASENAMES = new Set([
  'mcp.json',
  '.mcp.json',
  'mcp.jsonc',
  'mcp_config.json',
  'mcp-config.json',
  'mcp.config.json',
  'claude_desktop_config.json',
  'cline_mcp_settings.json',
  'roo_mcp_settings.json',
  'windsurf_mcp_config.json',
  'mcp_settings.json',
]);

const SKIPPED_LOCKFILE_BASENAMES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
]);

const KNOWN_DUMMY_SECRETS = new Set([
  'AKIAIOSFODNN7EXAMPLE',
  'AKIAI44QH8DHBEXAMPLE',
]);

const PLACEHOLDER_TOKEN_RE =
  /(?:your[_-]?key(?:[_-]?here)?|your[_-]?token|your[_-]?api[_-]?key|replace[_-]?me|changeme|placeholder|dummy|example|sample|redacted|insert[_-]|enter[_-]|<[^>]+>)/i;

const REPEATED_FILLER_RE = /(.)\1{7,}/;

function getBasename(normalizedPath: string): string {
  const idx = normalizedPath.lastIndexOf('/');
  return (idx >= 0 ? normalizedPath.slice(idx + 1) : normalizedPath).toLowerCase();
}

function isExampleOrTemplateFile(normalizedPath: string): boolean {
  const lower = normalizedPath.toLowerCase();
  const base = getBasename(lower);
  if (
    base.endsWith('.example') ||
    base.endsWith('.sample') ||
    base.endsWith('.template') ||
    base.includes('.example.') ||
    base.includes('.sample.') ||
    base.includes('.template.')
  ) {
    return true;
  }
  return false;
}

function shouldSkipFile(normalizedPath: string): boolean {
  if (isExampleOrTemplateFile(normalizedPath)) return true;
  const base = getBasename(normalizedPath);
  if (KNOWN_MCP_CONFIG_BASENAMES.has(base)) return true;
  if (SKIPPED_LOCKFILE_BASENAMES.has(base)) return true;
  return false;
}

function isPlaceholderMatch(token: string, line: string, spec: SecretPatternSpec): boolean {
  if (KNOWN_DUMMY_SECRETS.has(token)) return true;
  if (PLACEHOLDER_TOKEN_RE.test(token)) return true;

  // Check secret payload (portion after static prefix) for repeated filler like xxxx or 0000
  const body = token.slice(spec.prefixLength);
  if (spec.kind !== 'PEM Private Key') {
    if (REPEATED_FILLER_RE.test(body)) return true;
    if (/^[xX*0_-]+$/.test(body)) return true;
  } else if (/example|placeholder/i.test(line)) {
    return true;
  }

  // If the line assigns an obvious placeholder/env template right around the token
  if (/\$\{[A-Za-z0-9_.:-]+\}/.test(token)) return true;

  return false;
}

function redactToken(token: string, spec: SecretPatternSpec): string {
  if (spec.kind === 'PEM Private Key') {
    return '-----BEGIN ***REDACTED PRIVATE KEY***-----';
  }
  if (spec.prefixLength > 0 && spec.prefixLength < token.length) {
    return `${token.slice(0, spec.prefixLength)}***REDACTED***`;
  }
  return '***REDACTED***';
}

interface LineMatch {
  readonly start: number;
  readonly end: number;
  readonly token: string;
  readonly spec: SecretPatternSpec;
}

function overlapsExisting(start: number, end: number, existing: readonly LineMatch[]): boolean {
  return existing.some((m) => start < m.end && end > m.start);
}

function redactLineWithMatches(line: string, matches: readonly LineMatch[]): string {
  if (matches.length === 0) return line.trim();
  const sorted = [...matches].sort((a, b) => a.start - b.start);
  let out = '';
  let cursor = 0;
  for (const m of sorted) {
    if (m.start > cursor) {
      out += line.slice(cursor, m.start);
    }
    out += redactToken(m.token, m.spec);
    cursor = Math.max(cursor, m.end);
  }
  if (cursor < line.length) {
    out += line.slice(cursor);
  }
  return out.trim();
}

export const secretsAndEnvAnalyzer: Analyzer = {
  id: 'secrets-and-env',
  category: 'secrets',
  rules: SECRETS_RULES,
  analyze(files: readonly VirtualFile[], _context: AnalyzerContext): Finding[] {
    const findings: Finding[] = [];

    for (const file of files) {
      const filePath = normalizeFilePath(file.path);
      if (shouldSkipFile(filePath)) continue;

      const lines = file.content.split(/\r?\n/);
      for (let idx = 0; idx < lines.length; idx++) {
        const line = lines[idx] ?? '';
        if (!line) continue;

        const lineMatches: LineMatch[] = [];
        for (const spec of SECRET_PATTERNS) {
          spec.regex.lastIndex = 0;
          let match: RegExpExecArray | null;
          while ((match = spec.regex.exec(line)) !== null) {
            const token = match[0];
            const start = match.index;
            const end = start + token.length;
            if (overlapsExisting(start, end, lineMatches)) continue;
            if (isPlaceholderMatch(token, line, spec)) continue;
            lineMatches.push({ start, end, token, spec });
          }
        }

        if (lineMatches.length === 0) continue;

        const redactedSnippet = redactLineWithMatches(line, lineMatches);
        for (const m of lineMatches) {
          const maskedPreview = redactToken(m.token, m.spec);
          findings.push({
            ruleId: 'AG-SEC-001',
            severity: 'critical',
            category: 'secrets',
            file: filePath,
            line: idx + 1,
            column: m.start + 1,
            title: `Committed ${m.spec.kind} detected`,
            message: `Detected a real-looking ${m.spec.kind} (${maskedPreview}) committed in "${filePath}".`,
            suggestion: `Revoke/rotate the exposed key and reference process.env.${m.spec.suggestionEnvVar} (or \${${m.spec.suggestionEnvVar}}) instead.`,
            snippet: redactedSnippet,
          });
        }
      }
    }

    return findings;
  },
};
