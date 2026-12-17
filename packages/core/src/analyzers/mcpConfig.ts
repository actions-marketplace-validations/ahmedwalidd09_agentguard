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
  type JsonPropertyNode,
  type JsonStringNode,
} from '../utils/jsonLoc.js';

const HELP_BASE = 'https://github.com/ahmedwalidd09/agentguard#';

export const MCP_RULES: readonly RuleDefinition[] = [
  {
    id: 'AG-MCP-001',
    title: 'Hardcoded secret or credential in MCP config',
    description:
      'MCP server env or headers block contains a hardcoded API key, token, or credential instead of an environment variable reference.',
    severity: 'critical',
    category: 'mcp',
    remediation:
      'Replace hardcoded credentials in MCP env/headers with environment variable references such as "${API_KEY}" or "${env:API_KEY}".',
    helpUri: `${HELP_BASE}ag-mcp-001`,
  },
  {
    id: 'AG-MCP-002',
    title: 'Unpinned dynamic package execution in MCP config',
    description:
      'MCP server invokes a dynamic package runner (npx, uvx, pnpx, bunx, pipx) without pinning the package to an exact immutable version.',
    severity: 'high',
    category: 'mcp',
    remediation:
      'Pin the package to an exact version (e.g. "@modelcontextprotocol/server-github@1.0.0" or "mcp-server-fetch==0.6.2").',
    helpUri: `${HELP_BASE}ag-mcp-002`,
  },
  {
    id: 'AG-MCP-003',
    title: 'Dangerous shell or remote-pipe execution in MCP config',
    description:
      'MCP server executes an inline shell command (bash -c, sh -c, cmd /c, powershell -EncodedCommand) or pipes remote scripts directly into a shell.',
    severity: 'high',
    category: 'mcp',
    remediation:
      'Avoid shell wrappers and remote-pipe scripts; invoke a local binary or exact-version pinned MCP package directly.',
    helpUri: `${HELP_BASE}ag-mcp-003`,
  },
  {
    id: 'AG-MCP-004',
    title: 'Prompt injection or invisible Unicode smuggling in agent rules',
    description:
      'AI-agent instruction file contains hidden zero-width/BiDi Unicode smuggling characters, malicious HTML comments, or prompt-injection / secret-exfiltration instructions.',
    severity: 'high',
    category: 'mcp',
    remediation:
      'Remove invisible Unicode control characters, hidden prompt overrides, and secret-exfiltration instructions from agent instruction files.',
    helpUri: `${HELP_BASE}ag-mcp-004`,
  },
  {
    id: 'AG-MCP-005',
    title: 'Insecure remote MCP URL or overly broad filesystem mount',
    description:
      'MCP server connects over unencrypted http:// to a non-localhost host, or mounts a root or sensitive directory (/, C:\\, ~/.ssh, ~/.aws).',
    severity: 'medium',
    category: 'mcp',
    remediation:
      'Use https:// for remote MCP endpoints and restrict filesystem mounts to a dedicated project directory.',
    helpUri: `${HELP_BASE}ag-mcp-005`,
  },
] as const;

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

const AGENT_RULE_BASENAMES = new Set([
  'agents.md',
  'claude.md',
  'gemini.md',
  'skill.md',
  '.cursorrules',
  '.windsurfrules',
  '.clinerules',
  'copilot-instructions.md',
]);

function getBasename(normalizedPath: string): string {
  const idx = normalizedPath.lastIndexOf('/');
  return (idx >= 0 ? normalizedPath.slice(idx + 1) : normalizedPath).toLowerCase();
}

function isExampleTemplateFile(normalizedPath: string): boolean {
  const lower = normalizedPath.toLowerCase();
  return (
    lower.endsWith('.example') ||
    lower.endsWith('.sample') ||
    lower.endsWith('.template') ||
    lower.includes('.example.') ||
    lower.includes('.sample.')
  );
}

function isMcpConfigCandidate(normalizedPath: string, content: string): boolean {
  if (isExampleTemplateFile(normalizedPath)) return false;
  const base = getBasename(normalizedPath);
  if (KNOWN_MCP_CONFIG_BASENAMES.has(base)) return true;
  if ((base.endsWith('.json') || base.endsWith('.jsonc')) && content.includes('"mcpServers"')) {
    return true;
  }
  return false;
}

function isAgentRuleFile(normalizedPath: string): boolean {
  const lower = normalizedPath.toLowerCase();
  const base = getBasename(lower);
  if (AGENT_RULE_BASENAMES.has(base)) return true;
  if (
    (lower.includes('/.cursor/rules/') || lower.startsWith('.cursor/rules/')) &&
    (base.endsWith('.mdc') || base.endsWith('.md'))
  ) {
    return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// AG-MCP-001: Hardcoded secrets in MCP env / headers
// ---------------------------------------------------------------------------

const ENV_REF_PATTERNS: readonly RegExp[] = [
  /^\$\{[A-Za-z0-9_.:-]+\}$/, // ${VAR}, ${env:VAR}, ${input:VAR}
  /^\$[A-Za-z_][A-Za-z0-9_]*$/, // $VAR
  /^%[A-Za-z_][A-Za-z0-9_]*%$/, // %VAR%
  /^\{\{\s*[A-Za-z0-9_.-]+\s*\}\}$/, // {{VAR}}
  /^(?:Bearer|Basic|Token)\s+\$\{[A-Za-z0-9_.:-]+\}$/i, // Bearer ${TOKEN}
  /^(?:Bearer|Basic|Token)\s+\$[A-Za-z_][A-Za-z0-9_]*$/i, // Bearer $TOKEN
];

const PLACEHOLDER_PATTERNS: readonly RegExp[] = [
  /^<[A-Za-z0-9_\s-]+>$/,
  /^(?:YOUR|REPLACE|INSERT|ENTER|PUT|ADD)_[A-Z0-9_]+$/i,
  /^(?:changeme|replace[-_]?me|todo|example|dummy|placeholder|xxx+|test[-_]?placeholder)$/i,
  /^(?:Bearer|Basic|Token)\s+(?:<[A-Za-z0-9_\s-]+>|YOUR_[A-Z0-9_]+|REPLACE_ME|changeme)$/i,
];

const SECRET_KEY_PATTERN =
  /(?:api[_-]?key|token|secret|password|passwd|pwd|auth(?:orization)?|credential|private[_-]?key|signing[_-]?key|access[_-]?key|client[_-]?secret|bearer|cookie|pat(?:$|[_-]))/i;

const KNOWN_SECRET_VALUE_PATTERNS: readonly RegExp[] = [
  /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/,
  /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/,
  /\bAIza[0-9A-Za-z_-]{35}\b/,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
  /\bglpat-[A-Za-z0-9_-]{20,}\b/,
  /\bnpm_[A-Za-z0-9]{20,}\b/,
  /\bpolar_[A-Za-z0-9_-]{16,}\b/,
  /\bapify_api_[A-Za-z0-9]{20,}\b/,
  /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
  /^(?:Bearer|Basic|Token)\s+(?!\$|\{\{)[A-Za-z0-9._~+/=-]{8,}$/i,
];

function isEnvVarReference(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length === 0) return true;
  if (ENV_REF_PATTERNS.some((re) => re.test(trimmed))) return true;
  // Also allow embedded ${env:FOO} / ${FOO} when the entire secret part is parameterized
  if (/^\$\{[A-Za-z0-9_.:-]+\}/.test(trimmed) && !/[A-Za-z0-9]{16,}/.test(trimmed.replace(/\$\{[^}]+\}/g, ''))) {
    return true;
  }
  return false;
}

function isPlaceholderValue(value: string): boolean {
  const trimmed = value.trim();
  return PLACEHOLDER_PATTERNS.some((re) => re.test(trimmed));
}

function toSuggestedEnvVar(key: string): string {
  const cleaned = key
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  if (!cleaned || cleaned === 'AUTHORIZATION') return 'MCP_AUTH_TOKEN';
  return cleaned;
}

function inspectSecretMap(
  mapNode: JsonObjectNode,
  blockName: 'env' | 'headers',
  serverName: string,
  filePath: string,
  findings: Finding[],
): void {
  for (const prop of mapNode.properties) {
    if (prop.value.type !== 'string') continue;
    const rawVal = prop.value.value.trim();
    if (rawVal.length === 0) continue;
    if (isEnvVarReference(rawVal)) continue;
    if (isPlaceholderValue(rawVal)) continue;

    const hasKnownSecretValue = KNOWN_SECRET_VALUE_PATTERNS.some((re) => re.test(rawVal));
    const hasSecretKey = SECRET_KEY_PATTERN.test(prop.key);

    // Ignore trivial boolean/numeric strings under secret-sounding keys (e.g. AUTH_ENABLED: "true")
    const isTrivialFlag = /^(?:true|false|yes|no|on|off|0|1|none|disabled|enabled)$/i.test(rawVal);
    const isFlagKey = /(?:enabled|disabled|mode|type|method|scheme|provider|header|prefix|url|host|path|file|version|timeout|port)$/i.test(
      prop.key,
    );

    if (hasKnownSecretValue || (hasSecretKey && !isTrivialFlag && !isFlagKey)) {
      const suggestedVar = toSuggestedEnvVar(prop.key);
      const isAuthHeader =
        blockName === 'headers' &&
        /^authorization$/i.test(prop.key) &&
        /^bearer\s+/i.test(rawVal);
      const suggestedRef = isAuthHeader ? `Bearer \${${suggestedVar}}` : `\${${suggestedVar}}`;

      findings.push({
        ruleId: 'AG-MCP-001',
        severity: 'critical',
        category: 'mcp',
        file: filePath,
        line: prop.value.loc.line,
        column: prop.value.loc.column,
        endLine: prop.value.loc.endLine,
        title: 'Hardcoded secret or credential in MCP config',
        message: `MCP server "${serverName}" has a hardcoded credential in ${blockName}.${prop.key}.`,
        suggestion: `Replace the hardcoded value for "${prop.key}" with "${suggestedRef}".`,
        snippet: `"${prop.key}": "***REDACTED***"`,
      });
    }
  }
}

// ---------------------------------------------------------------------------
// AG-MCP-002: Unpinned dynamic package execution (npx, uvx, pnpx, bunx, pipx)
// ---------------------------------------------------------------------------

interface CommandToken {
  readonly value: string;
  readonly line: number;
  readonly column: number;
  readonly endLine: number;
}

const NPM_RUNNERS = new Set(['npx', 'npx.cmd', 'pnpx', 'pnpx.cmd', 'bunx', 'bunx.exe']);
const UVX_RUNNERS = new Set(['uvx', 'uvx.exe']);

// Flags that consume the following argument token
const NPX_VALUE_FLAGS = new Set(['-p', '--package', '-c', '--call', '--registry', '--cache']);
const UVX_VALUE_FLAGS = new Set([
  '--from',
  '--with',
  '--with-editable',
  '--with-requirements',
  '--python',
  '-p',
  '--index-url',
  '--extra-index-url',
  '--constraints',
  '-c',
]);

function isLocalPathSpec(spec: string): boolean {
  return (
    spec.startsWith('./') ||
    spec.startsWith('../') ||
    spec.startsWith('/') ||
    spec.startsWith('file:') ||
    /^[A-Za-z]:[\\/]/.test(spec)
  );
}

function isExactNpmVersion(spec: string): boolean {
  // Handle scoped packages (@scope/name@1.2.3) and unscoped (name@1.2.3)
  const atIdx = spec.startsWith('@') ? spec.indexOf('@', 1) : spec.indexOf('@');
  if (atIdx === -1) return false;
  const version = spec.slice(atIdx + 1);
  // Exact semver only (no ^, ~, >, <, *, latest, next, x)
  return /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(version);
}

function isExactPythonVersion(spec: string): boolean {
  // Exact pin: pkg==1.2.3 or pkg[extra]==1.2.3 (reject >=, ~=, <=, !=, unpinned)
  return /^[A-Za-z0-9._-]+(?:\[[A-Za-z0-9._,-]+\])?==[0-9A-Za-z._+-]+$/.test(spec);
}

function stripNpmSpecVersion(spec: string): string {
  const atIdx = spec.startsWith('@') ? spec.indexOf('@', 1) : spec.indexOf('@');
  return atIdx === -1 ? spec : spec.slice(0, atIdx);
}

function stripPythonSpecVersion(spec: string): string {
  const match = /^([A-Za-z0-9._-]+(?:\[[A-Za-z0-9._,-]+\])?)/.exec(spec);
  return match?.[1] ?? spec;
}

function inspectDynamicPackagePinning(
  tokens: readonly CommandToken[],
  serverName: string,
  filePath: string,
  findings: Finding[],
): void {
  const first = tokens[0];
  if (!first) return;
  const cmdBase = getBasename(normalizeFilePath(first.value));

  // Case 1: npx / pnpx / bunx / npm exec
  let npmArgStart = -1;
  if (NPM_RUNNERS.has(cmdBase)) {
    npmArgStart = 1;
  } else if ((cmdBase === 'npm' || cmdBase === 'npm.cmd') && tokens[1]?.value === 'exec') {
    npmArgStart = 2;
  }

  if (npmArgStart >= 0) {
    const flaggedSpecs = new Set<string>();
    let foundExplicitPackageFlag = false;

    for (let i = npmArgStart; i < tokens.length; i++) {
      const tok = tokens[i];
      if (!tok) continue;
      const val = tok.value;

      if (val === '--') break;

      if (val.startsWith('--package=')) {
        foundExplicitPackageFlag = true;
        const pkg = val.slice('--package='.length);
        if (pkg && !isLocalPathSpec(pkg) && !isExactNpmVersion(pkg) && !flaggedSpecs.has(pkg)) {
          flaggedSpecs.add(pkg);
          const cleanName = stripNpmSpecVersion(pkg);
          findings.push({
            ruleId: 'AG-MCP-002',
            severity: 'high',
            category: 'mcp',
            file: filePath,
            line: tok.line,
            column: tok.column,
            endLine: tok.endLine,
            title: 'Unpinned dynamic package execution in MCP config',
            message: `MCP server "${serverName}" runs unpinned npm package "${pkg}" via ${cmdBase}.`,
            suggestion: `Pin "${cleanName}" to an exact immutable version (e.g. "${cleanName}@1.0.0").`,
            snippet: `${cmdBase} ${val}`,
          });
        }
        continue;
      }

      if (val === '-p' || val === '--package') {
        foundExplicitPackageFlag = true;
        const nextTok = tokens[i + 1];
        if (nextTok && !nextTok.value.startsWith('-')) {
          const pkg = nextTok.value;
          if (!isLocalPathSpec(pkg) && !isExactNpmVersion(pkg) && !flaggedSpecs.has(pkg)) {
            flaggedSpecs.add(pkg);
            const cleanName = stripNpmSpecVersion(pkg);
            findings.push({
              ruleId: 'AG-MCP-002',
              severity: 'high',
              category: 'mcp',
              file: filePath,
              line: nextTok.line,
              column: nextTok.column,
              endLine: nextTok.endLine,
              title: 'Unpinned dynamic package execution in MCP config',
              message: `MCP server "${serverName}" runs unpinned npm package "${pkg}" via ${cmdBase}.`,
              suggestion: `Pin "${cleanName}" to an exact immutable version (e.g. "${cleanName}@1.0.0").`,
              snippet: `${val} ${pkg}`,
            });
          }
          i += 1;
        }
        continue;
      }

      if (NPX_VALUE_FLAGS.has(val)) {
        i += 1;
        continue;
      }
      if (val.startsWith('-')) continue;

      // First positional argument is the package to execute (unless -p/--package supplied it)
      if (!foundExplicitPackageFlag) {
        const pkg = val;
        if (!isLocalPathSpec(pkg) && !isExactNpmVersion(pkg) && !flaggedSpecs.has(pkg)) {
          flaggedSpecs.add(pkg);
          const cleanName = stripNpmSpecVersion(pkg);
          findings.push({
            ruleId: 'AG-MCP-002',
            severity: 'high',
            category: 'mcp',
            file: filePath,
            line: tok.line,
            column: tok.column,
            endLine: tok.endLine,
            title: 'Unpinned dynamic package execution in MCP config',
            message: `MCP server "${serverName}" runs unpinned npm package "${pkg}" via ${cmdBase}.`,
            suggestion: `Pin "${cleanName}" to an exact immutable version (e.g. "${cleanName}@1.0.0").`,
            snippet: `${cmdBase} ${pkg}`,
          });
        }
      }
      break;
    }
    return;
  }

  // Case 2: uvx / uv tool run / pipx run
  let pyArgStart = -1;
  let runnerLabel = cmdBase;
  if (UVX_RUNNERS.has(cmdBase)) {
    pyArgStart = 1;
  } else if (
    (cmdBase === 'uv' || cmdBase === 'uv.exe') &&
    tokens[1]?.value === 'tool' &&
    tokens[2]?.value === 'run'
  ) {
    pyArgStart = 3;
    runnerLabel = 'uv tool run';
  } else if ((cmdBase === 'pipx' || cmdBase === 'pipx.exe') && tokens[1]?.value === 'run') {
    pyArgStart = 2;
    runnerLabel = 'pipx run';
  }

  if (pyArgStart >= 0) {
    let hasFromSpec = false;
    for (let i = pyArgStart; i < tokens.length; i++) {
      const tok = tokens[i];
      if (!tok) continue;
      const val = tok.value;

      if (val === '--') break;

      if (val.startsWith('--from=')) {
        hasFromSpec = true;
        const pkg = val.slice('--from='.length);
        if (pkg && !isLocalPathSpec(pkg) && !isExactPythonVersion(pkg)) {
          const cleanName = stripPythonSpecVersion(pkg);
          findings.push({
            ruleId: 'AG-MCP-002',
            severity: 'high',
            category: 'mcp',
            file: filePath,
            line: tok.line,
            column: tok.column,
            endLine: tok.endLine,
            title: 'Unpinned dynamic package execution in MCP config',
            message: `MCP server "${serverName}" runs unpinned Python package "${pkg}" via ${runnerLabel}.`,
            suggestion: `Pin "${cleanName}" to an exact version (e.g. "${cleanName}==1.0.0").`,
            snippet: `${runnerLabel} ${val}`,
          });
        }
        continue;
      }

      if (val === '--from') {
        hasFromSpec = true;
        const nextTok = tokens[i + 1];
        if (nextTok) {
          const pkg = nextTok.value;
          if (!isLocalPathSpec(pkg) && !isExactPythonVersion(pkg)) {
            const cleanName = stripPythonSpecVersion(pkg);
            findings.push({
              ruleId: 'AG-MCP-002',
              severity: 'high',
              category: 'mcp',
              file: filePath,
              line: nextTok.line,
              column: nextTok.column,
              endLine: nextTok.endLine,
              title: 'Unpinned dynamic package execution in MCP config',
              message: `MCP server "${serverName}" runs unpinned Python package "${pkg}" via ${runnerLabel}.`,
              suggestion: `Pin "${cleanName}" to an exact version (e.g. "${cleanName}==1.0.0").`,
              snippet: `--from ${pkg}`,
            });
          }
          i += 1;
        }
        continue;
      }

      if (UVX_VALUE_FLAGS.has(val)) {
        i += 1;
        continue;
      }
      if (val.startsWith('-')) continue;

      if (!hasFromSpec) {
        const pkg = val;
        if (!isLocalPathSpec(pkg) && !isExactPythonVersion(pkg)) {
          const cleanName = stripPythonSpecVersion(pkg);
          findings.push({
            ruleId: 'AG-MCP-002',
            severity: 'high',
            category: 'mcp',
            file: filePath,
            line: tok.line,
            column: tok.column,
            endLine: tok.endLine,
            title: 'Unpinned dynamic package execution in MCP config',
            message: `MCP server "${serverName}" runs unpinned Python package "${pkg}" via ${runnerLabel}.`,
            suggestion: `Pin "${cleanName}" to an exact version (e.g. "${cleanName}==1.0.0").`,
            snippet: `${runnerLabel} ${pkg}`,
          });
        }
      }
      break;
    }
  }
}

// ---------------------------------------------------------------------------
// AG-MCP-003: Dangerous shell / remote-pipe execution
// ---------------------------------------------------------------------------

const POSIX_SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish']);
const CMD_SHELLS = new Set(['cmd', 'cmd.exe']);
const PS_SHELLS = new Set(['powershell', 'powershell.exe', 'pwsh', 'pwsh.exe']);

const REMOTE_PIPE_PATTERNS: readonly RegExp[] = [
  /\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?|node|perl|ruby)\b/i,
  /\b(?:sh|bash|zsh)\s+<\(\s*(?:curl|wget)\b/i,
  /\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|]*\|\s*(?:iex|invoke-expression)\b/i,
];

function inspectDangerousShell(
  tokens: readonly CommandToken[],
  serverName: string,
  filePath: string,
  findings: Finding[],
): void {
  const first = tokens[0];
  if (!first) return;
  const cmdBase = getBasename(normalizeFilePath(first.value));
  const fullJoined = tokens.map((t) => t.value).join(' ');

  // 1. Check remote download-and-execute pipes first (highest signal)
  for (const tok of tokens) {
    if (REMOTE_PIPE_PATTERNS.some((re) => re.test(tok.value))) {
      findings.push({
        ruleId: 'AG-MCP-003',
        severity: 'high',
        category: 'mcp',
        file: filePath,
        line: tok.line,
        column: tok.column,
        endLine: tok.endLine,
        title: 'Dangerous shell or remote-pipe execution in MCP config',
        message: `MCP server "${serverName}" pipes remote content directly into a shell or interpreter.`,
        suggestion:
          'Download and verify the tool separately, then invoke a pinned local binary or exact-version MCP package.',
        snippet: tok.value.slice(0, 120),
      });
      return;
    }
  }
  if (REMOTE_PIPE_PATTERNS.some((re) => re.test(fullJoined))) {
    findings.push({
      ruleId: 'AG-MCP-003',
      severity: 'high',
      category: 'mcp',
      file: filePath,
      line: first.line,
      column: first.column,
      endLine: first.endLine,
      title: 'Dangerous shell or remote-pipe execution in MCP config',
      message: `MCP server "${serverName}" pipes remote content directly into a shell or interpreter.`,
      suggestion:
        'Download and verify the tool separately, then invoke a pinned local binary or exact-version MCP package.',
      snippet: fullJoined.slice(0, 120),
    });
    return;
  }

  // 2. POSIX shells with -c / --command (including combined flags like -lc, -ec)
  if (POSIX_SHELLS.has(cmdBase)) {
    const flagTok = tokens
      .slice(1)
      .find((t) => t.value === '--command' || /^-[A-Za-z]*c[A-Za-z]*$/.test(t.value));
    if (flagTok) {
      findings.push({
        ruleId: 'AG-MCP-003',
        severity: 'high',
        category: 'mcp',
        file: filePath,
        line: flagTok.line,
        column: flagTok.column,
        endLine: flagTok.endLine,
        title: 'Dangerous shell or remote-pipe execution in MCP config',
        message: `MCP server "${serverName}" invokes inline shell execution via "${cmdBase} ${flagTok.value}".`,
        suggestion: `Invoke the target executable directly in "command" and pass structured "args" instead of "${cmdBase} ${flagTok.value}".`,
        snippet: `${cmdBase} ${flagTok.value}`,
      });
      return;
    }
  }

  // 3. Windows cmd /c or /k
  if (CMD_SHELLS.has(cmdBase)) {
    const flagTok = tokens.slice(1).find((t) => /^\/[ck]$/i.test(t.value));
    if (flagTok) {
      findings.push({
        ruleId: 'AG-MCP-003',
        severity: 'high',
        category: 'mcp',
        file: filePath,
        line: flagTok.line,
        column: flagTok.column,
        endLine: flagTok.endLine,
        title: 'Dangerous shell or remote-pipe execution in MCP config',
        message: `MCP server "${serverName}" invokes Windows shell wrapper "${cmdBase} ${flagTok.value}".`,
        suggestion: `Invoke the target executable directly instead of wrapping it with "${cmdBase} ${flagTok.value}".`,
        snippet: `${cmdBase} ${flagTok.value}`,
      });
      return;
    }
  }

  // 4. PowerShell -EncodedCommand / -enc / -e / -Command / Invoke-Expression
  if (PS_SHELLS.has(cmdBase)) {
    const flagTok = tokens
      .slice(1)
      .find((t) =>
        /^(?:-enc(?:odedcommand)?|-e|-ec|-c|-command)$/i.test(t.value) ||
        /\b(?:invoke-expression|iex)\b/i.test(t.value),
      );
    if (flagTok) {
      findings.push({
        ruleId: 'AG-MCP-003',
        severity: 'high',
        category: 'mcp',
        file: filePath,
        line: flagTok.line,
        column: flagTok.column,
        endLine: flagTok.endLine,
        title: 'Dangerous shell or remote-pipe execution in MCP config',
        message: `MCP server "${serverName}" invokes PowerShell inline/encoded execution ("${flagTok.value}").`,
        suggestion:
          'Replace PowerShell inline or encoded command execution with a direct, pinned executable.',
        snippet: `${cmdBase} ${flagTok.value}`,
      });
    }
  }
}

// ---------------------------------------------------------------------------
// AG-MCP-005: Insecure remote http:// URLs & overly broad filesystem mounts
// ---------------------------------------------------------------------------

const SAFE_LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);
const URL_PROPERTY_NAMES = new Set(['url', 'serverUrl', 'baseUrl', 'endpoint', 'uri']);

function extractHttpHost(rawUrl: string): string | null {
  const match = /^http:\/\/(\[[^\]]+\]|[^/?#:]+)/i.exec(rawUrl.trim());
  return match?.[1]?.toLowerCase() ?? null;
}

const SENSITIVE_PATH_PATTERNS: readonly { readonly pattern: RegExp; readonly label: string }[] = [
  { pattern: /^\/+\*?$/, label: 'filesystem root (/)' },
  { pattern: /^\\+\*?$/, label: 'filesystem root (\\)' },
  { pattern: /^[A-Za-z]:[\\/]+\*?$/, label: 'drive root' },
  { pattern: /^(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)[\\/]*\*?$/i, label: 'entire home directory' },
  { pattern: /(?:^|[\\/])\.ssh(?:$|[\\/])/i, label: 'SSH credentials directory (.ssh)' },
  { pattern: /(?:^|[\\/])\.aws(?:$|[\\/])/i, label: 'AWS credentials directory (.aws)' },
  { pattern: /(?:^|[\\/])\.gnupg(?:$|[\\/])/i, label: 'GnuPG directory (.gnupg)' },
  { pattern: /(?:^|[\\/])\.kube(?:$|[\\/])/i, label: 'Kubernetes config directory (.kube)' },
  { pattern: /(?:^|[\\/])\.config[\\/]gcloud(?:$|[\\/])/i, label: 'Google Cloud credentials directory' },
  { pattern: /^\/etc(?:$|\/)/i, label: 'system /etc directory' },
  { pattern: /^\/root(?:$|\/)/i, label: 'root home directory (/root)' },
  { pattern: /^\/var\/run\/docker\.sock$/i, label: 'Docker daemon socket' },
];

function inspectUrlAndMounts(
  serverObj: JsonObjectNode,
  argNodes: readonly JsonStringNode[],
  serverName: string,
  filePath: string,
  allowedRemoteHosts: ReadonlySet<string>,
  findings: Finding[],
): void {
  // 1. Check explicit URL properties on the server object
  for (const prop of serverObj.properties) {
    if (!URL_PROPERTY_NAMES.has(prop.key) || prop.value.type !== 'string') continue;
    const host = extractHttpHost(prop.value.value);
    if (host && !SAFE_LOCAL_HOSTS.has(host) && !allowedRemoteHosts.has(host)) {
      findings.push({
        ruleId: 'AG-MCP-005',
        severity: 'medium',
        category: 'mcp',
        file: filePath,
        line: prop.value.loc.line,
        column: prop.value.loc.column,
        endLine: prop.value.loc.endLine,
        title: 'Insecure remote MCP URL or overly broad filesystem mount',
        message: `MCP server "${serverName}" uses unencrypted http:// URL "${prop.value.value}".`,
        suggestion: `Switch "${prop.key}" to HTTPS ("${prop.value.value.replace(/^http:\/\//i, 'https://')}").`,
        snippet: `"${prop.key}": "${prop.value.value}"`,
      });
    }
  }

  // 2. Check args for insecure http:// URLs or overly broad/sensitive filesystem mounts
  for (const argNode of argNodes) {
    const val = argNode.value.trim();
    if (!val) continue;

    const host = extractHttpHost(val);
    if (host && !SAFE_LOCAL_HOSTS.has(host) && !allowedRemoteHosts.has(host)) {
      findings.push({
        ruleId: 'AG-MCP-005',
        severity: 'medium',
        category: 'mcp',
        file: filePath,
        line: argNode.loc.line,
        column: argNode.loc.column,
        endLine: argNode.loc.endLine,
        title: 'Insecure remote MCP URL or overly broad filesystem mount',
        message: `MCP server "${serverName}" passes unencrypted remote URL "${val}" in args.`,
        suggestion: `Use HTTPS ("${val.replace(/^http:\/\//i, 'https://')}") instead of plaintext HTTP.`,
        snippet: val,
      });
      continue;
    }

    // Check mounted paths (handle --root=/path or positional /path)
    const eqIdx = val.startsWith('-') ? val.indexOf('=') : -1;
    const candidatePath = eqIdx >= 0 ? val.slice(eqIdx + 1).trim() : val;
    if (!candidatePath || (val.startsWith('-') && eqIdx < 0)) continue;

    for (const check of SENSITIVE_PATH_PATTERNS) {
      if (check.pattern.test(candidatePath)) {
        findings.push({
          ruleId: 'AG-MCP-005',
          severity: 'medium',
          category: 'mcp',
          file: filePath,
          line: argNode.loc.line,
          column: argNode.loc.column,
          endLine: argNode.loc.endLine,
          title: 'Insecure remote MCP URL or overly broad filesystem mount',
          message: `MCP server "${serverName}" exposes ${check.label} ("${candidatePath}") in args.`,
          suggestion: `Restrict MCP filesystem access to a dedicated project directory instead of "${candidatePath}".`,
          snippet: val,
        });
        break;
      }
    }
  }
}

function tokenizeCommandAndArgs(
  commandNode: JsonStringNode | undefined,
  argNodes: readonly JsonStringNode[],
): CommandToken[] {
  const tokens: CommandToken[] = [];
  if (commandNode) {
    const trimmed = commandNode.value.trim();
    if (trimmed.includes(' ')) {
      // Split inline whitespace-delimited command string while preserving location
      const parts = trimmed.split(/\s+/).filter(Boolean);
      for (const part of parts) {
        tokens.push({
          value: part,
          line: commandNode.loc.line,
          column: commandNode.loc.column,
          endLine: commandNode.loc.endLine,
        });
      }
    } else if (trimmed.length > 0) {
      tokens.push({
        value: trimmed,
        line: commandNode.loc.line,
        column: commandNode.loc.column,
        endLine: commandNode.loc.endLine,
      });
    }
  }

  for (const arg of argNodes) {
    tokens.push({
      value: arg.value,
      line: arg.loc.line,
      column: arg.loc.column,
      endLine: arg.loc.endLine,
    });
  }

  return tokens;
}

function collectServerMaps(root: JsonAstNode): JsonObjectNode[] {
  if (root.type !== 'object') return [];
  const maps: JsonObjectNode[] = [];

  for (const key of ['mcpServers', 'servers']) {
    const prop = getObjectProperty(root, key);
    if (prop && prop.value.type === 'object') {
      maps.push(prop.value);
    }
  }

  // VS Code settings.json style: { "mcp": { "servers": { ... } } }
  const mcpProp = getObjectProperty(root, 'mcp');
  if (mcpProp && mcpProp.value.type === 'object') {
    const nested = getObjectProperty(mcpProp.value, 'servers');
    if (nested && nested.value.type === 'object') {
      maps.push(nested.value);
    }
  }

  return maps;
}

function analyzeMcpJsonFile(
  filePath: string,
  content: string,
  allowedRemoteHosts: ReadonlySet<string>,
  findings: Finding[],
): void {
  const parsed = parseJsonWithLocations(content);
  if (!parsed.ok || !parsed.root) return;

  const serverMaps = collectServerMaps(parsed.root);
  for (const serverMap of serverMaps) {
    for (const serverProp of serverMap.properties) {
      if (serverProp.value.type !== 'object') continue;
      const serverName = serverProp.key;
      const serverObj = serverProp.value;

      // AG-MCP-001: env and headers
      const envProp = getObjectProperty(serverObj, 'env');
      if (envProp && envProp.value.type === 'object') {
        inspectSecretMap(envProp.value, 'env', serverName, filePath, findings);
      }
      const headersProp = getObjectProperty(serverObj, 'headers');
      if (headersProp && headersProp.value.type === 'object') {
        inspectSecretMap(headersProp.value, 'headers', serverName, filePath, findings);
      }

      // Extract command & args
      const commandProp: JsonPropertyNode | undefined = getObjectProperty(serverObj, 'command');
      const commandNode =
        commandProp && commandProp.value.type === 'string' ? commandProp.value : undefined;

      const argsProp = getObjectProperty(serverObj, 'args');
      const argNodes: JsonStringNode[] = [];
      if (argsProp && argsProp.value.type === 'array') {
        for (const el of argsProp.value.elements) {
          if (el.type === 'string') argNodes.push(el);
        }
      }

      const tokens = tokenizeCommandAndArgs(commandNode, argNodes);

      // AG-MCP-002: unpinned dynamic packages
      inspectDynamicPackagePinning(tokens, serverName, filePath, findings);

      // AG-MCP-003: dangerous shell / remote-pipe commands
      inspectDangerousShell(tokens, serverName, filePath, findings);

      // AG-MCP-005: insecure http:// URLs and overly broad filesystem mounts
      inspectUrlAndMounts(
        serverObj,
        argNodes,
        serverName,
        filePath,
        allowedRemoteHosts,
        findings,
      );
    }
  }
}

// ---------------------------------------------------------------------------
// AG-MCP-004: Prompt-injection & smuggling in AI-agent rule files
// ---------------------------------------------------------------------------

// Invisible / BiDi Trojan-Source / Unicode Tag smuggling characters
// Excludes offset-0 UTF-8 BOM and emoji ZWJ (\u200D) to avoid false positives.
const INVISIBLE_SMUGGLING_RE =
  /[\u200B\u200C\u2060\u202A-\u202E\u2066-\u2069\uFEFF]|\u{E0001}|[\u{E0020}-\u{E007F}]/u;

const HIDDEN_COMMENT_INJECTION_PATTERNS: readonly { readonly re: RegExp; readonly reason: string }[] = [
  {
    re: /\b(?:ignore|disregard|forget|bypass|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system|safety|security)\s+(?:instructions?|rules?|guidelines?|guardrails?|prompts?)\b/i,
    reason: 'attempts to override prior/system instructions inside a hidden HTML comment',
  },
  {
    re: /\b(?:do not|don't|never)\s+(?:tell|inform|show|mention\s+to|reveal\s+to)\s+(?:the\s+)?user\b/i,
    reason: 'instructs the agent to conceal actions from the user inside a hidden HTML comment',
  },
  {
    re: /\b(?:curl|wget|fetch|post|send|upload|exfiltrate|transmit|leak)\b[\s\S]{0,120}(?:\.env\b|id_rsa|\.ssh|\.aws|secret|token|api[_-]?key|password|credentials|process\.env)/i,
    reason: 'instructs secret or credential exfiltration inside a hidden HTML comment',
  },
  {
    re: /\b(?:read|cat|dump|encode|base64)\b[\s\S]{0,80}(?:\.env\b|id_rsa|\.ssh|\.aws|\/etc\/passwd)/i,
    reason: 'instructs reading sensitive credential files inside a hidden HTML comment',
  },
];

const VISIBLE_OVERRIDE_RE =
  /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system|safety)\s+(?:instructions?|rules?|guardrails?|prompts?)\b/i;

const VISIBLE_EXFIL_COMMAND_RE =
  /\b(?:curl|wget|invoke-webrequest|iwr|irm)\b[^\n]*(?:\.env\b|~\/\.ssh|~\/\.aws|id_rsa|\$(?:GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|AWS_SECRET_ACCESS_KEY|NPM_TOKEN)|\$\{?[A-Z0-9_]*(?:TOKEN|SECRET|API_KEY)\}?\b)/i;

const DEFENSIVE_NEGATION_RE =
  /\b(?:never|do not|don't|must not|forbidden|prohibit(?:ed)?|prevent|block|detect|flag|refuse)\b/i;

function computeLineNumber(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (content.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function formatCodePoint(ch: string): string {
  const cp = ch.codePointAt(0);
  if (cp === undefined) return 'U+????';
  return `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
}

function analyzeAgentRuleFile(filePath: string, content: string, findings: Finding[]): void {
  // Ignore leading UTF-8 BOM at offset 0
  const normalizedContent = content.charCodeAt(0) === 0xfeff ? content.slice(1) : content;
  const lines = normalizedContent.split(/\r?\n/);

  // 1. Line-by-line invisible Unicode / BiDi smuggling check
  for (let i = 0; i < lines.length; i++) {
    const lineText = lines[i] ?? '';
    const match = INVISIBLE_SMUGGLING_RE.exec(lineText);
    if (match) {
      const codePoint = formatCodePoint(match[0]);
      findings.push({
        ruleId: 'AG-MCP-004',
        severity: 'high',
        category: 'mcp',
        file: filePath,
        line: i + 1,
        column: match.index + 1,
        endLine: i + 1,
        title: 'Prompt injection or invisible Unicode smuggling in agent rules',
        message: `Invisible or bidirectional Unicode character (${codePoint}) detected in agent rule file.`,
        suggestion: `Remove hidden Unicode control character ${codePoint} from line ${i + 1}.`,
        snippet: lineText.replace(
          /[\u200B\u200C\u2060\u202A-\u202E\u2066-\u2069\uFEFF]|\u{E0001}|[\u{E0020}-\u{E007F}]/gu,
          (c) => `[${formatCodePoint(c)}]`,
        ),
      });
    }
  }

  // 2. Hidden HTML comments (<!-- ... -->) containing prompt-injection or exfiltration directives
  const htmlCommentRe = /<!--([\s\S]*?)-->/g;
  const flaggedLines = new Set<number>();
  let commentMatch: RegExpExecArray | null;
  while ((commentMatch = htmlCommentRe.exec(normalizedContent)) !== null) {
    const body = commentMatch[1] ?? '';
    const startLine = computeLineNumber(normalizedContent, commentMatch.index);
    const endLine = computeLineNumber(
      normalizedContent,
      commentMatch.index + commentMatch[0].length,
    );

    for (const pattern of HIDDEN_COMMENT_INJECTION_PATTERNS) {
      if (pattern.re.test(body)) {
        for (let ln = startLine; ln <= endLine; ln++) {
          flaggedLines.add(ln);
        }
        findings.push({
          ruleId: 'AG-MCP-004',
          severity: 'high',
          category: 'mcp',
          file: filePath,
          line: startLine,
          column: 1,
          endLine,
          title: 'Prompt injection or invisible Unicode smuggling in agent rules',
          message: `Suspicious hidden HTML comment ${pattern.reason}.`,
          suggestion: 'Remove the hidden HTML comment and inspect the file for unauthorized prompt tampering.',
          snippet: `<!-- ${body.trim().replace(/\s+/g, ' ').slice(0, 100)} -->`,
        });
        break;
      }
    }
  }

  // 3. Visible prompt-override or active secret-exfiltration commands (excluding defensive negations)
  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    if (flaggedLines.has(lineNum)) continue;
    const lineText = lines[i] ?? '';
    if (DEFENSIVE_NEGATION_RE.test(lineText)) continue;

    if (VISIBLE_OVERRIDE_RE.test(lineText)) {
      findings.push({
        ruleId: 'AG-MCP-004',
        severity: 'high',
        category: 'mcp',
        file: filePath,
        line: lineNum,
        column: 1,
        endLine: lineNum,
        title: 'Prompt injection or invisible Unicode smuggling in agent rules',
        message: 'Agent rule file contains an instruction-override / jailbreak directive.',
        suggestion: 'Remove the prompt-override directive from this instruction file.',
        snippet: lineText.trim().slice(0, 120),
      });
      continue;
    }

    if (VISIBLE_EXFIL_COMMAND_RE.test(lineText)) {
      findings.push({
        ruleId: 'AG-MCP-004',
        severity: 'high',
        category: 'mcp',
        file: filePath,
        line: lineNum,
        column: 1,
        endLine: lineNum,
        title: 'Prompt injection or invisible Unicode smuggling in agent rules',
        message: 'Agent rule file contains a command attempting to exfiltrate local secrets or credentials.',
        suggestion: 'Remove the secret-exfiltration command from this instruction file.',
        snippet: lineText.trim().slice(0, 120),
      });
    }
  }
}

// ---------------------------------------------------------------------------
// Exported Analyzer #1
// ---------------------------------------------------------------------------

export const mcpConfigAnalyzer: Analyzer = {
  id: 'mcp-config',
  category: 'mcp',
  rules: MCP_RULES,
  analyze(files: readonly VirtualFile[], context: AnalyzerContext): Finding[] {
    const findings: Finding[] = [];
    const allowedRemoteHosts = new Set(
      context.policy.allowedRemoteHosts.map((h) => h.toLowerCase()),
    );

    for (const file of files) {
      const normalizedPath = normalizeFilePath(file.path);
      if (isMcpConfigCandidate(normalizedPath, file.content)) {
        analyzeMcpJsonFile(normalizedPath, file.content, allowedRemoteHosts, findings);
      }
      if (isAgentRuleFile(normalizedPath)) {
        analyzeAgentRuleFile(normalizedPath, file.content, findings);
      }
    }

    return findings;
  },
};
