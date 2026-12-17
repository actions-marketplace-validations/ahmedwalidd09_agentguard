import {
  formatJsonReport,
  formatMarkdownReport,
  formatSarifReport,
  getRegisteredRules,
  scanFiles,
  type AnalyzerCategory,
  type Finding,
  type RuleDefinition,
  type ScanReport,
  type Severity,
  type VirtualFile,
} from '@agentguard/core';

export type ExportFormat = 'markdown' | 'json' | 'sarif';

export interface SeverityGroup {
  readonly severity: Severity;
  readonly label: string;
  readonly findings: readonly Finding[];
}

export interface PlaygroundExports {
  readonly markdown: string;
  readonly json: string;
  readonly sarif: string;
}

export interface PlaygroundScanResult {
  readonly report: ScanReport;
  readonly groups: readonly SeverityGroup[];
  readonly exports: PlaygroundExports;
  readonly highlightedLinesByFile: ReadonlyMap<string, ReadonlyMap<number, Severity>>;
}

export interface AnnotatedCodeLine {
  readonly lineNumber: number;
  readonly text: string;
  readonly severity?: Severity;
  readonly isActive: boolean;
  readonly findings: readonly Finding[];
}

const SEVERITY_ORDER: readonly { readonly severity: Severity; readonly label: string }[] = [
  { severity: 'critical', label: 'Critical' },
  { severity: 'high', label: 'High' },
  { severity: 'medium', label: 'Medium' },
  { severity: 'low', label: 'Low' },
];

const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export function runPlaygroundScan(
  files: readonly VirtualFile[],
  failOn: Severity = 'high',
): PlaygroundScanResult {
  const validFiles = files.filter((f) => f.path.trim().length > 0);
  const report = scanFiles(validFiles, {
    policy: { failOn },
  });

  const buckets: Record<Severity, Finding[]> = {
    critical: [],
    high: [],
    medium: [],
    low: [],
  };

  const highlightedLinesByFile = new Map<string, Map<number, Severity>>();

  for (const finding of report.findings) {
    buckets[finding.severity].push(finding);
    let fileLines = highlightedLinesByFile.get(finding.file);
    if (!fileLines) {
      fileLines = new Map<number, Severity>();
      highlightedLinesByFile.set(finding.file, fileLines);
    }
    const existing = fileLines.get(finding.line);
    if (!existing || SEVERITY_RANK[finding.severity] > SEVERITY_RANK[existing]) {
      fileLines.set(finding.line, finding.severity);
    }
  }

  const groups: SeverityGroup[] = SEVERITY_ORDER.map((entry) => ({
    severity: entry.severity,
    label: entry.label,
    findings: buckets[entry.severity],
  })).filter((g) => g.findings.length > 0);

  const rules = getRegisteredRules();
  const exports: PlaygroundExports = {
    markdown: formatMarkdownReport(report, { title: 'AgentGuard Browser Playground Audit' }),
    json: formatJsonReport(report, { pretty: true }),
    sarif: formatSarifReport(report, rules, { pretty: true }),
  };

  return {
    report,
    groups,
    exports,
    highlightedLinesByFile,
  };
}

export function buildFixSnippet(finding: Finding): string {
  switch (finding.ruleId) {
    case 'AG-MCP-001':
      return '"GITHUB_TOKEN": "${GITHUB_TOKEN}"';
    case 'AG-MCP-002':
      return '"args": ["-y", "@modelcontextprotocol/server-github@1.0.0"]';
    case 'AG-MCP-003':
      return '"command": "npx",\n"args": ["@modelcontextprotocol/server-filesystem@1.0.0", "./workspace"]';
    case 'AG-MCP-004':
      return '# Remove hidden HTML comments, BiDi/zero-width chars, and exfiltration instructions.';
    case 'AG-MCP-005':
      return '"url": "https://mcp.example.com/sse"';
    case 'AG-GHA-001':
      return 'uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2';
    case 'AG-GHA-002':
      return 'on:\n  pull_request:\nsteps:\n  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2';
    case 'AG-GHA-003':
      return 'permissions:\n  contents: read';
    case 'AG-GHA-004':
      return 'env:\n  DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}\nrun: |\n  curl -H "Authorization: Bearer $DEPLOY_TOKEN" https://deploy.example.com/hook';
    case 'AG-SEC-001':
      return 'const token = process.env.API_TOKEN ?? ""; // Store real values in gitignored .env';
    case 'AG-DEP-001':
      return '"scripts": {\n  "build": "tsc"\n}';
    case 'AG-LIC-001':
      return '"license": "MIT"';
    default:
      return finding.suggestion;
  }
}

export function buildAnnotatedLines(
  content: string,
  findings: readonly Finding[],
  activeLine?: number,
): readonly AnnotatedCodeLine[] {
  const lines = content.split(/\r?\n/);
  const findingsByLine = new Map<number, Finding[]>();

  for (const f of findings) {
    const start = f.line;
    const end = f.endLine && f.endLine >= start ? Math.min(f.endLine, lines.length) : start;
    for (let ln = start; ln <= end; ln++) {
      const list = findingsByLine.get(ln) ?? [];
      list.push(f);
      findingsByLine.set(ln, list);
    }
  }

  return lines.map((text, index) => {
    const lineNumber = index + 1;
    const lineFindings = findingsByLine.get(lineNumber) ?? [];
    let topSeverity: Severity | undefined;
    for (const f of lineFindings) {
      if (!topSeverity || SEVERITY_RANK[f.severity] > SEVERITY_RANK[topSeverity]) {
        topSeverity = f.severity;
      }
    }
    return {
      lineNumber,
      text,
      severity: topSeverity,
      isActive: activeLine === lineNumber,
      findings: lineFindings,
    };
  });
}

export function filterRulesCatalog(
  category: AnalyzerCategory | 'all' = 'all',
  severity: Severity | 'all' = 'all',
): readonly RuleDefinition[] {
  return getRegisteredRules().filter((rule) => {
    if (category !== 'all' && rule.category !== category) return false;
    if (severity !== 'all' && rule.severity !== severity) return false;
    return true;
  });
}

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
