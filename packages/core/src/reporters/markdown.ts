import type { Finding, ScanReport, Severity } from '../types.js';

export interface MarkdownReporterOptions {
  readonly title?: string;
  readonly maxFindings?: number;
  readonly stickyMarker?: string;
}

const SEVERITY_BADGE: Readonly<Record<Severity, string>> = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
};

function escapeMarkdownCell(text: string): string {
  return text
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
    .trim();
}

function formatLocation(finding: Finding): string {
  const loc =
    finding.column !== undefined
      ? `${finding.file}:${finding.line}:${finding.column}`
      : `${finding.file}:${finding.line}`;
  return `\`${escapeMarkdownCell(loc)}\``;
}

export function formatMarkdownReport(
  report: ScanReport,
  options: MarkdownReporterOptions = {},
): string {
  const title = options.title ?? 'AgentGuard Security Scan';
  const maxFindings = options.maxFindings ?? 100;
  const lines: string[] = [];

  if (options.stickyMarker) {
    lines.push(`<!-- ${options.stickyMarker} -->`);
  }

  const statusLabel = report.summary.passed ? 'PASSED' : 'ACTION REQUIRED';
  lines.push(`## ${title} — ${statusLabel}`);
  lines.push('');
  lines.push(
    `**Files scanned:** ${report.summary.filesScanned} | **Findings:** ${report.summary.total} (` +
      `${report.summary.critical} critical, ${report.summary.high} high, ` +
      `${report.summary.medium} medium, ${report.summary.low} low) | ` +
      `**Duration:** ${report.durationMs}ms`,
  );
  lines.push('');

  if (report.findings.length === 0) {
    lines.push('No security issues detected. All checked files passed deterministic rules.');
  } else {
    lines.push('| Severity | Rule | Location | Issue | Suggested Fix |');
    lines.push('| :--- | :--- | :--- | :--- | :--- |');

    const visible = report.findings.slice(0, maxFindings);
    for (const finding of visible) {
      lines.push(
        `| **${SEVERITY_BADGE[finding.severity]}** ` +
          `| \`${finding.ruleId}\` ` +
          `| ${formatLocation(finding)} ` +
          `| ${escapeMarkdownCell(finding.message)} ` +
          `| ${escapeMarkdownCell(finding.suggestion)} |`,
      );
    }

    const omitted = report.findings.length - visible.length;
    if (omitted > 0) {
      lines.push('');
      lines.push(`*...and ${omitted} additional finding(s) omitted for brevity.*`);
    }
  }

  lines.push('');
  lines.push('---');
  lines.push(
    `Checked by [AgentGuard](https://github.com/agentguard-ci/agentguard) (v${report.tool.version}) — 100% deterministic, zero-upload security guardrail.`,
  );

  return lines.join('\n');
}
