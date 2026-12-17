import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  ScanReportSchema,
  buildSarifLog,
  formatJsonReport,
  formatMarkdownReport,
  formatSarifReport,
  getRegisteredRules,
  getRuleById,
  scanFiles,
} from '../src/index.js';

function createSampleFindingsReport() {
  const sampleToken = ['ghp', '1234567890abcdef1234567890abcdef1234'].join('_');
  const mcpJson = [
    '{',
    '  "mcpServers": {',
    '    "bad": {',
    '      "command": "npx",',
    '      "args": ["-y", "unpinned-mcp", "/"],',
    '      "env": {',
    `        "API_TOKEN": "${sampleToken}"`,
    '      }',
    '    }',
    '  }',
    '}',
  ].join('\n');

  return scanFiles([{ path: '.cursor/mcp.json', content: mcpJson }]);
}

describe('Core scanFiles runner, policy controls, and rule registry', () => {
  it('registers all 12 core rules and looks them up by ID', () => {
    const rules = getRegisteredRules();
    expect(rules.map((r) => r.id)).toEqual([
      'AG-MCP-001',
      'AG-MCP-002',
      'AG-MCP-003',
      'AG-MCP-004',
      'AG-MCP-005',
      'AG-GHA-001',
      'AG-GHA-002',
      'AG-GHA-003',
      'AG-GHA-004',
      'AG-SEC-001',
      'AG-DEP-001',
      'AG-LIC-001',
    ]);
    expect(getRuleById('AG-MCP-001')?.severity).toBe('critical');
    expect(getRuleById('AG-GHA-002')?.severity).toBe('critical');
    expect(getRuleById('AG-SEC-001')?.severity).toBe('critical');
    expect(getRuleById('AG-DEP-001')?.severity).toBe('high');
    expect(getRuleById('AG-LIC-001')?.severity).toBe('medium');
    expect(getRuleById('AG-NONEXISTENT-999')).toBeUndefined();
  });

  it('sorts findings deterministically by severity desc and validates against ScanReportSchema', () => {
    const report = createSampleFindingsReport();
    expect(() => ScanReportSchema.parse(report)).not.toThrow();
    expect(report.findings.map((f) => f.severity)).toEqual(['critical', 'high', 'medium']);
    expect(report.summary).toMatchObject({
      total: 3,
      critical: 1,
      high: 1,
      medium: 1,
      low: 0,
      filesScanned: 1,
      passed: false,
    });
  });

  it('applies disabledRules, severityOverrides, minSeverity, failOn, and ignorePaths', () => {
    const mcpJson = JSON.stringify(
      {
        mcpServers: {
          demo: {
            command: 'npx',
            args: ['-y', 'unpinned-pkg', '/'],
          },
        },
      },
      null,
      2,
    );

    // Disable AG-MCP-002 -> only medium AG-MCP-005 remains -> passes when failOn='high'
    const disabledReport = scanFiles([{ path: 'mcp.json', content: mcpJson }], {
      policy: {
        disabledRules: ['AG-MCP-002'],
        failOn: 'high',
      },
    });
    expect(disabledReport.findings.map((f) => f.ruleId)).toEqual(['AG-MCP-005']);
    expect(disabledReport.summary.passed).toBe(true);

    // Override AG-MCP-005 to critical -> fails when failOn='critical'
    const overrideReport = scanFiles([{ path: 'mcp.json', content: mcpJson }], {
      policy: {
        disabledRules: ['AG-MCP-002'],
        severityOverrides: { 'AG-MCP-005': 'critical' },
        failOn: 'critical',
      },
    });
    expect(overrideReport.findings[0]?.severity).toBe('critical');
    expect(overrideReport.summary.passed).toBe(false);

    // Ignore path glob skips file completely
    const ignoredReport = scanFiles([{ path: 'fixtures/bad/mcp.json', content: mcpJson }], {
      policy: {
        ignorePaths: ['fixtures/**'],
      },
    });
    expect(ignoredReport.summary.filesScanned).toBe(0);
    expect(ignoredReport.findings).toHaveLength(0);
    expect(ignoredReport.summary.passed).toBe(true);
  });
});

describe('Reporters — JSON, Markdown, and SARIF 2.1.0', () => {
  it('formats valid JSON matching ScanReportSchema', () => {
    const report = createSampleFindingsReport();
    const jsonText = formatJsonReport(report);
    const parsed = ScanReportSchema.parse(JSON.parse(jsonText));
    expect(parsed.summary.total).toBe(3);

    const compact = formatJsonReport(report, { pretty: false });
    expect(compact.includes('\n')).toBe(false);
    expect(() => ScanReportSchema.parse(JSON.parse(compact))).not.toThrow();
  });

  it('formats a clean Markdown PR comment table with Checked by AgentGuard footer', () => {
    const report = createSampleFindingsReport();
    const md = formatMarkdownReport(report, { stickyMarker: 'agentguard-pr-comment' });

    expect(md).toContain('<!-- agentguard-pr-comment -->');
    expect(md).toContain('## AgentGuard Security Scan — ACTION REQUIRED');
    expect(md).toContain('| Severity | Rule | Location | Issue | Suggested Fix |');
    expect(md).toContain('| **CRITICAL** | `AG-MCP-001` |');
    expect(md).toContain('| **HIGH** | `AG-MCP-002` |');
    expect(md).toContain('| **MEDIUM** | `AG-MCP-005` |');
    expect(md).toContain('Checked by [AgentGuard]');

    // Clean report output
    const cleanReport = scanFiles([{ path: 'AGENTS.md', content: '# Clean rules\n' }]);
    const cleanMd = formatMarkdownReport(cleanReport);
    expect(cleanMd).toContain('PASSED');
    expect(cleanMd).toContain('No security issues detected');
    expect(cleanMd).toContain('Checked by [AgentGuard]');
  });

  it('formats valid SARIF 2.1.0 schema with rule descriptors, locations, and deterministic fingerprints', () => {
    const report = createSampleFindingsReport();
    const rules = getRegisteredRules();
    const sarifText = formatSarifReport(report, rules);
    const sarif = JSON.parse(sarifText) as ReturnType<typeof buildSarifLog>;

    expect(sarif.$schema).toBe('https://json.schemastore.org/sarif-2.1.0.json');
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs).toHaveLength(1);

    const run = sarif.runs[0];
    expect(run.tool.driver.name).toBe('AgentGuard');
    expect(run.tool.driver.rules.length).toBeGreaterThanOrEqual(5);
    expect(run.results).toHaveLength(3);

    // Critical & High map to 'error', Medium maps to 'warning'
    expect(run.results.map((r) => r.level)).toEqual(['error', 'error', 'warning']);
    expect(run.results[0]?.locations[0].physicalLocation.artifactLocation.uri).toBe(
      '.cursor/mcp.json',
    );
    expect(run.results[0]?.locations[0].physicalLocation.region.startLine).toBe(7);

    // Fingerprints are 16-char hex and deterministic across runs
    const fp1 = run.results[0]?.partialFingerprints.primaryLocationLineHash;
    expect(fp1).toMatch(/^[0-9a-f]{16}$/);
    const sarif2 = buildSarifLog(report, rules);
    expect(sarif2.runs[0].results[0]?.partialFingerprints.primaryLocationLineHash).toBe(fp1);
  });
});

describe('Browser compatibility invariant for packages/core/src', () => {
  it('contains zero Node built-in imports inside packages/core/src', () => {
    const srcRoot = resolve(process.cwd(), 'packages/core/src');
    const sourceFiles: string[] = [];

    function walk(dir: string) {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.name.endsWith('.ts')) sourceFiles.push(full);
      }
    }
    walk(srcRoot);

    expect(sourceFiles.length).toBeGreaterThan(0);
    for (const file of sourceFiles) {
      const code = readFileSync(file, 'utf8');
      expect(code, `${file} must not import node: built-ins`).not.toMatch(
        /from\s+['"]node:|from\s+['"](?:fs|path|crypto|os|child_process|http|https)['"]/,
      );
    }
  });
});
