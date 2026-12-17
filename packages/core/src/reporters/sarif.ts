import type { Finding, RuleDefinition, ScanReport, Severity } from '../types.js';

export type SarifLevel = 'error' | 'warning' | 'note';

export interface SarifRuleDescriptor {
  readonly id: string;
  readonly name: string;
  readonly shortDescription: { readonly text: string };
  readonly fullDescription: { readonly text: string };
  readonly help: { readonly text: string };
  readonly helpUri?: string;
  readonly defaultConfiguration: { readonly level: SarifLevel };
  readonly properties: {
    readonly tags: readonly string[];
    readonly 'security-severity': string;
  };
}

export interface SarifResult {
  readonly ruleId: string;
  readonly level: SarifLevel;
  readonly message: { readonly text: string };
  readonly locations: readonly [
    {
      readonly physicalLocation: {
        readonly artifactLocation: { readonly uri: string };
        readonly region: {
          readonly startLine: number;
          readonly startColumn?: number;
          readonly endLine?: number;
        };
      };
    },
  ];
  readonly partialFingerprints: {
    readonly primaryLocationLineHash: string;
  };
}

export interface SarifLog {
  readonly $schema: 'https://json.schemastore.org/sarif-2.1.0.json';
  readonly version: '2.1.0';
  readonly runs: readonly [
    {
      readonly tool: {
        readonly driver: {
          readonly name: 'AgentGuard';
          readonly version: string;
          readonly informationUri: string;
          readonly rules: readonly SarifRuleDescriptor[];
        };
      };
      readonly results: readonly SarifResult[];
    },
  ];
}

function severityToSarifLevel(severity: Severity): SarifLevel {
  switch (severity) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    case 'low':
      return 'note';
  }
}

function severityToSecurityScore(severity: Severity): string {
  switch (severity) {
    case 'critical':
      return '9.5';
    case 'high':
      return '8.0';
    case 'medium':
      return '5.5';
    case 'low':
      return '3.0';
  }
}

/**
 * Pure isomorphic deterministic fingerprint (dual 32-bit FNV-1a hex) with zero Node crypto dependency.
 */
function deterministicFingerprint(input: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 ^= ch;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= ch ^ (i & 0xff);
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  const part1 = (h1 >>> 0).toString(16).padStart(8, '0');
  const part2 = (h2 >>> 0).toString(16).padStart(8, '0');
  return `${part1}${part2}`;
}

function toSarifRule(rule: RuleDefinition): SarifRuleDescriptor {
  return {
    id: rule.id,
    name: rule.id.replace(/-/g, '_'),
    shortDescription: { text: rule.title },
    fullDescription: { text: rule.description },
    help: { text: rule.remediation },
    ...(rule.helpUri ? { helpUri: rule.helpUri } : {}),
    defaultConfiguration: { level: severityToSarifLevel(rule.severity) },
    properties: {
      tags: ['security', 'agentguard', rule.category],
      'security-severity': severityToSecurityScore(rule.severity),
    },
  };
}

function toSarifResult(finding: Finding): SarifResult {
  const region: { startLine: number; startColumn?: number; endLine?: number } = {
    startLine: finding.line,
  };
  if (finding.column !== undefined) region.startColumn = finding.column;
  if (finding.endLine !== undefined && finding.endLine >= finding.line) {
    region.endLine = finding.endLine;
  }

  return {
    ruleId: finding.ruleId,
    level: severityToSarifLevel(finding.severity),
    message: {
      text: `${finding.message} Fix: ${finding.suggestion}`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: finding.file,
          },
          region,
        },
      },
    ],
    partialFingerprints: {
      primaryLocationLineHash: deterministicFingerprint(
        `${finding.ruleId}|${finding.file}|${finding.line}|${finding.title}`,
      ),
    },
  };
}

export function buildSarifLog(
  report: ScanReport,
  rules: readonly RuleDefinition[] = [],
): SarifLog {
  const ruleMap = new Map<string, SarifRuleDescriptor>();
  for (const rule of rules) {
    ruleMap.set(rule.id, toSarifRule(rule));
  }

  // Ensure every emitted finding has a corresponding SARIF rule descriptor
  for (const finding of report.findings) {
    if (!ruleMap.has(finding.ruleId)) {
      ruleMap.set(finding.ruleId, {
        id: finding.ruleId,
        name: finding.ruleId.replace(/-/g, '_'),
        shortDescription: { text: finding.title },
        fullDescription: { text: finding.message },
        help: { text: finding.suggestion },
        defaultConfiguration: { level: severityToSarifLevel(finding.severity) },
        properties: {
          tags: ['security', 'agentguard', finding.category],
          'security-severity': severityToSecurityScore(finding.severity),
        },
      });
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'AgentGuard',
            version: report.tool.version,
            informationUri: 'https://github.com/ahmedwalidd09/agentguard',
            rules: Array.from(ruleMap.values()),
          },
        },
        results: report.findings.map(toSarifResult),
      },
    ],
  };
}

export function formatSarifReport(
  report: ScanReport,
  rules: readonly RuleDefinition[] = [],
  options: { readonly pretty?: boolean } = {},
): string {
  const log = buildSarifLog(report, rules);
  const pretty = options.pretty ?? true;
  return JSON.stringify(log, null, pretty ? 2 : undefined);
}
