import { z } from 'zod';

export const SeveritySchema = z.enum(['critical', 'high', 'medium', 'low']);
export type Severity = z.infer<typeof SeveritySchema>;

export const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export function compareSeverity(a: Severity, b: Severity): number {
  return SEVERITY_RANK[b] - SEVERITY_RANK[a];
}

export function meetsSeverityThreshold(severity: Severity, threshold: Severity): boolean {
  return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold];
}

export const AnalyzerCategorySchema = z.enum([
  'mcp',
  'github-actions',
  'secrets',
  'dependencies',
  'license',
]);
export type AnalyzerCategory = z.infer<typeof AnalyzerCategorySchema>;

export const VirtualFileSchema = z.object({
  path: z.string().min(1, 'File path must be non-empty'),
  content: z.string(),
});
export type VirtualFile = z.infer<typeof VirtualFileSchema>;

export const RuleDefinitionSchema = z.object({
  id: z.string().regex(/^AG-[A-Z]+-\d{3}$/, 'Rule ID must match AG-<AREA>-<NNN>'),
  title: z.string().min(1),
  description: z.string().min(1),
  severity: SeveritySchema,
  category: AnalyzerCategorySchema,
  remediation: z.string().min(1),
  helpUri: z.string().url().optional(),
});
export type RuleDefinition = z.infer<typeof RuleDefinitionSchema>;

export const FindingSchema = z.object({
  ruleId: z.string().regex(/^AG-[A-Z]+-\d{3}$/),
  severity: SeveritySchema,
  category: AnalyzerCategorySchema,
  file: z.string().min(1),
  line: z.number().int().min(1),
  column: z.number().int().min(1).optional(),
  endLine: z.number().int().min(1).optional(),
  title: z.string().min(1),
  message: z.string().min(1),
  suggestion: z.string().min(1),
  snippet: z.string().optional(),
});
export type Finding = z.infer<typeof FindingSchema>;

export const PolicyConfigSchema = z.object({
  disabledRules: z.array(z.string()).default([]),
  severityOverrides: z.record(z.string(), SeveritySchema).default({}),
  failOn: SeveritySchema.default('high'),
  trustedActions: z.array(z.string()).default([]),
  disallowedLicenses: z.array(z.string()).default(['GPL', 'AGPL', 'SSPL', 'LGPL']),
  allowedRemoteHosts: z.array(z.string()).default([]),
  ignorePaths: z.array(z.string()).default([]),
});
export type PolicyConfig = z.infer<typeof PolicyConfigSchema>;
export type PolicyConfigInput = z.input<typeof PolicyConfigSchema>;

export const ScanOptionsSchema = z.object({
  policy: PolicyConfigSchema.partial().optional(),
  minSeverity: SeveritySchema.optional(),
  includeRules: z.array(z.string()).optional(),
  toolVersion: z.string().min(1).optional(),
});
export type ScanOptions = z.input<typeof ScanOptionsSchema>;

export const ScanSummarySchema = z.object({
  total: z.number().int().min(0),
  critical: z.number().int().min(0),
  high: z.number().int().min(0),
  medium: z.number().int().min(0),
  low: z.number().int().min(0),
  filesScanned: z.number().int().min(0),
  passed: z.boolean(),
});
export type ScanSummary = z.infer<typeof ScanSummarySchema>;

export const ScanReportSchema = z.object({
  tool: z.object({
    name: z.literal('agentguard'),
    version: z.string().min(1),
  }),
  timestamp: z.string().datetime(),
  durationMs: z.number().min(0),
  summary: ScanSummarySchema,
  findings: z.array(FindingSchema),
  rulesEvaluated: z.array(z.string()),
});
export type ScanReport = z.infer<typeof ScanReportSchema>;

export interface AnalyzerContext {
  readonly policy: PolicyConfig;
}

export interface Analyzer {
  readonly id: string;
  readonly category: AnalyzerCategory;
  readonly rules: readonly RuleDefinition[];
  analyze(files: readonly VirtualFile[], context: AnalyzerContext): Finding[];
}

export function normalizeFilePath(filePath: string): string {
  return filePath.replace(/\\/g, '/').replace(/^\.\//, '');
}
