import type { ScanReport } from '../types.js';

export interface JsonReporterOptions {
  readonly pretty?: boolean;
}

export function formatJsonReport(
  report: ScanReport,
  options: JsonReporterOptions = {},
): string {
  const pretty = options.pretty ?? true;
  return JSON.stringify(report, null, pretty ? 2 : undefined);
}
