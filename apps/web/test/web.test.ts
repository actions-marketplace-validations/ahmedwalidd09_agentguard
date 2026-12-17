import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { getRegisteredRules } from '@agentguard/core';
import { build } from 'vite';
import { describe, expect, it } from 'vitest';
import { createInitialViewState } from '../src/app.js';
import {
  buildAnnotatedLines,
  buildFixSnippet,
  filterRulesCatalog,
  runPlaygroundScan,
} from '../src/playgroundEngine.js';
import { getPlaygroundPresets, inferVirtualPath } from '../src/presets.js';
import {
  renderAppShellHtml,
  renderExportPreviewHtml,
  renderFindingsHtml,
} from '../src/renderers.js';

const WEB_DIR = resolve(import.meta.dirname, '..');
const SRC_DIR = resolve(WEB_DIR, 'src');

function collectTsFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectTsFiles(fullPath));
    } else if (entry.name.endsWith('.ts')) {
      results.push(fullPath);
    }
  }
  return results;
}

describe('apps/web — Browser Security Playground & Static Hosting', () => {
  it('contains zero Node built-in imports in apps/web/src', () => {
    const files = collectTsFiles(SRC_DIR);
    expect(files.length).toBeGreaterThanOrEqual(4);

    for (const file of files) {
      const content = readFileSync(file, 'utf8');
      expect(content).not.toMatch(/from\s+['"]node:/);
      expect(content).not.toMatch(/require\s*\(\s*['"]node:/);
      expect(content).not.toMatch(/\bBuffer\.from\b/);
    }
  });

  it('builds cleanly with Vite and bundles @agentguard/core without Node polyfills', async () => {
    await build({
      configFile: resolve(WEB_DIR, 'vite.config.ts'),
      logLevel: 'silent',
    });

    const distDir = resolve(WEB_DIR, 'dist');
    expect(existsSync(resolve(distDir, 'index.html'))).toBe(true);
    expect(existsSync(resolve(distDir, 'robots.txt'))).toBe(true);
    expect(existsSync(resolve(distDir, 'sitemap.xml'))).toBe(true);
    expect(existsSync(resolve(distDir, 'favicon.svg'))).toBe(true);

    const assetsDir = resolve(distDir, 'assets');
    const assetFiles = readdirSync(assetsDir);
    const jsBundles = assetFiles.filter((f) => f.endsWith('.js'));
    const cssBundles = assetFiles.filter((f) => f.endsWith('.css'));

    expect(jsBundles.length).toBeGreaterThanOrEqual(1);
    expect(cssBundles.length).toBeGreaterThanOrEqual(1);

    for (const jsFile of jsBundles) {
      const bundle = readFileSync(resolve(assetsDir, jsFile), 'utf8');
      expect(bundle).not.toContain('node:fs');
      expect(bundle).not.toContain('node:path');
      expect(bundle).not.toContain('node:crypto');
      expect(bundle).toContain('AG-MCP-001');
      expect(bundle).toContain('AG-GHA-001');
    }
  }, 20000);

  it('scans all 4 vulnerable presets locally with exact line highlights, grouped findings, and redacted exports', () => {
    const presets = getPlaygroundPresets();
    expect(presets.map((p) => p.id)).toEqual([
      'mcp-injection',
      'unpinned-gha',
      'leaked-secret',
      'slop-deps',
    ]);

    // 1. MCP Injection preset
    const mcpScan = runPlaygroundScan(presets[0]!.files);
    const mcpRuleIds = new Set(mcpScan.report.findings.map((f) => f.ruleId));
    expect(mcpRuleIds.has('AG-MCP-001')).toBe(true);
    expect(mcpRuleIds.has('AG-MCP-002')).toBe(true);
    expect(mcpRuleIds.has('AG-MCP-003')).toBe(true);
    expect(mcpRuleIds.has('AG-MCP-004')).toBe(true);
    expect(mcpRuleIds.has('AG-MCP-005')).toBe(true);
    expect(mcpScan.report.summary.passed).toBe(false);
    expect(mcpScan.groups[0]?.severity).toBe('critical');
    expect(mcpScan.exports.sarif).toContain('"version": "2.1.0"');
    expect(mcpScan.exports.markdown).toContain('Checked by [AgentGuard]');

    // 2. Unpinned GitHub Action preset
    const ghaScan = runPlaygroundScan(presets[1]!.files);
    const ghaRuleIds = new Set(ghaScan.report.findings.map((f) => f.ruleId));
    expect(ghaRuleIds.has('AG-GHA-001')).toBe(true);
    expect(ghaRuleIds.has('AG-GHA-002')).toBe(true);
    expect(ghaRuleIds.has('AG-GHA-003')).toBe(true);
    expect(ghaRuleIds.has('AG-GHA-004')).toBe(true);

    // 3. Leaked Secret preset (ensure raw synthetic keys are redacted)
    const secScan = runPlaygroundScan(presets[2]!.files);
    expect(secScan.report.findings.every((f) => f.ruleId === 'AG-SEC-001')).toBe(true);
    expect(secScan.report.findings.length).toBe(4);
    expect(secScan.exports.json).toContain('***REDACTED***');
    expect(secScan.exports.json).not.toContain('A9bC8dE7fG6hI5jK4lM3nO2pQ1rS0tU9vW8x');

    // 4. AI-Slop Deps & License preset
    const depScan = runPlaygroundScan(presets[3]!.files);
    const depRuleIds = new Set(depScan.report.findings.map((f) => f.ruleId));
    expect(depRuleIds.has('AG-DEP-001')).toBe(true);
    expect(depRuleIds.has('AG-LIC-001')).toBe(true);
  });

  it('infers virtual paths for dropped files, annotates offending lines, and filters rule catalog', () => {
    const workflowContent = 'name: CI\non:\n  push:\njobs:\n  test:\n    runs-on: ubuntu-latest\n';
    expect(inferVirtualPath('deploy.yml', workflowContent)).toBe('.github/workflows/deploy.yml');
    expect(inferVirtualPath('mcp.json', '{}')).toBe('mcp.json');
    expect(inferVirtualPath('.github/workflows/ci.yml', workflowContent)).toBe('.github/workflows/ci.yml');

    const presets = getPlaygroundPresets();
    const ghaFile = presets[1]!.files[0]!;
    const ghaScan = runPlaygroundScan([ghaFile]);
    const firstLine = ghaScan.report.findings[0]!.line;
    const annotated = buildAnnotatedLines(ghaFile.content, ghaScan.report.findings, firstLine);
    expect(annotated.some((l) => l.isActive && l.severity !== undefined)).toBe(true);

    const allRules = getRegisteredRules();
    expect(allRules.length).toBe(12);
    for (const rule of allRules) {
      const dummyFinding = {
        ruleId: rule.id,
        severity: rule.severity,
        category: rule.category,
        file: 'test.txt',
        line: 1,
        title: rule.title,
        message: rule.description,
        suggestion: rule.remediation,
      };
      expect(buildFixSnippet(dummyFinding).length).toBeGreaterThan(5);
    }

    expect(filterRulesCatalog('github-actions', 'all')).toHaveLength(4);
    expect(filterRulesCatalog('mcp', 'critical')).toHaveLength(1);
  });

  it('renders trust badge, quick-start cards, all rules, SARIF export, and March 1 2027 pricing notice', () => {
    const presets = getPlaygroundPresets();
    const rules = getRegisteredRules();
    const state = createInitialViewState();
    const scanResult = runPlaygroundScan(state.files, state.failOn);

    const html = renderAppShellHtml(presets, rules, state, scanResult);
    expect(html).toContain('100% Client-Side — Zero Bytes Leave Your Browser');
    expect(html).toContain('npx agentguard-ci scan');
    expect(html).toContain('uses: ahmedwalidd09/agentguard@v1');
    expect(html).toContain('Launching March 1, 2027 — Join Private-Repo Early Access');
    expect(html).toContain('$19');
    expect(html).toContain('$49');
    expect(html).not.toContain('buy.stripe.com');
    expect(html).not.toContain('polar.sh/checkout');

    for (const rule of rules) {
      expect(html).toContain(rule.id);
    }

    const findingsHtml = renderFindingsHtml(scanResult);
    expect(findingsHtml).toContain('Copy fix');
    expect(findingsHtml).toContain('severity-group');

    const sarifHtml = renderExportPreviewHtml('sarif', scanResult);
    expect(sarifHtml).toContain('SARIF 2.1.0');
    expect(sarifHtml).toContain('sarif-2.1.0.json');
  });

  it('includes SEO metadata, SoftwareApplication JSON-LD, and strict Netlify CSP headers', () => {
    const indexHtml = readFileSync(resolve(WEB_DIR, 'index.html'), 'utf8');
    expect(indexHtml).toContain('property="og:title"');
    expect(indexHtml).toContain('property="og:description"');
    expect(indexHtml).toContain('"@type": "SoftwareApplication"');

    const netlifyToml = readFileSync(resolve(WEB_DIR, 'netlify.toml'), 'utf8');
    expect(netlifyToml).toContain("connect-src 'none'");
    expect(netlifyToml).toContain('X-Frame-Options = "DENY"');
    expect(netlifyToml).toContain('status = 301');
  });
});
