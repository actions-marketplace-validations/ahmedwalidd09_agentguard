import type { Finding, RuleDefinition, Severity, VirtualFile } from '@agentguard/core';
import {
  buildAnnotatedLines,
  buildFixSnippet,
  escapeHtml,
  type ExportFormat,
  type PlaygroundScanResult,
} from './playgroundEngine';
import type { PlaygroundPreset, PresetId } from './presets';

export const CLI_QUICKSTART_SNIPPET = 'npx agentguard-ci scan';

export const GHA_QUICKSTART_SNIPPET = `name: AgentGuard Security
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write

jobs:
  agentguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - uses: ahmedwalidd09/agentguard@v1
        with:
          fail-on: high`;

export type EditorMode = 'edit' | 'inspect';
export type ResultsTab = 'findings' | ExportFormat;

export interface PlaygroundViewState {
  readonly files: readonly VirtualFile[];
  readonly activeFileIndex: number;
  readonly activePresetId: PresetId | 'clean' | 'custom';
  readonly failOn: Severity;
  readonly editorMode: EditorMode;
  readonly resultsTab: ResultsTab;
  readonly activeLine?: number;
  readonly ruleCategoryFilter: string;
  readonly ruleSeverityFilter: string;
}

const SEVERITY_LABEL: Readonly<Record<Severity, string>> = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
};

export function renderFileTabsHtml(
  files: readonly VirtualFile[],
  activeIndex: number,
  scanResult: PlaygroundScanResult,
): string {
  return files
    .map((file, idx) => {
      const isActive = idx === activeIndex;
      const fileFindingsCount = scanResult.report.findings.filter((f) => f.file === file.path).length;
      const closeBtn =
        files.length > 1
          ? `<button type="button" class="file-tab-close" data-action="remove-file" data-index="${idx}" aria-label="Remove ${escapeHtml(file.path)}">&times;</button>`
          : '';
      return `
        <div class="file-tab ${isActive ? 'is-active' : ''}" role="presentation">
          <button
            type="button"
            class="file-tab-btn"
            data-action="select-file"
            data-index="${idx}"
            aria-selected="${isActive ? 'true' : 'false'}"
          >
            <span class="file-tab-name">${escapeHtml(file.path)}</span>
            ${
              fileFindingsCount > 0
                ? `<span class="file-tab-count">${fileFindingsCount}</span>`
                : `<span class="file-tab-clean" title="Clean">0</span>`
            }
          </button>
          ${closeBtn}
        </div>
      `;
    })
    .join('');
}

export function renderAnnotatedSourceHtml(
  file: VirtualFile,
  findings: readonly Finding[],
  activeLine?: number,
): string {
  const fileFindings = findings.filter((f) => f.file === file.path);
  const lines = buildAnnotatedLines(file.content, fileFindings, activeLine);

  return `
    <div class="code-inspector" role="region" aria-label="Line-highlighted source preview for ${escapeHtml(file.path)}">
      ${lines
        .map((line) => {
          const sevClass = line.severity ? `has-finding sev-${line.severity}` : '';
          const activeClass = line.isActive ? 'is-active-line' : '';
          const badge = line.severity
            ? `<span class="line-sev-dot sev-dot-${line.severity}" title="${escapeHtml(
                line.findings.map((f) => `${f.ruleId}: ${f.title}`).join(' | '),
              )}">${SEVERITY_LABEL[line.severity][0]}</span>`
            : '<span class="line-sev-spacer"></span>';
          const annotations =
            line.findings.length > 0
              ? `<div class="inline-line-alerts">${line.findings
                  .map(
                    (f) =>
                      `<span class="inline-alert sev-pill-${f.severity}">${escapeHtml(f.ruleId)} · ${escapeHtml(f.title)}</span>`,
                  )
                  .join('')}</div>`
              : '';
          return `
            <div class="code-line ${sevClass} ${activeClass}" data-line="${line.lineNumber}">
              <span class="line-num">${line.lineNumber}</span>
              ${badge}
              <code class="line-text">${line.text.length > 0 ? escapeHtml(line.text) : '&nbsp;'}</code>
            </div>
            ${annotations}
          `;
        })
        .join('')}
    </div>
  `;
}

export function renderFindingsHtml(scanResult: PlaygroundScanResult): string {
  const { report, groups } = scanResult;

  if (report.findings.length === 0) {
    return `
      <div class="empty-findings">
        <div class="empty-icon" aria-hidden="true">&#10003;</div>
        <h3>Zero security issues detected</h3>
        <p>
          All ${report.summary.filesScanned} virtual file(s) passed ${report.rulesEvaluated.length} deterministic AgentGuard rules in ${report.durationMs}ms.
        </p>
      </div>
    `;
  }

  return groups
    .map((group) => {
      const cards = group.findings
        .map((finding, idx) => {
          const fixSnippet = buildFixSnippet(finding);
          const fixId = `fix-${finding.ruleId}-${finding.line}-${idx}`;
          return `
            <article class="finding-card sev-border-${finding.severity}">
              <header class="finding-header">
                <div class="finding-meta">
                  <span class="sev-badge sev-${finding.severity}">${SEVERITY_LABEL[finding.severity]}</span>
                  <code class="rule-id">${escapeHtml(finding.ruleId)}</code>
                  <button
                    type="button"
                    class="loc-jump-btn"
                    data-action="jump-line"
                    data-file="${escapeHtml(finding.file)}"
                    data-line="${finding.line}"
                    title="Highlight line ${finding.line} in source inspector"
                  >
                    ${escapeHtml(finding.file)}:${finding.line}
                  </button>
                </div>
              </header>
              <h4 class="finding-title">${escapeHtml(finding.title)}</h4>
              <p class="finding-message">${escapeHtml(finding.message)}</p>
              ${
                finding.snippet
                  ? `<pre class="finding-snippet"><code><span class="snippet-ln">L${finding.line}</span> ${escapeHtml(finding.snippet)}</code></pre>`
                  : ''
              }
              <div class="finding-fix-box">
                <div class="finding-fix-header">
                  <span>Suggested Fix</span>
                  <button
                    type="button"
                    class="copy-btn-sm"
                    data-action="copy-text"
                    data-copy-target="${fixId}"
                  >
                    Copy fix
                  </button>
                </div>
                <p class="finding-suggestion">${escapeHtml(finding.suggestion)}</p>
                <pre class="fix-code" id="${fixId}"><code>${escapeHtml(fixSnippet)}</code></pre>
              </div>
            </article>
          `;
        })
        .join('');

      return `
        <section class="severity-group" aria-label="${group.label} findings">
          <div class="severity-group-header">
            <span class="sev-badge sev-${group.severity}">${group.label}</span>
            <span class="group-count">${group.findings.length} finding${group.findings.length === 1 ? '' : 's'}</span>
          </div>
          <div class="finding-list">${cards}</div>
        </section>
      `;
    })
    .join('');
}

export function renderExportPreviewHtml(
  format: ExportFormat,
  scanResult: PlaygroundScanResult,
): string {
  const content = scanResult.exports[format];
  const ext = format === 'markdown' ? 'md' : format === 'sarif' ? 'sarif.json' : 'json';
  const label = format === 'sarif' ? 'SARIF 2.1.0' : format === 'markdown' ? 'Markdown' : 'JSON';

  return `
    <div class="export-pane">
      <div class="export-toolbar">
        <span class="export-label">${label} Report Preview</span>
        <div class="export-actions">
          <button
            type="button"
            class="btn-secondary btn-sm"
            data-action="copy-export"
            data-format="${format}"
          >
            Copy ${label}
          </button>
          <button
            type="button"
            class="btn-secondary btn-sm"
            data-action="download-export"
            data-format="${format}"
            data-ext="${ext}"
          >
            Download .${ext}
          </button>
        </div>
      </div>
      <pre class="export-code"><code>${escapeHtml(content)}</code></pre>
    </div>
  `;
}

export function renderRuleCatalogHtml(rules: readonly RuleDefinition[]): string {
  if (rules.length === 0) {
    return `<p class="catalog-empty">No rules match the selected category and severity filters.</p>`;
  }

  return `
    <div class="rule-grid">
      ${rules
        .map(
          (rule) => `
        <article class="rule-card">
          <div class="rule-card-top">
            <code class="rule-id">${escapeHtml(rule.id)}</code>
            <div class="rule-badges">
              <span class="category-chip">${escapeHtml(rule.category)}</span>
              <span class="sev-badge sev-${rule.severity}">${SEVERITY_LABEL[rule.severity]}</span>
            </div>
          </div>
          <h3 class="rule-title">${escapeHtml(rule.title)}</h3>
          <p class="rule-desc">${escapeHtml(rule.description)}</p>
          <div class="rule-remediation">
            <strong>Fix:</strong> ${escapeHtml(rule.remediation)}
          </div>
        </article>
      `,
        )
        .join('')}
    </div>
  `;
}

export function renderAppShellHtml(
  presets: readonly PlaygroundPreset[],
  rules: readonly RuleDefinition[],
  state: PlaygroundViewState,
  scanResult: PlaygroundScanResult,
): string {
  const activeFile = state.files[state.activeFileIndex] ?? state.files[0] ?? {
    path: '.cursor/mcp.json',
    content: '',
  };
  const { summary } = scanResult.report;
  const statusClass = summary.passed ? 'status-pass' : 'status-fail';
  const statusText = summary.passed ? 'PASSED' : 'ACTION REQUIRED';

  return `
    <header class="site-header">
      <div class="container header-inner">
        <a href="#" class="brand">
          <span class="brand-mark" aria-hidden="true">
            <svg width="24" height="24" viewBox="0 0 32 32" fill="none">
              <path d="M16 4L26 8.2V15.4C26 21.7 21.7 26.8 16 28.5C10.3 26.8 6 21.7 6 15.4V8.2L16 4Z" stroke="#3FB950" stroke-width="2.2" fill="#161B22"/>
              <path d="M11.8 16.2L14.7 19.1L20.5 13.3" stroke="#3FB950" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
          </span>
          <span class="brand-name">AgentGuard</span>
          <span class="version-pill">v0.1.0</span>
        </a>
        <nav class="site-nav" aria-label="Primary navigation">
          <a href="#playground">Playground</a>
          <a href="#quick-start">Quick Start</a>
          <a href="#rules">Rules (${rules.length})</a>
          <a href="#pricing">Pricing</a>
          <a
            href="https://github.com/ahmedwalidd09/agentguard"
            target="_blank"
            rel="noopener noreferrer"
            class="nav-github"
          >GitHub</a>
        </nav>
      </div>
    </header>

    <main>
      <section class="hero">
        <div class="container hero-inner">
          <div class="trust-banner" role="status">
            <span class="trust-dot" aria-hidden="true"></span>
            <strong>100% Client-Side — Zero Bytes Leave Your Browser</strong>
            <span class="trust-sub">Enforced by CSP <code>connect-src 'none'</code></span>
          </div>
          <h1>Deterministic security guardrail for AI agents, GitHub Actions, and dependencies.</h1>
          <p class="hero-lead">
            Paste or drop <code>mcp.json</code>, <code>.cursorrules</code>, <code>AGENTS.md</code>,
            <code>.github/workflows/*.yml</code>, or <code>package.json</code> to run
            <code>@agentguard/core</code> locally in milliseconds. Zero uploads, zero LLM token cost.
          </p>
          <div class="hero-metrics">
            <div class="metric-item"><span class="metric-val">${rules.length}</span><span class="metric-lbl">Deterministic Rules</span></div>
            <div class="metric-item"><span class="metric-val">0 B</span><span class="metric-lbl">Uploaded to Servers</span></div>
            <div class="metric-item"><span class="metric-val">&lt;5ms</span><span class="metric-lbl">Browser Scan Speed</span></div>
            <div class="metric-item"><span class="metric-val">MIT</span><span class="metric-lbl">Open-Source Core</span></div>
          </div>
        </div>
      </section>

      <section id="playground" class="section playground-section" aria-labelledby="playground-heading">
        <div class="container">
          <div class="section-head">
            <div>
              <h2 id="playground-heading">Zero-Upload Browser Security Playground</h2>
              <p>Test vulnerable agent configs and workflows instantly, inspect exact offending lines, and export Markdown, JSON, or SARIF 2.1.0.</p>
            </div>
          </div>

          <div class="preset-bar" role="toolbar" aria-label="Load vulnerable examples">
            <span class="preset-label">Load Vulnerable Example:</span>
            ${presets
              .map(
                (preset) => `
              <button
                type="button"
                class="preset-btn ${state.activePresetId === preset.id ? 'is-active' : ''}"
                data-action="load-preset"
                data-preset="${preset.id}"
                title="${escapeHtml(preset.summary)}"
              >
                <span>${escapeHtml(preset.label)}</span>
                <span class="preset-badge">${escapeHtml(preset.badge)}</span>
              </button>
            `,
              )
              .join('')}
            <button
              type="button"
              class="preset-btn ${state.activePresetId === 'clean' ? 'is-active' : ''}"
              data-action="load-clean"
            >
              <span>Clean Baseline</span>
            </button>
          </div>

          <div class="workbench">
            <div class="workbench-top">
              <div class="file-tabs" id="file-tabs" role="tablist" aria-label="Virtual files">
                ${renderFileTabsHtml(state.files, state.activeFileIndex, scanResult)}
                <button type="button" class="add-file-btn" data-action="add-file">+ Add File</button>
              </div>
              <div class="workbench-controls">
                <label class="control-inline">
                  <span>Fail on</span>
                  <select id="fail-on-select" aria-label="Fail on minimum severity">
                    <option value="critical" ${state.failOn === 'critical' ? 'selected' : ''}>Critical</option>
                    <option value="high" ${state.failOn === 'high' ? 'selected' : ''}>High</option>
                    <option value="medium" ${state.failOn === 'medium' ? 'selected' : ''}>Medium</option>
                    <option value="low" ${state.failOn === 'low' ? 'selected' : ''}>Low</option>
                  </select>
                </label>
              </div>
            </div>

            <div class="dropzone" id="dropzone">
              <div class="dropzone-text">
                <strong>Drag &amp; drop</strong> <code>mcp.json</code>, <code>.cursorrules</code>, <code>AGENTS.md</code>, workflow <code>.yml</code>, or <code>package.json</code> here — scanned locally in RAM.
              </div>
              <label class="upload-btn">
                <input type="file" id="file-upload-input" multiple class="sr-only" />
                Choose local file(s)
              </label>
            </div>

            <div class="workbench-split">
              <div class="pane editor-pane">
                <div class="pane-header">
                  <div class="path-input-wrap">
                    <label for="active-file-path" class="sr-only">Virtual file path</label>
                    <input
                      id="active-file-path"
                      class="path-input"
                      type="text"
                      value="${escapeHtml(activeFile.path)}"
                      spellcheck="false"
                      autocomplete="off"
                      placeholder="e.g. .cursor/mcp.json or .github/workflows/ci.yml"
                    />
                  </div>
                  <div class="mode-switch" role="tablist" aria-label="Editor view mode">
                    <button
                      type="button"
                      class="mode-btn ${state.editorMode === 'edit' ? 'is-active' : ''}"
                      data-action="set-editor-mode"
                      data-mode="edit"
                    >Edit Source</button>
                    <button
                      type="button"
                      class="mode-btn ${state.editorMode === 'inspect' ? 'is-active' : ''}"
                      data-action="set-editor-mode"
                      data-mode="inspect"
                    >Line Highlights</button>
                  </div>
                </div>
                <div class="editor-body" id="editor-body">
                  <textarea
                    id="source-textarea"
                    class="source-textarea ${state.editorMode === 'edit' ? '' : 'is-hidden'}"
                    spellcheck="false"
                    aria-label="Source content for ${escapeHtml(activeFile.path)}"
                  >${escapeHtml(activeFile.content)}</textarea>
                  <div id="line-inspector-wrap" class="${state.editorMode === 'inspect' ? '' : 'is-hidden'}">
                    ${renderAnnotatedSourceHtml(activeFile, scanResult.report.findings, state.activeLine)}
                  </div>
                </div>
              </div>

              <div class="pane results-pane">
                <div class="pane-header results-header">
                  <div class="summary-bar" id="summary-bar">
                    <span class="status-pill ${statusClass}">${statusText}</span>
                    <span class="summary-stat"><strong>${summary.total}</strong> findings</span>
                    <span class="summary-stat sev-txt-critical">${summary.critical} crit</span>
                    <span class="summary-stat sev-txt-high">${summary.high} high</span>
                    <span class="summary-stat sev-txt-medium">${summary.medium} med</span>
                    <span class="summary-stat sev-txt-low">${summary.low} low</span>
                    <span class="summary-stat">${scanResult.report.durationMs}ms</span>
                  </div>
                  <div class="results-tabs" role="tablist" aria-label="Audit output format">
                    <button
                      type="button"
                      class="mode-btn ${state.resultsTab === 'findings' ? 'is-active' : ''}"
                      data-action="set-results-tab"
                      data-tab="findings"
                    >Findings</button>
                    <button
                      type="button"
                      class="mode-btn ${state.resultsTab === 'markdown' ? 'is-active' : ''}"
                      data-action="set-results-tab"
                      data-tab="markdown"
                    >Markdown</button>
                    <button
                      type="button"
                      class="mode-btn ${state.resultsTab === 'json' ? 'is-active' : ''}"
                      data-action="set-results-tab"
                      data-tab="json"
                    >JSON</button>
                    <button
                      type="button"
                      class="mode-btn ${state.resultsTab === 'sarif' ? 'is-active' : ''}"
                      data-action="set-results-tab"
                      data-tab="sarif"
                    >SARIF</button>
                  </div>
                </div>
                <div class="results-body" id="results-body">
                  ${
                    state.resultsTab === 'findings'
                      ? renderFindingsHtml(scanResult)
                      : renderExportPreviewHtml(state.resultsTab, scanResult)
                  }
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      <section id="quick-start" class="section" aria-labelledby="quickstart-heading">
        <div class="container">
          <div class="section-head">
            <h2 id="quickstart-heading">Quick Start — CLI &amp; GitHub Actions</h2>
            <p>Run the exact same deterministic engine locally in CI or via a zero-config GitHub Marketplace Action.</p>
          </div>
          <div class="quickstart-grid">
            <article class="code-card">
              <div class="code-card-head">
                <div>
                  <h3>1. Run Local CLI Scan</h3>
                  <p>Free forever. Scans your repository locally in &lt; 3 seconds with zero code uploads.</p>
                </div>
                <button
                  type="button"
                  class="btn-secondary btn-sm"
                  data-action="copy-text"
                  data-copy-target="qs-cli-code"
                >Copy CLI</button>
              </div>
              <pre class="qs-pre"><code id="qs-cli-code">${escapeHtml(CLI_QUICKSTART_SNIPPET)}</code></pre>
              <div class="qs-note">
                Optional flags: <code>--verify-registry</code> (checks npm/PyPI package existence by name only), <code>--format sarif</code>, <code>--fail-on high</code>, or <code>npx agentguard-ci init</code>.
              </div>
            </article>

            <article class="code-card">
              <div class="code-card-head">
                <div>
                  <h3>2. Add GitHub Marketplace Action</h3>
                  <p>Posts a single sticky PR comment and enforces SHA pinning &amp; least-privilege permissions.</p>
                </div>
                <button
                  type="button"
                  class="btn-secondary btn-sm"
                  data-action="copy-text"
                  data-copy-target="qs-gha-code"
                >Copy YAML</button>
              </div>
              <pre class="qs-pre"><code id="qs-gha-code">${escapeHtml(GHA_QUICKSTART_SNIPPET)}</code></pre>
            </article>
          </div>
        </div>
      </section>

      <section id="rules" class="section" aria-labelledby="rules-heading">
        <div class="container">
          <div class="section-head">
            <div>
              <h2 id="rules-heading">Deterministic Rule Catalog (${rules.length} Rules)</h2>
              <p>Every rule uses pure AST, JSONC, YAML, or pattern matching — exact line numbers, redacted secret previews, and actionable fixes.</p>
            </div>
            <div class="catalog-filters">
              <label class="control-inline">
                <span>Category</span>
                <select id="rule-category-filter" aria-label="Filter rules by category">
                  <option value="all">All categories</option>
                  <option value="mcp">MCP &amp; Agent Rules</option>
                  <option value="github-actions">GitHub Actions</option>
                  <option value="secrets">Secrets</option>
                  <option value="dependencies">Dependencies</option>
                  <option value="license">License</option>
                </select>
              </label>
              <label class="control-inline">
                <span>Severity</span>
                <select id="rule-severity-filter" aria-label="Filter rules by severity">
                  <option value="all">All severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </label>
            </div>
          </div>
          <div id="rule-catalog-container">
            ${renderRuleCatalogHtml(rules)}
          </div>
        </div>
      </section>

      <section id="pricing" class="section pricing-section" aria-labelledby="pricing-heading">
        <div class="container">
          <div class="section-head">
            <h2 id="pricing-heading">Transparent Pricing — Free Public &amp; CLI Forever</h2>
            <p>Open-source MIT core stays free forever for local developers and public repositories. Private-org Pro plans activate March 1, 2027.</p>
          </div>

          <div class="pricing-grid">
            <article class="pricing-card pricing-free">
              <div class="pricing-tier-row">
                <h3>Free Forever</h3>
                <span class="tier-status tier-live">Live Now</span>
              </div>
              <div class="price-tag">$0<span>/month</span></div>
              <p class="pricing-desc">Full deterministic scanning for local development, browser audits, and public open-source repos.</p>
              <ul class="pricing-list">
                <li>All 12 core analyzers (<code>npx agentguard-ci scan</code>)</li>
                <li>100% client-side Browser Playground</li>
                <li>GitHub Action PR comments on <strong>public repos</strong></li>
                <li>Private repo warn-only evaluation</li>
              </ul>
              <a href="#playground" class="btn-primary">Run Browser Scan Now</a>
            </article>

            <article class="pricing-card">
              <div class="pricing-tier-row">
                <h3>Pro Team</h3>
                <span class="tier-status tier-upcoming">March 1, 2027</span>
              </div>
              <div class="price-tag">$19<span>/month</span></div>
              <p class="pricing-desc">Merge-blocking CI guardrails and GitHub Code Scanning compliance for private team repositories.</p>
              <ul class="pricing-list">
                <li>Everything in Free Forever</li>
                <li>CI merge-blocking on <strong>private repos</strong></li>
                <li>SARIF 2.1.0 GitHub Security Tab upload</li>
                <li>Custom <code>.agentguard.json</code> org policy overrides</li>
              </ul>
              <a
                href="https://github.com/ahmedwalidd09/agentguard/discussions"
                target="_blank"
                rel="noopener noreferrer"
                class="btn-early-access"
              >Launching March 1, 2027 — Join Private-Repo Early Access</a>
            </article>

            <article class="pricing-card">
              <div class="pricing-tier-row">
                <h3>Pro Org</h3>
                <span class="tier-status tier-upcoming">March 1, 2027</span>
              </div>
              <div class="price-tag">$49<span>/month</span></div>
              <p class="pricing-desc">Organization-wide policy packs, automated drift notifications, and multi-repo governance.</p>
              <ul class="pricing-list">
                <li>Everything in Pro Team</li>
                <li>Unlimited private org repositories</li>
                <li>Automated Slack / Discord / webhook drift alerts</li>
                <li>Graceful CI fail-open license validation</li>
              </ul>
              <a
                href="https://github.com/ahmedwalidd09/agentguard/discussions"
                target="_blank"
                rel="noopener noreferrer"
                class="btn-early-access"
              >Launching March 1, 2027 — Join Private-Repo Early Access</a>
            </article>
          </div>
        </div>
      </section>
    </main>

    <footer class="site-footer">
      <div class="container footer-inner">
        <div>
          <strong>AgentGuard (<code>agentguard-ci</code>)</strong> — MIT Licensed · 100% Deterministic · Zero Telemetry
        </div>
        <div class="footer-links">
          <a href="#playground">Playground</a>
          <a href="#rules">Rules</a>
          <a href="#quick-start">Quick Start</a>
          <a href="#pricing">Pricing</a>
          <a href="https://github.com/ahmedwalidd09/agentguard" target="_blank" rel="noopener noreferrer">GitHub</a>
        </div>
      </div>
    </footer>
  `;
}
