import {
  getRegisteredRules,
  type AnalyzerCategory,
  type Severity,
  type VirtualFile,
} from '@agentguard/core';
import {
  filterRulesCatalog,
  runPlaygroundScan,
  type ExportFormat,
  type PlaygroundScanResult,
} from './playgroundEngine';
import { getPlaygroundPresets, inferVirtualPath, type PresetId } from './presets';
import {
  renderAnnotatedSourceHtml,
  renderAppShellHtml,
  renderExportPreviewHtml,
  renderFileTabsHtml,
  renderFindingsHtml,
  renderRuleCatalogHtml,
  type EditorMode,
  type PlaygroundViewState,
  type ResultsTab,
} from './renderers';

const CLEAN_BASELINE_FILES: readonly VirtualFile[] = [
  {
    path: '.cursor/mcp.json',
    content: JSON.stringify(
      {
        mcpServers: {
          github: {
            command: 'npx',
            args: ['-y', '@modelcontextprotocol/server-github@1.0.0'],
            env: {
              GITHUB_TOKEN: '${GITHUB_TOKEN}',
            },
          },
        },
      },
      null,
      2,
    ),
  },
];

function copyTextToClipboard(text: string): Promise<boolean> {
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    return navigator.clipboard.writeText(text).then(
      () => true,
      () => false,
    );
  }
  return Promise.resolve(false);
}

function downloadTextFile(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

function flashButtonLabel(button: HTMLButtonElement, temporaryText: string): void {
  const original = button.dataset.originalLabel ?? button.textContent ?? '';
  button.dataset.originalLabel = original;
  button.textContent = temporaryText;
  window.setTimeout(() => {
    button.textContent = original;
  }, 1400);
}

export function createInitialViewState(): PlaygroundViewState {
  const presets = getPlaygroundPresets();
  const defaultPreset = presets[0];
  return {
    files: defaultPreset ? [...defaultPreset.files] : [...CLEAN_BASELINE_FILES],
    activeFileIndex: 0,
    activePresetId: defaultPreset ? defaultPreset.id : 'clean',
    failOn: 'high',
    editorMode: 'edit',
    resultsTab: 'findings',
    ruleCategoryFilter: 'all',
    ruleSeverityFilter: 'all',
  };
}

export function mountAgentGuardApp(root: HTMLElement): void {
  const presets = getPlaygroundPresets();
  const allRules = getRegisteredRules();

  let state: PlaygroundViewState = createInitialViewState();
  let lastScan: PlaygroundScanResult = runPlaygroundScan(state.files, state.failOn);

  root.innerHTML = renderAppShellHtml(presets, allRules, state, lastScan);

  function getActiveFile(): VirtualFile {
    return state.files[state.activeFileIndex] ?? state.files[0] ?? {
      path: '.cursor/mcp.json',
      content: '',
    };
  }

  function refreshScanAndResults(syncTextarea = false): void {
    lastScan = runPlaygroundScan(state.files, state.failOn);
    const activeFile = getActiveFile();

    const fileTabsEl = root.querySelector<HTMLElement>('#file-tabs');
    if (fileTabsEl) {
      fileTabsEl.innerHTML =
        renderFileTabsHtml(state.files, state.activeFileIndex, lastScan) +
        '<button type="button" class="add-file-btn" data-action="add-file">+ Add File</button>';
    }

    const pathInput = root.querySelector<HTMLInputElement>('#active-file-path');
    if (pathInput && pathInput.value !== activeFile.path) {
      pathInput.value = activeFile.path;
    }

    const textarea = root.querySelector<HTMLTextAreaElement>('#source-textarea');
    if (textarea) {
      if (syncTextarea) {
        textarea.value = activeFile.content;
      }
      textarea.classList.toggle('is-hidden', state.editorMode !== 'edit');
      textarea.setAttribute('aria-label', `Source content for ${activeFile.path}`);
    }

    const inspectorWrap = root.querySelector<HTMLElement>('#line-inspector-wrap');
    if (inspectorWrap) {
      inspectorWrap.innerHTML = renderAnnotatedSourceHtml(
        activeFile,
        lastScan.report.findings,
        state.activeLine,
      );
      inspectorWrap.classList.toggle('is-hidden', state.editorMode !== 'inspect');
    }

    const summaryBar = root.querySelector<HTMLElement>('#summary-bar');
    if (summaryBar) {
      const { summary } = lastScan.report;
      const statusClass = summary.passed ? 'status-pass' : 'status-fail';
      const statusText = summary.passed ? 'PASSED' : 'ACTION REQUIRED';
      summaryBar.innerHTML = `
        <span class="status-pill ${statusClass}">${statusText}</span>
        <span class="summary-stat"><strong>${summary.total}</strong> findings</span>
        <span class="summary-stat sev-txt-critical">${summary.critical} crit</span>
        <span class="summary-stat sev-txt-high">${summary.high} high</span>
        <span class="summary-stat sev-txt-medium">${summary.medium} med</span>
        <span class="summary-stat sev-txt-low">${summary.low} low</span>
        <span class="summary-stat">${lastScan.report.durationMs}ms</span>
      `;
    }

    const resultsBody = root.querySelector<HTMLElement>('#results-body');
    if (resultsBody) {
      resultsBody.innerHTML =
        state.resultsTab === 'findings'
          ? renderFindingsHtml(lastScan)
          : renderExportPreviewHtml(state.resultsTab, lastScan);
    }

    root.querySelectorAll<HTMLButtonElement>('[data-action="set-editor-mode"]').forEach((btn) => {
      btn.classList.toggle('is-active', btn.dataset.mode === state.editorMode);
    });
    root.querySelectorAll<HTMLButtonElement>('[data-action="set-results-tab"]').forEach((btn) => {
      btn.classList.toggle('is-active', btn.dataset.tab === state.resultsTab);
    });
    root.querySelectorAll<HTMLButtonElement>('[data-action="load-preset"]').forEach((btn) => {
      btn.classList.toggle('is-active', btn.dataset.preset === state.activePresetId);
    });
    const cleanBtn = root.querySelector<HTMLButtonElement>('[data-action="load-clean"]');
    if (cleanBtn) {
      cleanBtn.classList.toggle('is-active', state.activePresetId === 'clean');
    }
  }

  function updateRuleCatalog(): void {
    const container = root.querySelector<HTMLElement>('#rule-catalog-container');
    if (!container) return;
    const category = state.ruleCategoryFilter as AnalyzerCategory | 'all';
    const severity = state.ruleSeverityFilter as Severity | 'all';
    container.innerHTML = renderRuleCatalogHtml(filterRulesCatalog(category, severity));
  }

  async function ingestBrowserFiles(fileList: FileList | null): Promise<void> {
    if (!fileList || fileList.length === 0) return;
    const loaded: VirtualFile[] = [];
    for (const file of Array.from(fileList)) {
      const content = await file.text();
      const virtualPath = inferVirtualPath(file.name, content);
      loaded.push({ path: virtualPath, content });
    }
    if (loaded.length === 0) return;
    state = {
      ...state,
      files: loaded,
      activeFileIndex: 0,
      activePresetId: 'custom',
      activeLine: undefined,
    };
    refreshScanAndResults(true);
  }

  root.addEventListener('input', (event) => {
    const target = event.target as HTMLElement | null;
    if (!target) return;

    if (target.id === 'source-textarea') {
      const textarea = target as HTMLTextAreaElement;
      const nextFiles = state.files.map((f, idx) =>
        idx === state.activeFileIndex ? { ...f, content: textarea.value } : f,
      );
      state = {
        ...state,
        files: nextFiles,
        activePresetId: 'custom',
        activeLine: undefined,
      };
      refreshScanAndResults(false);
    } else if (target.id === 'active-file-path') {
      const input = target as HTMLInputElement;
      const nextPath = input.value.trim() || 'untitled.txt';
      const nextFiles = state.files.map((f, idx) =>
        idx === state.activeFileIndex ? { ...f, path: nextPath } : f,
      );
      state = {
        ...state,
        files: nextFiles,
        activePresetId: 'custom',
      };
      refreshScanAndResults(false);
    }
  });

  root.addEventListener('change', (event) => {
    const target = event.target as HTMLElement | null;
    if (!target) return;

    if (target.id === 'fail-on-select') {
      const select = target as HTMLSelectElement;
      state = { ...state, failOn: select.value as Severity };
      refreshScanAndResults(false);
    } else if (target.id === 'file-upload-input') {
      const input = target as HTMLInputElement;
      void ingestBrowserFiles(input.files);
      input.value = '';
    } else if (target.id === 'rule-category-filter') {
      state = { ...state, ruleCategoryFilter: (target as HTMLSelectElement).value };
      updateRuleCatalog();
    } else if (target.id === 'rule-severity-filter') {
      state = { ...state, ruleSeverityFilter: (target as HTMLSelectElement).value };
      updateRuleCatalog();
    }
  });

  root.addEventListener('click', (event) => {
    const target = (event.target as HTMLElement | null)?.closest<HTMLElement>('[data-action]');
    if (!target) return;

    const action = target.dataset.action;
    if (action === 'load-preset') {
      const presetId = target.dataset.preset as PresetId | undefined;
      const preset = presets.find((p) => p.id === presetId);
      if (!preset) return;
      state = {
        ...state,
        files: [...preset.files],
        activeFileIndex: 0,
        activePresetId: preset.id,
        activeLine: undefined,
        resultsTab: 'findings',
      };
      refreshScanAndResults(true);
    } else if (action === 'load-clean') {
      state = {
        ...state,
        files: [...CLEAN_BASELINE_FILES],
        activeFileIndex: 0,
        activePresetId: 'clean',
        activeLine: undefined,
        resultsTab: 'findings',
      };
      refreshScanAndResults(true);
    } else if (action === 'select-file') {
      const index = Number(target.dataset.index);
      if (!Number.isInteger(index) || index < 0 || index >= state.files.length) return;
      state = {
        ...state,
        activeFileIndex: index,
        activeLine: undefined,
      };
      refreshScanAndResults(true);
    } else if (action === 'remove-file') {
      const index = Number(target.dataset.index);
      if (state.files.length <= 1 || !Number.isInteger(index)) return;
      const nextFiles = state.files.filter((_, i) => i !== index);
      const nextIndex = Math.min(state.activeFileIndex, nextFiles.length - 1);
      state = {
        ...state,
        files: nextFiles,
        activeFileIndex: nextIndex,
        activePresetId: 'custom',
        activeLine: undefined,
      };
      refreshScanAndResults(true);
    } else if (action === 'add-file') {
      const newIndex = state.files.length;
      const nextFiles = [
        ...state.files,
        {
          path: `AGENTS.md`,
          content: '# Agent Instructions\nFollow repository TypeScript conventions.\n',
        },
      ];
      state = {
        ...state,
        files: nextFiles,
        activeFileIndex: newIndex,
        activePresetId: 'custom',
        activeLine: undefined,
      };
      refreshScanAndResults(true);
    } else if (action === 'set-editor-mode') {
      const mode = target.dataset.mode as EditorMode;
      if (mode !== 'edit' && mode !== 'inspect') return;
      state = { ...state, editorMode: mode };
      refreshScanAndResults(false);
    } else if (action === 'set-results-tab') {
      const tab = target.dataset.tab as ResultsTab;
      state = { ...state, resultsTab: tab };
      refreshScanAndResults(false);
    } else if (action === 'jump-line') {
      const file = target.dataset.file;
      const line = Number(target.dataset.line);
      const fileIndex = state.files.findIndex((f) => f.path === file);
      state = {
        ...state,
        activeFileIndex: fileIndex >= 0 ? fileIndex : state.activeFileIndex,
        editorMode: 'inspect',
        activeLine: Number.isInteger(line) ? line : undefined,
      };
      refreshScanAndResults(true);
      const lineEl = root.querySelector<HTMLElement>(`.code-line[data-line="${line}"]`);
      lineEl?.scrollIntoView({ block: 'center', behavior: 'smooth' });
    } else if (action === 'copy-text') {
      const copyTargetId = target.dataset.copyTarget;
      const el = copyTargetId ? root.querySelector<HTMLElement>(`#${copyTargetId}`) : null;
      const text = el?.textContent ?? '';
      if (!text) return;
      void copyTextToClipboard(text).then((ok) => {
        if (ok && target instanceof HTMLButtonElement) {
          flashButtonLabel(target, 'Copied!');
        }
      });
    } else if (action === 'copy-export') {
      const format = target.dataset.format as ExportFormat;
      const text = lastScan.exports[format];
      void copyTextToClipboard(text).then((ok) => {
        if (ok && target instanceof HTMLButtonElement) {
          flashButtonLabel(target, 'Copied!');
        }
      });
    } else if (action === 'download-export') {
      const format = target.dataset.format as ExportFormat;
      const ext = target.dataset.ext ?? 'txt';
      const mime = format === 'markdown' ? 'text/markdown;charset=utf-8' : 'application/json;charset=utf-8';
      downloadTextFile(`agentguard-report.${ext}`, lastScan.exports[format], mime);
    }
  });

  const dropzone = root.querySelector<HTMLElement>('#dropzone');
  const workbench = root.querySelector<HTMLElement>('.workbench');
  const dropTargets = [dropzone, workbench].filter((el): el is HTMLElement => el !== null);

  for (const dz of dropTargets) {
    dz.addEventListener('dragover', (event) => {
      event.preventDefault();
      dropzone?.classList.add('is-dragover');
    });
    dz.addEventListener('dragleave', () => {
      dropzone?.classList.remove('is-dragover');
    });
    dz.addEventListener('drop', (event) => {
      event.preventDefault();
      dropzone?.classList.remove('is-dragover');
      void ingestBrowserFiles(event.dataTransfer?.files ?? null);
    });
  }
}
