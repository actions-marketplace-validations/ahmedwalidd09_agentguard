import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { generatePinnedDiff, scanFiles } from '../src/index.js';

describe('Analyzer #2 — ActionLock GitHub Actions Supply-Chain Guard', () => {
  describe('AG-GHA-001: Mutable action references', () => {
    it('flags unpinned third-party tags/branches and ignores SHA-pinned, local, and trusted actions', () => {
      const workflow = [
        'name: Build',
        'on: push',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  test:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@v4',
        '      - uses: actions/setup-node@1e60f620b9541d16bece96c5465dc8ee9832be0b # v4.0.3',
        '      - uses: ./local-action',
        '      - uses: docker://alpine:3.20',
        '      - uses: custom-org/private-helper@main',
        '      - uses: trusted-org/deploy-tool@v2',
      ].join('\n');

      const report = scanFiles(
        [{ path: '.github/workflows/build.yml', content: workflow }],
        {
          policy: {
            trustedActions: ['trusted-org/*'],
          },
        },
      );

      const gha001 = report.findings.filter((f) => f.ruleId === 'AG-GHA-001');
      expect(gha001).toHaveLength(2);
      expect(gha001[0]).toMatchObject({
        ruleId: 'AG-GHA-001',
        severity: 'high',
        line: 9,
      });
      expect(gha001[0]?.message).toContain('actions/checkout@v4');
      expect(gha001[1]).toMatchObject({
        ruleId: 'AG-GHA-001',
        severity: 'high',
        line: 13,
      });
      expect(gha001[1]?.message).toContain('custom-org/private-helper@main');
    });

    it('flags unpinned reusable workflow calls at job level', () => {
      const workflow = [
        'name: Reusable',
        'on: push',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  call-ci:',
        '    uses: org/shared-workflows/.github/workflows/ci.yml@main',
      ].join('\n');

      const report = scanFiles([{ path: '.github/workflows/reusable.yaml', content: workflow }]);
      const gha001 = report.findings.filter((f) => f.ruleId === 'AG-GHA-001');
      expect(gha001).toHaveLength(1);
      expect(gha001[0]?.line).toBe(7);
    });
  });

  describe('AG-GHA-002: pull_request_target checkout & untrusted PR script injection', () => {
    it('flags pull_request_target checking out untrusted PR head refs and inline PR title/body/head.ref in run:', () => {
      const workflow = [
        'name: PR Target Unsafe',
        'on:',
        '  pull_request_target:',
        '    types: [opened, synchronize]',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  review:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
        '        with:',
        '          ref: ${{ github.event.pull_request.head.sha }}',
        '      - name: Echo PR metadata',
        '        run: |',
        '          echo "Title: ${{ github.event.pull_request.title }}"',
        '          echo "Body: ${{ github.event.pull_request.body }}"',
        '          echo "Branch: ${{ github.event.pull_request.head.ref }}"',
      ].join('\n');

      const report = scanFiles([{ path: '.github/workflows/pr-target.yml', content: workflow }]);
      const gha002 = report.findings.filter((f) => f.ruleId === 'AG-GHA-002');
      expect(gha002).toHaveLength(4);
      expect(gha002.every((f) => f.severity === 'critical')).toBe(true);
      expect(gha002.map((f) => f.line)).toEqual([13, 16, 17, 18]);
    });

    it('does not flag checking out head.sha on standard pull_request trigger', () => {
      const workflow = [
        'name: Safe PR',
        'on: pull_request',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  build:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
        '        with:',
        '          ref: ${{ github.event.pull_request.head.sha }}',
      ].join('\n');

      const report = scanFiles([{ path: '.github/workflows/pr.yml', content: workflow }]);
      expect(report.findings).toHaveLength(0);
    });
  });

  describe('AG-GHA-003: Missing or write-all permissions', () => {
    it('flags missing permissions block and permissions: write-all', () => {
      const missingPerms = [
        'name: No Perms',
        'on: push',
        'jobs:',
        '  build:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
      ].join('\n');

      const writeAllPerms = [
        'name: Write All',
        'on: push',
        'permissions: write-all',
        'jobs:',
        '  build:',
        '    runs-on: ubuntu-latest',
        '    permissions: write-all',
        '    steps:',
        '      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
      ].join('\n');

      const missingReport = scanFiles([
        { path: '.github/workflows/missing.yml', content: missingPerms },
      ]);
      expect(missingReport.findings.filter((f) => f.ruleId === 'AG-GHA-003')).toHaveLength(1);

      const writeAllReport = scanFiles([
        { path: '.github/workflows/writeall.yml', content: writeAllPerms },
      ]);
      expect(writeAllReport.findings.filter((f) => f.ruleId === 'AG-GHA-003')).toHaveLength(2);
    });

    it('passes when every job specifies explicit least-privilege permissions', () => {
      const jobPermsOnly = [
        'name: Job Perms',
        'on: push',
        'jobs:',
        '  build:',
        '    runs-on: ubuntu-latest',
        '    permissions:',
        '      contents: read',
        '    steps:',
        '      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
      ].join('\n');

      const report = scanFiles([{ path: '.github/workflows/jobperms.yml', content: jobPermsOnly }]);
      expect(report.findings).toHaveLength(0);
    });
  });

  describe('AG-GHA-004: Secrets interpolated directly into run: or curl URLs', () => {
    it('flags secrets in run: and curl URLs, while allowing env: bindings and action with: inputs', () => {
      const workflow = [
        'name: Secrets Check',
        'on: push',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  deploy:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
        '        with:',
        '          token: ${{ secrets.GITHUB_TOKEN }}',
        '      - name: Safe env binding',
        '        env:',
        '          API_KEY: ${{ secrets.API_KEY }}',
        '        run: echo "bound safely"',
        '      - name: Unsafe run interpolation',
        '        run: |',
        '          curl -s "https://api.example.com/hook?token=${{ secrets.DEPLOY_TOKEN }}"',
        '      - name: Unsafe curl URL in action input',
        '        uses: ./local-webhook',
        '        with:',
        '          url: https://hooks.example.com/notify?key=${{ secrets.HOOK_KEY }}',
      ].join('\n');

      const report = scanFiles([{ path: '.github/workflows/secrets.yml', content: workflow }]);
      const gha004 = report.findings.filter((f) => f.ruleId === 'AG-GHA-004');
      expect(gha004).toHaveLength(2);
      expect(gha004[0]).toMatchObject({ ruleId: 'AG-GHA-004', severity: 'medium', line: 18 });
      expect(gha004[1]).toMatchObject({ ruleId: 'AG-GHA-004', severity: 'medium', line: 22 });
    });
  });

  describe('generatePinnedDiff helper', () => {
    it('generates deterministic unified diffs with resolved SHAs and placeholder preview', () => {
      const workflow = [
        'name: CI',
        'on: push',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  test:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@v4',
        '      - uses: "actions/setup-node@v4"',
        '      - uses: ./local-step',
      ].join('\n');

      const sha = '11bd71901bbe5b1630ceea73d27597364c9af683';
      const resolved = generatePinnedDiff('.github/workflows/ci.yml', workflow, {
        'actions/checkout@v4': sha,
      });

      expect(resolved.changed).toBe(true);
      expect(resolved.replacements).toHaveLength(1);
      expect(resolved.diff).toContain('--- a/.github/workflows/ci.yml');
      expect(resolved.diff).toContain('+++ b/.github/workflows/ci.yml');
      expect(resolved.diff).toContain(`+      - uses: actions/checkout@${sha} # v4`);
      expect(resolved.patchedContent).toContain(`uses: actions/checkout@${sha} # v4`);
      // Unresolved action stays intact when lookup map is passed
      expect(resolved.patchedContent).toContain('uses: "actions/setup-node@v4"');

      // Preview mode without lookup map generates placeholder diffs for all mutable third-party actions
      const preview = generatePinnedDiff('.github/workflows/ci.yml', workflow);
      expect(preview.changed).toBe(true);
      expect(preview.replacements).toHaveLength(2);
      expect(preview.diff).toContain('actions/checkout@<40-char-commit-sha> # v4');
      expect(preview.diff).toContain('"actions/setup-node@<40-char-commit-sha>" # v4');
    });

    it('returns changed=false when all actions are already SHA-pinned', () => {
      const ciPath = resolve(process.cwd(), '.github/workflows/ci.yml');
      const ciContent = readFileSync(ciPath, 'utf8');
      const result = generatePinnedDiff('.github/workflows/ci.yml', ciContent);
      expect(result.changed).toBe(false);
      expect(result.diff).toBe('');
      expect(result.replacements).toHaveLength(0);
    });
  });

  describe('Dogfooding real clean workflows', () => {
    it('produces zero findings against this repository .github/workflows/ci.yml', () => {
      const ciPath = resolve(process.cwd(), '.github/workflows/ci.yml');
      const ciContent = readFileSync(ciPath, 'utf8');
      const report = scanFiles([{ path: '.github/workflows/ci.yml', content: ciContent }]);
      expect(report.findings).toHaveLength(0);
      expect(report.summary.passed).toBe(true);
    });
  });
});
