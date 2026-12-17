import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  collectRepositoryFiles,
  createPublicRegistryVerifier,
  runCli,
} from '../src/index.js';

const tempDirs: string[] = [];

function makeTempRepo(): string {
  const dir = mkdtempSync(join(tmpdir(), 'agentguard-cli-test-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('CLI fsScanner, registryCheck & commands (packages/cli)', () => {
  it('honors .gitignore (with negations) and .agentguardignore, skipping node_modules, .git, and binaries', () => {
    const repo = makeTempRepo();
    const secretVal = ['ghp', 'A9bC8dE7fG6hI5jK4lM3nO2pQ1rS0tU9vW8x'].join('_');

    writeFileSync(join(repo, '.gitignore'), 'ignored-dir/\n.env\n!.env.example\n*.log\n', 'utf8');
    writeFileSync(join(repo, '.agentguardignore'), 'custom-skip.json\n', 'utf8');

    mkdirSync(join(repo, 'node_modules', 'evil'), { recursive: true });
    writeFileSync(join(repo, 'node_modules', 'evil', 'package.json'), '{"name":"evil"}', 'utf8');

    mkdirSync(join(repo, '.git'), { recursive: true });
    writeFileSync(join(repo, '.git', 'config'), '[core]\n', 'utf8');

    mkdirSync(join(repo, 'ignored-dir'), { recursive: true });
    writeFileSync(join(repo, 'ignored-dir', 'secret.txt'), secretVal, 'utf8');

    writeFileSync(join(repo, '.env'), `GITHUB_TOKEN=${secretVal}\n`, 'utf8');
    writeFileSync(join(repo, '.env.example'), 'GITHUB_TOKEN=\n', 'utf8');
    writeFileSync(join(repo, 'debug.log'), 'log line\n', 'utf8');
    writeFileSync(join(repo, 'custom-skip.json'), '{"skip":true}\n', 'utf8');
    writeFileSync(join(repo, 'logo.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01]));
    writeFileSync(join(repo, 'binary.dat'), Buffer.from([0x41, 0x00, 0x42, 0x43]));
    writeFileSync(join(repo, 'package.json'), '{"name":"demo","license":"MIT"}\n', 'utf8');

    const collected = collectRepositoryFiles(repo);
    const paths = collected.files.map((f) => f.path);

    expect(paths).toContain('package.json');
    expect(paths).toContain('.env.example');
    expect(paths).not.toContain('.env');
    expect(paths).not.toContain('debug.log');
    expect(paths).not.toContain('custom-skip.json');
    expect(paths).not.toContain('logo.png');
    expect(paths).not.toContain('binary.dat');
    expect(paths.some((p) => p.split('/').includes('node_modules'))).toBe(false);
    expect(paths.some((p) => p === '.git' || p.startsWith('.git/'))).toBe(false);
    expect(paths.some((p) => p.startsWith('ignored-dir/'))).toBe(false);
  });

  it('verifies npm and PyPI package existence sending only package names and failing open on errors', async () => {
    const requestedUrls: string[] = [];
    const verifier = createPublicRegistryVerifier({
      minIntervalMs: 0,
      fetchFn: async (url, init) => {
        requestedUrls.push(`${init.method} ${url}`);
        if (url.endsWith('/%40scope%2Freal-pkg') || url.endsWith('/requests/json')) {
          return { ok: true, status: 200 };
        }
        if (url.endsWith('/hallucinated-ai-pkg')) {
          return { ok: false, status: 404 };
        }
        if (url.endsWith('/method-not-allowed') && init.method === 'HEAD') {
          return { ok: false, status: 405 };
        }
        if (url.endsWith('/method-not-allowed') && init.method === 'GET') {
          return { ok: true, status: 200 };
        }
        return { ok: false, status: 503 };
      },
    });

    const scoped = await verifier({ ecosystem: 'npm', name: '@scope/real-pkg', file: 'package.json', line: 1 });
    expect(scoped).toEqual({ exists: true });

    const missing = await verifier({ ecosystem: 'npm', name: 'hallucinated-ai-pkg', file: 'package.json', line: 2 });
    expect(missing).toEqual({ exists: false });

    const pypiOk = await verifier({ ecosystem: 'pypi', name: 'requests', file: 'requirements.txt', line: 1 });
    expect(pypiOk).toEqual({ exists: true });

    const fallbackGet = await verifier({ ecosystem: 'npm', name: 'method-not-allowed', file: 'package.json', line: 3 });
    expect(fallbackGet).toEqual({ exists: true });

    const rateOrServerErr = await verifier({ ecosystem: 'npm', name: 'transient-503', file: 'package.json', line: 4 });
    expect(rateOrServerErr.exists).toBe(true);
    expect(rateOrServerErr.error).toContain('503');

    expect(requestedUrls).toContain('HEAD https://registry.npmjs.org/%40scope%2Freal-pkg');
    expect(requestedUrls).toContain('HEAD https://pypi.org/pypi/requests/json');
    expect(requestedUrls).toContain('GET https://registry.npmjs.org/method-not-allowed');
  });

  it('supports init, rules, scan formats, fail-on thresholds, and Pro gating for sarif', async () => {
    const repo = makeTempRepo();
    const out: string[] = [];
    const err: string[] = [];

    // 1. init creates .agentguard.json and refuses overwrite without --force
    const initCode1 = await runCli(['init', repo], {
      stdout: (m) => out.push(m),
      stderr: (m) => err.push(m),
    });
    expect(initCode1).toBe(0);
    const configContent = JSON.parse(readFileSync(join(repo, '.agentguard.json'), 'utf8')) as {
      failOn: string;
    };
    expect(configContent.failOn).toBe('high');

    const initCode2 = await runCli(['init', repo], {
      stdout: (m) => out.push(m),
      stderr: (m) => err.push(m),
    });
    expect(initCode2).toBe(2);

    // 2. rules lists all 12 rules in json
    const rulesOut: string[] = [];
    const rulesCode = await runCli(['rules', '--format', 'json'], {
      stdout: (m) => rulesOut.push(m),
      stderr: (m) => err.push(m),
    });
    expect(rulesCode).toBe(0);
    const rulesJson = JSON.parse(rulesOut.join('\n')) as Array<{ id: string }>;
    expect(rulesJson.length).toBeGreaterThanOrEqual(12);

    // 3. Create workflow with medium + high findings
    mkdirSync(join(repo, '.github', 'workflows'), { recursive: true });
    writeFileSync(
      join(repo, '.github', 'workflows', 'ci.yml'),
      [
        'name: CI',
        'on: push',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  build:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@v4',
      ].join('\n'),
      'utf8',
    );

    // High finding breaches --fail-on high (exit 1)
    const jsonOut: string[] = [];
    const failHighCode = await runCli(['scan', repo, '--format', 'json', '--fail-on', 'high'], {
      stdout: (m) => jsonOut.push(m),
      stderr: (m) => err.push(m),
    });
    expect(failHighCode).toBe(1);
    const report = JSON.parse(jsonOut.join('\n')) as {
      summary: { high: number; passed: boolean };
    };
    expect(report.summary.high).toBeGreaterThanOrEqual(1);
    expect(report.summary.passed).toBe(false);

    // --fail-on critical passes (exit 0) when only high findings exist
    const passCritCode = await runCli(
      ['scan', repo, '--format', 'markdown', '--fail-on', 'critical'],
      {
        stdout: (m) => out.push(m),
        stderr: (m) => err.push(m),
      },
    );
    expect(passCritCode).toBe(0);

    // 4. --format sarif requires AGENTGUARD_LICENSE_KEY; unlocks with valid mocked Polar key
    const sarifBlockedErr: string[] = [];
    const sarifNoKeyCode = await runCli(['scan', repo, '--format', 'sarif'], {
      env: {},
      stdout: () => {},
      stderr: (m) => sarifBlockedErr.push(m),
    });
    expect(sarifNoKeyCode).toBe(2);
    expect(sarifBlockedErr.join('\n')).toContain('Pro license required');

    const sarifOut: string[] = [];
    const sarifWithKeyCode = await runCli(['scan', repo, '--format', 'sarif'], {
      env: { AGENTGUARD_LICENSE_KEY: 'PRO_VALID_KEY_1234' },
      stdout: (m) => sarifOut.push(m),
      stderr: (m) => err.push(m),
      licenseFetchFn: async () => ({
        ok: true,
        status: 200,
        json: async () => ({ status: 'granted', display_key: '****-1234' }),
      }),
    });
    expect(sarifWithKeyCode).toBe(1); // high finding still fails default fail-on=high
    const sarifParsed = JSON.parse(sarifOut.join('\n')) as { version: string };
    expect(sarifParsed.version).toBe('2.1.0');
  });

  it('catches hallucinated packages via --verify-registry and exits 1', async () => {
    const repo = makeTempRepo();
    writeFileSync(
      join(repo, 'package.json'),
      JSON.stringify({
        name: 'slop-test',
        license: 'MIT',
        dependencies: {
          'nonexistent-slopsquat-pkg-xyz': '^1.0.0',
        },
      }),
      'utf8',
    );

    const out: string[] = [];
    const code = await runCli(['scan', repo, '--verify-registry', '--format', 'json'], {
      stdout: (m) => out.push(m),
      stderr: () => {},
      registryMinIntervalMs: 0,
      registryFetchFn: async () => ({ ok: false, status: 404 }),
    });

    expect(code).toBe(1);
    const report = JSON.parse(out.join('\n')) as {
      findings: Array<{ ruleId: string; message: string }>;
    };
    expect(report.findings.some((f) => f.ruleId === 'AG-DEP-001')).toBe(true);
    expect(report.findings[0]?.message).toContain('nonexistent-slopsquat-pkg-xyz');
  });
});
