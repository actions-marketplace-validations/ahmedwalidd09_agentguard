import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  AGENTGUARD_STICKY_MARKER,
  runAction,
  upsertStickyPrComment,
  type GitHubFetchFn,
} from '../src/index.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'agentguard-action-test-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe('GitHub Marketplace Action (apps/action)', () => {
  it('creates a sticky PR comment when none exists and updates it without spamming duplicates', async () => {
    const calls: Array<{ method: string; url: string; body?: string }> = [];

    const createFetch: GitHubFetchFn = async (url, init) => {
      calls.push({ method: init.method, url, body: init.body });
      if (init.method === 'GET') {
        return {
          ok: true,
          status: 200,
          json: async () => [{ id: 101, body: 'Unrelated reviewer comment' }],
          text: async () => '[]',
        };
      }
      return {
        ok: true,
        status: 201,
        json: async () => ({ id: 555 }),
        text: async () => '{"id":555}',
      };
    };

    const created = await upsertStickyPrComment({
      owner: 'agentguard-ci',
      repo: 'demo',
      prNumber: 7,
      token: 'gh-test-token',
      body: `<!-- ${AGENTGUARD_STICKY_MARKER} -->\nHello`,
      fetchFn: createFetch,
    });

    expect(created).toEqual({ action: 'created', commentId: 555 });
    expect(calls[1]?.method).toBe('POST');

    const patchCalls: Array<{ method: string; url: string; body?: string }> = [];
    const updateFetch: GitHubFetchFn = async (url, init) => {
      patchCalls.push({ method: init.method, url, body: init.body });
      if (init.method === 'GET') {
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: 101, body: 'Other comment' },
            { id: 555, body: `<!-- ${AGENTGUARD_STICKY_MARKER} -->\nOld report` },
          ],
          text: async () => '[]',
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({ id: 555 }),
        text: async () => '{"id":555}',
      };
    };

    const updated = await upsertStickyPrComment({
      owner: 'agentguard-ci',
      repo: 'demo',
      prNumber: 7,
      token: 'gh-test-token',
      body: `<!-- ${AGENTGUARD_STICKY_MARKER} -->\nUpdated report`,
      fetchFn: updateFetch,
    });

    expect(updated).toEqual({ action: 'updated', commentId: 555 });
    expect(patchCalls).toHaveLength(2);
    expect(patchCalls[1]?.method).toBe('PATCH');
    expect(patchCalls[1]?.url).toContain('/issues/comments/555');
  });

  it('runs free on public repo PRs, posts Checked by AgentGuard comment, and blocks on high findings', async () => {
    const dir = makeTempDir();
    const eventPath = join(dir, 'event.json');
    const outputPath = join(dir, 'github_output.txt');
    const summaryPath = join(dir, 'github_summary.md');

    writeFileSync(
      eventPath,
      JSON.stringify({
        pull_request: { number: 12 },
        repository: { private: false, name: 'public-repo', owner: { login: 'acme' } },
      }),
      'utf8',
    );
    writeFileSync(
      join(dir, 'mcp.json'),
      JSON.stringify({
        mcpServers: {
          fetch: { command: 'npx', args: ['-y', 'mcp-server-fetch'] },
        },
      }),
      'utf8',
    );

    let postedBody = '';
    const result = await runAction({
      cwd: dir,
      env: {
        GITHUB_REPOSITORY: 'acme/public-repo',
        GITHUB_EVENT_PATH: eventPath,
        GITHUB_OUTPUT: outputPath,
        GITHUB_STEP_SUMMARY: summaryPath,
        'INPUT_GITHUB-TOKEN': 'gh-token',
        'INPUT_FAIL-ON': 'high',
      },
      githubFetchFn: async (_url, init) => {
        if (init.method === 'GET') {
          return { ok: true, status: 200, json: async () => [], text: async () => '[]' };
        }
        postedBody = init.body ?? '';
        return {
          ok: true,
          status: 201,
          json: async () => ({ id: 9001 }),
          text: async () => '{"id":9001}',
        };
      },
      log: () => {},
      warn: () => {},
      error: () => {},
    });

    expect(result.license.status).toBe('free-public');
    expect(result.exitCode).toBe(1);
    expect(result.commentResult.action).toBe('created');
    expect(postedBody).toContain('Checked by [AgentGuard]');
    expect(postedBody).toContain(AGENTGUARD_STICKY_MARKER);

    const outputTxt = readFileSync(outputPath, 'utf8');
    expect(outputTxt).toContain('passed=false');
    expect(outputTxt).toContain('license-status=free-public');
    expect(existsSync(summaryPath)).toBe(true);
  });

  it('enforces Free warn-only on private repos without key, and unlocks blocking + SARIF with Polar key (including fail-open)', async () => {
    const dir = makeTempDir();
    const eventPath = join(dir, 'event.json');
    mkdirSync(join(dir, '.github', 'workflows'), { recursive: true });
    writeFileSync(
      eventPath,
      JSON.stringify({
        pull_request: { number: 99 },
        repository: { private: true, name: 'secret-repo', owner: { login: 'corp' } },
      }),
      'utf8',
    );
    writeFileSync(
      join(dir, '.github', 'workflows', 'deploy.yml'),
      'name: Deploy\non: push\njobs:\n  d:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n',
      'utf8',
    );
    // Custom org policy override trying to silence AG-GHA-001 & AG-GHA-003
    writeFileSync(
      join(dir, '.agentguard.json'),
      JSON.stringify({ disabledRules: ['AG-GHA-001', 'AG-GHA-003'] }),
      'utf8',
    );

    let freeCommentBody = '';
    const freePrivateRes = await runAction({
      cwd: dir,
      env: {
        GITHUB_REPOSITORY: 'corp/secret-repo',
        GITHUB_EVENT_PATH: eventPath,
        'INPUT_GITHUB-TOKEN': 'gh-token',
        'INPUT_SARIF-FILE': 'out/agentguard.sarif',
      },
      githubFetchFn: async (_url, init) => {
        if (init.method === 'GET') {
          return { ok: true, status: 200, json: async () => [], text: async () => '[]' };
        }
        freeCommentBody = init.body ?? '';
        return { ok: true, status: 201, json: async () => ({ id: 1 }), text: async () => '{}' };
      },
      log: () => {},
      warn: () => {},
      error: () => {},
    });

    // Free warn-only on private repo: does NOT block CI, ignores org disabledRules, skips SARIF
    expect(freePrivateRes.license.status).toBe('missing');
    expect(freePrivateRes.exitCode).toBe(0);
    expect(freePrivateRes.report.summary.high).toBeGreaterThanOrEqual(1);
    expect(freePrivateRes.sarifWrittenPath).toBeUndefined();
    expect(existsSync(join(dir, 'out', 'agentguard.sarif'))).toBe(false);
    expect(freeCommentBody).toContain('Free Warn-Only Mode');

    // Now test Pro key with Polar API unreachable -> fail-open unlocks blocking, org policy, and SARIF!
    const proFailOpenRes = await runAction({
      cwd: dir,
      env: {
        GITHUB_REPOSITORY: 'corp/secret-repo',
        GITHUB_EVENT_PATH: eventPath,
        'INPUT_COMMENT-ON-PR': 'false',
        'INPUT_SARIF-FILE': 'out/agentguard.sarif',
        AGENTGUARD_LICENSE_KEY: 'PRO_KEY_999999',
      },
      licenseFetchFn: async () => {
        throw new Error('Polar timeout');
      },
      log: () => {},
      warn: () => {},
      error: () => {},
    });

    expect(proFailOpenRes.license.status).toBe('fail-open');
    expect(proFailOpenRes.sarifWrittenPath).toBe(join(dir, 'out', 'agentguard.sarif'));
    expect(existsSync(join(dir, 'out', 'agentguard.sarif'))).toBe(true);
    // Custom org policy disabled AG-GHA-001 & AG-GHA-003 so scan passes!
    expect(proFailOpenRes.report.summary.total).toBe(0);
    expect(proFailOpenRes.exitCode).toBe(0);
  });
});
