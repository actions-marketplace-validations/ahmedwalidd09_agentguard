import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { scanFiles } from '../src/index.js';

describe('Analyzer #3a — Secrets & Env Guard (AG-SEC-001)', () => {
  it('detects all supported real-looking secret classes and NEVER echoes raw secrets in findings', () => {
    // Construct synthetic test tokens dynamically so static repo scans do not trip on test fixtures
    const secrets = [
      ['GITHUB_PAT', ['ghp', 'A9bC8dE7fG6hI5jK4lM3nO2pQ1rS0tU9vW8x'].join('_')],
      ['GH_FINE', ['github_pat', '11ABCDEFG0123456789_abcdefghijklmnop'].join('_')],
      ['AWS_KEY', ['AKIA', 'IOSFODNN7REALKEY'].join('')],
      ['STRIPE_KEY', ['sk_live', '51H8abcdef1234567890XYZ'].join('_')],
      ['OPENAI_KEY', ['sk-proj', '9876543210zyxwvutsrqponmlkjihgfedcba'].join('-')],
      ['ANTHROPIC_KEY', ['sk-ant-api03', 'AbCdEfGhIjKlMnOpQrStUvWxYz012345'].join('-')],
      ['GEMINI_KEY', ['AIza', 'SyDaBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890'].join('')],
      ['APIFY_KEY', ['apify_api', 'ZyXwVuTsRqPoNmLkJiHgFeDcBa987654'].join('_')],
      ['POLAR_KEY', ['polar_oat', 'AbCdEfGhIjKlMnOpQrSt1234'].join('_')],
      ['TG_BOT', ['7123456789', 'AAHbcdefghijklmnopqrstuvwxyz0123456'].join(':')],
    ] as const;

    const envLines = secrets.map(([k, v]) => `${k}=${v}`);
    const pemHeader = ['-----BEGIN', 'RSA', 'PRIVATE', 'KEY-----'].join(' ');
    envLines.push(`TLS_KEY="${pemHeader}\\nMIIEowIBAAK..."`);

    const report = scanFiles([{ path: '.env.production', content: envLines.join('\n') }]);
    const sec001 = report.findings.filter((f) => f.ruleId === 'AG-SEC-001');

    expect(sec001).toHaveLength(secrets.length + 1);
    expect(sec001.every((f) => f.severity === 'critical')).toBe(true);
    expect(sec001[0]?.line).toBe(1);
    expect(sec001[sec001.length - 1]?.line).toBe(secrets.length + 1);

    const serialized = JSON.stringify(report);
    for (const [, secretValue] of secrets) {
      expect(serialized).not.toContain(secretValue);
    }
    expect(serialized).toContain('***REDACTED***');
  });

  it('ignores .env.example templates and placeholder/dummy values', () => {
    const exampleSecret = ['ghp', 'A9bC8dE7fG6hI5jK4lM3nO2pQ1rS0tU9vW8x'].join('_');
    const dummyAws = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const placeholderStripe = ['sk_live', 'YOUR_KEY_HERE_1234567890'].join('_');
    const repeatedX = ['sk-proj', 'xxxxxxxxxxxxxxxxxxxxxxxxxxxx'].join('-');
    const repeatedZeros = ['ghp', '000000000000000000000000000000000000'].join('_');
    const exampleOpenAi = ['sk-proj', 'example_placeholder_key_1234567890'].join('-');

    const report = scanFiles([
      { path: '.env.example', content: `GITHUB_TOKEN=${exampleSecret}` },
      { path: '.env.local.example', content: `GITHUB_TOKEN=${exampleSecret}` },
      { path: 'config/secrets.sample.env', content: `GITHUB_TOKEN=${exampleSecret}` },
      {
        path: '.env',
        content: [
          `AWS_ACCESS_KEY_ID=${dummyAws}`,
          `STRIPE_KEY=${placeholderStripe}`,
          `OPENAI_KEY=${repeatedX}`,
          `GITHUB_TOKEN=${repeatedZeros}`,
          `ALT_OPENAI=${exampleOpenAi}`,
          'EMPTY_KEY=',
          'REF_KEY=${MY_RUNTIME_SECRET}',
        ].join('\n'),
      },
    ]);

    expect(report.findings).toHaveLength(0);
    expect(report.summary.passed).toBe(true);
  });

  it('produces zero findings on this repository .env.example', () => {
    const envExample = readFileSync(resolve(process.cwd(), '.env.example'), 'utf8');
    const report = scanFiles([{ path: '.env.example', content: envExample }]);
    expect(report.findings).toHaveLength(0);
  });
});
