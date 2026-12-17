import { describe, expect, it } from 'vitest';
import {
  AGENTGUARD_UPGRADE_URL,
  POLAR_LICENSE_VALIDATE_URL,
  hasProFeature,
  validateLicenseKey,
  type FetchLike,
} from '../src/index.js';

describe('Polar.sh License Validator (packages/core/src/license.ts)', () => {
  it('allows public repos and local CLI core scans for free with zero network calls', async () => {
    let fetchCalled = false;
    const fetchFn: FetchLike = async () => {
      fetchCalled = true;
      throw new Error('Should not be called');
    };

    const publicRes = await validateLicenseKey({ repoVisibility: 'public', fetchFn });
    expect(publicRes.status).toBe('free-public');
    expect(publicRes.tier).toBe('free');
    expect(publicRes.proUnlocked).toBe(false);
    expect(publicRes.entitlements.ciBlocking).toBe(true);
    expect(publicRes.entitlements.privateCiBlocking).toBe(false);
    expect(publicRes.entitlements.sarifExport).toBe(false);
    expect(fetchCalled).toBe(false);

    const localRes = await validateLicenseKey({ repoVisibility: 'local', fetchFn });
    expect(localRes.status).toBe('free-public');
    expect(localRes.entitlements.ciBlocking).toBe(true);
    expect(fetchCalled).toBe(false);
  });

  it('keeps private repos in free warn-only mode when AGENTGUARD_LICENSE_KEY is missing', async () => {
    const res = await validateLicenseKey({ repoVisibility: 'private' });
    expect(res.status).toBe('missing');
    expect(res.tier).toBe('free');
    expect(res.proUnlocked).toBe(false);
    expect(hasProFeature(res, 'private-ci-blocking')).toBe(false);
    expect(hasProFeature(res, 'sarif-export')).toBe(false);
    expect(hasProFeature(res, 'custom-org-policy')).toBe(false);
    expect(hasProFeature(res, 'webhook-alerts')).toBe(false);
    expect(res.upgradeUrl).toBe(AGENTGUARD_UPGRADE_URL);
    expect(res.warning).toContain('warn-only');
  });

  it('validates a granted Polar.sh v1 license key without Authorization header', async () => {
    let capturedUrl = '';
    let capturedHeaders: Record<string, string> = {};
    let capturedBody: Record<string, unknown> = {};

    const fetchFn: FetchLike = async (url, init) => {
      capturedUrl = url;
      capturedHeaders = init.headers;
      capturedBody = JSON.parse(init.body) as Record<string, unknown>;
      return {
        ok: true,
        status: 200,
        json: async () => ({
          id: 'lic_123',
          status: 'granted',
          display_key: '****-E304DA',
          expires_at: '2028-01-01T00:00:00.000Z',
          usage: 1,
          limit_usage: 100,
        }),
      };
    };

    const res = await validateLicenseKey({
      licenseKey: 'TEST_KEY_E304DA',
      organizationId: 'org-uuid-123',
      repoVisibility: 'private',
      fetchFn,
      now: () => Date.parse('2027-06-01T00:00:00.000Z'),
    });

    expect(capturedUrl).toBe(POLAR_LICENSE_VALIDATE_URL);
    expect(capturedHeaders['Authorization']).toBeUndefined();
    expect(capturedBody['key']).toBe('TEST_KEY_E304DA');
    expect(capturedBody['organization_id']).toBe('org-uuid-123');
    expect(res.status).toBe('valid');
    expect(res.tier).toBe('pro');
    expect(res.proUnlocked).toBe(true);
    expect(res.displayKey).toBe('****-E304DA');
    expect(hasProFeature(res, 'private-ci-blocking')).toBe(true);
    expect(hasProFeature(res, 'sarif-export')).toBe(true);
    expect(hasProFeature(res, 'custom-org-policy')).toBe(true);
    expect(hasProFeature(res, 'webhook-alerts')).toBe(true);
  });

  it('rejects revoked, expired, or HTTP 404 license keys cleanly', async () => {
    const expiredRes = await validateLicenseKey({
      licenseKey: 'EXP_KEY_123456',
      repoVisibility: 'private',
      now: () => Date.parse('2027-06-01T00:00:00.000Z'),
      fetchFn: async () => ({
        ok: true,
        status: 200,
        json: async () => ({
          status: 'granted',
          display_key: '****-123456',
          expires_at: '2027-05-01T00:00:00.000Z',
        }),
      }),
    });
    expect(expiredRes.status).toBe('invalid');
    expect(expiredRes.proUnlocked).toBe(false);

    const revokedRes = await validateLicenseKey({
      licenseKey: 'REV_KEY_123456',
      repoVisibility: 'private',
      fetchFn: async () => ({
        ok: true,
        status: 200,
        json: async () => ({ status: 'revoked', display_key: '****-123456' }),
      }),
    });
    expect(revokedRes.status).toBe('invalid');
    expect(revokedRes.proUnlocked).toBe(false);

    const notFoundRes = await validateLicenseKey({
      licenseKey: 'BAD_KEY_123456',
      repoVisibility: 'private',
      fetchFn: async () => ({
        ok: false,
        status: 404,
        json: async () => ({ detail: 'Not found' }),
      }),
    });
    expect(notFoundRes.status).toBe('invalid');
    expect(notFoundRes.proUnlocked).toBe(false);
  });

  it('gracefully fails open on network outages, timeouts, and 5xx/429 Polar errors', async () => {
    const networkOutage = await validateLicenseKey({
      licenseKey: 'PRO_KEY_123456',
      repoVisibility: 'private',
      fetchFn: async () => {
        throw new Error('ECONNREFUSED');
      },
    });
    expect(networkOutage.status).toBe('fail-open');
    expect(networkOutage.proUnlocked).toBe(true);
    expect(networkOutage.entitlements.privateCiBlocking).toBe(true);
    expect(networkOutage.warning).toContain('failing open');

    const serverError = await validateLicenseKey({
      licenseKey: 'PRO_KEY_123456',
      repoVisibility: 'private',
      fetchFn: async () => ({
        ok: false,
        status: 503,
        json: async () => ({}),
      }),
    });
    expect(serverError.status).toBe('fail-open');
    expect(serverError.proUnlocked).toBe(true);
    expect(serverError.warning).toContain('503');
  });
});
