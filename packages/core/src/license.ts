import { z } from 'zod';

/**
 * Polar.sh Customer Portal License Key Validation endpoint (v1, no Bearer token required).
 */
export const POLAR_LICENSE_VALIDATE_URL =
  'https://api.polar.sh/v1/customer-portal/license-keys/validate';

/**
 * Placeholder Polar.sh Organization ID for AgentGuard (activated March 1, 2027).
 */
export const DEFAULT_POLAR_ORGANIZATION_ID = '00000000-0000-0000-0000-000000000000';

/**
 * Upgrade / Pro licensing URL placeholder (live billing activates March 1, 2027).
 */
export const AGENTGUARD_UPGRADE_URL = 'https://github.com/agentguard-ci/agentguard#pro-licensing';

export const LicenseTierSchema = z.enum(['free', 'pro']);
export type LicenseTier = z.infer<typeof LicenseTierSchema>;

export const RepoVisibilitySchema = z.enum(['public', 'private', 'local']);
export type RepoVisibility = z.infer<typeof RepoVisibilitySchema>;

export const LicenseValidationStatusSchema = z.enum([
  'free-public',
  'valid',
  'fail-open',
  'invalid',
  'missing',
]);
export type LicenseValidationStatus = z.infer<typeof LicenseValidationStatusSchema>;

export const ProFeatureSchema = z.enum([
  'private-ci-blocking',
  'sarif-export',
  'custom-org-policy',
  'webhook-alerts',
]);
export type ProFeature = z.infer<typeof ProFeatureSchema>;

export interface LicenseEntitlements {
  readonly ciBlocking: boolean;
  readonly privateCiBlocking: boolean;
  readonly sarifExport: boolean;
  readonly customOrgPolicy: boolean;
  readonly webhookAlerts: boolean;
}

export interface PolarLicenseApiResponse {
  readonly id?: string;
  readonly organization_id?: string;
  readonly benefit_id?: string;
  readonly display_key?: string;
  readonly status: 'granted' | 'disabled' | 'revoked' | string;
  readonly limit_activations?: number | null;
  readonly usage?: number;
  readonly limit_usage?: number | null;
  readonly validations?: number;
  readonly last_validated_at?: string | null;
  readonly expires_at?: string | null;
}

const PolarLicenseApiResponseSchema = z
  .object({
    id: z.string().optional(),
    organization_id: z.string().optional(),
    benefit_id: z.string().optional(),
    display_key: z.string().optional(),
    status: z.string(),
    limit_activations: z.number().nullable().optional(),
    usage: z.number().optional(),
    limit_usage: z.number().nullable().optional(),
    validations: z.number().optional(),
    last_validated_at: z.string().nullable().optional(),
    expires_at: z.string().nullable().optional(),
  })
  .passthrough();

export interface LicenseCheckResult {
  readonly status: LicenseValidationStatus;
  readonly tier: LicenseTier;
  readonly proUnlocked: boolean;
  readonly repoVisibility: RepoVisibility;
  readonly entitlements: LicenseEntitlements;
  readonly message: string;
  readonly warning?: string;
  readonly upgradeUrl: string;
  readonly displayKey?: string;
  readonly expiresAt?: string | null;
}

export interface FetchResponseLike {
  readonly ok: boolean;
  readonly status: number;
  json(): Promise<unknown>;
}

export interface AbortSignalLike {
  readonly aborted: boolean;
}

interface AbortControllerLike {
  readonly signal: AbortSignalLike;
  abort(): void;
}

interface RuntimeGlobalsLike {
  fetch?: unknown;
  AbortController?: new () => AbortControllerLike;
  setTimeout?: (cb: () => void, ms: number) => unknown;
  clearTimeout?: (handle: unknown) => void;
}

export type FetchLike = (
  url: string,
  init: {
    method: string;
    headers: Record<string, string>;
    body: string;
    signal?: AbortSignalLike;
  },
) => Promise<FetchResponseLike>;

export interface ValidateLicenseOptions {
  readonly licenseKey?: string;
  readonly organizationId?: string;
  readonly activationId?: string;
  readonly repoVisibility?: RepoVisibility;
  /**
   * When true (default false), forces Polar validation if a license key is provided even on public/local scans.
   * When false on public/local scans without a key, skips all network calls and returns free-public immediately.
   */
  readonly requireProFeature?: boolean;
  readonly apiUrl?: string;
  readonly timeoutMs?: number;
  readonly fetchFn?: FetchLike;
  readonly now?: () => number;
}

const PRO_ENTITLEMENTS: LicenseEntitlements = {
  ciBlocking: true,
  privateCiBlocking: true,
  sarifExport: true,
  customOrgPolicy: true,
  webhookAlerts: true,
};

function buildFreeEntitlements(repoVisibility: RepoVisibility): LicenseEntitlements {
  const isPublicOrLocal = repoVisibility === 'public' || repoVisibility === 'local';
  return {
    // Public repos & local CLI scans are always free, including CI blocking!
    ciBlocking: isPublicOrLocal,
    privateCiBlocking: false,
    sarifExport: false,
    customOrgPolicy: isPublicOrLocal,
    webhookAlerts: false,
  };
}

function resolveDefaultFetch(): FetchLike | undefined {
  const candidate = (globalThis as { fetch?: unknown }).fetch;
  if (typeof candidate === 'function') {
    return candidate as FetchLike;
  }
  return undefined;
}

function maskLicenseKey(key: string): string {
  const trimmed = key.trim();
  if (trimmed.length <= 6) return '****';
  return `****-${trimmed.slice(-6)}`;
}

/**
 * Validates an optional Polar.sh license key (`AGENTGUARD_LICENSE_KEY`) while enforcing
 * AgentGuard's Free-Public / Pro-Private policy:
 * - Public repos & local CLI core scans are ALWAYS free with zero network calls.
 * - Private-repo CI blocking, SARIF export, custom org policy overrides, and webhook alerts
 *   unlock with a valid Polar.sh license key (and gracefully fail open if Polar API is unreachable).
 */
export async function validateLicenseKey(
  options: ValidateLicenseOptions = {},
): Promise<LicenseCheckResult> {
  const repoVisibility: RepoVisibility = options.repoVisibility ?? 'local';
  const trimmedKey = options.licenseKey?.trim() ?? '';
  const organizationId = options.organizationId?.trim() || DEFAULT_POLAR_ORGANIZATION_ID;
  const apiUrl = options.apiUrl ?? POLAR_LICENSE_VALIDATE_URL;
  const timeoutMs = options.timeoutMs ?? 5000;
  const now = options.now ?? (() => Date.now());

  // Public repos and local core scans never require a license key unless a key is provided
  // or a Pro-only feature is explicitly requested.
  if (!trimmedKey) {
    if (repoVisibility === 'public' || (repoVisibility === 'local' && !options.requireProFeature)) {
      return {
        status: 'free-public',
        tier: 'free',
        proUnlocked: false,
        repoVisibility,
        entitlements: buildFreeEntitlements(repoVisibility),
        message:
          repoVisibility === 'public'
            ? 'Public repository scan: all core analyzers and CI gates are free forever.'
            : 'Local CLI scan: all core analyzers are free forever.',
        upgradeUrl: AGENTGUARD_UPGRADE_URL,
      };
    }

    const reason =
      repoVisibility === 'private'
        ? 'Private repository detected without AGENTGUARD_LICENSE_KEY. Running in free warn-only mode (CI merge blocking, SARIF export, custom org policy overrides, and webhook alerts require AgentGuard Pro).'
        : 'Requested Pro feature requires AGENTGUARD_LICENSE_KEY (SARIF export, custom org policy overrides, private-repo CI blocking, and webhook alerts).';

    return {
      status: 'missing',
      tier: 'free',
      proUnlocked: false,
      repoVisibility,
      entitlements: buildFreeEntitlements(repoVisibility),
      message: `${reason} Upgrade at ${AGENTGUARD_UPGRADE_URL} (Pro billing activates March 1, 2027).`,
      warning: `${reason} Upgrade: ${AGENTGUARD_UPGRADE_URL}`,
      upgradeUrl: AGENTGUARD_UPGRADE_URL,
    };
  }

  const globals = globalThis as unknown as RuntimeGlobalsLike;
  const fetchFn = options.fetchFn ?? resolveDefaultFetch();
  if (!fetchFn) {
    return {
      status: 'fail-open',
      tier: 'pro',
      proUnlocked: true,
      repoVisibility,
      entitlements: PRO_ENTITLEMENTS,
      displayKey: maskLicenseKey(trimmedKey),
      message: 'Pro features enabled (fail-open: fetch API unavailable in current runtime).',
      warning: 'Polar.sh license validation could not run (no fetch runtime); failing open so CI is not disrupted.',
      upgradeUrl: AGENTGUARD_UPGRADE_URL,
    };
  }

  const AbortCtor = globals.AbortController;
  const setTimer = globals.setTimeout;
  const clearTimer = globals.clearTimeout;
  const controller = typeof AbortCtor === 'function' ? new AbortCtor() : undefined;
  const timer =
    controller && timeoutMs > 0 && typeof setTimer === 'function'
      ? setTimer(() => {
          controller.abort();
        }, timeoutMs)
      : undefined;

  try {
    const payload: Record<string, string> = {
      key: trimmedKey,
      organization_id: organizationId,
    };
    if (options.activationId?.trim()) {
      payload['activation_id'] = options.activationId.trim();
    }

    const response = await fetchFn(apiUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(payload),
      ...(controller ? { signal: controller.signal } : {}),
    });

    if (response.status >= 500 || response.status === 429) {
      return {
        status: 'fail-open',
        tier: 'pro',
        proUnlocked: true,
        repoVisibility,
        entitlements: PRO_ENTITLEMENTS,
        displayKey: maskLicenseKey(trimmedKey),
        message: `Polar.sh returned HTTP ${response.status}; failing open with Pro features enabled.`,
        warning: `Polar.sh license API returned transient HTTP ${response.status}; failing open so CI is not disrupted.`,
        upgradeUrl: AGENTGUARD_UPGRADE_URL,
      };
    }

    if (!response.ok) {
      return {
        status: 'invalid',
        tier: 'free',
        proUnlocked: false,
        repoVisibility,
        entitlements: buildFreeEntitlements(repoVisibility),
        displayKey: maskLicenseKey(trimmedKey),
        message: `AGENTGUARD_LICENSE_KEY was rejected by Polar.sh (HTTP ${response.status}). Falling back to Free tier. Upgrade or renew at ${AGENTGUARD_UPGRADE_URL}.`,
        warning: `Invalid or unrecognized AgentGuard license key (HTTP ${response.status}). Falling back to Free tier.`,
        upgradeUrl: AGENTGUARD_UPGRADE_URL,
      };
    }

    const rawBody = await response.json();
    const parsed = PolarLicenseApiResponseSchema.safeParse(rawBody);
    if (!parsed.success) {
      return {
        status: 'fail-open',
        tier: 'pro',
        proUnlocked: true,
        repoVisibility,
        entitlements: PRO_ENTITLEMENTS,
        displayKey: maskLicenseKey(trimmedKey),
        message: 'Polar.sh returned an unexpected license payload; failing open so CI is not disrupted.',
        warning: 'Polar.sh license API returned an unreadable payload; failing open.',
        upgradeUrl: AGENTGUARD_UPGRADE_URL,
      };
    }

    const data: PolarLicenseApiResponse = parsed.data;
    const displayKey = data.display_key ?? maskLicenseKey(trimmedKey);

    if (data.status !== 'granted') {
      return {
        status: 'invalid',
        tier: 'free',
        proUnlocked: false,
        repoVisibility,
        entitlements: buildFreeEntitlements(repoVisibility),
        displayKey,
        expiresAt: data.expires_at ?? null,
        message: `License key ${displayKey} has status "${data.status}". Falling back to Free tier. Renew at ${AGENTGUARD_UPGRADE_URL}.`,
        warning: `License key ${displayKey} is "${data.status}". Falling back to Free tier.`,
        upgradeUrl: AGENTGUARD_UPGRADE_URL,
      };
    }

    if (data.expires_at) {
      const expiresMs = Date.parse(data.expires_at);
      if (Number.isNaN(expiresMs) || expiresMs <= now()) {
        return {
          status: 'invalid',
          tier: 'free',
          proUnlocked: false,
          repoVisibility,
          entitlements: buildFreeEntitlements(repoVisibility),
          displayKey,
          expiresAt: data.expires_at,
          message: `License key ${displayKey} expired on ${data.expires_at}. Falling back to Free tier. Renew at ${AGENTGUARD_UPGRADE_URL}.`,
          warning: `License key ${displayKey} expired on ${data.expires_at}. Falling back to Free tier.`,
          upgradeUrl: AGENTGUARD_UPGRADE_URL,
        };
      }
    }

    if (
      typeof data.limit_usage === 'number' &&
      typeof data.usage === 'number' &&
      data.usage > data.limit_usage
    ) {
      return {
        status: 'invalid',
        tier: 'free',
        proUnlocked: false,
        repoVisibility,
        entitlements: buildFreeEntitlements(repoVisibility),
        displayKey,
        expiresAt: data.expires_at ?? null,
        message: `License key ${displayKey} exceeded its usage limit (${data.usage}/${data.limit_usage}). Falling back to Free tier.`,
        warning: `License key ${displayKey} exceeded its usage limit. Falling back to Free tier.`,
        upgradeUrl: AGENTGUARD_UPGRADE_URL,
      };
    }

    return {
      status: 'valid',
      tier: 'pro',
      proUnlocked: true,
      repoVisibility,
      entitlements: PRO_ENTITLEMENTS,
      displayKey,
      expiresAt: data.expires_at ?? null,
      message: `AgentGuard Pro license ${displayKey} verified via Polar.sh.`,
      upgradeUrl: AGENTGUARD_UPGRADE_URL,
    };
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return {
      status: 'fail-open',
      tier: 'pro',
      proUnlocked: true,
      repoVisibility,
      entitlements: PRO_ENTITLEMENTS,
      displayKey: maskLicenseKey(trimmedKey),
      message: `Polar.sh license API unreachable (${reason}); failing open with Pro features enabled.`,
      warning: `Polar.sh license API unreachable (${reason}); failing open so CI is not disrupted.`,
      upgradeUrl: AGENTGUARD_UPGRADE_URL,
    };
  } finally {
    if (timer !== undefined && typeof clearTimer === 'function') {
      clearTimer(timer);
    }
  }
}

export function hasProFeature(result: LicenseCheckResult, feature: ProFeature): boolean {
  switch (feature) {
    case 'private-ci-blocking':
      return result.entitlements.privateCiBlocking;
    case 'sarif-export':
      return result.entitlements.sarifExport;
    case 'custom-org-policy':
      return result.entitlements.customOrgPolicy;
    case 'webhook-alerts':
      return result.entitlements.webhookAlerts;
  }
}
