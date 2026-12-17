import type { PackageDependencySpec, PackageExistenceResult, PackageRegistryVerifier } from '@agentguard/core';

export interface RegistryFetchResponse {
  readonly ok: boolean;
  readonly status: number;
}

export type RegistryFetchFn = (
  url: string,
  init: {
    method: 'HEAD' | 'GET';
    headers: Record<string, string>;
    signal?: AbortSignal;
  },
) => Promise<RegistryFetchResponse>;

export interface RegistryVerifierOptions {
  readonly fetchFn?: RegistryFetchFn;
  readonly timeoutMs?: number;
  readonly minIntervalMs?: number;
  readonly npmRegistryBaseUrl?: string;
  readonly pypiBaseUrl?: string;
  readonly userAgent?: string;
}

const DEFAULT_NPM_REGISTRY = 'https://registry.npmjs.org';
const DEFAULT_PYPI_REGISTRY = 'https://pypi.org/pypi';

function encodeNpmPackageName(name: string): string {
  if (name.startsWith('@') && name.includes('/')) {
    const slashIdx = name.indexOf('/');
    const scope = name.slice(0, slashIdx);
    const pkg = name.slice(slashIdx + 1);
    return `${encodeURIComponent(scope)}%2F${encodeURIComponent(pkg)}`;
  }
  return encodeURIComponent(name);
}

function buildRegistryUrl(
  spec: PackageDependencySpec,
  npmBase: string,
  pypiBase: string,
): string {
  if (spec.ecosystem === 'npm') {
    const cleanBase = npmBase.replace(/\/+$/, '');
    return `${cleanBase}/${encodeNpmPackageName(spec.name)}`;
  }
  const cleanPypi = pypiBase.replace(/\/+$/, '');
  return `${cleanPypi}/${encodeURIComponent(spec.name)}/json`;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

/**
 * Creates a privacy-preserving package existence verifier for `--verify-registry`.
 * Sends ONLY package names via HEAD (falling back to GET on 405) to public npm/PyPI
 * endpoints with polite rate limiting, failing open on network/rate-limit errors.
 */
export function createPublicRegistryVerifier(
  options: RegistryVerifierOptions = {},
): PackageRegistryVerifier {
  const fetchFn: RegistryFetchFn =
    options.fetchFn ?? ((url, init) => fetch(url, init));
  const timeoutMs = options.timeoutMs ?? 5000;
  const minIntervalMs = options.minIntervalMs ?? 50;
  const npmBase = options.npmRegistryBaseUrl ?? DEFAULT_NPM_REGISTRY;
  const pypiBase = options.pypiBaseUrl ?? DEFAULT_PYPI_REGISTRY;
  const userAgent = options.userAgent ?? 'agentguard-ci/0.1.0';

  const cache = new Map<string, PackageExistenceResult>();
  let lastRequestAt = 0;
  let rateLimitChain: Promise<void> = Promise.resolve();

  async function waitForRateLimitSlot(): Promise<void> {
    if (minIntervalMs <= 0) return;
    const prev = rateLimitChain;
    let release!: () => void;
    rateLimitChain = new Promise<void>((res) => {
      release = res;
    });
    await prev;
    try {
      const elapsed = Date.now() - lastRequestAt;
      if (elapsed < minIntervalMs) {
        await sleep(minIntervalMs - elapsed);
      }
      lastRequestAt = Date.now();
    } finally {
      release();
    }
  }

  async function probe(
    url: string,
    method: 'HEAD' | 'GET',
  ): Promise<RegistryFetchResponse> {
    const controller = new AbortController();
    const timer =
      timeoutMs > 0
        ? setTimeout(() => {
            controller.abort();
          }, timeoutMs)
        : undefined;
    try {
      return await fetchFn(url, {
        method,
        headers: {
          'User-Agent': userAgent,
          Accept: 'application/json',
        },
        signal: controller.signal,
      });
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }

  return async (spec: PackageDependencySpec): Promise<PackageExistenceResult> => {
    const cacheKey = `${spec.ecosystem}:${spec.name.toLowerCase()}`;
    const cached = cache.get(cacheKey);
    if (cached) return cached;

    const url = buildRegistryUrl(spec, npmBase, pypiBase);

    await waitForRateLimitSlot();

    let result: PackageExistenceResult;
    try {
      let res = await probe(url, 'HEAD');
      if (res.status === 405) {
        await waitForRateLimitSlot();
        res = await probe(url, 'GET');
      }

      if (res.status === 404) {
        result = { exists: false };
      } else if (res.ok || (res.status >= 200 && res.status < 300)) {
        result = { exists: true };
      } else if (res.status === 429 || res.status >= 500) {
        result = {
          exists: true,
          error: `Registry returned HTTP ${res.status} for ${spec.name}`,
        };
      } else {
        result = {
          exists: true,
          error: `Unexpected HTTP ${res.status} for ${spec.name}`,
        };
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      result = {
        exists: true,
        error: `Registry lookup failed for ${spec.name}: ${msg}`,
      };
    }

    cache.set(cacheKey, result);
    return result;
  };
}
