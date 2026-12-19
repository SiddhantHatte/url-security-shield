import type { SignalStatus } from '../../core/types.ts';

export const HARD_TIER2_TIMEOUT_MS = 350;

export interface FetchResult<T> {
  status: SignalStatus;
  data?: T;
  latencyMs: number;
  httpStatus?: number;
}

export async function fetchJsonWithTimeout<T>(
  url: string,
  init: RequestInit = {},
  timeoutMs = HARD_TIER2_TIMEOUT_MS
): Promise<FetchResult<T>> {
  const t0 = performance.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetch(url, { ...init, signal: controller.signal });
    const latencyMs = performance.now() - t0;

    if (res.status === 429) {
      return { status: 'RATE_LIMITED', latencyMs, httpStatus: 429 };
    }
    if (res.status === 404) {
      return { status: 'UNAVAILABLE', latencyMs, httpStatus: 404 };
    }
    if (!res.ok) {
      return { status: 'ERROR', latencyMs, httpStatus: res.status };
    }

    const data = (await res.json()) as T;
    return { status: 'OK', data, latencyMs, httpStatus: res.status };
  } catch (err) {
    const latencyMs = performance.now() - t0;
    const isAbort = err instanceof Error && err.name === 'AbortError';
    return {
      status: isAbort ? 'TIMEOUT' : 'ERROR',
      latencyMs,
    };
  } finally {
    clearTimeout(timer);
  }
}
