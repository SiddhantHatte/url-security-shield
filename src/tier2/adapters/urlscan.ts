import type { NormalizedSignal } from '../../core/types.ts';
import { normalizeUrlscan, vacuousOpinion } from '../../fusion/engine.ts';
import { fetchJsonWithTimeout, HARD_TIER2_TIMEOUT_MS } from './fetchWithTimeout.ts';

interface UrlscanSearchResponse {
  results?: Array<{
    verdicts?: {
      overall?: {
        score?: number;
      };
    };
  }>;
}

/**
 * Search-first urlscan.io adapter (avoids public submission of private URLs).
 * Handles post-2022 signed verdict score range [-100, +100].
 */
export async function queryUrlscanSignal(
  etldPlusOne: string,
  apiKey?: string,
  timeoutMs = HARD_TIER2_TIMEOUT_MS
): Promise<NormalizedSignal> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (apiKey) headers['api-key'] = apiKey;

  const res = await fetchJsonWithTimeout<UrlscanSearchResponse>(
    `https://urlscan.io/api/v1/search/?q=page.domain:${encodeURIComponent(etldPlusOne)}&size=1`,
    { headers },
    timeoutMs
  );

  if (res.status !== 'OK' || !res.data) {
    return {
      source: 'urlscan',
      status: res.status,
      deltaLogOdds: 0,
      opinion: vacuousOpinion(),
      ageDays: null,
      exactActiveHit: false,
      explanation: `urlscan.io ${res.status.toLowerCase()}`,
      latencyMs: res.latencyMs,
    };
  }

  const score = res.data.results?.[0]?.verdicts?.overall?.score;
  if (typeof score !== 'number') {
    return {
      source: 'urlscan',
      status: 'UNAVAILABLE',
      deltaLogOdds: 0,
      opinion: vacuousOpinion(),
      ageDays: null,
      exactActiveHit: false,
      explanation: 'urlscan.io: no prior scan results',
      latencyMs: res.latencyMs,
    };
  }

  return normalizeUrlscan(score, res.latencyMs);
}
