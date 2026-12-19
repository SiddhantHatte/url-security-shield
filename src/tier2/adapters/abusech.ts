import type { NormalizedSignal } from '../../core/types.ts';
import { normalizeUrlhaus, vacuousOpinion } from '../../fusion/engine.ts';
import { fetchJsonWithTimeout, HARD_TIER2_TIMEOUT_MS } from './fetchWithTimeout.ts';

interface UrlhausResponse {
  query_status?: string;
  date_added?: string;
}

export interface AbuseChAuth {
  mode: 'community' | 'commercial_jwt';
  token: string;
}

export async function queryUrlhausSignal(
  canonicalUrl: string,
  auth?: AbuseChAuth,
  timeoutMs = HARD_TIER2_TIMEOUT_MS
): Promise<NormalizedSignal> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/x-www-form-urlencoded',
    Accept: 'application/json',
  };

  if (auth?.mode === 'community') {
    headers['Auth-Key'] = auth.token;
  } else if (auth?.mode === 'commercial_jwt') {
    headers['Authorization'] = `Bearer ${auth.token}`;
  }

  const res = await fetchJsonWithTimeout<UrlhausResponse>(
    'https://urlhaus-api.abuse.ch/v1/url/',
    {
      method: 'POST',
      headers,
      body: `url=${encodeURIComponent(canonicalUrl)}`,
    },
    timeoutMs
  );

  if (res.status !== 'OK' || !res.data) {
    return {
      source: 'urlhaus',
      status: res.status,
      deltaLogOdds: 0,
      opinion: vacuousOpinion(),
      ageDays: null,
      exactActiveHit: false,
      explanation: `URLhaus ${res.status.toLowerCase()}`,
      latencyMs: res.latencyMs,
    };
  }

  const hit = res.data.query_status === 'ok';
  const ageDays =
    hit && res.data.date_added
      ? Math.max(0, (Date.now() - Date.parse(res.data.date_added)) / 86_400_000)
      : 0;

  return normalizeUrlhaus(hit, ageDays, 'urlhaus', res.latencyMs);
}
