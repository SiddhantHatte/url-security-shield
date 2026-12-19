import type { NormalizedSignal } from '../../core/types.ts';
import { normalizeVirusTotal, vacuousOpinion } from '../../fusion/engine.ts';
import { fetchJsonWithTimeout, HARD_TIER2_TIMEOUT_MS } from './fetchWithTimeout.ts';

interface VtUrlResponse {
  data?: {
    attributes?: {
      last_analysis_date?: number;
      last_analysis_stats?: {
        harmless?: number;
        malicious?: number;
        suspicious?: number;
        undetected?: number;
        timeout?: number;
      };
    };
  };
}

export function encodeVtUrlId(canonicalUrl: string): string {
  const bytes = new TextEncoder().encode(canonicalUrl);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export async function queryVirusTotalSignal(
  canonicalUrl: string,
  apiKey: string,
  timeoutMs = HARD_TIER2_TIMEOUT_MS
): Promise<NormalizedSignal> {
  const urlId = encodeVtUrlId(canonicalUrl);
  const res = await fetchJsonWithTimeout<VtUrlResponse>(
    `https://www.virustotal.com/api/v3/urls/${urlId}`,
    {
      headers: {
        'x-apikey': apiKey,
        Accept: 'application/json',
      },
    },
    timeoutMs
  );

  if (res.status !== 'OK' || !res.data?.data?.attributes?.last_analysis_stats) {
    return {
      source: 'virustotal',
      status: res.status,
      deltaLogOdds: 0,
      opinion: vacuousOpinion(),
      ageDays: null,
      exactActiveHit: false,
      explanation: `VirusTotal ${res.status.toLowerCase()}`,
      latencyMs: res.latencyMs,
    };
  }

  const attrs = res.data.data.attributes;
  const stats = attrs.last_analysis_stats!;
  const mal = stats.malicious ?? 0;
  const susp = stats.suspicious ?? 0;
  const total =
    mal +
    susp +
    (stats.harmless ?? 0) +
    (stats.undetected ?? 0) +
    (stats.timeout ?? 0);

  const ageDays = attrs.last_analysis_date
    ? Math.max(0, (Date.now() / 1000 - attrs.last_analysis_date) / 86400)
    : 0;

  return normalizeVirusTotal(mal, susp, Math.max(1, total), ageDays, res.latencyMs);
}
