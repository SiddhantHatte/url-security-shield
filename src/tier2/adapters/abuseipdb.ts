import type { NormalizedSignal } from '../../core/types.ts';
import { normalizeAbuseIpDb, vacuousOpinion } from '../../fusion/engine.ts';
import { fetchJsonWithTimeout, HARD_TIER2_TIMEOUT_MS } from './fetchWithTimeout.ts';

interface AbuseIpDbResponse {
  data?: {
    abuseConfidenceScore?: number;
    totalReports?: number;
    isWhitelisted?: boolean;
    usageType?: string;
    lastReportedAt?: string | null;
  };
}

export async function queryAbuseIpDbSignal(
  ipAddress: string,
  apiKey: string,
  timeoutMs = HARD_TIER2_TIMEOUT_MS
): Promise<NormalizedSignal> {
  const res = await fetchJsonWithTimeout<AbuseIpDbResponse>(
    `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ipAddress)}&maxAgeInDays=90`,
    {
      headers: {
        Key: apiKey,
        Accept: 'application/json',
      },
    },
    timeoutMs
  );

  if (res.status !== 'OK' || !res.data?.data) {
    return {
      source: 'abuseipdb',
      status: res.status,
      deltaLogOdds: 0,
      opinion: vacuousOpinion(),
      ageDays: null,
      exactActiveHit: false,
      explanation: `AbuseIPDB ${res.status.toLowerCase()}`,
      latencyMs: res.latencyMs,
    };
  }

  const d = res.data.data;
  const usage = (d.usageType ?? '').toLowerCase();
  const isSharedCdn =
    usage.includes('content delivery network') ||
    usage.includes('data center') ||
    usage.includes('web hosting');

  const ageDays = d.lastReportedAt
    ? Math.max(0, (Date.now() - Date.parse(d.lastReportedAt)) / 86_400_000)
    : 30;

  return normalizeAbuseIpDb(
    d.isWhitelisted ? 0 : (d.abuseConfidenceScore ?? 0),
    d.totalReports ?? 0,
    isSharedCdn,
    ageDays,
    res.latencyMs
  );
}
