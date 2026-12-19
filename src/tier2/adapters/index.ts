import type { NormalizedSignal } from '../../core/types.ts';
import { dohSummaryToSignal, lookupDohSummary } from '../../tier1/doh.ts';
import { queryRdapSignal } from './rdap.ts';
import { queryVirusTotalSignal } from './virustotal.ts';
import { queryAbuseIpDbSignal } from './abuseipdb.ts';
import { queryUrlhausSignal, type AbuseChAuth } from './abusech.ts';
import { queryUrlscanSignal } from './urlscan.ts';
import { HARD_TIER2_TIMEOUT_MS } from './fetchWithTimeout.ts';

export interface ByokKeys {
  virustotal?: string;
  abuseipdb?: string;
  abusech?: AbuseChAuth;
  urlscan?: string;
}

/**
 * Runs Tier-1 DoH + Tier-2 remote threat-intel adapters strictly in parallel
 * with a hard 350 ms AbortController cap via Promise.allSettled.
 */
export async function runRemoteAdapters(
  canonicalUrl: string,
  etldPlusOne: string,
  keys: ByokKeys = {},
  timeoutMs = HARD_TIER2_TIMEOUT_MS
): Promise<NormalizedSignal[]> {
  const dohPromise = lookupDohSummary(etldPlusOne, timeoutMs);
  const rdapPromise = queryRdapSignal(etldPlusOne, timeoutMs);

  const optionalTasks: Array<Promise<NormalizedSignal>> = [];
  if (keys.virustotal) {
    optionalTasks.push(queryVirusTotalSignal(canonicalUrl, keys.virustotal, timeoutMs));
  }
  if (keys.abusech) {
    optionalTasks.push(queryUrlhausSignal(canonicalUrl, keys.abusech, timeoutMs));
  }
  if (keys.urlscan) {
    optionalTasks.push(queryUrlscanSignal(etldPlusOne, keys.urlscan, timeoutMs));
  }

  const [dohSettled, rdapSettled, ...optSettled] = await Promise.allSettled([
    dohPromise,
    rdapPromise,
    ...optionalTasks,
  ]);

  const rdapSignal =
    rdapSettled.status === 'fulfilled'
      ? rdapSettled.value
      : null;

  const domainAgeDays = rdapSignal?.ageDays ?? null;
  const signals: NormalizedSignal[] = [];

  if (rdapSignal) signals.push(rdapSignal);
  if (dohSettled.status === 'fulfilled') {
    signals.push(dohSummaryToSignal(dohSettled.value, domainAgeDays));
    const firstIp = dohSettled.value.summary?.aRecords[0];
    if (firstIp && keys.abuseipdb) {
      try {
        signals.push(await queryAbuseIpDbSignal(firstIp, keys.abuseipdb, 100));
      } catch {
        // Ignore secondary IP lookup failure within tight budget
      }
    }
  }

  for (const res of optSettled) {
    if (res.status === 'fulfilled') {
      signals.push(res.value);
    }
  }

  return signals;
}
