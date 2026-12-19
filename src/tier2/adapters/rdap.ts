import type { NormalizedSignal } from '../../core/types.ts';
import { normalizeRdapAge, vacuousOpinion } from '../../fusion/engine.ts';
import { fetchJsonWithTimeout, HARD_TIER2_TIMEOUT_MS } from './fetchWithTimeout.ts';

interface RdapEvent {
  eventAction?: string;
  eventDate?: string;
}

interface RdapResponse {
  events?: RdapEvent[];
  status?: string[];
}

const NO_RDAP_TLDS = new Set(['io', 'co', 'me', 'ai', 'gg', 'sh', 'tv', 'cc']);

export async function queryRdapSignal(
  etldPlusOne: string,
  timeoutMs = HARD_TIER2_TIMEOUT_MS
): Promise<NormalizedSignal> {
  const tld = etldPlusOne.split('.').pop()?.toLowerCase() ?? '';
  if (NO_RDAP_TLDS.has(tld)) {
    return normalizeRdapAge(null, 0);
  }

  const res = await fetchJsonWithTimeout<RdapResponse>(
    `https://rdap.org/domain/${encodeURIComponent(etldPlusOne)}`,
    { headers: { Accept: 'application/rdap+json, application/json' } },
    timeoutMs
  );

  if (res.status !== 'OK' || !res.data) {
    return {
      source: 'rdap',
      status: res.status,
      deltaLogOdds: 0,
      opinion: vacuousOpinion(),
      ageDays: null,
      exactActiveHit: false,
      explanation: `RDAP lookup ${res.status.toLowerCase()}`,
      latencyMs: res.latencyMs,
    };
  }

  const regEvent = (res.data.events ?? []).find(
    (e) => e.eventAction?.toLowerCase() === 'registration' && typeof e.eventDate === 'string'
  );
  if (!regEvent?.eventDate) {
    return normalizeRdapAge(null, res.latencyMs);
  }

  const regMs = Date.parse(regEvent.eventDate);
  if (Number.isNaN(regMs)) {
    return normalizeRdapAge(null, res.latencyMs);
  }

  const ageDays = Math.max(0, (Date.now() - regMs) / (1000 * 60 * 60 * 24));
  const sig = normalizeRdapAge(ageDays, res.latencyMs);
  sig.rawSummary = {
    registrationDate: regEvent.eventDate,
    ageDays: Math.round(ageDays),
    status: res.data.status ?? [],
  };
  return sig;
}
