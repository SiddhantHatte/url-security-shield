import type { NormalizedSignal } from '../core/types.ts';
import { normalizeDmarc, vacuousOpinion } from '../fusion/engine.ts';

export interface DohDnsSummary {
  dmarcPolicy: 'reject' | 'quarantine' | 'none' | 'missing';
  hasSpf: boolean;
  hasMx: boolean;
  aRecords: string[];
  latencyMs: number;
}

interface DohAnswer {
  type: number;
  data: string;
}

interface DohJsonResponse {
  Status: number;
  Answer?: DohAnswer[];
}

async function queryDohRecord(
  name: string,
  rrtype: 'TXT' | 'MX' | 'A',
  signal: AbortSignal,
  endpoint = 'https://cloudflare-dns.com/dns-query'
): Promise<DohAnswer[]> {
  const url = `${endpoint}?name=${encodeURIComponent(name)}&type=${rrtype}`;
  const res = await fetch(url, {
    headers: { Accept: 'application/dns-json' },
    signal,
  });
  if (!res.ok) throw new Error(`DoH HTTP ${res.status}`);
  const data = (await res.json()) as DohJsonResponse;
  return data.Answer ?? [];
}

export function parseDmarcPolicy(txtRecords: string[]): 'reject' | 'quarantine' | 'none' | 'missing' {
  for (const raw of txtRecords) {
    const cleaned = raw.replace(/^"|"$/g, '').toLowerCase();
    if (!cleaned.includes('v=dmarc1')) continue;
    const match = cleaned.match(/\bp=(reject|quarantine|none)\b/);
    if (match) {
      return match[1] as 'reject' | 'quarantine' | 'none';
    }
  }
  return 'missing';
}

export async function lookupDohSummary(
  etldPlusOne: string,
  timeoutMs = 350
): Promise<{ summary: DohDnsSummary | null; status: 'OK' | 'TIMEOUT' | 'ERROR'; latencyMs: number }> {
  const t0 = performance.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const [dmarcAns, txtAns, mxAns, aAns] = await Promise.all([
      queryDohRecord(`_dmarc.${etldPlusOne}`, 'TXT', controller.signal),
      queryDohRecord(etldPlusOne, 'TXT', controller.signal),
      queryDohRecord(etldPlusOne, 'MX', controller.signal),
      queryDohRecord(etldPlusOne, 'A', controller.signal),
    ]);

    const dmarcTxts = dmarcAns.map((a) => a.data);
    const rootTxts = txtAns.map((a) => a.data.toLowerCase());

    return {
      status: 'OK',
      latencyMs: performance.now() - t0,
      summary: {
        dmarcPolicy: parseDmarcPolicy(dmarcTxts),
        hasSpf: rootTxts.some((t) => t.includes('v=spf1')),
        hasMx: mxAns.length > 0,
        aRecords: aAns.map((a) => a.data),
        latencyMs: performance.now() - t0,
      },
    };
  } catch (err) {
    const isAbort = err instanceof Error && err.name === 'AbortError';
    return {
      status: isAbort ? 'TIMEOUT' : 'ERROR',
      latencyMs: performance.now() - t0,
      summary: null,
    };
  } finally {
    clearTimeout(timer);
  }
}

export function dohSummaryToSignal(
  res: { summary: DohDnsSummary | null; status: 'OK' | 'TIMEOUT' | 'ERROR'; latencyMs: number },
  domainAgeDays: number | null
): NormalizedSignal {
  if (res.status !== 'OK' || !res.summary) {
    return {
      source: 'doh_dmarc',
      status: res.status === 'TIMEOUT' ? 'TIMEOUT' : 'ERROR',
      deltaLogOdds: 0,
      opinion: vacuousOpinion(),
      ageDays: null,
      exactActiveHit: false,
      explanation: `DoH DNS lookup ${res.status.toLowerCase()}`,
      latencyMs: res.latencyMs,
    };
  }

  const sig = normalizeDmarc(res.summary.dmarcPolicy, domainAgeDays, res.latencyMs);
  sig.rawSummary = { ...res.summary, domainAgeDays };
  return sig;
}
