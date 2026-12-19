import type {
  NormalizedSignal,
  PolicyAction,
  RedirectHop,
  SubjectiveOpinion,
  UrlVerdict,
} from '../core/types.ts';

export const PRIOR_P0 = 0.005;
export const PRIOR_L0 = Math.log(PRIOR_P0 / (1 - PRIOR_P0)); // ~ -5.2933
export const DEFAULT_ALPHA_CORR = 0.82;
export const SCORE_GAMMA = 0.72;

export function vacuousOpinion(baseRate = PRIOR_P0): SubjectiveOpinion {
  return { b: 0, d: 0, u: 1, a: baseRate };
}

export function stalenessDecay(ageDays: number, halfLifeDays: number): number {
  return Math.exp((-Math.LN2 / halfLifeDays) * Math.max(0, ageDays));
}

export function makeOpinion(
  posWeight: number,
  negWeight: number,
  tau: number,
  priorW = 2.0,
  baseRate = PRIOR_P0
): SubjectiveOpinion {
  const denom = posWeight + negWeight + priorW;
  const b = denom > 0 ? (posWeight / denom) * tau : 0;
  const d = denom > 0 ? (negWeight / denom) * tau : 0;
  const u = Math.max(0, 1 - b - d);
  return { b, d, u, a: baseRate };
}

/**
 * Josang's Subjective Logic cumulative fusion operator (⊕).
 */
export function cumulativeFuse(a: SubjectiveOpinion, b: SubjectiveOpinion): SubjectiveOpinion {
  const kappa = a.u + b.u - a.u * b.u;
  if (kappa <= 1e-12) {
    return {
      b: (a.b + b.b) / 2,
      d: (a.d + b.d) / 2,
      u: 0,
      a: a.a,
    };
  }
  return {
    b: (a.b * b.u + b.b * a.u) / kappa,
    d: (a.d * b.u + b.d * a.u) / kappa,
    u: (a.u * b.u) / kappa,
    a: a.a,
  };
}

export function normalizeVirusTotal(
  malicious: number,
  suspicious: number,
  total: number,
  ageDays: number,
  latencyMs = 0
): NormalizedSignal {
  const kEff = malicious + 0.4 * suspicious;
  const decay = stalenessDecay(ageDays, 30);
  const deltaLogOdds =
    decay * (3.8 * Math.tanh(kEff / 5.5) - 1.35 * (1 - Math.tanh(kEff / 0.8)));

  const pos = decay * kEff;
  const neg = decay * Math.max(0, total - malicious - suspicious) * 0.15;
  const opinion = makeOpinion(pos, neg, 0.9);

  return {
    source: 'virustotal',
    status: 'OK',
    deltaLogOdds,
    opinion,
    ageDays,
    exactActiveHit: malicious >= 3 && ageDays < 7,
    explanation:
      malicious > 0
        ? `VirusTotal: ${malicious} malicious, ${suspicious} suspicious of ${total} engines`
        : `VirusTotal: 0/${total} detections`,
    rawSummary: { malicious, suspicious, total, ageDays },
    latencyMs,
  };
}

export function normalizeAbuseIpDb(
  confidenceScore: number,
  totalReports: number,
  isSharedCdn: boolean,
  ageDays: number,
  latencyMs = 0
): NormalizedSignal {
  const c = Math.min(100, Math.max(0, confidenceScore));
  const gammaCdn = isSharedCdn ? 0.2 : 1.0;
  const decay = stalenessDecay(ageDays, 14);
  const deltaLogOdds =
    decay *
    gammaCdn *
    (3.0 * (c / 100) * Math.tanh(totalReports / 10) - 0.35 * (1 - c / 100));

  const pos = decay * gammaCdn * (c / 25) * Math.tanh(totalReports / 10);
  const neg = decay * (1 - c / 100) * 1.2;
  const opinion = makeOpinion(pos, neg, isSharedCdn ? 0.4 : 0.75);

  return {
    source: 'abuseipdb',
    status: 'OK',
    deltaLogOdds,
    opinion,
    ageDays,
    exactActiveHit: false,
    explanation: isSharedCdn
      ? `AbuseIPDB: ${c}% confidence on shared CDN (dampened)`
      : `AbuseIPDB: ${c}% abuse confidence across ${totalReports} reports`,
    rawSummary: { confidenceScore: c, totalReports, isSharedCdn, ageDays },
    latencyMs,
  };
}

export function normalizeUrlhaus(
  hit: boolean,
  ageDays: number,
  source: 'urlhaus' | 'threatfox' = 'urlhaus',
  latencyMs = 0
): NormalizedSignal {
  const decay = stalenessDecay(ageDays, 10);
  const deltaLogOdds = hit ? 5.2 * decay : -0.25;
  const opinion = hit
    ? makeOpinion(6.0 * decay, 0, 0.92)
    : makeOpinion(0, 0.6, 0.6);

  return {
    source,
    status: 'OK',
    deltaLogOdds,
    opinion,
    ageDays: hit ? ageDays : null,
    exactActiveHit: hit && ageDays < 7,
    explanation: hit
      ? `${source === 'urlhaus' ? 'URLhaus' : 'ThreatFox'}: active malware match (${ageDays}d old)`
      : `${source === 'urlhaus' ? 'URLhaus' : 'ThreatFox'}: no active listing`,
    rawSummary: { hit, ageDays },
    latencyMs,
  };
}

export function normalizeRdapAge(ageDays: number | null, latencyMs = 0): NormalizedSignal {
  if (ageDays === null || Number.isNaN(ageDays)) {
    return {
      source: 'rdap',
      status: 'UNAVAILABLE',
      deltaLogOdds: 0,
      opinion: vacuousOpinion(),
      ageDays: null,
      exactActiveHit: false,
      explanation: 'RDAP registration age unavailable for this TLD',
      latencyMs,
    };
  }
  const deltaLogOdds =
    ageDays <= 30
      ? 2.8 * Math.exp(-ageDays / 8.5)
      : -0.75 * Math.tanh((ageDays - 30) / 365);

  const opinion =
    ageDays <= 30
      ? makeOpinion(2.5 * Math.exp(-ageDays / 10), 0, 0.8)
      : makeOpinion(0, 2.0 * Math.tanh((ageDays - 30) / 180), 0.75);

  return {
    source: 'rdap',
    status: 'OK',
    deltaLogOdds,
    opinion,
    ageDays,
    exactActiveHit: false,
    explanation:
      ageDays <= 30
        ? `Newly registered domain (${Math.round(ageDays)} days old)`
        : `Established domain (${Math.round(ageDays)} days old)`,
    rawSummary: { ageDays },
    latencyMs,
  };
}

export function normalizeDmarc(
  policy: 'reject' | 'quarantine' | 'none' | 'missing',
  domainAgeDays: number | null,
  latencyMs = 0
): NormalizedSignal {
  const eta = domainAgeDays !== null && domainAgeDays <= 90 ? 0.05 : domainAgeDays === null ? 0.5 : 1.0;
  let deltaLogOdds = 0;
  let pos = 0;
  let neg = 0;

  if (policy === 'reject') {
    deltaLogOdds = -0.55 * eta;
    neg = 1.0 * eta;
  } else if (policy === 'quarantine') {
    deltaLogOdds = -0.25 * eta;
    neg = 0.5 * eta;
  } else if (policy === 'none') {
    deltaLogOdds = 0.25;
    pos = 0.3;
  } else {
    deltaLogOdds = 0.35;
    pos = 0.4;
  }

  return {
    source: 'doh_dmarc',
    status: 'OK',
    deltaLogOdds,
    opinion: makeOpinion(pos, neg, 0.65),
    ageDays: domainAgeDays,
    exactActiveHit: false,
    explanation:
      policy === 'reject' && eta < 1
        ? `DMARC p=reject discounted due to young domain age (${domainAgeDays}d)`
        : `DMARC policy: ${policy}`,
    rawSummary: { policy, domainAgeDays, eta },
    latencyMs,
  };
}

export function normalizeUrlscan(verdictScore: number, latencyMs = 0): NormalizedSignal {
  const clamped = Math.max(-100, Math.min(100, verdictScore));
  const deltaLogOdds = 2.8 * Math.sign(clamped) * Math.tanh(Math.abs(clamped) / 45);
  const opinion =
    clamped > 0
      ? makeOpinion((clamped / 100) * 3.0, 0, 0.8)
      : makeOpinion(0, (Math.abs(clamped) / 100) * 2.5, 0.75);

  return {
    source: 'urlscan',
    status: 'OK',
    deltaLogOdds,
    opinion,
    ageDays: 0,
    exactActiveHit: false,
    explanation: `urlscan.io verdict score: ${clamped}`,
    rawSummary: { verdictScore: clamped },
    latencyMs,
  };
}

export function sigmoid(x: number): number {
  if (x >= 0) {
    const z = Math.exp(-x);
    return 1 / (1 + z);
  }
  const z = Math.exp(x);
  return z / (1 + z);
}

export function fuseSignals(params: {
  canonicalUrl: string;
  etldPlusOne: string;
  signals: NormalizedSignal[];
  redirectChain?: RedirectHop[];
  pipelineTier: UrlVerdict['pipelineTier'];
  totalLatencyMs: number;
  alphaCorr?: number;
}): UrlVerdict {
  const alphaCorr = params.alphaCorr ?? DEFAULT_ALPHA_CORR;

  let sumDelta = 0;
  let fusedOpinion = vacuousOpinion(PRIOR_P0);
  let hasExactActiveHit = false;

  for (const sig of params.signals) {
    if (sig.status === 'OK') {
      sumDelta += sig.deltaLogOdds;
      fusedOpinion = cumulativeFuse(fusedOpinion, sig.opinion);
      if (sig.exactActiveHit && (sig.ageDays === null || sig.ageDays < 7)) {
        hasExactActiveHit = true;
      }
    }
  }

  const fusedLogOdds = PRIOR_L0 + alphaCorr * sumDelta;
  const pMalicious = sigmoid(fusedLogOdds);
  const clippedP = Math.min(1 - 1e-4, Math.max(1e-4, pMalicious));
  const rawScore = 1 + 9 * Math.pow(clippedP, SCORE_GAMMA);

  let score1To10 = Number(rawScore.toFixed(2));
  let action: PolicyAction;

  if (hasExactActiveHit) {
    score1To10 = Number(Math.max(rawScore, 8.5).toFixed(2));
    action = 'BLOCK_WARN';
  } else if (fusedOpinion.u >= 0.55 && score1To10 < 4.5) {
    action = 'UNVERIFIED_OFFLINE';
  } else if (score1To10 >= 6.5) {
    action = 'BLOCK_WARN';
  } else if (score1To10 >= 4.0) {
    action = 'CAUTION_INTERSTITIAL';
  } else {
    action = 'ALLOW_QUIET';
  }

  const sortedSignals = [...params.signals].sort(
    (a, b) => Math.abs(b.deltaLogOdds) - Math.abs(a.deltaLogOdds)
  );

  return {
    schemaVersion: '1.0.0',
    canonicalUrl: params.canonicalUrl,
    etldPlusOne: params.etldPlusOne,
    score1To10,
    pMalicious,
    opinion: fusedOpinion,
    action,
    signals: sortedSignals,
    redirectChain: params.redirectChain ?? [],
    evaluatedAt: new Date().toISOString(),
    pipelineTier: params.pipelineTier,
    totalLatencyMs: params.totalLatencyMs,
  };
}
