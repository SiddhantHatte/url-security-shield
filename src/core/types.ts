export type PolicyAction =
  | 'ALLOW_QUIET'
  | 'UNVERIFIED_OFFLINE'
  | 'CAUTION_INTERSTITIAL'
  | 'BLOCK_WARN';

export type SignalStatus = 'OK' | 'TIMEOUT' | 'RATE_LIMITED' | 'UNAVAILABLE' | 'ERROR';

export interface SubjectiveOpinion {
  b: number; // Belief (malicious), [0, 1]
  d: number; // Disbelief (benign), [0, 1]
  u: number; // Uncertainty (missing/noisy), [0, 1], b+d+u = 1
  a: number; // Base rate prior (default 0.005)
}

export interface NormalizedSignal {
  source:
    | 'bloom'
    | 'lexical'
    | 'rdap'
    | 'doh_dmarc'
    | 'virustotal'
    | 'abuseipdb'
    | 'urlhaus'
    | 'threatfox'
    | 'urlscan';
  status: SignalStatus;
  deltaLogOdds: number; // Temporally decayed LLR contribution
  opinion: SubjectiveOpinion; // For uncertainty tracking
  ageDays: number | null;
  exactActiveHit: boolean; // Triggers hard floor (>= 8.5) if age < 7d
  explanation: string; // Plain-language, XSS-safe string
  rawSummary?: Record<string, unknown>; // Analyst mode only
  latencyMs: number;
}

export interface RedirectHop {
  url: string;
  statusCode: number;
  timestamp: number;
  tier0Score: number;
}

export interface UrlVerdict {
  schemaVersion: '1.0.0';
  canonicalUrl: string;
  etldPlusOne: string;
  score1To10: number; // Calibrated 1.00 - 10.00
  pMalicious: number; // Dampened Bayesian probability [0, 1]
  opinion: SubjectiveOpinion;
  action: PolicyAction;
  signals: NormalizedSignal[]; // Sorted by |deltaLogOdds| desc
  redirectChain: RedirectHop[];
  evaluatedAt: string; // ISO-8601
  pipelineTier: 'TIER_0' | 'TIER_1_CACHE' | 'TIER_1_DOH' | 'TIER_2_REMOTE';
  totalLatencyMs: number;
}
