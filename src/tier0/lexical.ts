import brandsData from './brands.json' with { type: 'json' };
import type { NormalizedSignal, SubjectiveOpinion } from '../core/types.ts';
import type { CanonicalUrlResult } from './canonicalize.ts';

interface BrandEntry {
  brand: string;
  domains: string[];
}

const BRANDS: BrandEntry[] = brandsData as BrandEntry[];

const CONFUSABLE_MAP: Record<string, string> = {
  '\u0430': 'a', // Cyrillic а
  '\u0435': 'e', // Cyrillic е
  '\u043e': 'o', // Cyrillic о
  '\u0440': 'p', // Cyrillic р
  '\u0441': 'c', // Cyrillic с
  '\u0443': 'y', // Cyrillic у
  '\u0445': 'x', // Cyrillic х
  '\u0456': 'i', // Cyrillic і
  '\u0458': 'j', // Cyrillic ј
  '\u0455': 's', // Cyrillic ѕ
  '\u04bb': 'h', // Cyrillic һ
  '\u0501': 'd', // Cyrillic ԁ
  '\u03b1': 'a', // Greek α
  '\u03b5': 'e', // Greek ε
  '\u03bf': 'o', // Greek ο
  '\u03c1': 'p', // Greek ρ
  '\u03c2': 's', // Greek ς
  '\u03c5': 'u', // Greek υ
  '\u03c7': 'x', // Greek χ
  '\u03b9': 'i', // Greek ι
  '\u03ba': 'k', // Greek κ
  '\u03bd': 'v', // Greek ν
  '\u03c4': 't', // Greek τ
};

/**
 * Computes Shannon entropy H(s) = -sum p(c) log2 p(c) in bits/char.
 */
export function shannonEntropy(input: string): number {
  if (input.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = input.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Maps Unicode confusable characters (Cyrillic/Greek) to their ASCII skeleton.
 */
export function toConfusableSkeleton(input: string): { skeleton: string; hasConfusables: boolean } {
  let hasConfusables = false;
  let out = '';
  for (const ch of input.toLowerCase()) {
    const mapped = CONFUSABLE_MAP[ch];
    if (mapped) {
      hasConfusables = true;
      out += mapped;
    } else {
      out += ch;
    }
  }
  return { skeleton: out, hasConfusables };
}

/**
 * Computes optimal string alignment (restricted Damerau-Levenshtein) distance,
 * exiting early if length difference exceeds maxDist.
 */
export function damerauLevenshtein(a: string, b: string, maxDist = 2): number {
  if (Math.abs(a.length - b.length) > maxDist) return maxDist + 1;
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;

  for (let i = 1; i <= m; i++) {
    let rowMin = maxDist + 1;
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let val = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        val = Math.min(val, dp[i - 2][j - 2] + cost);
      }
      dp[i][j] = val;
      if (val < rowMin) rowMin = val;
    }
    if (rowMin > maxDist) return maxDist + 1;
  }
  return dp[m][n];
}

export interface LexicalFeatures {
  entropy: number;
  isHomoglyph: boolean;
  isBrandSpoof: boolean;
  matchedBrand: string | null;
  subdomainDepth: number;
  digitRatio: number;
  isDangerousScheme: boolean;
  hasAtObfuscation: boolean;
  redirectHops: number;
}

export function extractLexicalFeatures(
  canonical: CanonicalUrlResult,
  redirectHops = 0
): LexicalFeatures {
  const host = canonical.hostname;
  const entropy = shannonEntropy(host);
  const { skeleton, hasConfusables } = toConfusableSkeleton(host);
  const isHomoglyph = canonical.hasPunycode || hasConfusables;

  const labels = skeleton.split('.').filter(Boolean);
  const subdomainDepth = Math.max(0, labels.length - 2);
  const digits = (host.match(/\d/g) ?? []).length;
  const letters = (host.match(/[a-z]/g) ?? []).length;
  const digitRatio = letters + digits > 0 ? digits / (letters + digits) : 0;

  let isBrandSpoof = false;
  let matchedBrand: string | null = null;

  if (host.length > 0) {
    // Check labels outside the brand's authoritative eTLD+1
    const nonTldLabels = labels.slice(0, -1);
    const tokens = nonTldLabels.flatMap((lbl) => lbl.split(/[-_]+/).filter(Boolean));

    for (const entry of BRANDS) {
      const isAuthoritative = entry.domains.some(
        (d) => canonical.etldPlusOne === d || host === d || host.endsWith(`.${d}`)
      );
      if (isAuthoritative) continue;

      // Exact brand token stuffed into subdomain or hyphenated label
      if (tokens.some((tok) => tok === entry.brand || tok.includes(entry.brand))) {
        isBrandSpoof = true;
        matchedBrand = entry.brand;
        break;
      }

      // Typosquatting via bounded Damerau-Levenshtein <= 2 (<= 1 for short brands)
      const allowedDist = entry.brand.length <= 4 ? 1 : 2;
      for (const tok of tokens) {
        if (tok.length < 3) continue;
        const dist = damerauLevenshtein(tok, entry.brand, allowedDist);
        if (dist > 0 && dist <= allowedDist) {
          isBrandSpoof = true;
          matchedBrand = entry.brand;
          break;
        }
      }
      if (isBrandSpoof) break;
    }
  }

  return {
    entropy,
    isHomoglyph,
    isBrandSpoof,
    matchedBrand,
    subdomainDepth,
    digitRatio,
    isDangerousScheme: canonical.isDangerousScheme,
    hasAtObfuscation: canonical.hasAtObfuscation,
    redirectHops,
  };
}

/**
 * Scores lexical & redirect features into a NormalizedSignal using Section 2.1 formulas.
 */
export function scoreLexicalSignal(
  canonical: CanonicalUrlResult,
  redirectHops = 0,
  baseRate = 0.005
): NormalizedSignal {
  const t0 = performance.now();
  const f = extractLexicalFeatures(canonical, redirectHops);

  let deltaLogOdds = 0;
  const reasons: string[] = [];

  if (f.entropy > 3.8) {
    deltaLogOdds += 1.4 * Math.min(2, (f.entropy - 3.8) / 0.8);
    reasons.push(`High hostname entropy (${f.entropy.toFixed(2)} bits/char)`);
  }
  if (f.isHomoglyph) {
    deltaLogOdds += 3.2;
    reasons.push('IDN/Punycode or homoglyph characters detected');
  }
  if (f.isBrandSpoof) {
    deltaLogOdds += 2.6;
    reasons.push(`Potential brand impersonation (${f.matchedBrand ?? 'known brand'})`);
  }
  if (f.redirectHops >= 2) {
    deltaLogOdds += 0.55 * Math.min(3, f.redirectHops - 1);
    reasons.push(`Multi-hop redirect chain (${f.redirectHops} hops)`);
  }
  if (f.isDangerousScheme) {
    deltaLogOdds += 3.0;
    reasons.push('Dangerous URI scheme');
  }
  if (f.hasAtObfuscation) {
    deltaLogOdds += 2.5;
    reasons.push('Credential @-symbol URL obfuscation');
  }

  const r = Math.max(0, deltaLogOdds) * 0.35;
  const s = deltaLogOdds === 0 ? 0.1 : 0;
  const W = 2.0;
  const tau = 0.75;
  const b = (r / (r + s + W)) * tau;
  const d = (s / (r + s + W)) * tau;
  const opinion: SubjectiveOpinion = { b, d, u: Math.max(0, 1 - b - d), a: baseRate };

  return {
    source: 'lexical',
    status: 'OK',
    deltaLogOdds,
    opinion,
    ageDays: null,
    exactActiveHit: false,
    explanation: reasons.length > 0 ? reasons.join('; ') : 'No lexical or structural anomalies',
    rawSummary: { ...f },
    latencyMs: performance.now() - t0,
  };
}
