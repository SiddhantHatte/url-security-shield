import type { NormalizedSignal, RedirectHop, UrlVerdict } from '../core/types.ts';
import { fuseSignals, vacuousOpinion } from '../fusion/engine.ts';
import { BloomFilter } from '../tier0/bloom.ts';
import { canonicalizeUrl } from '../tier0/canonicalize.ts';
import { scoreLexicalSignal } from '../tier0/lexical.ts';
import { getCachedVerdict, putCachedVerdict } from '../tier1/cache.ts';
import { runRemoteAdapters, type ByokKeys } from '../tier2/adapters/index.ts';

export interface EvaluateOptions {
  bloom?: BloomFilter;
  redirectChain?: RedirectHop[];
  keys?: ByokKeys;
  skipRemote?: boolean;
  timeoutMs?: number;
}

/**
 * Evaluates a URL through Tier 0 -> Tier 1 (IndexedDB cache) -> Tier 2 (Parallel DoH + RDAP + BYOK).
 * Never hard-blocks on a Bloom-only match without Tier-1/Tier-2 corroboration.
 */
export async function evaluateUrlPipeline(
  rawUrl: string,
  options: EvaluateOptions = {}
): Promise<UrlVerdict> {
  const t0 = performance.now();
  const canon = canonicalizeUrl(rawUrl);
  const redirectChain = options.redirectChain ?? [];
  const hops = redirectChain.length;

  // Tier 0: Sync local lexical + Bloom check
  const lexicalSig = scoreLexicalSignal(canon, hops);
  const bloomHit = options.bloom ? options.bloom.has(canon.canonicalUrl) : false;

  const bloomSig: NormalizedSignal = {
    source: 'bloom',
    status: 'OK',
    // Bloom-only match raises suspicion (+2.2) to trigger Tier-1/2 verification, never silent hard-block
    deltaLogOdds: bloomHit ? 2.2 : 0,
    opinion: bloomHit ? { b: 0.35, d: 0, u: 0.65, a: 0.005 } : vacuousOpinion(),
    ageDays: null,
    exactActiveHit: false,
    explanation: bloomHit
      ? 'Local Bloom filter match (escalated for remote verification)'
      : 'Not in local Bloom filter',
    latencyMs: 0.1,
  };

  // Tier 1a: IndexedDB cache check
  try {
    const cached = await getCachedVerdict(canon.canonicalUrl);
    if (cached) {
      return {
        ...cached,
        redirectChain: redirectChain.length > 0 ? redirectChain : cached.redirectChain,
        pipelineTier: 'TIER_1_CACHE',
        totalLatencyMs: performance.now() - t0,
      };
    }
  } catch {
    // IndexedDB unavailable; continue to Tier 2
  }

  if (options.skipRemote || !canon.valid) {
    return fuseSignals({
      canonicalUrl: canon.canonicalUrl,
      etldPlusOne: canon.etldPlusOne,
      signals: [lexicalSig, bloomSig],
      redirectChain,
      pipelineTier: 'TIER_0',
      totalLatencyMs: performance.now() - t0,
    });
  }

  // Tier 1b + Tier 2: Parallel DoH + RDAP + optional BYOK with 350ms hard cap
  const remoteSignals = await runRemoteAdapters(
    canon.canonicalUrl,
    canon.etldPlusOne,
    options.keys,
    options.timeoutMs ?? 350
  );

  const allSignals = [lexicalSig, bloomSig, ...remoteSignals];
  const verdict = fuseSignals({
    canonicalUrl: canon.canonicalUrl,
    etldPlusOne: canon.etldPlusOne,
    signals: allSignals,
    redirectChain,
    pipelineTier: 'TIER_2_REMOTE',
    totalLatencyMs: performance.now() - t0,
  });

  try {
    await putCachedVerdict(verdict);
  } catch {
    // Ignore cache write errors
  }

  return verdict;
}
