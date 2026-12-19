import 'fake-indexeddb/auto';
import { describe, expect, it, vi, afterEach } from 'vitest';
import { evaluateUrlPipeline } from '../src/background/pipeline.ts';
import { BloomFilter } from '../src/tier0/bloom.ts';
import { canonicalizeUrl } from '../src/tier0/canonicalize.ts';

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Phase 4 — Pipeline Orchestration & Bloom Escalation', () => {
  it('never hard-blocks silently on a Bloom-only match when remote feeds are unavailable', async () => {
    const bf = new BloomFilter(1000, 1e-4);
    const canon = canonicalizeUrl('https://benign-looking-site.example.org/page');
    bf.add(canon.canonicalUrl);

    // Simulate all remote calls timing out
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new DOMException('Aborted', 'AbortError'));

    const verdict = await evaluateUrlPipeline(canon.canonicalUrl, { bloom: bf, timeoutMs: 20 });
    expect(verdict.action).not.toBe('BLOCK_WARN');
  });

  it('flags a 3-hop redirect chain ending in a brand-spoofing high-entropy domain', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new DOMException('Aborted', 'AbortError'));

    const verdict = await evaluateUrlPipeline(
      'https://login-paypal-security-verify-8829a.xyz/auth',
      {
        redirectChain: [
          { url: 'https://bit.ly/3x', statusCode: 302, timestamp: 1, tier0Score: 1.1 },
          { url: 'https://hop.tracker.top/r', statusCode: 302, timestamp: 2, tier0Score: 2.3 },
          { url: 'https://login-paypal-security-verify-8829a.xyz/auth', statusCode: 200, timestamp: 3, tier0Score: 7.5 },
        ],
        skipRemote: true,
      }
    );

    expect(verdict.redirectChain.length).toBe(3);
    expect(verdict.score1To10).toBeGreaterThan(3.5);
    expect(verdict.signals[0].deltaLogOdds).toBeGreaterThan(4.0);
  });
});
