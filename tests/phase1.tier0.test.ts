import { describe, expect, it } from 'vitest';
import { canonicalizeUrl, MAX_URL_LENGTH } from '../src/tier0/canonicalize.ts';
import {
  damerauLevenshtein,
  extractLexicalFeatures,
  scoreLexicalSignal,
  shannonEntropy,
} from '../src/tier0/lexical.ts';
import { BloomFilter } from '../src/tier0/bloom.ts';

describe('Phase 1 — Tier 0 Canonicalizer, Lexical Engine & Bloom Filter', () => {
  it('canonicalizes URLs, strips tracking params, and enforces max length', () => {
    const res = canonicalizeUrl('https://Example.COM/login/?utm_source=x&id=42#frag');
    expect(res.valid).toBe(true);
    expect(res.hostname).toBe('example.com');
    expect(res.etldPlusOne).toBe('example.com');
    expect(res.canonicalUrl).toBe('https://example.com/login?id=42');

    const jsRes = canonicalizeUrl('javascript:alert(1)');
    expect(jsRes.isDangerousScheme).toBe(true);

    const atRes = canonicalizeUrl('https://paypal.com@evil.example.com/login');
    expect(atRes.hasAtObfuscation).toBe(true);

    const huge = 'https://example.com/' + 'a'.repeat(MAX_URL_LENGTH);
    const hugeRes = canonicalizeUrl(huge);
    expect(hugeRes.oversized).toBe(true);
    expect(hugeRes.valid).toBe(false);
  });

  it('matches reference Shannon entropy values within ±0.01', () => {
    expect(shannonEntropy('google.com')).toBeCloseTo(2.646, 2);
    expect(shannonEntropy('microsoft.com')).toBeCloseTo(3.027, 2);
    expect(shannonEntropy('x9k2m7p4q1r8v3z6w5b0.top')).toBeCloseTo(4.502, 2);
  });

  it('detects homoglyphs, punycode, and brand typosquatting without flagging legitimate brands', () => {
    expect(damerauLevenshtein('paypa1', 'paypal', 2)).toBe(1);

    const legit = extractLexicalFeatures(canonicalizeUrl('https://accounts.google.com/signin'));
    expect(legit.isBrandSpoof).toBe(false);
    expect(legit.isHomoglyph).toBe(false);

    const spoof = extractLexicalFeatures(canonicalizeUrl('https://login-paypal-security-verify-8829a.xyz/auth'));
    expect(spoof.isBrandSpoof).toBe(true);
    expect(spoof.matchedBrand).toBe('paypal');
    expect(spoof.entropy).toBeGreaterThan(3.8);

    const puny = extractLexicalFeatures(canonicalizeUrl('https://xn--pple-43d.com/'));
    expect(puny.isHomoglyph).toBe(true);
  });

  it('maintains Bloom filter FPR <= 2e-4 on 50,000 keys and round-trips ArrayBuffer', () => {
    const n = 50_000;
    const bf = new BloomFilter(n, 1e-4);
    for (let i = 0; i < n; i++) {
      bf.add(`https://malicious-${i}.example.xyz/path/${i}`);
    }
    for (let i = 0; i < 1000; i++) {
      expect(bf.has(`https://malicious-${i}.example.xyz/path/${i}`)).toBe(true);
    }

    const restored = BloomFilter.fromBuffer(bf.toBuffer());
    let falsePositives = 0;
    const trials = 50_000;
    for (let i = 0; i < trials; i++) {
      if (restored.has(`https://benign-${i}.clean.org/page/${i}`)) {
        falsePositives++;
      }
    }
    const fpr = falsePositives / trials;
    expect(fpr).toBeLessThanOrEqual(2e-4);
  });

  it('executes Tier-0 scoring with p99 latency under 5 ms', () => {
    const bf = new BloomFilter(10_000, 1e-4);
    bf.add('https://known-bad.example.com/phish');
    const samples = [
      'https://google.com/search?q=test',
      'https://login-paypal-security-verify-8829a.xyz/auth',
      'https://x9k2m7p4q1r8v3z6w5b0.top/a/b/c',
    ];
    const latencies: number[] = [];
    for (let i = 0; i < 500; i++) {
      const url = samples[i % samples.length];
      const t0 = performance.now();
      const canon = canonicalizeUrl(url);
      bf.has(canon.canonicalUrl);
      scoreLexicalSignal(canon, i % 4);
      latencies.push(performance.now() - t0);
    }
    latencies.sort((a, b) => a - b);
    const p99 = latencies[Math.floor(latencies.length * 0.99)];
    expect(p99).toBeLessThan(5);
  });
});
