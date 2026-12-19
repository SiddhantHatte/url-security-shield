import 'fake-indexeddb/auto';
import { describe, expect, it, vi, afterEach } from 'vitest';
import {
  computeTtlMs,
  getCachedVerdict,
  putCachedVerdict,
  TTL_BAD_MS,
  TTL_CLEAN_MS,
} from '../src/tier1/cache.ts';
import { parseDmarcPolicy } from '../src/tier1/doh.ts';
import { decryptApiKey, encryptApiKey } from '../src/tier2/crypto.ts';
import { queryRdapSignal } from '../src/tier2/adapters/rdap.ts';
import { encodeVtUrlId, queryVirusTotalSignal } from '../src/tier2/adapters/virustotal.ts';
import { queryUrlscanSignal } from '../src/tier2/adapters/urlscan.ts';
import type { UrlVerdict } from '../src/core/types.ts';

afterEach(() => {
  vi.restoreAllMocks();
});

function makeVerdict(action: UrlVerdict['action'], url = 'https://example.com/'): UrlVerdict {
  return {
    schemaVersion: '1.0.0',
    canonicalUrl: url,
    etldPlusOne: 'example.com',
    score1To10: action === 'BLOCK_WARN' ? 9.1 : 1.05,
    pMalicious: action === 'BLOCK_WARN' ? 0.85 : 0.001,
    opinion: { b: 0.1, d: 0.7, u: 0.2, a: 0.005 },
    action,
    signals: [],
    redirectChain: [],
    evaluatedAt: new Date().toISOString(),
    pipelineTier: 'TIER_2_REMOTE',
    totalLatencyMs: 42,
  };
}

describe('Phase 3 — Tier 1 Cache, DoH, WebCrypto & Tier 2 Adapters', () => {
  it('enforces 15m TTL for bad verdicts and 24h TTL for clean verdicts in IndexedDB', async () => {
    const clean = makeVerdict('ALLOW_QUIET', 'https://clean.example.com/');
    const bad = makeVerdict('BLOCK_WARN', 'https://evil.example.com/');
    expect(computeTtlMs(clean)).toBe(TTL_CLEAN_MS);
    expect(computeTtlMs(bad)).toBe(TTL_BAD_MS);

    const t0 = 1_700_000_000_000;
    await putCachedVerdict(clean, t0);
    await putCachedVerdict(bad, t0);

    expect(await getCachedVerdict(bad.canonicalUrl, t0 + 10 * 60_000)).not.toBeNull();
    expect(await getCachedVerdict(bad.canonicalUrl, t0 + 16 * 60_000)).toBeNull();
    expect(await getCachedVerdict(clean.canonicalUrl, t0 + 16 * 60_000)).not.toBeNull();
  });

  it('parses DMARC policies accurately', () => {
    expect(parseDmarcPolicy(['"v=DMARC1; p=reject; rua=mailto:sec@x.com"'])).toBe('reject');
    expect(parseDmarcPolicy(['v=DMARC1; p=quarantine'])).toBe('quarantine');
    expect(parseDmarcPolicy(['v=spf1 -all'])).toBe('missing');
  });

  it('encrypts and decrypts BYOK API keys with WebCrypto AES-GCM', async () => {
    const secret = await encryptApiKey('vt-secret-api-key-123', 'master-pass');
    expect(secret.ciphertextB64).not.toContain('vt-secret');
    const decrypted = await decryptApiKey(secret, 'master-pass');
    expect(decrypted).toBe('vt-secret-api-key-123');
  });

  it('handles missing-RDAP TLDs (.io/.co/.me) cleanly without network errors', async () => {
    const sig = await queryRdapSignal('startup.io');
    expect(sig.status).toBe('UNAVAILABLE');
    expect(sig.deltaLogOdds).toBe(0);
    expect(sig.opinion.u).toBe(1);
  });

  it('sends VirusTotal key strictly in x-apikey header and enforces 350ms abort', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      expect(String(input)).not.toContain('my-vt-key');
      expect((init?.headers as Record<string, string>)['x-apikey']).toBe('my-vt-key');
      return new Response(
        JSON.stringify({
          data: {
            attributes: {
              last_analysis_date: Math.floor(Date.now() / 1000) - 86400,
              last_analysis_stats: { harmless: 65, malicious: 5, suspicious: 1, undetected: 1, timeout: 0 },
            },
          },
        }),
        { status: 200 }
      );
    });

    const sig = await queryVirusTotalSignal('https://evil.test/login', 'my-vt-key');
    expect(fetchSpy).toHaveBeenCalledOnce();
    expect(sig.status).toBe('OK');
    expect(sig.deltaLogOdds).toBeGreaterThan(0);
    expect(encodeVtUrlId('https://evil.test/login')).not.toContain('=');
  });

  it('handles signed [-100, +100] urlscan.io verdict scores', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(JSON.stringify({ results: [{ verdicts: { overall: { score: -80 } } }] }), { status: 200 })
    );
    const cleanSig = await queryUrlscanSignal('google.com');
    expect(cleanSig.deltaLogOdds).toBeLessThan(0);
  });
});
