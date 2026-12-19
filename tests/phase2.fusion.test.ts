import { describe, expect, it } from 'vitest';
import {
  cumulativeFuse,
  fuseSignals,
  normalizeAbuseIpDb,
  normalizeDmarc,
  normalizeRdapAge,
  normalizeUrlhaus,
  normalizeVirusTotal,
  vacuousOpinion,
} from '../src/fusion/engine.ts';
import { canonicalizeUrl } from '../src/tier0/canonicalize.ts';
import { scoreLexicalSignal } from '../src/tier0/lexical.ts';
import type { NormalizedSignal } from '../src/core/types.ts';

function offlineSignal(source: NormalizedSignal['source']): NormalizedSignal {
  return {
    source,
    status: 'TIMEOUT',
    deltaLogOdds: 0,
    opinion: vacuousOpinion(),
    ageDays: null,
    exactActiveHit: false,
    explanation: `${source} timed out`,
    latencyMs: 350,
  };
}

describe('Phase 2 — Mathematical Fusion Engine & 8 Canonical Scenarios', () => {
  it('satisfies Subjective Logic identity and uncertainty monotonicity', () => {
    const vac = vacuousOpinion();
    const rdap = normalizeRdapAge(2).opinion;
    const fusedWithVac = cumulativeFuse(rdap, vac);
    expect(fusedWithVac.b).toBeCloseTo(rdap.b, 6);
    expect(fusedWithVac.d).toBeCloseTo(rdap.d, 6);
    expect(fusedWithVac.u).toBeCloseTo(rdap.u, 6);

    const vt = normalizeVirusTotal(0, 0, 72, 1).opinion;
    const fused = cumulativeFuse(rdap, vt);
    expect(fused.u).toBeLessThanOrEqual(Math.min(rdap.u, vt.u));
  });

  it('Scenario A: Confirmed Phishing (VT 12+3/72, URLhaus 2d, RDAP 2d) -> BLOCK_WARN ~10.00', () => {
    const verdict = fuseSignals({
      canonicalUrl: 'https://login-paypal-verify.xyz/auth',
      etldPlusOne: 'login-paypal-verify.xyz',
      signals: [
        normalizeVirusTotal(12, 3, 72, 2),
        normalizeUrlhaus(true, 2),
        normalizeRdapAge(2),
        scoreLexicalSignal(canonicalizeUrl('https://login-paypal-verify.xyz/auth')),
      ],
      pipelineTier: 'TIER_2_REMOTE',
      totalLatencyMs: 180,
    });
    expect(verdict.action).toBe('BLOCK_WARN');
    expect(verdict.score1To10).toBeGreaterThanOrEqual(9.9);
  });

  it('Scenario B: Zero-Day Homoglyph (0 hits, 1d, DMARC=reject) -> BLOCK_WARN (> 6.5)', () => {
    const canon = canonicalizeUrl('https://xn--pple-43d.com/signin');
    const verdict = fuseSignals({
      canonicalUrl: canon.canonicalUrl,
      etldPlusOne: canon.etldPlusOne,
      signals: [
        scoreLexicalSignal(canon),
        normalizeRdapAge(1),
        normalizeDmarc('reject', 1),
        normalizeVirusTotal(0, 0, 72, 0),
      ],
      pipelineTier: 'TIER_2_REMOTE',
      totalLatencyMs: 120,
    });
    expect(verdict.action).toBe('BLOCK_WARN');
    expect(verdict.score1To10).toBeGreaterThan(6.5);
  });

  it('Scenario C: Compromised Legit (12 yr domain, active URLhaus) -> BLOCK_WARN (>= 8.50 floor)', () => {
    const verdict = fuseSignals({
      canonicalUrl: 'https://department.example-edu.org/uploads/payload.exe',
      etldPlusOne: 'example-edu.org',
      signals: [
        normalizeRdapAge(365 * 12),
        normalizeDmarc('reject', 365 * 12),
        normalizeUrlhaus(true, 1),
      ],
      pipelineTier: 'TIER_2_REMOTE',
      totalLatencyMs: 150,
    });
    expect(verdict.action).toBe('BLOCK_WARN');
    expect(verdict.score1To10).toBeGreaterThanOrEqual(8.5);
  });

  it('Scenario D: Clean SaaS (VT 0/72, 15 yr, CDN) -> ALLOW_QUIET (~1.03)', () => {
    const canon = canonicalizeUrl('https://app.slack.com/client');
    const verdict = fuseSignals({
      canonicalUrl: canon.canonicalUrl,
      etldPlusOne: canon.etldPlusOne,
      signals: [
        scoreLexicalSignal(canon),
        normalizeVirusTotal(0, 0, 72, 1),
        normalizeRdapAge(365 * 15),
        normalizeDmarc('reject', 365 * 15),
        normalizeAbuseIpDb(0, 0, true, 1),
      ],
      pipelineTier: 'TIER_2_REMOTE',
      totalLatencyMs: 95,
    });
    expect(verdict.action).toBe('ALLOW_QUIET');
    expect(verdict.score1To10).toBeLessThan(1.2);
  });

  it('Scenario E: Noisy CDN Conflict (AbuseIPDB 90% on shared CDN, clean VT/RDAP) -> ALLOW_QUIET', () => {
    const canon = canonicalizeUrl('https://docs.clean-saas.io/guide');
    const verdict = fuseSignals({
      canonicalUrl: canon.canonicalUrl,
      etldPlusOne: canon.etldPlusOne,
      signals: [
        scoreLexicalSignal(canon),
        normalizeAbuseIpDb(90, 50, true, 2),
        normalizeVirusTotal(0, 0, 72, 1),
        normalizeRdapAge(365 * 6),
        normalizeDmarc('reject', 365 * 6),
      ],
      pipelineTier: 'TIER_2_REMOTE',
      totalLatencyMs: 140,
    });
    expect(verdict.action).toBe('ALLOW_QUIET');
    expect(verdict.score1To10).toBeLessThan(1.5);
  });

  it('Scenario F: Offline / Timeout (all remote APIs down) -> UNVERIFIED_OFFLINE (u >= 0.55)', () => {
    const canon = canonicalizeUrl('https://unknown-site.example.net/login');
    const verdict = fuseSignals({
      canonicalUrl: canon.canonicalUrl,
      etldPlusOne: canon.etldPlusOne,
      signals: [
        scoreLexicalSignal(canon),
        offlineSignal('rdap'),
        offlineSignal('virustotal'),
        offlineSignal('urlhaus'),
        offlineSignal('doh_dmarc'),
      ],
      pipelineTier: 'TIER_0',
      totalLatencyMs: 350,
    });
    expect(verdict.opinion.u).toBeGreaterThanOrEqual(0.55);
    expect(verdict.action).toBe('UNVERIFIED_OFFLINE');
  });

  it('Scenario G: Stale URLhaus (180d) on clean established domain -> ALLOW_QUIET', () => {
    const canon = canonicalizeUrl('https://blog.established.org/post');
    const verdict = fuseSignals({
      canonicalUrl: canon.canonicalUrl,
      etldPlusOne: canon.etldPlusOne,
      signals: [
        scoreLexicalSignal(canon),
        normalizeUrlhaus(true, 180),
        normalizeVirusTotal(0, 0, 72, 1),
        normalizeRdapAge(365 * 8),
        normalizeDmarc('reject', 365 * 8),
      ],
      pipelineTier: 'TIER_2_REMOTE',
      totalLatencyMs: 110,
    });
    expect(verdict.action).toBe('ALLOW_QUIET');
    expect(verdict.score1To10).toBeLessThan(1.5);
  });

  it('Scenario H: 3-Hop Redirect Chain (4d domain, brand spoof, high entropy) -> BLOCK_WARN', () => {
    const canon = canonicalizeUrl('https://login-paypal-security-verify-8829a.xyz/verify');
    const verdict = fuseSignals({
      canonicalUrl: canon.canonicalUrl,
      etldPlusOne: canon.etldPlusOne,
      signals: [
        scoreLexicalSignal(canon, 3),
        normalizeRdapAge(4),
        normalizeDmarc('missing', 4),
      ],
      pipelineTier: 'TIER_2_REMOTE',
      totalLatencyMs: 130,
    });
    expect(verdict.action).toBe('BLOCK_WARN');
    expect(verdict.score1To10).toBeGreaterThan(6.5);
  });
});
