import { canonicalizeUrl } from '../src/tier0/canonicalize.ts';
import { scoreLexicalSignal } from '../src/tier0/lexical.ts';
import {
  fuseSignals,
  normalizeDmarc,
  normalizeRdapAge,
  normalizeUrlhaus,
  normalizeVirusTotal,
} from '../src/fusion/engine.ts';

interface EvalSample {
  url: string;
  label: 0 | 1;
  ageDays: number;
  vtMal: number;
  vtTotal: number;
  urlhausHit: boolean;
  dmarc: 'reject' | 'quarantine' | 'none' | 'missing';
  hops: number;
}

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function generateDomainDisjointDataset(n = 1000): EvalSample[] {
  const rng = mulberry32(20261217);
  const samples: EvalSample[] = [];
  const benignHosts = ['github.com', 'wikipedia.org', 'mozilla.org', 'nytimes.com', 'apple.com', 'stripe.com'];
  const phishWords = ['login', 'verify', 'secure', 'update', 'wallet', 'account'];
  const brands = ['paypal', 'microsoft', 'chase', 'apple', 'amazon'];

  for (let i = 0; i < n; i++) {
    const isMal = rng() < 0.15;
    if (!isMal) {
      const host = benignHosts[i % benignHosts.length];
      // Include realistic paths and queries to avoid PhiUSIIL bare-homepage leakage
      const url = `https://sub${i % 7}.${host}/docs/v${i % 5}/article?ref=${i}&page=${(i % 20) + 1}`;
      samples.push({
        url,
        label: 0,
        ageDays: 400 + Math.floor(rng() * 3000),
        vtMal: rng() < 0.01 ? 1 : 0,
        vtTotal: 72,
        urlhausHit: false,
        dmarc: rng() < 0.85 ? 'reject' : 'quarantine',
        hops: rng() < 0.1 ? 2 : 1,
      });
    } else {
      const brand = brands[i % brands.length];
      const w1 = phishWords[Math.floor(rng() * phishWords.length)];
      const randHex = Math.floor(rng() * 1e8).toString(36);
      const url = `https://${w1}-${brand}-${randHex}.xyz/auth/session?id=${i}`;
      samples.push({
        url,
        label: 1,
        ageDays: Math.floor(rng() * 12),
        vtMal: rng() < 0.6 ? 4 + Math.floor(rng() * 10) : 0,
        vtTotal: 72,
        urlhausHit: rng() < 0.45,
        dmarc: rng() < 0.4 ? 'reject' : 'missing',
        hops: rng() < 0.5 ? 3 : 1,
      });
    }
  }
  return samples;
}

function computeRocAuc(scores: number[], labels: number[]): number {
  const pairs = scores.map((s, i) => ({ s, y: labels[i] })).sort((a, b) => b.s - a.s);
  const pos = labels.filter((y) => y === 1).length;
  const neg = labels.length - pos;
  if (pos === 0 || neg === 0) return 0.5;
  let tp = 0;
  let fp = 0;
  let prevTp = 0;
  let prevFp = 0;
  let auc = 0;
  for (const p of pairs) {
    if (p.y === 1) tp++;
    else fp++;
    auc += ((fp - prevFp) * (tp + prevTp)) / 2;
    prevTp = tp;
    prevFp = fp;
  }
  return auc / (pos * neg);
}

function main(): void {
  const dataset = generateDomainDisjointDataset(1000);
  const probs: number[] = [];
  const labels: number[] = [];
  const tier0Latencies: number[] = [];

  for (const item of dataset) {
    const t0 = performance.now();
    const canon = canonicalizeUrl(item.url);
    const lex = scoreLexicalSignal(canon, item.hops);
    tier0Latencies.push(performance.now() - t0);

    const verdict = fuseSignals({
      canonicalUrl: canon.canonicalUrl,
      etldPlusOne: canon.etldPlusOne,
      signals: [
        lex,
        normalizeRdapAge(item.ageDays),
        normalizeDmarc(item.dmarc, item.ageDays),
        normalizeVirusTotal(item.vtMal, 0, item.vtTotal, 1),
        normalizeUrlhaus(item.urlhausHit, item.ageDays),
      ],
      pipelineTier: 'TIER_2_REMOTE',
      totalLatencyMs: 0,
    });

    probs.push(verdict.pMalicious);
    labels.push(item.label);
  }

  let brier = 0;
  let logLoss = 0;
  for (let i = 0; i < probs.length; i++) {
    const p = Math.min(1 - 1e-6, Math.max(1e-6, probs[i]));
    const y = labels[i];
    brier += (p - y) ** 2;
    logLoss -= y * Math.log(p) + (1 - y) * Math.log(1 - p);
  }
  brier /= probs.length;
  logLoss /= probs.length;

  const rocAuc = computeRocAuc(probs, labels);
  tier0Latencies.sort((a, b) => a - b);
  const p50 = tier0Latencies[Math.floor(tier0Latencies.length * 0.5)];
  const p95 = tier0Latencies[Math.floor(tier0Latencies.length * 0.95)];
  const p99 = tier0Latencies[Math.floor(tier0Latencies.length * 0.99)];

  console.log(
    JSON.stringify(
      {
        samples: dataset.length,
        rocAuc: Number(rocAuc.toFixed(4)),
        brierScore: Number(brier.toFixed(4)),
        logLoss: Number(logLoss.toFixed(4)),
        tier0LatencyMs: {
          p50: Number(p50.toFixed(3)),
          p95: Number(p95.toFixed(3)),
          p99: Number(p99.toFixed(3)),
        },
      },
      null,
      2
    )
  );
}

main();
