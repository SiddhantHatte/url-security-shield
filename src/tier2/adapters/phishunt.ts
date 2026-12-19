import { BloomFilter } from '../../tier0/bloom.ts';
import { canonicalizeUrl } from '../../tier0/canonicalize.ts';
import { saveBloomSnapshot } from '../../tier1/cache.ts';

export interface PhishuntSyncResult {
  bloom: BloomFilter;
  entryCount: number;
  topDomains: string[];
}

/**
 * Fetches the keyless Phishunt hourly TXT/JSON feed, rebuilds the local Bloom filter,
 * and persists the snapshot to IndexedDB.
 */
export async function syncPhishuntFeed(
  feedUrl = 'https://phishunt.io/feed.txt',
  timeoutMs = 5000
): Promise<PhishuntSyncResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetch(feedUrl, { signal: controller.signal });
    if (!res.ok) {
      throw new Error(`Phishunt feed HTTP ${res.status}`);
    }
    const text = await res.text();
    const lines = text
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.startsWith('http://') || l.startsWith('https://'));

    const bloom = new BloomFilter(Math.max(10_000, lines.length), 1e-4);
    const domainSet = new Set<string>();

    for (const raw of lines) {
      const canon = canonicalizeUrl(raw);
      if (canon.valid) {
        bloom.add(canon.canonicalUrl);
        if (canon.hostname) domainSet.add(canon.hostname);
      }
    }

    await saveBloomSnapshot(bloom.toBuffer());

    return {
      bloom,
      entryCount: lines.length,
      topDomains: Array.from(domainSet).slice(0, 25_000),
    };
  } finally {
    clearTimeout(timer);
  }
}
