import type { UrlVerdict } from '../core/types.ts';

const DB_NAME = 'url_shield_cache_v1';
const DB_VERSION = 1;
const VERDICT_STORE = 'verdicts';
const BLOOM_STORE = 'bloom_snapshots';

export const TTL_BAD_MS = 15 * 60 * 1000; // 15 minutes
export const TTL_CLEAN_MS = 24 * 60 * 60 * 1000; // 24 hours
export const TTL_OFFLINE_MS = 2 * 60 * 1000; // 2 minutes
const MAX_CACHE_ENTRIES = 5000;

interface CachedEntry {
  canonicalUrl: string;
  verdict: UrlVerdict;
  expiresAt: number;
  lastAccessedAt: number;
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(VERDICT_STORE)) {
        const store = db.createObjectStore(VERDICT_STORE, { keyPath: 'canonicalUrl' });
        store.createIndex('lastAccessedAt', 'lastAccessedAt', { unique: false });
      }
      if (!db.objectStoreNames.contains(BLOOM_STORE)) {
        db.createObjectStore(BLOOM_STORE, { keyPath: 'id' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export function computeTtlMs(verdict: UrlVerdict): number {
  if (verdict.action === 'UNVERIFIED_OFFLINE') return TTL_OFFLINE_MS;
  if (verdict.action === 'BLOCK_WARN' || verdict.action === 'CAUTION_INTERSTITIAL') {
    return TTL_BAD_MS;
  }
  return TTL_CLEAN_MS;
}

export async function getCachedVerdict(canonicalUrl: string, now = Date.now()): Promise<UrlVerdict | null> {
  if (typeof indexedDB === 'undefined') return null;
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(VERDICT_STORE, 'readwrite');
    const store = tx.objectStore(VERDICT_STORE);
    const req = store.get(canonicalUrl);
    req.onsuccess = () => {
      const entry = req.result as CachedEntry | undefined;
      if (!entry) {
        resolve(null);
        return;
      }
      if (entry.expiresAt <= now) {
        store.delete(canonicalUrl);
        resolve(null);
        return;
      }
      entry.lastAccessedAt = now;
      store.put(entry);
      resolve(entry.verdict);
    };
    req.onerror = () => reject(req.error);
  });
}

export async function putCachedVerdict(verdict: UrlVerdict, now = Date.now()): Promise<void> {
  if (typeof indexedDB === 'undefined') return;
  const db = await openDb();
  const ttl = computeTtlMs(verdict);
  const entry: CachedEntry = {
    canonicalUrl: verdict.canonicalUrl,
    verdict,
    expiresAt: now + ttl,
    lastAccessedAt: now,
  };
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(VERDICT_STORE, 'readwrite');
    const store = tx.objectStore(VERDICT_STORE);
    store.put(entry);

    const countReq = store.count();
    countReq.onsuccess = () => {
      if (countReq.result > MAX_CACHE_ENTRIES) {
        const idx = store.index('lastAccessedAt');
        const cursorReq = idx.openCursor();
        let toDelete = countReq.result - MAX_CACHE_ENTRIES;
        cursorReq.onsuccess = () => {
          const cursor = cursorReq.result;
          if (cursor && toDelete > 0) {
            cursor.delete();
            toDelete--;
            cursor.continue();
          }
        };
      }
    };

    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function saveBloomSnapshot(buffer: ArrayBuffer): Promise<void> {
  if (typeof indexedDB === 'undefined') return;
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(BLOOM_STORE, 'readwrite');
    tx.objectStore(BLOOM_STORE).put({ id: 'active', buffer, updatedAt: Date.now() });
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function loadBloomSnapshot(): Promise<ArrayBuffer | null> {
  if (typeof indexedDB === 'undefined') return null;
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(BLOOM_STORE, 'readonly');
    const req = tx.objectStore(BLOOM_STORE).get('active');
    req.onsuccess = () => {
      const res = req.result as { buffer: ArrayBuffer } | undefined;
      resolve(res?.buffer ?? null);
    };
    req.onerror = () => reject(req.error);
  });
}
