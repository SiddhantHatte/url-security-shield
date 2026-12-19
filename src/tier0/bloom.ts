/**
 * Compact double-hashed (MurmurHash3 + FNV-1a) Bloom filter backed by ArrayBuffer.
 */
export class BloomFilter {
  readonly bitCount: number;
  readonly hashCount: number;
  readonly bytes: Uint8Array;

  constructor(expectedItems: number, falsePositiveRate = 1e-4) {
    const n = Math.max(1, expectedItems);
    const p = Math.min(0.5, Math.max(1e-9, falsePositiveRate));
    const m = Math.ceil((-n * Math.log(p)) / (Math.LN2 * Math.LN2));
    const k = Math.max(1, Math.round((m / n) * Math.LN2));
    this.bitCount = m;
    this.hashCount = k;
    this.bytes = new Uint8Array(Math.ceil(m / 8));
  }

  private constructorFromRaw(bitCount: number, hashCount: number, bytes: Uint8Array) {
    return Object.assign(Object.create(BloomFilter.prototype), {
      bitCount,
      hashCount,
      bytes,
    }) as BloomFilter;
  }

  static fromBuffer(buffer: ArrayBuffer): BloomFilter {
    const view = new DataView(buffer);
    const bitCount = view.getUint32(0, true);
    const hashCount = view.getUint32(4, true);
    const bytes = new Uint8Array(buffer, 8);
    return BloomFilter.prototype.constructorFromRaw(bitCount, hashCount, bytes);
  }

  toBuffer(): ArrayBuffer {
    const buf = new ArrayBuffer(8 + this.bytes.byteLength);
    const view = new DataView(buf);
    view.setUint32(0, this.bitCount, true);
    view.setUint32(4, this.hashCount, true);
    new Uint8Array(buf, 8).set(this.bytes);
    return buf;
  }

  add(key: string): void {
    const [h1, h2] = dualHash32(key);
    for (let i = 0; i < this.hashCount; i++) {
      const idx = ((h1 + i * h2) >>> 0) % this.bitCount;
      this.bytes[idx >>> 3] |= 1 << (idx & 7);
    }
  }

  has(key: string): boolean {
    const [h1, h2] = dualHash32(key);
    for (let i = 0; i < this.hashCount; i++) {
      const idx = ((h1 + i * h2) >>> 0) % this.bitCount;
      if ((this.bytes[idx >>> 3] & (1 << (idx & 7))) === 0) {
        return false;
      }
    }
    return true;
  }
}

function murmur3_32(key: string, seed = 0x9747b28c): number {
  let h1 = seed >>> 0;
  const c1 = 0xcc9e2d51;
  const c2 = 0x1b873593;
  const len = key.length;
  const nblocks = len >> 2;

  for (let i = 0; i < nblocks; i++) {
    const i4 = i << 2;
    let k1 =
      (key.charCodeAt(i4) & 0xff) |
      ((key.charCodeAt(i4 + 1) & 0xff) << 8) |
      ((key.charCodeAt(i4 + 2) & 0xff) << 16) |
      ((key.charCodeAt(i4 + 3) & 0xff) << 24);
    k1 = Math.imul(k1, c1);
    k1 = (k1 << 15) | (k1 >>> 17);
    k1 = Math.imul(k1, c2);
    h1 ^= k1;
    h1 = (h1 << 13) | (h1 >>> 19);
    h1 = (Math.imul(h1, 5) + 0xe6546b64) >>> 0;
  }

  let k1 = 0;
  const tail = nblocks << 2;
  const rem = len & 3;
  if (rem === 3) k1 ^= (key.charCodeAt(tail + 2) & 0xff) << 16;
  if (rem >= 2) k1 ^= (key.charCodeAt(tail + 1) & 0xff) << 8;
  if (rem >= 1) {
    k1 ^= key.charCodeAt(tail) & 0xff;
    k1 = Math.imul(k1, c1);
    k1 = (k1 << 15) | (k1 >>> 17);
    k1 = Math.imul(k1, c2);
    h1 ^= k1;
  }

  h1 ^= len;
  h1 ^= h1 >>> 16;
  h1 = Math.imul(h1, 0x85ebca6b);
  h1 ^= h1 >>> 13;
  h1 = Math.imul(h1, 0xc2b2ae35);
  h1 ^= h1 >>> 16;
  return h1 >>> 0;
}

function fnv1a_32(key: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < key.length; i++) {
    hash ^= key.charCodeAt(i) & 0xff;
    hash = Math.imul(hash, 0x01000193);
  }
  return hash >>> 0;
}

function dualHash32(key: string): [number, number] {
  const h1 = murmur3_32(key);
  const h2 = fnv1a_32(key) | 1; // Ensure odd step for full cycle coverage
  return [h1, h2];
}
