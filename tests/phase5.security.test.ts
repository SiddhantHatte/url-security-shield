import { describe, expect, it } from 'vitest';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';

function collectTsFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      out.push(...collectTsFiles(full));
    } else if (full.endsWith('.ts')) {
      out.push(full);
    }
  }
  return out;
}

describe('Phase 5 — Static XSS & Security Gate', () => {
  it('contains zero innerHTML, outerHTML, insertAdjacentHTML, eval, or new Function in src/', () => {
    const files = collectTsFiles(resolve(process.cwd(), 'src'));
    expect(files.length).toBeGreaterThan(5);
    const forbidden = /\.(innerHTML|outerHTML|insertAdjacentHTML)\b|\beval\s*\(|new\s+Function\s*\(/;
    for (const file of files) {
      const content = readFileSync(file, 'utf-8');
      expect(content, `Forbidden sink found in ${file}`).not.toMatch(forbidden);
    }
  });
});
