import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

interface ManifestV3 {
  manifest_version: number;
  permissions?: string[];
  optional_host_permissions?: string[];
  content_security_policy?: {
    extension_pages?: string;
  };
  web_accessible_resources?: Array<{
    resources?: string[];
    matches?: string[];
  }>;
}

describe('Phase 0 — Manifest V3 Security Invariants', () => {
  const manifestPath = resolve(process.cwd(), 'manifest.json');
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf-8')) as ManifestV3;

  it('uses manifest_version 3 with minimal required permissions and no mandatory <all_urls>', () => {
    expect(manifest.manifest_version).toBe(3);
    const perms = manifest.permissions ?? [];
    expect(perms).not.toContain('<all_urls>');
    expect(perms).toContain('storage');
    expect(perms).toContain('alarms');
    expect(perms).toContain('declarativeNetRequest');
    expect(perms).toContain('webNavigation');
    expect(perms).toContain('webRequest');
    expect(manifest.optional_host_permissions ?? []).toContain('<all_urls>');
  });

  it('enforces strict CSP without unsafe-inline, unsafe-eval, or remote script sources', () => {
    const csp = manifest.content_security_policy?.extension_pages ?? '';
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("base-uri 'none'");
    expect(csp).not.toMatch(/unsafe-inline|unsafe-eval|http:|https:/i);
  });

  it('exposes zero HTML files in web_accessible_resources (anti-clickjacking)', () => {
    const war = manifest.web_accessible_resources ?? [];
    for (const entry of war) {
      for (const res of entry.resources ?? []) {
        expect(res.toLowerCase()).not.toMatch(/\.html?$/);
      }
    }
  });
});
