import { parse as parseDomain } from 'tldts';

export const MAX_URL_LENGTH = 8192;

const TRACKING_PARAMS = new Set([
  'utm_source',
  'utm_medium',
  'utm_campaign',
  'utm_term',
  'utm_content',
  'fbclid',
  'gclid',
  'mc_cid',
  'mc_eid',
  'igshid',
]);

const DANGEROUS_SCHEMES = ['javascript:', 'data:', 'blob:', 'vbscript:'];

export interface CanonicalUrlResult {
  canonicalUrl: string;
  hostname: string;
  etldPlusOne: string;
  pathname: string;
  scheme: string;
  isDangerousScheme: boolean;
  hasAtObfuscation: boolean;
  hasPunycode: boolean;
  oversized: boolean;
  valid: boolean;
}

/**
 * Canonicalizes a URL using the native URL parser and Public Suffix List (tldts).
 * Enforces MAX_URL_LENGTH before any string scanning to prevent ReDoS/CPU exhaustion.
 */
export function canonicalizeUrl(rawInput: string): CanonicalUrlResult {
  const trimmed = rawInput.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_URL_LENGTH) {
    return {
      canonicalUrl: trimmed.slice(0, 256),
      hostname: '',
      etldPlusOne: '',
      pathname: '',
      scheme: '',
      isDangerousScheme: false,
      hasAtObfuscation: false,
      hasPunycode: false,
      oversized: trimmed.length > MAX_URL_LENGTH,
      valid: false,
    };
  }

  const lowerPrefix = trimmed.slice(0, 24).toLowerCase();
  const isDangerousScheme = DANGEROUS_SCHEMES.some((s) => lowerPrefix.startsWith(s));

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      canonicalUrl: trimmed,
      hostname: '',
      etldPlusOne: '',
      pathname: '',
      scheme: isDangerousScheme ? lowerPrefix.split(':')[0] : '',
      isDangerousScheme,
      hasAtObfuscation: trimmed.includes('@'),
      hasPunycode: trimmed.toLowerCase().includes('xn--'),
      oversized: false,
      valid: false,
    };
  }

  const hasAtObfuscation = parsed.username !== '' || parsed.password !== '';
  const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  const hasPunycode = hostname.split('.').some((label) => label.startsWith('xn--'));

  // Strip common tracking query parameters deterministically
  const keptParams: Array<[string, string]> = [];
  for (const [k, v] of parsed.searchParams.entries()) {
    if (!TRACKING_PARAMS.has(k.toLowerCase())) {
      keptParams.push([k, v]);
    }
  }
  parsed.search = '';
  for (const [k, v] of keptParams) {
    parsed.searchParams.append(k, v);
  }
  parsed.hash = '';

  const domainInfo = parseDomain(hostname);
  const etldPlusOne = (domainInfo.domain ?? hostname).toLowerCase();

  let canonicalPath = parsed.pathname;
  if (canonicalPath.length > 1 && canonicalPath.endsWith('/')) {
    canonicalPath = canonicalPath.slice(0, -1);
  }
  parsed.pathname = canonicalPath;

  return {
    canonicalUrl: parsed.toString(),
    hostname,
    etldPlusOne,
    pathname: canonicalPath,
    scheme: parsed.protocol.replace(/:$/, '').toLowerCase(),
    isDangerousScheme: isDangerousScheme || DANGEROUS_SCHEMES.includes(parsed.protocol.toLowerCase()),
    hasAtObfuscation,
    hasPunycode,
    oversized: false,
    valid: true,
  };
}
