import type { IncomingHttpHeaders } from 'node:http';

const PROXY_FORWARDING_HEADERS = new Set([
  'tailscale-user-login',
  'x-forwarded-for',
  'x-forwarded-host',
  'forwarded',
]);

/** Checks strict Host header match against `127.0.0.1:<expectedPort>` or `localhost:<expectedPort>`. */
export function isLoopbackHost(hostHeader: string | undefined, expectedPort: number): boolean {
  if (!hostHeader || !Number.isInteger(expectedPort) || expectedPort <= 0) return false;
  const h = hostHeader.trim().toLowerCase();
  return h === `127.0.0.1:${expectedPort}` || h === `localhost:${expectedPort}`;
}

/** Returns true if any proxy/tailnet forwarding header is present with a non-empty value. */
export function hasProxyForwardingHeaders(headers: IncomingHttpHeaders): boolean {
  for (const [key, value] of Object.entries(headers)) {
    if (!PROXY_FORWARDING_HEADERS.has(key.toLowerCase())) continue;
    if (value === undefined) continue;
    if (Array.isArray(value)) {
      if (value.some((v) => v.trim().length > 0)) return true;
    } else if (String(value).trim().length > 0) {
      return true;
    }
  }
  return false;
}

function normalizeHttpsHost(raw: string | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed || /[\s/\\@]/.test(trimmed)) return null;
  if (trimmed.endsWith(':443')) {
    const base = trimmed.slice(0, -4);
    if (base.startsWith('[') ? base.endsWith(']') : !base.includes(':')) {
      return base || null;
    }
  }
  return trimmed;
}

/**
 * Compares Host header against an expected URL.host value per RFC 9110:
 * case-insensitive and treats explicit default HTTPS port `:443` as equivalent to omitted.
 */
export function isExactHost(hostHeader: string | undefined, expectedHost: string): boolean {
  const actual = normalizeHttpsHost(hostHeader);
  const expected = normalizeHttpsHost(expectedHost);
  return actual !== null && expected !== null && actual === expected;
}
