const ALLOWED_HOSTS = new Set([
  'oauth-redirect.googleusercontent.com',
  'oauth-redirect-sandbox.googleusercontent.com',
  'oauth-redirect-test.googleusercontent.com',
]);

/** Only Gemini's OAuth redirect endpoints may receive authorization codes. */
export function isAllowedRedirectUri(uri: string): boolean {
  let u: URL;
  try {
    u = new URL(uri);
  } catch {
    return false;
  }
  if (u.protocol !== 'https:') return false;
  if (u.username || u.password || u.port || u.hash) return false;
  if (uri.includes('#')) return false;
  if (!ALLOWED_HOSTS.has(u.hostname)) return false;
  return /^\/[ra]\/.+/.test(u.pathname);
}
