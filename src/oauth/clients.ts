import type { BridgeConfig, BridgeConfigV2 } from '../config.js';
import { safeEqual, sha256Hex } from '../crypto.js';
import { OAuthError } from './errors.js';

export interface ClientCredentials {
  clientId?: string;
  clientSecret?: string;
}

export function authenticateClient(cfg: BridgeConfig | BridgeConfigV2, creds: ClientCredentials): void {
  const { clientId, clientSecret } = creds;
  if (!clientId || !clientSecret) throw new OAuthError('invalid_client', 'client authentication required');
  const idOk = safeEqual(clientId, cfg.clientId);
  const secretOk = safeEqual(sha256Hex(clientSecret), cfg.clientSecretHash);
  if (!idOk || !secretOk) throw new OAuthError('invalid_client', 'client authentication failed');
}

/** Reads client_secret_basic first, then client_secret_post. */
export function parseClientCredentials(
  headers: Record<string, string | string[] | undefined>,
  body: Record<string, unknown>,
): ClientCredentials {
  const auth = headers['authorization'];
  const value = Array.isArray(auth) ? auth[0] : auth;
  if (value && /^basic /i.test(value)) {
    const decoded = Buffer.from(value.slice(6).trim(), 'base64').toString('utf8');
    const idx = decoded.indexOf(':');
    if (idx >= 0) {
      return {
        clientId: safeDecode(decoded.slice(0, idx)),
        clientSecret: safeDecode(decoded.slice(idx + 1)),
      };
    }
  }
  return {
    clientId: typeof body.client_id === 'string' ? body.client_id : undefined,
    clientSecret: typeof body.client_secret === 'string' ? body.client_secret : undefined,
  };
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s.replace(/\+/g, ' '));
  } catch {
    return s;
  }
}
