import type { BridgeConfig } from '../config.js';

export const SCOPE = 'pc';

/** RFC 9728 protected resource metadata for the /mcp endpoint. */
export function protectedResourceMetadata(cfg: BridgeConfig): Record<string, unknown> {
  return {
    resource: `${cfg.publicBaseUrl}/mcp`,
    authorization_servers: [cfg.publicBaseUrl],
    scopes_supported: [SCOPE],
    bearer_methods_supported: ['header'],
  };
}

/**
 * RFC 8414 authorization server metadata. The authorization endpoint lives on
 * the tailnet-only listener so a human can only consent from inside the tailnet.
 */
export function authServerMetadata(cfg: BridgeConfig): Record<string, unknown> {
  const clientAuth = ['client_secret_post', 'client_secret_basic'];
  return {
    issuer: cfg.publicBaseUrl,
    authorization_endpoint: `${cfg.tailnetBaseUrl}/authorize`,
    token_endpoint: `${cfg.publicBaseUrl}/token`,
    revocation_endpoint: `${cfg.publicBaseUrl}/revoke`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: clientAuth,
    revocation_endpoint_auth_methods_supported: clientAuth,
    scopes_supported: [SCOPE],
    authorization_response_iss_parameter_supported: true,
  };
}
