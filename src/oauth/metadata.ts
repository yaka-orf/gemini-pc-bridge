import { toBridgeConfigV2, type BridgeConfig, type BridgeConfigV2 } from '../config.js';

export const SCOPE = 'pc';

/** RFC 9728 protected resource metadata for the /mcp endpoint. */
export function protectedResourceMetadata(cfg: BridgeConfig | BridgeConfigV2): Record<string, unknown> {
  const v2 = toBridgeConfigV2(cfg);
  const publicBaseUrl = v2.exposure.publicBaseUrl;
  return {
    resource: `${publicBaseUrl}/mcp`,
    authorization_servers: [publicBaseUrl],
    scopes_supported: [SCOPE],
    bearer_methods_supported: ['header'],
  };
}

/**
 * RFC 8414 authorization server metadata.
 * - `tailscale` mode: authorization_endpoint lives on the tailnet-only listener (`adminBaseUrl`).
 * - `public-https` mode: authorization_endpoint lives on the public listener (`publicBaseUrl`), protected by on-demand pairing.
 */
export function authServerMetadata(cfg: BridgeConfig | BridgeConfigV2): Record<string, unknown> {
  const v2 = toBridgeConfigV2(cfg);
  const publicBaseUrl = v2.exposure.publicBaseUrl;
  const authEndpoint =
    v2.exposure.mode === 'tailscale' ? `${v2.exposure.adminBaseUrl}/authorize` : `${publicBaseUrl}/authorize`;
  const clientAuth = ['client_secret_post', 'client_secret_basic'];
  return {
    issuer: publicBaseUrl,
    authorization_endpoint: authEndpoint,
    token_endpoint: `${publicBaseUrl}/token`,
    revocation_endpoint: `${publicBaseUrl}/revoke`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: clientAuth,
    revocation_endpoint_auth_methods_supported: clientAuth,
    scopes_supported: [SCOPE],
    authorization_response_iss_parameter_supported: true,
  };
}
