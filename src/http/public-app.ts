import express, { type NextFunction, type Request, type Response, type Router } from 'express';
import type { AuditLog } from '../audit.js';
import type { BridgeConfig } from '../config.js';
import { authenticateClient, parseClientCredentials } from '../oauth/clients.js';
import { OAuthError } from '../oauth/errors.js';
import { authServerMetadata, protectedResourceMetadata } from '../oauth/metadata.js';
import type { TokenResponse, TokenService } from '../oauth/tokens.js';
import { FailureRateLimiter } from '../util/limits.js';

export interface PublicAppDeps {
  cfg: BridgeConfig;
  /** Current client secret hash; defaults to the one in cfg. */
  clientSecretHash?: () => string;
  tokens: TokenService;
  audit: AuditLog;
  authFailureLimiter?: FailureRateLimiter;
}

/**
 * Listener exposed to the internet through Tailscale Funnel. It deliberately has
 * no consent or admin routes, and no icons: those exist only on the tailnet listener.
 */
export function createPublicApp(deps: PublicAppDeps, mcpRouter?: Router): express.Express {
  const { cfg, tokens, audit } = deps;
  const limiter = deps.authFailureLimiter ?? new FailureRateLimiter();
  const currentHash = deps.clientSecretHash ?? (() => cfg.clientSecretHash);
  const authenticate = (creds: ReturnType<typeof parseClientCredentials>) =>
    authenticateClient({ ...cfg, clientSecretHash: currentHash() }, creds);
  const app = express();
  app.disable('x-powered-by');

  const prm = protectedResourceMetadata(cfg);
  app.get(['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp'], (_req, res) => {
    res.json(prm);
  });
  const asm = authServerMetadata(cfg);
  app.get('/.well-known/oauth-authorization-server', (_req, res) => {
    res.json(asm);
  });

  const bodyParsers = [express.urlencoded({ extended: false }), express.json()];

  app.post('/token', ...bodyParsers, (req: Request, res: Response) => {
    if (limiter.isLimited('token')) {
      res
        .status(429)
        .set('Retry-After', String(limiter.retryAfterSec('token')))
        .set('Cache-Control', 'no-store')
        .json({ error: 'too_many_requests', error_description: 'too many failed authentication attempts' });
      return;
    }
    const body = (req.body ?? {}) as Record<string, unknown>;
    const grantType = str(body.grant_type);
    const reqScope = optStr(body.scope);
    const reqResource = optStr(body.resource);
    try {
      const creds = parseClientCredentials(req.headers, body);
      authenticate(creds);
      const clientId = creds.clientId!;
      let result: TokenResponse;
      if (grantType === 'authorization_code') {
        result = tokens.exchangeAuthCode({
          code: str(body.code),
          clientId,
          redirectUri: str(body.redirect_uri),
          codeVerifier: str(body.code_verifier),
        });
      } else if (grantType === 'refresh_token') {
        result = tokens.refresh({ refreshToken: str(body.refresh_token), clientId });
      } else {
        throw new OAuthError('unsupported_grant_type');
      }
      audit.append({
        listener: 'public',
        event: 'token',
        ok: true,
        detail: `${grantType} scope=${reqScope ?? result.scope} resource=${reqResource ?? '(none)'}`,
      });
      res.set('Cache-Control', 'no-store').set('Pragma', 'no-cache').json(result);
    } catch (e) {
      if (e instanceof OAuthError && e.status === 401) limiter.recordFailure('token');
      audit.append({
        listener: 'public',
        event: 'token',
        ok: false,
        detail: `${grantType}: ${errorCode(e)} scope=${reqScope ?? '(none)'} resource=${reqResource ?? '(none)'}`,
      });
      sendOAuthError(res, e);
    }
  });

  app.post('/revoke', ...bodyParsers, (req: Request, res: Response) => {
    if (limiter.isLimited('revoke')) {
      res
        .status(429)
        .set('Retry-After', String(limiter.retryAfterSec('revoke')))
        .set('Cache-Control', 'no-store')
        .json({ error: 'too_many_requests', error_description: 'too many failed authentication attempts' });
      return;
    }
    const body = (req.body ?? {}) as Record<string, unknown>;
    try {
      const creds = parseClientCredentials(req.headers, body);
      authenticate(creds);
      tokens.revoke(str(body.token), creds.clientId!);
      audit.append({ listener: 'public', event: 'revoke', ok: true });
      res.status(200).end();
    } catch (e) {
      if (e instanceof OAuthError && e.status === 401) limiter.recordFailure('revoke');
      audit.append({ listener: 'public', event: 'revoke', ok: false, detail: errorCode(e) });
      sendOAuthError(res, e);
    }
  });

  if (mcpRouter) app.use('/mcp', mcpRouter);

  app.use((_req, res) => {
    res.status(404).json({ error: 'not_found' });
  });
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    audit.append({ listener: 'public', event: 'error', ok: false, detail: safeErrorDetail(err) });
    res.status(400).json({ error: 'invalid_request' });
  });
  return app;
}

function safeErrorDetail(err: unknown): string {
  if (err && typeof err === 'object') {
    const e = err as { name?: unknown; type?: unknown; status?: unknown; statusCode?: unknown; code?: unknown };
    const name = typeof e.name === 'string' && e.name ? e.name : 'Error';
    const parts = [name];
    if (typeof e.type === 'string' && e.type) parts.push(`type=${e.type}`);
    if (typeof e.code === 'string' && e.code) parts.push(`code=${e.code}`);
    const status = typeof e.status === 'number' ? e.status : typeof e.statusCode === 'number' ? e.statusCode : undefined;
    if (status !== undefined) parts.push(`status=${status}`);
    return parts.join(' ');
  }
  return 'unknown error';
}

function str(v: unknown): string {
  return typeof v === 'string' ? v : '';
}

function optStr(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

function errorCode(e: unknown): string {
  return e instanceof OAuthError ? e.code : 'server_error';
}

function sendOAuthError(res: Response, e: unknown): void {
  if (e instanceof OAuthError) {
    if (e.status === 401) res.set('WWW-Authenticate', 'Basic realm="gemini-pc-bridge"');
    res.status(e.status).set('Cache-Control', 'no-store').json({ error: e.code, error_description: e.message });
    return;
  }
  res.status(500).json({ error: 'server_error' });
}
