import express, { type NextFunction, type Request, type Response, type Router } from 'express';
import type { AuditLog } from '../audit.js';
import { isExactHost } from '../auth/local-host.js';
import type { PairingManager } from '../auth/pairing.js';
import { toBridgeConfigV2, type BridgeConfig, type BridgeConfigV2 } from '../config.js';
import { randomToken, safeEqual } from '../crypto.js';
import { t, type Locale } from '../i18n/index.js';
import { authenticateClient, parseClientCredentials } from '../oauth/clients.js';
import { OAuthError } from '../oauth/errors.js';
import { authServerMetadata, protectedResourceMetadata, SCOPE } from '../oauth/metadata.js';
import type { TokenResponse, TokenService } from '../oauth/tokens.js';
import { FailureRateLimiter } from '../util/limits.js';
import {
  optStr,
  prunePending,
  redirectApproved,
  redirectError,
  setPendingBounded,
  str,
  validateAuthorizeQuery,
  type PendingAuthorizeRequest,
} from './authorize-shared.js';
import { escapeHtml, page } from './html.js';
import { CLI_COMMAND } from '../cli/command.js';

export interface PublicAppDeps {
  cfg: BridgeConfig | BridgeConfigV2;
  getConfig?: () => BridgeConfigV2;
  /** Current client secret hash; defaults to the one in cfg. */
  clientSecretHash?: () => string;
  tokens: TokenService;
  audit: AuditLog;
  authFailureLimiter?: FailureRateLimiter;
  pairing?: PairingManager;
  now?: () => number;
}

const PUBLIC_AUTHORIZE_CSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'";

function setAuthorizeSecurityHeaders(res: Response): void {
  res.set('Cache-Control', 'no-store');
  res.set('X-Frame-Options', 'DENY');
  res.set('Content-Security-Policy', PUBLIC_AUTHORIZE_CSP);
}

/**
 * Listener exposed to the internet through Tailscale Funnel or a generic HTTPS tunnel/reverse proxy.
 * - `tailscale` mode: strictly 6 routes (no consent, admin, or icon routes).
 * - `public-https` mode: strictly 8 routes (adds GET/POST /authorize protected by on-demand pairing; still no admin or icon routes).
 */
export function createPublicApp(deps: PublicAppDeps, mcpRouter?: Router): express.Express {
  const { tokens, audit, pairing } = deps;
  const getCfg = deps.getConfig ?? (() => toBridgeConfigV2(deps.cfg));
  const initialCfg = getCfg();
  const now = deps.now ?? Date.now;
  const limiter = deps.authFailureLimiter ?? new FailureRateLimiter();
  const currentHash = deps.clientSecretHash ?? (() => getCfg().clientSecretHash);
  const authenticate = (creds: ReturnType<typeof parseClientCredentials>) =>
    authenticateClient({ ...getCfg(), clientSecretHash: currentHash() }, creds);
  const app = express();
  app.disable('x-powered-by');

  const prm = protectedResourceMetadata(initialCfg);
  app.get(['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp'], (_req, res) => {
    res.json(prm);
  });
  const asm = authServerMetadata(initialCfg);
  app.get('/.well-known/oauth-authorization-server', (_req, res) => {
    res.json(asm);
  });

  if (initialCfg.exposure.mode === 'public-https') {
    const publicBaseUrl = initialCfg.exposure.publicBaseUrl;
    const expectedHost = new URL(publicBaseUrl).host;
    const pending = new Map<string, PendingAuthorizeRequest>();
    const locale = (): Locale => getCfg().locale;
    const pairCmd = `${CLI_COMMAND} pair`;

    const renderConsentForm = (loc: Locale, id: string, entry: PendingAuthorizeRequest, errorMsg?: string): string => {
      const rows = [
        [t(loc, 'auth.label.clientId'), entry.clientId],
        [t(loc, 'auth.label.requestedScope'), entry.requestedScope ?? t(loc, 'auth.label.scopeDefault', { scope: SCOPE })],
        [t(loc, 'auth.label.resource'), entry.resource ?? t(loc, 'auth.label.none')],
        [t(loc, 'auth.label.redirectUri'), entry.redirectUri],
      ]
        .map(([k, v]) => `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd>`)
        .join('');
      const errHtml = errorMsg ? `<p class="badge-ng">${escapeHtml(errorMsg)}</p>` : '';
      return page(
        t(loc, 'auth.consentTitle'),
        errHtml +
          `<p>${escapeHtml(t(loc, 'auth.consentIntroPublic', { cmd: pairCmd }))}</p>` +
          `<dl>${rows}</dl>` +
          `<form method="post" action="/authorize">` +
          `<input type="hidden" name="request_id" value="${escapeHtml(id)}">` +
          `<input type="hidden" name="csrf" value="${escapeHtml(entry.csrf ?? '')}">` +
          `<p><label>${escapeHtml(t(loc, 'auth.label.pairingCode'))} <input type="text" name="pairing_code" autocomplete="one-time-code" required></label></p>` +
          `<button class="primary" type="submit" name="decision" value="approve">${escapeHtml(t(loc, 'auth.button.approve'))}</button> ` +
          `<button type="submit" name="decision" value="deny">${escapeHtml(t(loc, 'auth.button.deny'))}</button>` +
          `</form>` +
          `<p class="note">${escapeHtml(t(loc, 'auth.expiryNote'))}</p>`,
        { lang: loc, includeIcons: false },
      );
    };

    app.get('/authorize', (req: Request, res: Response) => {
      setAuthorizeSecurityHeaders(res);
      const loc = locale();
      if (!isExactHost(req.headers.host, expectedHost)) {
        audit.append({ listener: 'public', event: 'invalid_host', ok: false, detail: req.headers.host ?? '(missing)' });
        res
          .status(403)
          .type('html')
          .send(page(t(loc, 'error.forbiddenTitle'), `<p>${escapeHtml(t(loc, 'error.invalidHost'))}</p>`, { lang: loc, includeIcons: false }));
        return;
      }
      if (!pairing || !pairing.isActive()) {
        audit.append({ listener: 'public', event: 'authorize_closed', ok: false, detail: 'pairing_inactive' });
        res
          .status(403)
          .type('html')
          .send(
            page(
              t(loc, 'auth.pairingClosedTitle'),
              `<p>${escapeHtml(t(loc, 'auth.pairingClosedBody', { cmd: pairCmd }))}</p>`,
              { lang: loc, includeIcons: false },
            ),
          );
        return;
      }
      const v = validateAuthorizeQuery(req.query as Record<string, unknown>, initialCfg.clientId);
      if (!v.ok) {
        if (v.kind === 'bad_request') {
          audit.append({ listener: 'public', event: 'authorize', ok: false, detail: 'invalid client_id or redirect_uri' });
          res
            .status(400)
            .type('html')
            .send(
              page(
                t(loc, 'auth.invalidRequestTitle'),
                `<p>${escapeHtml(t(loc, 'auth.invalidClientOrRedirect'))}</p>`,
                { lang: loc, includeIcons: false },
              ),
            );
          return;
        }
        return redirectError(res, v.redirectUri, publicBaseUrl, v.error, v.state, v.description);
      }
      prunePending(pending, now());
      const id = randomToken();
      const entry: PendingAuthorizeRequest = {
        csrf: randomToken(),
        clientId: v.clientId,
        redirectUri: v.redirectUri,
        codeChallenge: v.codeChallenge,
        state: v.state,
        requestedScope: v.requestedScope,
        resource: v.resource,
        createdAt: now(),
      };
      setPendingBounded(pending, id, entry);
      audit.append({
        listener: 'public',
        event: 'authorize_view',
        ok: true,
        detail: `scope=${entry.requestedScope ?? '(none)'} resource=${entry.resource ?? '(none)'}`,
      });
      res.type('html').send(renderConsentForm(loc, id, entry));
    });

    app.post('/authorize', express.urlencoded({ extended: false }), (req: Request, res: Response) => {
      setAuthorizeSecurityHeaders(res);
      const loc = locale();
      // 1. Host exact match
      if (!isExactHost(req.headers.host, expectedHost)) {
        audit.append({ listener: 'public', event: 'invalid_host', ok: false, detail: req.headers.host ?? '(missing)' });
        res
          .status(403)
          .type('html')
          .send(page(t(loc, 'error.forbiddenTitle'), `<p>${escapeHtml(t(loc, 'error.invalidHost'))}</p>`, { lang: loc, includeIcons: false }));
        return;
      }
      // 2. Pairing active check
      if (!pairing || !pairing.isActive()) {
        audit.append({ listener: 'public', event: 'authorize_closed', ok: false, detail: 'pairing_inactive' });
        res
          .status(403)
          .type('html')
          .send(
            page(
              t(loc, 'auth.pairingClosedTitle'),
              `<p>${escapeHtml(t(loc, 'auth.pairingClosedBody', { cmd: pairCmd }))}</p>`,
              { lang: loc, includeIcons: false },
            ),
          );
        return;
      }
      // 3. Pending request check
      prunePending(pending, now());
      const body = (req.body ?? {}) as Record<string, unknown>;
      const id = str(body.request_id);
      const entry = pending.get(id);
      if (!entry) {
        res
          .status(400)
          .type('html')
          .send(page(t(loc, 'auth.notFoundTitle'), `<p>${escapeHtml(t(loc, 'auth.notFoundBody'))}</p>`, { lang: loc, includeIcons: false }));
        return;
      }
      // 4. CSRF check
      const csrfToken = str(body.csrf);
      if (!csrfToken || !entry.csrf || !safeEqual(csrfToken, entry.csrf)) {
        audit.append({ listener: 'public', event: 'authorize', ok: false, detail: 'csrf mismatch' });
        res
          .status(403)
          .type('html')
          .send(page(t(loc, 'error.csrfTitle'), `<p>${escapeHtml(t(loc, 'error.csrfBody'))}</p>`, { lang: loc, includeIcons: false }));
        return;
      }
      // 5. Pairing code verification (atomic consume on success; invalidate on 3rd failure)
      const verify = pairing.verifyAndConsume(str(body.pairing_code));
      if (!verify.ok) {
        if (verify.invalidated) {
          pending.delete(id);
          audit.append({ listener: 'public', event: 'pairing_invalidated', ok: false, detail: 'max_attempts_exceeded' });
          res
            .status(403)
            .type('html')
            .send(
              page(
                t(loc, 'auth.pairingInvalidatedTitle'),
                `<p>${escapeHtml(t(loc, 'auth.pairingInvalidatedBody', { cmd: pairCmd }))}</p>`,
                { lang: loc, includeIcons: false },
              ),
            );
          return;
        }
        res.status(403).type('html').send(renderConsentForm(loc, id, entry, t(loc, 'auth.pairingWrongCode')));
        return;
      }
      // 6. Consumed: issue code on approve, access_denied otherwise
      pending.delete(id);
      if (str(body.decision) !== 'approve') {
        audit.append({ listener: 'public', event: 'authorize', ok: false, detail: 'denied by owner' });
        return redirectError(res, entry.redirectUri, publicBaseUrl, 'access_denied', entry.state);
      }
      const code = tokens.issueAuthCode({
        clientId: entry.clientId,
        redirectUri: entry.redirectUri,
        codeChallenge: entry.codeChallenge,
        scope: SCOPE,
        resource: entry.resource,
      });
      audit.append({ listener: 'public', event: 'authorize', ok: true, detail: 'approved' });
      redirectApproved(res, entry.redirectUri, publicBaseUrl, code, entry.state);
    });
  }

  const bodyParsers = [express.urlencoded({ extended: false }), express.json()];

  /**
   * Client authentication for /token and /revoke. Only failing callers are throttled: a client with the
   * right secret always gets through, so an attacker cannot lock Gemini out by sending bad credentials.
   */
  const authenticateOrReject = (
    key: 'token' | 'revoke',
    req: Request,
    res: Response,
    body: Record<string, unknown>,
    auditFailure: (code: string) => void,
  ): string | null => {
    try {
      const creds = parseClientCredentials(req.headers, body);
      authenticate(creds);
      return creds.clientId!;
    } catch (e) {
      if (limiter.isLimited(key)) {
        res
          .status(429)
          .set('Retry-After', String(limiter.retryAfterSec(key)))
          .set('Cache-Control', 'no-store')
          .json({ error: 'too_many_requests', error_description: 'too many failed authentication attempts' });
        return null;
      }
      if (e instanceof OAuthError && e.status === 401) limiter.recordFailure(key);
      auditFailure(errorCode(e));
      sendOAuthError(res, e);
      return null;
    }
  };

  app.post('/token', ...bodyParsers, (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const grantType = str(body.grant_type);
    const reqScope = optStr(body.scope);
    const reqResource = optStr(body.resource);
    const auditFailure = (code: string) =>
      audit.append({
        listener: 'public',
        event: 'token',
        ok: false,
        detail: `${grantType}: ${code} scope=${reqScope ?? '(none)'} resource=${reqResource ?? '(none)'}`,
      });
    const clientId = authenticateOrReject('token', req, res, body, auditFailure);
    if (clientId === null) return;
    try {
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
      auditFailure(errorCode(e));
      sendOAuthError(res, e);
    }
  });

  app.post('/revoke', ...bodyParsers, (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const auditFailure = (code: string) => audit.append({ listener: 'public', event: 'revoke', ok: false, detail: code });
    const clientId = authenticateOrReject('revoke', req, res, body, auditFailure);
    if (clientId === null) return;
    try {
      tokens.revoke(str(body.token), clientId);
      audit.append({ listener: 'public', event: 'revoke', ok: true });
      res.status(200).end();
    } catch (e) {
      auditFailure(errorCode(e));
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
