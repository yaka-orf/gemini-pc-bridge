import express, { type NextFunction, type Request, type Response } from 'express';
import type { AuditLog } from '../audit.js';
import { hasProxyForwardingHeaders, isLoopbackHost } from '../auth/local-host.js';
import type { PairingManager } from '../auth/pairing.js';
import { toBridgeConfigV2, type BridgeConfig, type BridgeConfigV2 } from '../config.js';
import { randomToken, safeEqual } from '../crypto.js';
import { t, type Locale } from '../i18n/index.js';
import { SCOPE } from '../oauth/metadata.js';
import type { TokenService } from '../oauth/tokens.js';
import type { BridgeState } from '../state.js';
import type { JobManager } from '../tools/jobs.js';
import { BRIDGE_VERSION } from '../version.js';
import {
  prunePending,
  redirectApproved,
  redirectError,
  setPendingBounded,
  str,
  validateAuthorizeQuery,
  type PendingAuthorizeRequest,
} from './authorize-shared.js';
import { escapeHtml, page } from './html.js';
import { registerIconRoutes } from './icon.js';

export interface AdminAppDeps {
  cfg: BridgeConfig | BridgeConfigV2;
  getConfig?: () => BridgeConfigV2;
  tokens: TokenService;
  audit: AuditLog;
  state: BridgeState;
  jobs?: JobManager;
  pairing?: PairingManager;
  startedAt?: number;
  runtimeToken?: string;
  expectedPort?: number;
  now?: () => number;
}

/**
 * Admin & local IPC listener (`127.0.0.1:<adminPort>`).
 * - `/internal/*`: always protected by loopback Host + no proxy headers + `Bearer <runtime.token>`.
 * - `tailscale` mode: `/authorize` and `/admin/*` require Tailscale-User-Login + allowed hostname.
 * - `public-https` mode: `/admin/*` requires strict loopback Host (`127.0.0.1:<port>` / `localhost:<port>`); `/authorize` is not mounted here.
 */
export function createAdminApp(deps: AdminAppDeps): express.Express {
  const { tokens, audit, state, jobs, pairing } = deps;
  const getCfg = deps.getConfig ?? (() => toBridgeConfigV2(deps.cfg));
  const initialCfg = getCfg();
  const isTailscale = initialCfg.exposure.mode === 'tailscale';
  const adminListener: 'tailnet' | 'admin' = isTailscale ? 'tailnet' : 'admin';
  const now = deps.now ?? Date.now;
  const startedAt = deps.startedAt ?? now();
  const locale = (): Locale => getCfg().locale;
  const pending = new Map<string, PendingAuthorizeRequest>();
  const csrf = randomToken();
  const app = express();
  app.disable('x-powered-by');

  function resolveExpectedPort(req: Request): number {
    if (deps.expectedPort && deps.expectedPort > 0) return deps.expectedPort;
    return req.socket.localPort ?? 0;
  }

  // --- Local CLI IPC (/internal/*): strictly loopback + no proxy headers + Bearer runtime.token ---
  const internalRouter = express.Router();
  internalRouter.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    if (!isLoopbackHost(req.headers.host, resolveExpectedPort(req))) {
      audit.append({ listener: 'internal', event: 'invalid_host', ok: false, detail: req.headers.host ?? '(missing)' });
      res.status(403).json({ error: 'forbidden_host' });
      return;
    }
    if (hasProxyForwardingHeaders(req.headers)) {
      audit.append({ listener: 'internal', event: 'proxy_header_rejected', ok: false, detail: req.path });
      res.status(403).json({ error: 'proxy_headers_forbidden' });
      return;
    }
    const auth = req.get('authorization') ?? '';
    const supplied = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    if (!deps.runtimeToken || !supplied || !safeEqual(supplied, deps.runtimeToken)) {
      audit.append({ listener: 'internal', event: 'unauthorized', ok: false, detail: req.path });
      res.status(401).json({ error: 'unauthorized' });
      return;
    }
    next();
  });
  internalRouter.use(express.json({ limit: '16kb' }));

  internalRouter.post('/pair', (req: Request, res: Response) => {
    if (isTailscale) {
      res.status(400).json({ error: 'pairing_not_applicable' });
      return;
    }
    if (!pairing) {
      res.status(503).json({ error: 'pairing_unavailable' });
      return;
    }
    const body = (req.body ?? {}) as Record<string, unknown>;
    const rawMinutes = body.minutes;
    const minutes = rawMinutes === undefined ? 10 : rawMinutes;
    if (typeof minutes !== 'number' || !Number.isInteger(minutes) || minutes < 1 || minutes > 30) {
      res.status(400).json({ error: 'invalid_minutes' });
      return;
    }
    const opened = pairing.open(minutes);
    audit.append({ listener: 'internal', event: 'pair_open', ok: true, detail: `minutes=${minutes}` });
    res.status(200).json({ code: opened.code, expiresAt: new Date(opened.expiresAt).toISOString() });
  });

  internalRouter.delete('/pair', (_req: Request, res: Response) => {
    const cleared = pairing ? pairing.clear() : false;
    audit.append({ listener: 'internal', event: 'pair_clear', ok: true, detail: `cleared=${cleared}` });
    res.status(200).json({ cleared });
  });

  internalRouter.get('/status', (_req: Request, res: Response) => {
    const current = getCfg();
    const pStatus = pairing ? pairing.status() : { active: false, expiresAt: null };
    const uptimeSec = Math.max(0, Math.floor((now() - startedAt) / 1000));
    res.status(200).json({
      paused: state.isPaused(),
      mode: current.exposure.mode,
      accessMode: current.security.accessMode,
      toolProfile: current.security.toolProfile,
      pairingActive: pStatus.active,
      pairingExpiresAt: pStatus.expiresAt === null ? null : new Date(pStatus.expiresAt).toISOString(),
      uptimeSec,
    });
  });

  internalRouter.post('/pause', (_req: Request, res: Response) => {
    state.setPaused(true);
    audit.append({ listener: 'internal', event: 'pause', ok: true });
    res.status(200).json({ paused: true });
  });

  internalRouter.post('/resume', (_req: Request, res: Response) => {
    state.setPaused(false);
    audit.append({ listener: 'internal', event: 'resume', ok: true });
    res.status(200).json({ paused: false });
  });

  internalRouter.use((_req, res) => {
    res.status(404).json({ error: 'not_found' });
  });
  internalRouter.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    audit.append({ listener: 'internal', event: 'error', ok: false, detail: safeErrorDetail(err) });
    res.status(400).json({ error: 'invalid_request' });
  });

  app.use('/internal', internalRouter);

  // --- Browser UI (/admin*, icons, and /authorize in tailscale mode) ---
  const tailscaleAllowedHosts =
    initialCfg.exposure.mode === 'tailscale'
      ? new Set(['127.0.0.1', 'localhost', '::1', new URL(initialCfg.exposure.adminBaseUrl).hostname.toLowerCase()])
      : null;

  app.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    res.set('X-Frame-Options', 'DENY');
    res.set(
      'Content-Security-Policy',
      "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'",
    );
    if (isTailscale && tailscaleAllowedHosts) {
      const host = extractHostname(req.get('host'));
      if (!host || !tailscaleAllowedHosts.has(host)) {
        const loc = locale();
        audit.append({ listener: 'tailnet', event: 'invalid_host', ok: false, detail: host ?? '(missing)' });
        res
          .status(403)
          .type('html')
          .send(page(t(loc, 'error.forbiddenTitle'), `<p>${escapeHtml(t(loc, 'error.invalidHost'))}</p>`, { lang: loc }));
        return;
      }
    } else {
      if (!isLoopbackHost(req.headers.host, resolveExpectedPort(req))) {
        const loc = locale();
        audit.append({ listener: 'admin', event: 'invalid_host', ok: false, detail: req.headers.host ?? '(missing)' });
        res
          .status(403)
          .type('html')
          .send(page(t(loc, 'error.forbiddenTitle'), `<p>${escapeHtml(t(loc, 'error.loopbackOnly'))}</p>`, { lang: loc }));
        return;
      }
    }
    next();
  });

  function ownerLogin(req: Request): string | null {
    if (initialCfg.exposure.mode === 'tailscale') {
      const raw = req.get('tailscale-user-login');
      if (!raw) return null;
      return raw.toLowerCase() === initialCfg.exposure.allowedTailscaleLogin.toLowerCase() ? raw.toLowerCase() : null;
    }
    return 'local';
  }

  function forbid(res: Response, path: string): void {
    const loc = locale();
    audit.append({ listener: adminListener, event: 'forbidden', ok: false, detail: path });
    res
      .status(403)
      .type('html')
      .send(page(t(loc, 'error.forbiddenTitle'), `<p>${escapeHtml(t(loc, 'error.tailscaleOnly'))}</p>`, { lang: loc }));
  }

  if (isTailscale) {
    app.get('/authorize', (req: Request, res: Response) => {
      const login = ownerLogin(req);
      if (!login) return forbid(res, '/authorize');
      const loc = locale();
      const v = validateAuthorizeQuery(req.query as Record<string, unknown>, initialCfg.clientId);
      if (!v.ok) {
        if (v.kind === 'bad_request') {
          audit.append({ listener: 'tailnet', event: 'authorize', ok: false, detail: 'invalid client_id or redirect_uri' });
          res
            .status(400)
            .type('html')
            .send(page(t(loc, 'auth.invalidRequestTitle'), `<p>${escapeHtml(t(loc, 'auth.invalidClientOrRedirect'))}</p>`, { lang: loc }));
          return;
        }
        return redirectError(res, v.redirectUri, initialCfg.exposure.publicBaseUrl, v.error, v.state, v.description);
      }
      prunePending(pending, now());
      const id = randomToken();
      const p: PendingAuthorizeRequest = {
        login,
        clientId: v.clientId,
        redirectUri: v.redirectUri,
        codeChallenge: v.codeChallenge,
        state: v.state,
        requestedScope: v.requestedScope,
        resource: v.resource,
        createdAt: now(),
      };
      setPendingBounded(pending, id, p);
      audit.append({
        listener: 'tailnet',
        event: 'authorize_view',
        ok: true,
        detail: `scope=${p.requestedScope ?? '(none)'} resource=${p.resource ?? '(none)'}`,
      });
      const rows = [
        [t(loc, 'auth.label.login'), login],
        [t(loc, 'auth.label.clientId'), v.clientId],
        [t(loc, 'auth.label.requestedScope'), p.requestedScope ?? t(loc, 'auth.label.scopeDefault', { scope: SCOPE })],
        [t(loc, 'auth.label.resource'), p.resource ?? t(loc, 'auth.label.none')],
        [t(loc, 'auth.label.redirectUri'), v.redirectUri],
      ]
        .map(([k, val]) => `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(val)}</dd>`)
        .join('');
      const form = (decision: string, label: string, cls: string) =>
        `<form method="post" action="/authorize"><input type="hidden" name="request_id" value="${escapeHtml(id)}">` +
        `<input type="hidden" name="decision" value="${decision}"><button class="${cls}" type="submit">${escapeHtml(label)}</button></form>`;
      res
        .type('html')
        .send(
          page(
            t(loc, 'auth.consentTitle'),
            `<p>${escapeHtml(t(loc, 'auth.consentIntroTailscale'))}</p>` +
              `<dl>${rows}</dl>${form('approve', t(loc, 'auth.button.approve'), 'primary')}${form('deny', t(loc, 'auth.button.deny'), '')}` +
              `<p class="note">${escapeHtml(t(loc, 'auth.expiryNote'))}</p>`,
            { lang: loc },
          ),
        );
    });

    app.post('/authorize', express.urlencoded({ extended: false }), (req: Request, res: Response) => {
      const login = ownerLogin(req);
      if (!login) return forbid(res, '/authorize');
      const loc = locale();
      prunePending(pending, now());
      const body = (req.body ?? {}) as Record<string, unknown>;
      const id = str(body.request_id);
      const p = pending.get(id);
      if (!p) {
        res
          .status(400)
          .type('html')
          .send(page(t(loc, 'auth.notFoundTitle'), `<p>${escapeHtml(t(loc, 'auth.notFoundBody'))}</p>`, { lang: loc }));
        return;
      }
      if (p.login !== login) return forbid(res, '/authorize');
      pending.delete(id);
      if (str(body.decision) !== 'approve') {
        audit.append({ listener: 'tailnet', event: 'authorize', ok: false, detail: 'denied by owner' });
        return redirectError(res, p.redirectUri, initialCfg.exposure.publicBaseUrl, 'access_denied', p.state);
      }
      const code = tokens.issueAuthCode({
        clientId: p.clientId,
        redirectUri: p.redirectUri,
        codeChallenge: p.codeChallenge,
        scope: SCOPE,
        resource: p.resource,
      });
      audit.append({ listener: 'tailnet', event: 'authorize', ok: true, detail: 'approved' });
      redirectApproved(res, p.redirectUri, initialCfg.exposure.publicBaseUrl, code, p.state);
    });
  }

  app.get('/admin', (req: Request, res: Response) => {
    const login = ownerLogin(req);
    if (!login) return forbid(res, '/admin');
    const currentCfg = getCfg();
    const loc = currentCfg.locale;
    const paused = state.isPaused();
    const conns = tokens.listConnections();
    const btn = (action: string, label: string, cls: string, extraHidden = '') =>
      `<form method="post" action="/admin/${action}"><input type="hidden" name="csrf" value="${escapeHtml(csrf)}">${extraHidden}` +
      `<button class="${cls}" type="submit">${escapeHtml(label)}</button></form>`;
    const jobList = jobs ? jobs.list() : [];
    const runningJobsCount = jobList.filter((j) => j.status === 'running').length;
    const uptimeMs = Math.max(0, now() - startedAt);
    const summaryRows = [
      [t(loc, 'admin.label.version'), BRIDGE_VERSION],
      [t(loc, 'admin.label.accessMode'), currentCfg.security.accessMode],
      [t(loc, 'admin.label.toolProfile'), currentCfg.security.toolProfile],
      [t(loc, 'admin.label.exposureMode'), currentCfg.exposure.mode],
      [t(loc, 'admin.label.uptime'), formatDuration(uptimeMs)],
      [t(loc, 'admin.label.status'), paused ? t(loc, 'admin.status.paused') : t(loc, 'admin.status.running')],
      [t(loc, 'admin.label.activeConnections'), String(conns.length)],
      ...(jobs ? [[t(loc, 'admin.label.runningJobs'), String(runningJobsCount)]] : []),
      [t(loc, 'admin.label.mcpUrl'), `${currentCfg.exposure.publicBaseUrl}/mcp`],
      [t(loc, 'admin.label.login'), login],
    ]
      .map(([k, v]) => `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd>`)
      .join('');
    const warnBanner =
      currentCfg.security.accessMode === 'workspace-only' && currentCfg.security.toolProfile === 'full'
        ? `<div class="warn-banner">${escapeHtml(t(loc, 'admin.warn.workspaceShell'))}</div>`
        : '';
    const pStatus = !isTailscale && pairing ? pairing.status() : { active: false, expiresAt: null };
    const pairingSection =
      !isTailscale && pStatus.active && pStatus.expiresAt !== null
        ? `<p class="note">${escapeHtml(
            t(loc, 'admin.pairing.remaining', {
              remaining: formatDuration(Math.max(0, pStatus.expiresAt - now())),
              expiresAt: new Date(pStatus.expiresAt).toLocaleString(),
            }),
          )}</p>${btn('pair/clear', t(loc, 'admin.pairing.closeButton'), 'danger')}`
        : '';
    const sortedJobs = [...jobList]
      .sort((a, b) => {
        if (a.status === 'running' && b.status !== 'running') return -1;
        if (a.status !== 'running' && b.status === 'running') return 1;
        return b.startedAt.localeCompare(a.startedAt);
      })
      .slice(0, 20);
    const jobsSection = !jobs
      ? ''
      : sortedJobs.length === 0
        ? `<h2>${escapeHtml(t(loc, 'jobs.heading'))}</h2><p class="note">${escapeHtml(t(loc, 'jobs.empty'))}</p>`
        : `<h2>${escapeHtml(t(loc, 'jobs.headingRecent', { count: 20 }))}</h2><div class="table-wrap"><table><thead><tr>` +
          `<th>${escapeHtml(t(loc, 'jobs.col.id'))}</th><th>${escapeHtml(t(loc, 'jobs.col.status'))}</th>` +
          `<th>${escapeHtml(t(loc, 'jobs.col.started'))}</th><th>${escapeHtml(t(loc, 'jobs.col.duration'))}</th>` +
          `<th>${escapeHtml(t(loc, 'jobs.col.pid'))}</th><th>${escapeHtml(t(loc, 'jobs.col.exitCode'))}</th>` +
          `<th>${escapeHtml(t(loc, 'jobs.col.command'))}</th><th>${escapeHtml(t(loc, 'jobs.col.actions'))}</th></tr></thead><tbody>` +
          sortedJobs
            .map((j) => {
              const statusLabel = j.orphaned ? `${j.status} (orphan)` : j.status;
              const statusCls = j.status === 'running' ? 'badge-ok' : '';
              const pidCell = j.pid === undefined ? '' : escapeHtml(String(j.pid));
              const exitCell = j.exitCode === null ? '' : escapeHtml(String(j.exitCode));
              const durCell = escapeHtml(formatDuration(j.durationMs));
              const cmd = j.command.length > 120 ? `${j.command.slice(0, 120)}…` : j.command;
              const logLink = `<a href="/admin/jobs/${encodeURIComponent(j.id)}">${escapeHtml(t(loc, 'jobs.action.log'))}</a>`;
              const actionCell =
                j.status === 'running'
                  ? `<form method="post" action="/admin/jobs/stop"><input type="hidden" name="csrf" value="${escapeHtml(csrf)}">` +
                    `<input type="hidden" name="id" value="${escapeHtml(j.id)}"><button class="danger" type="submit">${escapeHtml(t(loc, 'jobs.action.stop'))}</button></form> ${logLink}`
                  : logLink;
              return (
                `<tr><td class="mono nowrap">${escapeHtml(j.id)}</td><td class="nowrap"><span class="${statusCls}">${escapeHtml(statusLabel)}</span></td>` +
                `<td class="mono nowrap">${escapeHtml(formatLocalTime(j.startedAt))}</td><td class="mono nowrap">${durCell}</td><td class="mono nowrap">${pidCell}</td>` +
                `<td class="nowrap">${exitCell}</td><td class="mono wrap-cell">${escapeHtml(cmd)}</td><td class="nowrap">${actionCell}</td></tr>`
              );
            })
            .join('') +
          '</tbody></table></div>';
    const connSection =
      conns.length === 0
        ? `<h2>${escapeHtml(t(loc, 'conn.heading'))}</h2><p class="note">${escapeHtml(t(loc, 'conn.empty'))}</p>`
        : `<h2>${escapeHtml(t(loc, 'conn.heading'))}</h2><div class="table-wrap"><table><thead><tr>` +
          `<th>${escapeHtml(t(loc, 'conn.col.id'))}</th><th>${escapeHtml(t(loc, 'conn.col.client'))}</th>` +
          `<th>${escapeHtml(t(loc, 'conn.col.scope'))}</th><th>${escapeHtml(t(loc, 'conn.col.resource'))}</th>` +
          `<th>${escapeHtml(t(loc, 'conn.col.created'))}</th><th>${escapeHtml(t(loc, 'conn.col.lastUsed'))}</th>` +
          `<th>${escapeHtml(t(loc, 'conn.col.access'))}</th><th>${escapeHtml(t(loc, 'conn.col.actions'))}</th></tr></thead><tbody>` +
          conns
            .map(
              (c) =>
                `<tr><td class="mono nowrap">${escapeHtml(c.id)}</td><td class="mono nowrap">${escapeHtml(c.clientId)}</td><td class="nowrap">${escapeHtml(c.scope)}</td>` +
                `<td class="mono">${escapeHtml(c.resource ?? '(none)')}</td><td class="mono nowrap">${escapeHtml(new Date(c.createdAt).toLocaleString())}</td>` +
                `<td class="mono nowrap">${escapeHtml(new Date(c.lastUsedAt).toLocaleString())}</td><td class="nowrap">${escapeHtml(String(c.activeAccessTokens))}</td>` +
                `<td class="nowrap"><form method="post" action="/admin/revoke"><input type="hidden" name="csrf" value="${escapeHtml(csrf)}">` +
                `<input type="hidden" name="id" value="${escapeHtml(c.id)}"><button class="danger" type="submit">${escapeHtml(t(loc, 'conn.action.revoke'))}</button></form></td></tr>`,
            )
            .join('') +
          '</tbody></table></div>';
    const q = req.query as Record<string, unknown>;
    const rawOnly = str(q.only);
    const onlyMode: 'all' | 'error' | 'change' = rawOnly === 'error' ? 'error' : rawOnly === 'change' ? 'change' : 'all';
    const filterQuery = str(q.q).trim();
    const rawLimit = Number.parseInt(str(q.limit), 10);
    const auditLimit = Number.isFinite(rawLimit) ? Math.min(200, Math.max(10, rawLimit)) : 50;
    const recent = audit.readRecent({
      limit: auditLimit,
      onlyErrors: onlyMode === 'error',
      onlyChanges: onlyMode === 'change',
      query: filterQuery || undefined,
    });
    const filterForm =
      `<form method="get" action="/admin" class="filter-bar">` +
      `<select name="only" aria-label="${escapeHtml(t(loc, 'audit.filter.targetAria'))}">` +
      `<option value="all"${onlyMode === 'all' ? ' selected' : ''}>${escapeHtml(t(loc, 'audit.filter.all'))}</option>` +
      `<option value="error"${onlyMode === 'error' ? ' selected' : ''}>${escapeHtml(t(loc, 'audit.filter.errorsOnly'))}</option>` +
      `<option value="change"${onlyMode === 'change' ? ' selected' : ''}>${escapeHtml(t(loc, 'audit.filter.changesOnly'))}</option>` +
      `</select>` +
      `<input type="search" name="q" value="${escapeHtml(filterQuery)}" placeholder="${escapeHtml(t(loc, 'audit.filter.queryPlaceholder'))}">` +
      `<select name="limit" aria-label="${escapeHtml(t(loc, 'audit.filter.limitAria'))}">` +
      [50, 100, 200]
        .map((n) => `<option value="${n}"${auditLimit === n ? ' selected' : ''}>${escapeHtml(t(loc, 'audit.filter.limitOption', { n }))}</option>`)
        .join('') +
      `</select>` +
      `<button type="submit">${escapeHtml(t(loc, 'audit.filter.submit'))}</button>` +
      (onlyMode !== 'all' || filterQuery || auditLimit !== 50 ? `<a href="/admin">${escapeHtml(t(loc, 'audit.filter.clear'))}</a>` : '') +
      `</form>`;
    const auditPrefix =
      onlyMode === 'error'
        ? t(loc, 'audit.headingErrorsPrefix')
        : onlyMode === 'change'
          ? t(loc, 'audit.headingChangesPrefix')
          : '';
    const auditHeading = `<h2>${escapeHtml(
      t(loc, 'audit.heading', {
        prefix: auditPrefix,
        limit: auditLimit,
      }),
    )}</h2>`;
    const auditSection =
      recent.length === 0
        ? `${auditHeading}${filterForm}<p class="note">${escapeHtml(t(loc, 'audit.empty'))}</p>`
        : `${auditHeading}${filterForm}<div class="table-wrap"><table><thead><tr>` +
          `<th>${escapeHtml(t(loc, 'audit.col.time'))}</th><th>${escapeHtml(t(loc, 'audit.col.listener'))}</th>` +
          `<th>${escapeHtml(t(loc, 'audit.col.event'))}</th><th>${escapeHtml(t(loc, 'audit.col.tool'))}</th>` +
          `<th>${escapeHtml(t(loc, 'audit.col.ok'))}</th><th>${escapeHtml(t(loc, 'audit.col.exitCode'))}</th>` +
          `<th>${escapeHtml(t(loc, 'audit.col.duration'))}</th><th>${escapeHtml(t(loc, 'audit.col.detail'))}</th></tr></thead><tbody>` +
          recent
            .map((e) => {
              const okCell =
                e.ok === undefined
                  ? ''
                  : `<span class="${e.ok ? 'badge-ok' : 'badge-ng'}">${escapeHtml(String(e.ok))}</span>`;
              const exitCell = e.exitCode === undefined || e.exitCode === null ? '' : escapeHtml(String(e.exitCode));
              const durCell = e.durationMs === undefined ? '' : escapeHtml(`${e.durationMs}ms`);
              const detailCell = renderArgsOrDetailCell(e.args, e.detail);
              return (
                `<tr><td class="mono nowrap">${escapeHtml(formatLocalTime(e.ts))}</td><td class="nowrap">${escapeHtml(e.listener)}</td>` +
                `<td class="nowrap">${escapeHtml(e.event)}</td><td class="mono nowrap">${escapeHtml(e.tool ?? '')}</td>` +
                `<td class="nowrap">${okCell}</td><td class="nowrap">${exitCell}</td><td class="nowrap">${durCell}</td>` +
                `<td class="mono wrap-cell">${detailCell}</td></tr>`
              );
            })
            .join('') +
          '</tbody></table></div>';
    res
      .type('html')
      .send(
        page(
          t(loc, 'admin.title'),
          warnBanner +
            `<dl>${summaryRows}</dl>` +
            pairingSection +
            (paused
              ? btn('resume', t(loc, 'admin.button.resume'), 'primary')
              : btn('pause', t(loc, 'admin.button.pause'), '') +
                (jobs ? btn('pause', t(loc, 'admin.button.pauseAndStopJobs'), 'danger', '<input type="hidden" name="stop_jobs" value="1">') : '')) +
            btn('revoke-all', t(loc, 'admin.button.revokeAll'), 'danger') +
            `<p class="note">${escapeHtml(t(loc, 'admin.note.revokeAll'))}</p>` +
            jobsSection +
            connSection +
            auditSection,
          { lang: loc },
        ),
      );
  });

  app.get('/admin/jobs/:id', (req: Request, res: Response) => {
    const login = ownerLogin(req);
    if (!login) return forbid(res, '/admin/jobs');
    const loc = locale();
    const id = str(req.params.id);
    if (!jobs || !/^[A-Za-z0-9_-]{1,64}$/.test(id)) {
      res
        .status(404)
        .type('html')
        .send(
          page(
            t(loc, 'error.notFoundTitle'),
            `<p>${escapeHtml(t(loc, 'error.jobNotFound'))}</p><p><a href="/admin">${escapeHtml(t(loc, 'error.backToAdmin'))}</a></p>`,
            { lang: loc },
          ),
        );
      return;
    }
    const q = req.query as Record<string, unknown>;
    const rawTail = Number.parseInt(str(q.tail), 10);
    const tailChars = Number.isFinite(rawTail) ? Math.min(200_000, Math.max(1000, rawTail)) : 50_000;
    const job = jobs.get(id, { tailChars });
    if (!job) {
      res
        .status(404)
        .type('html')
        .send(
          page(
            t(loc, 'error.notFoundTitle'),
            `<p>${escapeHtml(t(loc, 'error.jobNotFound'))}</p><p><a href="/admin">${escapeHtml(t(loc, 'error.backToAdmin'))}</a></p>`,
            { lang: loc },
          ),
        );
      return;
    }
    const metaRows: Array<[string, string]> = [
      [t(loc, 'jobs.col.id'), job.id],
      [t(loc, 'jobs.col.status'), job.orphaned ? `${job.status} (orphan)` : job.status],
      [t(loc, 'jobs.col.started'), formatLocalTime(job.startedAt)],
      ...(job.endedAt ? [[t(loc, 'jobs.detail.ended'), formatLocalTime(job.endedAt)] as [string, string]] : []),
      [t(loc, 'jobs.col.duration'), formatDuration(job.durationMs)],
      [t(loc, 'jobs.col.pid'), job.pid === undefined ? '(none)' : String(job.pid)],
      [t(loc, 'jobs.col.exitCode'), job.exitCode === null ? '(running)' : String(job.exitCode)],
      [t(loc, 'jobs.detail.cwd'), job.cwd],
      [t(loc, 'jobs.detail.logSize'), `${job.logBytes.toLocaleString()} bytes`],
    ];
    const dl = metaRows.map(([k, v]) => `<dt>${escapeHtml(k)}</dt><dd class="mono">${escapeHtml(v)}</dd>`).join('');
    const stopForm =
      job.status === 'running'
        ? `<form method="post" action="/admin/jobs/stop"><input type="hidden" name="csrf" value="${escapeHtml(csrf)}">` +
          `<input type="hidden" name="id" value="${escapeHtml(job.id)}"><button class="danger" type="submit">${escapeHtml(t(loc, 'jobs.detail.stopButton'))}</button></form>`
        : '';
    const noteHtml = job.note ? `<p class="note">${escapeHtml(job.note)}</p>` : '';
    const logContent = job.outputTail ? escapeHtml(job.outputTail) : escapeHtml(t(loc, 'jobs.detail.noOutput'));
    res
      .type('html')
      .send(
        page(
          t(loc, 'jobs.detail.title', { id: job.id }),
          `<p><a href="/admin">${escapeHtml(t(loc, 'error.backToAdminArrow'))}</a></p>` +
            `<dl>${dl}</dl>${stopForm}${noteHtml}` +
            `<h2>${escapeHtml(t(loc, 'jobs.detail.commandHeading'))}</h2><pre class="log-full">${escapeHtml(job.command)}</pre>` +
            `<h2>${escapeHtml(t(loc, 'jobs.detail.outputHeading', { chars: tailChars.toLocaleString() }))}</h2>` +
            `<p class="note"><a href="/admin/jobs/${encodeURIComponent(job.id)}?tail=50000">${escapeHtml(t(loc, 'jobs.detail.charsLink', { chars: '50,000' }))}</a> / <a href="/admin/jobs/${encodeURIComponent(job.id)}?tail=200000">${escapeHtml(t(loc, 'jobs.detail.charsLink', { chars: '200,000' }))}</a></p>` +
            `<pre class="log-full">${logContent}</pre>`,
          { lang: loc },
        ),
      );
  });

  const adminAction =
    (name: string, run: (req: Request) => Promise<string | { ok: boolean; detail: string }> | string | { ok: boolean; detail: string }) =>
    async (req: Request, res: Response) => {
      if (!ownerLogin(req)) return forbid(res, `/admin/${name}`);
      const token = str((req.body ?? {}).csrf);
      if (!token || !safeEqual(token, csrf)) {
        const loc = locale();
        audit.append({ listener: adminListener, event: `admin_${name}`, ok: false, detail: 'csrf mismatch' });
        res
          .status(403)
          .type('html')
          .send(page(t(loc, 'error.csrfTitle'), `<p>${escapeHtml(t(loc, 'error.csrfBody'))}</p>`, { lang: loc }));
        return;
      }
      const outcome = await run(req);
      const { ok, detail } = typeof outcome === 'string' ? { ok: true, detail: outcome } : outcome;
      audit.append({ listener: adminListener, event: `admin_${name}`, ok, detail });
      res.redirect(303, '/admin');
    };
  const form = express.urlencoded({ extended: false });
  app.post(
    '/admin/pause',
    form,
    adminAction('pause', async (req) => {
      state.setPaused(true);
      if (str((req.body ?? {}).stop_jobs) === '1' && jobs) {
        await jobs.stopAll();
        return 'paused+stopped_jobs';
      }
      return 'paused';
    }),
  );
  app.post('/admin/resume', form, adminAction('resume', () => (state.setPaused(false), 'resumed')));
  app.post('/admin/revoke-all', form, adminAction('revoke_all', () => `revoked ${tokens.revokeAll()}`));
  app.post(
    '/admin/revoke',
    form,
    adminAction('revoke', (req) => {
      const id = str((req.body ?? {}).id);
      const ok = tokens.revokeById(id);
      return { ok, detail: ok ? `revoked ${id}` : `not found: ${id}` };
    }),
  );
  app.post(
    '/admin/jobs/stop',
    form,
    adminAction('job_stop', async (req) => {
      const id = str((req.body ?? {}).id);
      const stopped = jobs ? await jobs.stop(id) : null;
      return { ok: stopped !== null, detail: stopped ? `stopped ${id}` : `not found: ${id}` };
    }),
  );
  if (!isTailscale) {
    app.post(
      '/admin/pair/clear',
      form,
      adminAction('pair_clear', () => {
        const cleared = pairing ? pairing.clear() : false;
        return `cleared=${cleared}`;
      }),
    );
  }

  registerIconRoutes(app);

  app.use((_req, res) => {
    const loc = locale();
    res.status(404).type('html').send(page(t(loc, 'error.notFoundTitle'), `<p>${escapeHtml(t(loc, 'error.pageNotFound'))}</p>`, { lang: loc }));
  });
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const loc = locale();
    audit.append({ listener: adminListener, event: 'error', ok: false, detail: safeErrorDetail(err) });
    res.status(400).type('html').send(page(t(loc, 'error.genericTitle'), `<p>${escapeHtml(t(loc, 'error.genericBody'))}</p>`, { lang: loc }));
  });
  return app;
}

function extractHostname(hostHeader: string | undefined): string | null {
  if (!hostHeader) return null;
  const trimmed = hostHeader.trim().toLowerCase();
  if (!trimmed) return null;
  if (trimmed.startsWith('[')) {
    const end = trimmed.indexOf(']');
    return end > 1 ? trimmed.slice(1, end) : null;
  }
  const colon = trimmed.indexOf(':');
  return colon >= 0 ? trimmed.slice(0, colon) : trimmed;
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

function formatLocalTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function formatDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '';
  if (ms < 1000) return `${Math.round(ms)}ms`;
  const sec = ms / 1000;
  if (sec < 60) return `${sec.toFixed(1)}s`;
  const m = Math.floor(sec / 60);
  const s = Math.round(sec % 60);
  return `${m}m${String(s).padStart(2, '0')}s`;
}

function renderArgsOrDetailCell(args: unknown, detail?: string): string {
  const inlineParts: string[] = [];
  const fullParts: string[] = [];
  if (args !== undefined) {
    try {
      const compact = JSON.stringify(args);
      if (compact && compact !== '{}') {
        inlineParts.push(compact);
        fullParts.push(JSON.stringify(args, null, 2));
      }
    } catch {
      const s = String(args);
      inlineParts.push(s);
      fullParts.push(s);
    }
  }
  if (detail) {
    inlineParts.push(detail);
    fullParts.push(detail);
  }
  const inlineText = inlineParts.join(' | ');
  if (!inlineText) return '';
  if (inlineText.length <= 200 && !inlineText.includes('\n')) {
    return escapeHtml(inlineText);
  }
  const singleLine = inlineText.replace(/\r?\n/g, ' ');
  const summary = singleLine.length > 200 ? `${singleLine.slice(0, 200)}…` : `${singleLine}…`;
  const fullText = fullParts.join('\n\n');
  return `<details class="log-detail"><summary>${escapeHtml(summary)}</summary><pre class="log-full">${escapeHtml(fullText)}</pre></details>`;
}
