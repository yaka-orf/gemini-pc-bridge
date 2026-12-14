import express, { type NextFunction, type Request, type Response } from 'express';
import type { AuditLog } from '../audit.js';
import { hasProxyForwardingHeaders, isLoopbackHost } from '../auth/local-host.js';
import type { PairingManager } from '../auth/pairing.js';
import { toBridgeConfigV2, type BridgeConfig, type BridgeConfigV2 } from '../config.js';
import { randomToken, safeEqual } from '../crypto.js';
import { SCOPE } from '../oauth/metadata.js';
import type { TokenService } from '../oauth/tokens.js';
import type { BridgeState } from '../state.js';
import type { JobManager } from '../tools/jobs.js';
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
        audit.append({ listener: 'tailnet', event: 'invalid_host', ok: false, detail: host ?? '(missing)' });
        res.status(403).type('html').send(page('アクセスできません', '<p>許可されていないホスト名からの要求です。</p>'));
        return;
      }
    } else {
      if (!isLoopbackHost(req.headers.host, resolveExpectedPort(req))) {
        audit.append({ listener: 'admin', event: 'invalid_host', ok: false, detail: req.headers.host ?? '(missing)' });
        res.status(403).type('html').send(page('アクセスできません', '<p>ローカルループバック以外のホスト名からはアクセスできません。</p>'));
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
    audit.append({ listener: adminListener, event: 'forbidden', ok: false, detail: path });
    res
      .status(403)
      .type('html')
      .send(page('アクセスできません', '<p>この画面は、許可された Tailscale アカウントで tailnet 内から開いたときだけ使えます。</p>'));
  }

  if (isTailscale) {
    app.get('/authorize', (req: Request, res: Response) => {
      const login = ownerLogin(req);
      if (!login) return forbid(res, '/authorize');
      const v = validateAuthorizeQuery(req.query as Record<string, unknown>, initialCfg.clientId);
      if (!v.ok) {
        if (v.kind === 'bad_request') {
          audit.append({ listener: 'tailnet', event: 'authorize', ok: false, detail: 'invalid client_id or redirect_uri' });
          res.status(400).type('html').send(page('接続を続けられません', '<p>クライアント ID または戻り先 URL が正しくありません。</p>'));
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
        ['ログイン中', login],
        ['クライアント ID', v.clientId],
        ['要求スコープ', p.requestedScope ?? `(指定なし → ${SCOPE})`],
        ['resource', p.resource ?? '(指定なし)'],
        ['戻り先', v.redirectUri],
      ]
        .map(([k, val]) => `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(val)}</dd>`)
        .join('');
      const form = (decision: string, label: string, cls: string) =>
        `<form method="post" action="/authorize"><input type="hidden" name="request_id" value="${escapeHtml(id)}">` +
        `<input type="hidden" name="decision" value="${decision}"><button class="${cls}" type="submit">${label}</button></form>`;
      res
        .type('html')
        .send(
          page(
            'Gemini からの接続を許可しますか？',
            `<p>許可すると、Gemini がこの PC で PowerShell の実行やファイルの読み書きを行えるようになります。変更を伴う操作は、Gemini 側で毎回確認が入ります。</p>` +
              `<dl>${rows}</dl>${form('approve', '許可する', 'primary')}${form('deny', '拒否する', '')}` +
              `<p class="note">この要求は 10 分で無効になります。</p>`,
          ),
        );
    });

    app.post('/authorize', express.urlencoded({ extended: false }), (req: Request, res: Response) => {
      const login = ownerLogin(req);
      if (!login) return forbid(res, '/authorize');
      prunePending(pending, now());
      const body = (req.body ?? {}) as Record<string, unknown>;
      const id = str(body.request_id);
      const p = pending.get(id);
      if (!p) {
        res.status(400).type('html').send(page('要求が見つかりません', '<p>期限切れか、すでに処理済みです。Gemini からもう一度接続してください。</p>'));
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
    const paused = state.isPaused();
    const conns = tokens.listConnections();
    const btn = (action: string, label: string, cls: string, extraHidden = '') =>
      `<form method="post" action="/admin/${action}"><input type="hidden" name="csrf" value="${escapeHtml(csrf)}">${extraHidden}` +
      `<button class="${cls}" type="submit">${label}</button></form>`;
    const jobList = jobs ? jobs.list() : [];
    const runningJobsCount = jobList.filter((j) => j.status === 'running').length;
    const rows = [
      ['状態', paused ? '一時停止中（すべてのツール呼び出しを拒否）' : '稼働中'],
      ['有効な接続', String(conns.length)],
      ...(jobs ? [['実行中のジョブ', String(runningJobsCount)]] : []),
      ['MCP URL', `${currentCfg.exposure.publicBaseUrl}/mcp`],
      ['ログイン中', login],
    ]
      .map(([k, v]) => `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd>`)
      .join('');
    const pStatus = !isTailscale && pairing ? pairing.status() : { active: false, expiresAt: null };
    const pairingSection =
      !isTailscale && pStatus.active && pStatus.expiresAt !== null
        ? `<p class="note">ペアリング開放中（有効期限: ${escapeHtml(new Date(pStatus.expiresAt).toLocaleString())}）</p>${btn('pair/clear', 'ペアリングを即時閉鎖', 'danger')}`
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
        ? '<h2>バックグラウンドジョブ</h2><p class="note">ジョブはありません。</p>'
        : `<h2>バックグラウンドジョブ（直近 20 件）</h2><div class="table-wrap"><table><thead><tr><th>ID</th><th>状態</th><th>開始</th><th>所要時間</th><th>PID</th><th>終了コード</th><th>コマンド</th><th>操作</th></tr></thead><tbody>` +
          sortedJobs
            .map((j) => {
              const statusLabel = j.orphaned ? `${j.status} (orphan)` : j.status;
              const statusCls = j.status === 'running' ? 'badge-ok' : '';
              const pidCell = j.pid === undefined ? '' : escapeHtml(String(j.pid));
              const exitCell = j.exitCode === null ? '' : escapeHtml(String(j.exitCode));
              const durCell = escapeHtml(formatDuration(j.durationMs));
              const cmd = j.command.length > 120 ? `${j.command.slice(0, 120)}…` : j.command;
              const logLink = `<a href="/admin/jobs/${encodeURIComponent(j.id)}">ログ</a>`;
              const actionCell =
                j.status === 'running'
                  ? `<form method="post" action="/admin/jobs/stop"><input type="hidden" name="csrf" value="${escapeHtml(csrf)}">` +
                    `<input type="hidden" name="id" value="${escapeHtml(j.id)}"><button class="danger" type="submit">停止</button></form> ${logLink}`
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
        ? '<h2>接続一覧</h2><p class="note">有効な接続はありません。</p>'
        : `<h2>接続一覧</h2><div class="table-wrap"><table><thead><tr><th>ID</th><th>Client</th><th>Scope</th><th>Resource</th><th>作成</th><th>最終使用</th><th>Access</th><th>操作</th></tr></thead><tbody>` +
          conns
            .map(
              (c) =>
                `<tr><td class="mono nowrap">${escapeHtml(c.id)}</td><td class="mono nowrap">${escapeHtml(c.clientId)}</td><td class="nowrap">${escapeHtml(c.scope)}</td>` +
                `<td class="mono">${escapeHtml(c.resource ?? '(none)')}</td><td class="mono nowrap">${escapeHtml(new Date(c.createdAt).toLocaleString())}</td>` +
                `<td class="mono nowrap">${escapeHtml(new Date(c.lastUsedAt).toLocaleString())}</td><td class="nowrap">${escapeHtml(String(c.activeAccessTokens))}</td>` +
                `<td class="nowrap"><form method="post" action="/admin/revoke"><input type="hidden" name="csrf" value="${escapeHtml(csrf)}">` +
                `<input type="hidden" name="id" value="${escapeHtml(c.id)}"><button class="danger" type="submit">失効</button></form></td></tr>`,
            )
            .join('') +
          '</tbody></table></div>';
    const q = req.query as Record<string, unknown>;
    const onlyMode = str(q.only) === 'error' ? 'error' : 'all';
    const filterQuery = str(q.q).trim();
    const rawLimit = Number.parseInt(str(q.limit), 10);
    const auditLimit = Number.isFinite(rawLimit) ? Math.min(200, Math.max(10, rawLimit)) : 50;
    const recent = audit.readRecent({
      limit: auditLimit,
      onlyErrors: onlyMode === 'error',
      query: filterQuery || undefined,
    });
    const filterForm =
      `<form method="get" action="/admin" class="filter-bar">` +
      `<select name="only" aria-label="表示対象">` +
      `<option value="all"${onlyMode === 'all' ? ' selected' : ''}>すべて</option>` +
      `<option value="error"${onlyMode === 'error' ? ' selected' : ''}>エラーのみ</option>` +
      `</select>` +
      `<input type="search" name="q" value="${escapeHtml(filterQuery)}" placeholder="ツール名・キーワード">` +
      `<select name="limit" aria-label="表示件数">` +
      [50, 100, 200]
        .map((n) => `<option value="${n}"${auditLimit === n ? ' selected' : ''}>${n} 件</option>`)
        .join('') +
      `</select>` +
      `<button type="submit">絞り込み</button>` +
      (onlyMode === 'error' || filterQuery || auditLimit !== 50 ? `<a href="/admin">クリア</a>` : '') +
      `</form>`;
    const auditHeading = `<h2>最近の操作（${onlyMode === 'error' ? 'エラーのみ / ' : ''}最大 ${auditLimit} 件）</h2>`;
    const auditSection =
      recent.length === 0
        ? `${auditHeading}${filterForm}<p class="note">該当する記録はありません。</p>`
        : `${auditHeading}${filterForm}<div class="table-wrap"><table><thead><tr><th>時刻</th><th>listener</th><th>event</th><th>tool</th><th>ok</th><th>終了コード</th><th>所要時間</th><th>args / 詳細</th></tr></thead><tbody>` +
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
          'Gemini PC Bridge 管理',
          `<dl>${rows}</dl>` +
            pairingSection +
            (paused
              ? btn('resume', '再開する', 'primary')
              : btn('pause', '一時停止する', '') +
                (jobs ? btn('pause', '一時停止＋実行中ジョブをすべて停止', 'danger', '<input type="hidden" name="stop_jobs" value="1">') : '')) +
            btn('revoke-all', 'すべての接続を失効させる', 'danger') +
            `<p class="note">失効させると、Gemini から再接続して同意し直すまで操作できません。</p>` +
            jobsSection +
            connSection +
            auditSection,
        ),
      );
  });

  app.get('/admin/jobs/:id', (req: Request, res: Response) => {
    const login = ownerLogin(req);
    if (!login) return forbid(res, '/admin/jobs');
    const id = str(req.params.id);
    if (!jobs || !/^[A-Za-z0-9_-]{1,64}$/.test(id)) {
      res.status(404).type('html').send(page('見つかりません', '<p>ジョブが見つかりません。</p><p><a href="/admin">管理画面に戻る</a></p>'));
      return;
    }
    const q = req.query as Record<string, unknown>;
    const rawTail = Number.parseInt(str(q.tail), 10);
    const tailChars = Number.isFinite(rawTail) ? Math.min(200_000, Math.max(1000, rawTail)) : 50_000;
    const job = jobs.get(id, { tailChars });
    if (!job) {
      res.status(404).type('html').send(page('見つかりません', '<p>ジョブが見つかりません。</p><p><a href="/admin">管理画面に戻る</a></p>'));
      return;
    }
    const metaRows: Array<[string, string]> = [
      ['ID', job.id],
      ['状態', job.orphaned ? `${job.status} (orphan)` : job.status],
      ['開始', formatLocalTime(job.startedAt)],
      ...(job.endedAt ? [['終了', formatLocalTime(job.endedAt)] as [string, string]] : []),
      ['所要時間', formatDuration(job.durationMs)],
      ['PID', job.pid === undefined ? '(none)' : String(job.pid)],
      ['終了コード', job.exitCode === null ? '(running)' : String(job.exitCode)],
      ['作業フォルダー', job.cwd],
      ['ログサイズ', `${job.logBytes.toLocaleString()} bytes`],
    ];
    const dl = metaRows.map(([k, v]) => `<dt>${escapeHtml(k)}</dt><dd class="mono">${escapeHtml(v)}</dd>`).join('');
    const stopForm =
      job.status === 'running'
        ? `<form method="post" action="/admin/jobs/stop"><input type="hidden" name="csrf" value="${escapeHtml(csrf)}">` +
          `<input type="hidden" name="id" value="${escapeHtml(job.id)}"><button class="danger" type="submit">このジョブを停止</button></form>`
        : '';
    const noteHtml = job.note ? `<p class="note">${escapeHtml(job.note)}</p>` : '';
    const logContent = job.outputTail ? escapeHtml(job.outputTail) : '(出力はまだありません)';
    res
      .type('html')
      .send(
        page(
          `ジョブ ${job.id}`,
          `<p><a href="/admin">← 管理画面に戻る</a></p>` +
            `<dl>${dl}</dl>${stopForm}${noteHtml}` +
            `<h2>コマンド</h2><pre class="log-full">${escapeHtml(job.command)}</pre>` +
            `<h2>出力（末尾最大 ${tailChars.toLocaleString()} 文字）</h2>` +
            `<p class="note"><a href="/admin/jobs/${encodeURIComponent(job.id)}?tail=50000">50,000 文字</a> / <a href="/admin/jobs/${encodeURIComponent(job.id)}?tail=200000">200,000 文字</a></p>` +
            `<pre class="log-full">${logContent}</pre>`,
        ),
      );
  });

  const adminAction =
    (name: string, run: (req: Request) => Promise<string | { ok: boolean; detail: string }> | string | { ok: boolean; detail: string }) =>
    async (req: Request, res: Response) => {
      if (!ownerLogin(req)) return forbid(res, `/admin/${name}`);
      const token = str((req.body ?? {}).csrf);
      if (!token || !safeEqual(token, csrf)) {
        audit.append({ listener: adminListener, event: `admin_${name}`, ok: false, detail: 'csrf mismatch' });
        res.status(403).type('html').send(page('操作できません', '<p>画面を開き直してから操作してください。</p>'));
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
    res.status(404).type('html').send(page('見つかりません', '<p>このページはありません。</p>'));
  });
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    audit.append({ listener: adminListener, event: 'error', ok: false, detail: safeErrorDetail(err) });
    res.status(400).type('html').send(page('エラー', '<p>要求を処理できませんでした。</p>'));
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
