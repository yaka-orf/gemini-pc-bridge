import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import request from 'supertest';
import { beforeEach, describe, expect, test } from 'vitest';
import { createTailnetApp } from '../../src/http/tailnet-app.js';
import { JobManager } from '../../src/tools/jobs.js';
import { TEST_CLIENT_ID, TEST_LOGIN } from '../helpers.js';
import { CHALLENGE, makeDeps, REDIRECT, VERIFIER } from './fixtures.js';

const H = { 'Tailscale-User-Login': TEST_LOGIN };
const q = {
  response_type: 'code',
  client_id: TEST_CLIENT_ID,
  redirect_uri: REDIRECT,
  code_challenge: CHALLENGE,
  code_challenge_method: 'S256',
  state: 'st1',
  scope: 'pc',
};

let deps: ReturnType<typeof makeDeps>;
let clock: number;
let app: ReturnType<typeof createTailnetApp>;

beforeEach(() => {
  deps = makeDeps();
  clock = 1_700_000_000_000;
  app = createTailnetApp({ ...deps, now: () => clock });
});

function extractRequestId(html: string): string {
  const m = /name="request_id" value="([^"]+)"/.exec(html);
  if (!m) throw new Error('request_id not found');
  return m[1];
}
function extractCsrf(html: string): string {
  const m = /name="csrf" value="([^"]+)"/.exec(html);
  if (!m) throw new Error('csrf not found');
  return m[1];
}
async function startConsent(query: Record<string, string> = q) {
  const r = await request(app).get('/authorize').query(query).set(H);
  expect(r.status).toBe(200);
  return extractRequestId(r.text);
}

describe('GET /authorize', () => {
  test('同意画面を表示する', async () => {
    const r = await request(app).get('/authorize').query(q).set(H);
    expect(r.status).toBe(200);
    expect(r.text).toContain(TEST_LOGIN);
    expect(r.text).toContain(TEST_CLIENT_ID);
    expect(r.text).toMatch(/name="request_id"/);
  });

  test('ヘッダーがなければ 403', async () => {
    expect((await request(app).get('/authorize').query(q)).status).toBe(403);
  });

  test('別のログインなら 403', async () => {
    expect((await request(app).get('/authorize').query(q).set('Tailscale-User-Login', 'other@example.com')).status).toBe(403);
  });

  test('大文字小文字が違うだけのログインは通す', async () => {
    expect((await request(app).get('/authorize').query(q).set('Tailscale-User-Login', TEST_LOGIN.toUpperCase())).status).toBe(200);
  });

  test('不正な redirect_uri は 400 で、リダイレクトしない', async () => {
    const r = await request(app).get('/authorize').query({ ...q, redirect_uri: 'https://evil.com/cb' }).set(H);
    expect(r.status).toBe(400);
    expect(r.headers.location).toBeUndefined();
  });

  test('不正な client_id は 400 で、リダイレクトしない', async () => {
    const r = await request(app).get('/authorize').query({ ...q, client_id: 'other' }).set(H);
    expect(r.status).toBe(400);
    expect(r.headers.location).toBeUndefined();
  });

  test('code_challenge_method=plain は invalid_request と state を付けてリダイレクト', async () => {
    const r = await request(app).get('/authorize').query({ ...q, code_challenge_method: 'plain' }).set(H);
    expect(r.status).toBe(302);
    const loc = new URL(r.headers.location);
    expect(loc.origin + loc.pathname).toBe(REDIRECT);
    expect(loc.searchParams.get('error')).toBe('invalid_request');
    expect(loc.searchParams.get('state')).toBe('st1');
    expect(loc.searchParams.get('iss')).toBe(deps.cfg.publicBaseUrl);
  });

  test('code_challenge がなければ invalid_request でリダイレクト', async () => {
    const { code_challenge: _omit, ...rest } = q;
    const r = await request(app).get('/authorize').query(rest).set(H);
    expect(new URL(r.headers.location).searchParams.get('error')).toBe('invalid_request');
  });

  test('response_type=token は unsupported_response_type でリダイレクト', async () => {
    const r = await request(app).get('/authorize').query({ ...q, response_type: 'token' }).set(H);
    expect(new URL(r.headers.location).searchParams.get('error')).toBe('unsupported_response_type');
  });
});

describe('POST /authorize', () => {
  test('許可すると code と state を付けて 302。そのコードは交換できる', async () => {
    const id = await startConsent();
    const r = await request(app).post('/authorize').type('form').send({ request_id: id, decision: 'approve' }).set(H);
    expect(r.status).toBe(302);
    const loc = new URL(r.headers.location);
    expect(loc.origin + loc.pathname).toBe(REDIRECT);
    expect(loc.searchParams.get('state')).toBe('st1');
    expect(loc.searchParams.get('iss')).toBe(deps.cfg.publicBaseUrl);
    const t = deps.tokens.exchangeAuthCode({
      code: loc.searchParams.get('code')!,
      clientId: TEST_CLIENT_ID,
      redirectUri: REDIRECT,
      codeVerifier: VERIFIER,
    });
    expect(t.scope).toBe('pc');
  });

  test('拒否すると error=access_denied', async () => {
    const id = await startConsent();
    const r = await request(app).post('/authorize').type('form').send({ request_id: id, decision: 'deny' }).set(H);
    const loc = new URL(r.headers.location);
    expect(loc.searchParams.get('error')).toBe('access_denied');
    expect(loc.searchParams.get('code')).toBeNull();
    expect(loc.searchParams.get('iss')).toBe(deps.cfg.publicBaseUrl);
  });

  test('同じ request_id は 2 回使えない', async () => {
    const id = await startConsent();
    await request(app).post('/authorize').type('form').send({ request_id: id, decision: 'approve' }).set(H);
    const r = await request(app).post('/authorize').type('form').send({ request_id: id, decision: 'approve' }).set(H);
    expect(r.status).toBe(400);
  });

  test('未知の request_id は 400', async () => {
    const r = await request(app).post('/authorize').type('form').send({ request_id: 'nope', decision: 'approve' }).set(H);
    expect(r.status).toBe(400);
  });

  test('10 分経過した request_id は 400', async () => {
    const id = await startConsent();
    clock += 10 * 60_000 + 1;
    const r = await request(app).post('/authorize').type('form').send({ request_id: id, decision: 'approve' }).set(H);
    expect(r.status).toBe(400);
  });

  test('ヘッダーなしの POST は 403', async () => {
    const id = await startConsent();
    const r = await request(app).post('/authorize').type('form').send({ request_id: id, decision: 'approve' });
    expect(r.status).toBe(403);
  });

  test('scope がなくても受け付けて pc とする。resource は保存する', async () => {
    const { scope: _omit, ...rest } = q;
    const id = await startConsent({ ...rest, resource: 'https://h.example:8443/mcp' });
    const r = await request(app).post('/authorize').type('form').send({ request_id: id, decision: 'approve' }).set(H);
    const code = new URL(r.headers.location).searchParams.get('code')!;
    expect(readFileSync(join(deps.dir, 'tokens.json'), 'utf8')).toContain('https://h.example:8443/mcp');
    const t = deps.tokens.exchangeAuthCode({ code, clientId: TEST_CLIENT_ID, redirectUri: REDIRECT, codeVerifier: VERIFIER });
    expect(t.scope).toBe('pc');
  });
});

describe('/admin', () => {
  test('ヘッダーがなければ 403', async () => {
    expect((await request(app).get('/admin')).status).toBe(403);
  });

  test('状態を表示する', async () => {
    const r = await request(app).get('/admin').set(H);
    expect(r.status).toBe(200);
    expect(r.text).toContain('https://h.example:8443/mcp');
  });

  test('csrf がなければ 403', async () => {
    const r = await request(app).post('/admin/pause').type('form').send({}).set(H);
    expect(r.status).toBe(403);
    expect(deps.state.isPaused()).toBe(false);
  });

  test('csrf があれば pause / resume / revoke-all が効く', async () => {
    const csrf = extractCsrf((await request(app).get('/admin').set(H)).text);
    await request(app).post('/admin/pause').type('form').send({ csrf }).set(H);
    expect(deps.state.isPaused()).toBe(true);
    await request(app).post('/admin/resume').type('form').send({ csrf }).set(H);
    expect(deps.state.isPaused()).toBe(false);

    const id = await startConsent();
    const r = await request(app).post('/authorize').type('form').send({ request_id: id, decision: 'approve' }).set(H);
    const code = new URL(r.headers.location).searchParams.get('code')!;
    const t = deps.tokens.exchangeAuthCode({ code, clientId: TEST_CLIENT_ID, redirectUri: REDIRECT, codeVerifier: VERIFIER });
    const rr = await request(app).post('/admin/revoke-all').type('form').send({ csrf }).set(H);
    expect(rr.status).toBe(303);
    expect(deps.tokens.verifyAccessToken(t.access_token)).toBeNull();
  });

  test('/admin に接続一覧が表示され、/admin/revoke で 1 件だけ失効できる', async () => {
    const issueToken = async () => {
      const id = await startConsent();
      const r = await request(app).post('/authorize').type('form').send({ request_id: id, decision: 'approve' }).set(H);
      const code = new URL(r.headers.location).searchParams.get('code')!;
      return deps.tokens.exchangeAuthCode({ code, clientId: TEST_CLIENT_ID, redirectUri: REDIRECT, codeVerifier: VERIFIER });
    };
    const t1 = await issueToken();
    const t2 = await issueToken();
    const adminPage = await request(app).get('/admin').set(H);
    expect(adminPage.status).toBe(200);
    const conns = deps.tokens.listConnections();
    expect(adminPage.text).toContain(conns[0]!.id);
    expect(adminPage.text).toContain('/admin/revoke');

    // CSRF なしは 403
    expect((await request(app).post('/admin/revoke').type('form').send({ id: conns[0]!.id }).set(H)).status).toBe(403);

    const csrf = extractCsrf(adminPage.text);
    const res = await request(app).post('/admin/revoke').type('form').send({ csrf, id: conns[0]!.id }).set(H);
    expect(res.status).toBe(303);
    expect(deps.tokens.verifyAccessToken(t1.access_token)).toBeNull();
    expect(deps.tokens.verifyAccessToken(t2.access_token)).not.toBeNull();
    expect(deps.tokens.activeCount()).toBe(1);
  });

  test('/admin に最近の操作が表示され、args の <script> は HTML エスケープされ、200 文字超は <details> で折りたたみ展開できる', async () => {
    const longText = 'a'.repeat(250);
    deps.audit.append({
      listener: 'public',
      event: 'tool',
      tool: 'run_powershell',
      ok: true,
      exitCode: 0,
      durationMs: 42,
      args: { command: `<script>alert(1)</script>${longText}` },
    });
    const r = await request(app).get('/admin').set(H);
    expect(r.status).toBe(200);
    expect(r.text).toContain('最近の操作');
    expect(r.text).toContain('run_powershell');
    expect(r.text).toContain('42ms');
    expect(r.text).not.toContain('<script>alert(1)</script>');
    expect(r.text).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    // summary 側は 200 文字で省略され、details/pre 内でエスケープ済み全文を確認できる
    const detailsMatch = /<details class="log-detail"><summary>([\s\S]*?)<\/summary><pre class="log-full">([\s\S]*?)<\/pre><\/details>/.exec(
      r.text,
    );
    expect(detailsMatch).not.toBeNull();
    expect(detailsMatch![1]).not.toContain(longText);
    expect(detailsMatch![1]).toContain('…');
    expect(detailsMatch![2]).toContain(longText);
    expect(detailsMatch![2]).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    // 外部 CSS / JS を読み込まない
    expect(r.text).not.toMatch(/<link[^>]+rel="stylesheet"/i);
    expect(r.text).not.toMatch(/<script[^>]+src=/i);
  });

  test('/admin で only=error・q・limit クエリによる監査ログフィルタが効く', async () => {
    deps.audit.append({ listener: 'public', event: 'tool', tool: 'read_text_file', ok: true, args: { path: 'D:\\ok.ts' } });
    deps.audit.append({ listener: 'public', event: 'tool', tool: 'edit_text_file', ok: false, detail: 'oldText not found' });
    deps.audit.append({ listener: 'public', event: 'tool', tool: 'run_powershell', ok: true, exitCode: 2, args: { command: 'npm test' } });

    const onlyErr = await request(app).get('/admin').query({ only: 'error' }).set(H);
    expect(onlyErr.status).toBe(200);
    expect(onlyErr.text).toContain('edit_text_file');
    expect(onlyErr.text).toContain('run_powershell');
    expect(onlyErr.text).not.toContain('read_text_file');
    expect(onlyErr.text).toContain('action="/admin"');

    const withQuery = await request(app).get('/admin').query({ only: 'error', q: 'oldtext', limit: '100' }).set(H);
    expect(withQuery.status).toBe(200);
    expect(withQuery.text).toContain('edit_text_file');
    expect(withQuery.text).not.toContain('run_powershell');

    const onlyChange = await request(app).get('/admin').query({ only: 'change' }).set(H);
    expect(onlyChange.status).toBe(200);
    expect(onlyChange.text).toContain('変更系のみ');
    expect(onlyChange.text).toContain('edit_text_file');
    expect(onlyChange.text).toContain('run_powershell');
    expect(onlyChange.text).not.toContain('read_text_file');
    expect(onlyChange.text).toContain('<option value="change" selected>');
  });

  test('/admin のテーブル短列（ID・時刻・tool・ok 等）と操作ボタンに折り返し防止 CSS/クラスが適用される', async () => {
    const id = await startConsent();
    const approved = await request(app).post('/authorize').type('form').send({ request_id: id, decision: 'approve' }).set(H);
    const code = new URL(approved.headers.location).searchParams.get('code')!;
    deps.tokens.exchangeAuthCode({ code, clientId: TEST_CLIENT_ID, redirectUri: REDIRECT, codeVerifier: VERIFIER });
    deps.audit.append({
      listener: 'public',
      event: 'tool',
      tool: 'run_powershell',
      ok: true,
      exitCode: 0,
      durationMs: 42,
      args: { command: 'Write-Output ok' },
    });

    const jobs = new JobManager(join(deps.dir, 'jobs'));
    const appWithJobs = createTailnetApp({ ...deps, jobs, now: () => clock });
    const started = jobs.start('Start-Sleep -Seconds 60');
    try {
      const r = await request(appWithJobs).get('/admin').set(H);
      expect(r.status).toBe(200);
      // CSS ルールに .nowrap と button の white-space:nowrap がある
      expect(r.text).toMatch(/\.nowrap\{[^}]*white-space:nowrap[^}]*word-break:normal/);
      expect(r.text).toMatch(/button\{[^}]*white-space:nowrap/);
      // 最近の操作の tool / ok セルが nowrap クラスを持つ
      expect(r.text).toMatch(/<td class="mono nowrap">run_powershell<\/td><td class="nowrap"><span class="badge-ok">true<\/span><\/td>/);
      // 接続一覧の ID と失効ボタンのセルが nowrap クラスを持つ
      const connId = deps.tokens.listConnections()[0]!.id;
      expect(r.text).toContain(`<td class="mono nowrap">${connId}</td>`);
      expect(r.text).toMatch(/<td class="nowrap"><form method="post" action="\/admin\/revoke">/);
      // ジョブ一覧の ID と停止ボタンのセルが nowrap クラスを持つ
      expect(r.text).toContain(`<td class="mono nowrap">${started.id}</td>`);
      expect(r.text).toMatch(/<td class="nowrap"><form method="post" action="\/admin\/jobs\/stop">/);
      expect(r.text).toContain('<th>開始</th><th>所要時間</th><th>PID</th>');
    } finally {
      await jobs.stopAll();
    }
  });
});

describe('Host 検証とエラーログ安全性', () => {
  test('許可されていない Host ヘッダー（DNS リバインディング想定）は 403 で拒否し invalid_host を記録する', async () => {
    const r = await request(app).get('/admin').set({ ...H, Host: 'evil.example:9443' });
    expect(r.status).toBe(403);
    const recent = deps.audit.readRecent(10);
    expect(recent.some((e) => e.event === 'invalid_host' && e.ok === false)).toBe(true);
  });

  test('tailnetBaseUrl のホスト名と一致する Host ヘッダーは許可する', async () => {
    const r = await request(app).get('/admin').set({ ...H, Host: 'h.example:9443' });
    expect(r.status).toBe(200);
  });
});

describe('/admin のバックグラウンドジョブ管理と一時停止連動', () => {
  test('実行中ジョブを表示し、/admin/jobs/stop で個別停止できる', async () => {
    const jobs = new JobManager(join(deps.dir, 'jobs'));
    const appWithJobs = createTailnetApp({ ...deps, jobs, now: () => clock });
    const started = jobs.start('Start-Sleep -Seconds 60');
    try {
      const pageRes = await request(appWithJobs).get('/admin').set(H);
      expect(pageRes.status).toBe(200);
      expect(pageRes.text).toContain('バックグラウンドジョブ');
      expect(pageRes.text).toContain(started.id);
      expect(pageRes.text).toContain('/admin/jobs/stop');

      // CSRF なしは 403
      expect((await request(appWithJobs).post('/admin/jobs/stop').type('form').send({ id: started.id }).set(H)).status).toBe(403);
      expect(jobs.get(started.id)!.status).toBe('running');

      const csrf = extractCsrf(pageRes.text);
      const stopRes = await request(appWithJobs).post('/admin/jobs/stop').type('form').send({ csrf, id: started.id }).set(H);
      expect(stopRes.status).toBe(303);
      expect(jobs.get(started.id)!.status).toBe('stopped');
    } finally {
      await jobs.stopAll();
    }
  });

  test('通常の /admin/pause は実行中ジョブを継続し、stop_jobs=1 付きは一時停止と同時に全ジョブを停止する', async () => {
    const jobs = new JobManager(join(deps.dir, 'jobs'));
    const appWithJobs = createTailnetApp({ ...deps, jobs, now: () => clock });
    const j1 = jobs.start('Start-Sleep -Seconds 60');
    try {
      const pageRes = await request(appWithJobs).get('/admin').set(H);
      const csrf = extractCsrf(pageRes.text);
      expect(pageRes.text).toContain('name="stop_jobs"');

      // 通常の一時停止: ジョブは動いたまま
      await request(appWithJobs).post('/admin/pause').type('form').send({ csrf }).set(H);
      expect(deps.state.isPaused()).toBe(true);
      expect(jobs.get(j1.id)!.status).toBe('running');

      // 再開してから stop_jobs=1 で一時停止
      await request(appWithJobs).post('/admin/resume').type('form').send({ csrf }).set(H);
      const r = await request(appWithJobs).post('/admin/pause').type('form').send({ csrf, stop_jobs: '1' }).set(H);
      expect(r.status).toBe(303);
      expect(deps.state.isPaused()).toBe(true);
      expect(jobs.get(j1.id)!.status).toBe('stopped');
    } finally {
      await jobs.stopAll();
    }
  });

  test('/admin/jobs/:id でジョブログ末尾を HTML エスケープ付きで閲覧でき、未認証は 403・未知や不正 ID は 404', async () => {
    const jobs = new JobManager(join(deps.dir, 'jobs'));
    const appWithJobs = createTailnetApp({ ...deps, jobs, now: () => clock });
    const started = jobs.start('Write-Output "<script>alert(1)</script>job-log-marker"');
    try {
      await jobs.wait(started.id, 15);
      const listRes = await request(appWithJobs).get('/admin').set(H);
      expect(listRes.status).toBe(200);
      expect(listRes.text).toContain(`/admin/jobs/${started.id}`);

      // 未認証は 403
      expect((await request(appWithJobs).get(`/admin/jobs/${started.id}`)).status).toBe(403);

      // 認証済みはログ本文（エスケープ済み）と戻るリンクを表示
      const logRes = await request(appWithJobs).get(`/admin/jobs/${started.id}`).set(H);
      expect(logRes.status).toBe(200);
      expect(logRes.text).toContain(started.id);
      expect(logRes.text).toContain('job-log-marker');
      expect(logRes.text).not.toContain('<script>alert(1)</script>');
      expect(logRes.text).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
      expect(logRes.text).toContain('href="/admin"');

      // 未知・不正 ID は 404
      expect((await request(appWithJobs).get('/admin/jobs/no_such_job').set(H)).status).toBe(404);
      expect((await request(appWithJobs).get('/admin/jobs/bad!id').set(H)).status).toBe(404);
    } finally {
      await jobs.stopAll();
    }
  });
});

describe('管理側のアイコン配信', () => {
  test('/favicon.ico・/icon.png・/icon.svg を返し、/admin に favicon リンクを含む', async () => {
    const ico = await request(app).get('/favicon.ico');
    expect(ico.status).toBe(200);
    expect(ico.headers['content-type']).toContain('image/x-icon');

    const png = await request(app).get('/icon.png');
    expect(png.status).toBe(200);
    expect(png.headers['content-type']).toContain('image/png');

    const svg = await request(app).get('/icon.svg');
    expect(svg.status).toBe(200);
    expect(svg.headers['content-type']).toContain('image/svg+xml');

    const admin = await request(app).get('/admin').set(H);
    expect(admin.status).toBe(200);
    expect(admin.text).toContain('href="/icon.svg"');
    expect(admin.text).toContain('href="/favicon.ico"');
  });

  test('アイコンは MIME の推測を禁止し、SVG はスクリプトを含まず、何も読めない CSP で返す', async () => {
    for (const p of ['/favicon.ico', '/icon.png', '/icon.svg']) {
      expect((await request(app).get(p)).headers['x-content-type-options'], p).toBe('nosniff');
    }
    const svg = await request(app).get('/icon.svg');
    expect(svg.headers['content-security-policy']).toBe("default-src 'none'");
    const text = Buffer.isBuffer(svg.body) ? svg.body.toString('utf8') : svg.text;
    expect(text).toContain('<svg');
    expect(text).not.toContain('<script');
  });

  test('/apple-touch-icon.png は置かない（404）', async () => {
    expect((await request(app).get('/apple-touch-icon.png')).status).toBe(404);
  });
});
