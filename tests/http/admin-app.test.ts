import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import request from 'supertest';
import { describe, expect, test } from 'vitest';
import { createAdminApp } from '../../src/http/admin-app.js';
import { BRIDGE_VERSION } from '../../src/version.js';
import { makeDeps } from './fixtures.js';

function readAuditText(dir: string): string {
  const auditDir = join(dir, 'audit');
  return readdirSync(auditDir)
    .map((f) => readFileSync(join(auditDir, f), 'utf8'))
    .join('');
}

function makePublicHttpsDeps() {
  return makeDeps({
    v2: {
      exposure: {
        mode: 'public-https',
        publicBaseUrl: 'https://bridge.example.com',
        publicPort: 18443,
        adminPort: 18444,
      },
    },
  });
}

describe('admin-app（public-https モード）', () => {
  test('isLoopbackHost 検証: 正当 Host は 200、外部ドメイン・ポート不一致は 403、/authorize は 404', async () => {
    const deps = makePublicHttpsDeps();
    const app = createAdminApp({ ...deps, expectedPort: 18444 });

    const ok = await request(app).get('/admin').set('Host', '127.0.0.1:18444');
    expect(ok.status).toBe(200);
    const okLocalhost = await request(app).get('/admin').set('Host', 'localhost:18444');
    expect(okLocalhost.status).toBe(200);

    const badHost = await request(app).get('/admin').set('Host', 'bridge.example.com');
    expect(badHost.status).toBe(403);
    const badPort = await request(app).get('/admin').set('Host', '127.0.0.1:9999');
    expect(badPort.status).toBe(403);

    const authRoute = await request(app).get('/authorize').set('Host', '127.0.0.1:18444');
    expect(authRoute.status).toBe(404);
  });

  test('POST /admin/pair/clear は CSRF 必須（不一致 403）で、正当ならペアリングを即時閉鎖する', async () => {
    const deps = makePublicHttpsDeps();
    const app = createAdminApp({ ...deps, expectedPort: 18444 });
    deps.pairing.open(10);
    expect(deps.pairing.isActive()).toBe(true);

    const pageRes = await request(app).get('/admin').set('Host', '127.0.0.1:18444');
    expect(pageRes.status).toBe(200);
    const csrfMatch = /name="csrf" value="([^"]+)"/.exec(pageRes.text);
    expect(csrfMatch).not.toBeNull();
    const csrf = csrfMatch![1]!;

    const badCsrf = await request(app)
      .post('/admin/pair/clear')
      .set('Host', '127.0.0.1:18444')
      .type('form')
      .send({ csrf: 'wrong' });
    expect(badCsrf.status).toBe(403);
    expect(deps.pairing.isActive()).toBe(true);

    const okClear = await request(app)
      .post('/admin/pair/clear')
      .set('Host', '127.0.0.1:18444')
      .type('form')
      .send({ csrf });
    expect(okClear.status).toBe(303);
    expect(deps.pairing.isActive()).toBe(false);
    expect(readAuditText(deps.dir)).toContain('"event":"admin_pair_clear"');
  });
});

describe('/internal/* 3 重検証と IPC 契約', () => {
  test('Host 不一致・プロキシヘッダー混入は 403、不正 Bearer は 401、正当トークンで 200', async () => {
    const deps = makePublicHttpsDeps();
    const app = createAdminApp({ ...deps, expectedPort: 18444, startedAt: Date.now() - 5_000 });
    const auth = `Bearer ${deps.runtimeToken}`;

    expect((await request(app).get('/internal/status').set('Host', 'h.example.ts.net:9443').set('Authorization', auth)).status).toBe(403);
    expect((await request(app).get('/internal/status').set('Host', '127.0.0.1:18443').set('Authorization', auth)).status).toBe(403);

    expect(
      (await request(app).get('/internal/status').set('Host', '127.0.0.1:18444').set('Tailscale-User-Login', 'owner@example.com').set('Authorization', auth))
        .status,
    ).toBe(403);
    expect(
      (await request(app).get('/internal/status').set('Host', '127.0.0.1:18444').set('X-Forwarded-For', '203.0.113.1').set('Authorization', auth)).status,
    ).toBe(403);
    expect(
      (await request(app).get('/internal/status').set('Host', '127.0.0.1:18444').set('X-Forwarded-Host', 'bridge.example.com').set('Authorization', auth))
        .status,
    ).toBe(403);
    expect(
      (await request(app).get('/internal/status').set('Host', '127.0.0.1:18444').set('Forwarded', 'for=203.0.113.1').set('Authorization', auth)).status,
    ).toBe(403);

    expect((await request(app).get('/internal/status').set('Host', '127.0.0.1:18444')).status).toBe(401);
    expect((await request(app).get('/internal/status').set('Host', '127.0.0.1:18444').set('Authorization', 'Bearer wrong')).status).toBe(401);

    const ok = await request(app).get('/internal/status').set('Host', '127.0.0.1:18444').set('Authorization', auth);
    expect(ok.status).toBe(200);
    expect(ok.body).toMatchObject({
      paused: false,
      mode: 'public-https',
      accessMode: 'workspace-only',
      toolProfile: 'files-only',
      pairingActive: false,
      pairingExpiresAt: null,
    });
    expect(typeof ok.body.uptimeSec).toBe('number');
    expect(ok.body.uptimeSec).toBeGreaterThanOrEqual(4);
  });

  test('tailscale モードでは POST /internal/pair が 400 pairing_not_applicable を返す', async () => {
    const deps = makeDeps();
    const app = createAdminApp({ ...deps, expectedPort: 18444 });
    const res = await request(app)
      .post('/internal/pair')
      .set('Host', '127.0.0.1:18444')
      .set('Authorization', `Bearer ${deps.runtimeToken}`)
      .send({ minutes: 5 });
    expect(res.status).toBe(400);
    expect(res.body).toEqual({ error: 'pairing_not_applicable' });
  });

  test('POST /internal/pair・DELETE /internal/pair・/internal/{pause,resume} が状態と監査ログを更新する', async () => {
    const deps = makePublicHttpsDeps();
    const app = createAdminApp({ ...deps, expectedPort: 18444 });
    const auth = `Bearer ${deps.runtimeToken}`;

    const opened = await request(app).post('/internal/pair').set('Host', '127.0.0.1:18444').set('Authorization', auth).send({ minutes: 5 });
    expect(opened.status).toBe(200);
    expect(opened.body.code).toMatch(/^[A-Z2-7]{4}(-[A-Z2-7]{4}){5}$/);
    expect(Date.parse(opened.body.expiresAt)).not.toBeNaN();

    const st = await request(app).get('/internal/status').set('Host', '127.0.0.1:18444').set('Authorization', auth);
    expect(st.body.pairingActive).toBe(true);
    expect(st.body.pairingExpiresAt).toBe(opened.body.expiresAt);

    const cleared = await request(app).delete('/internal/pair').set('Host', '127.0.0.1:18444').set('Authorization', auth);
    expect(cleared.status).toBe(200);
    expect(cleared.body).toEqual({ cleared: true });

    const paused = await request(app).post('/internal/pause').set('Host', '127.0.0.1:18444').set('Authorization', auth);
    expect(paused.status).toBe(200);
    expect(paused.body).toEqual({ paused: true });
    expect(deps.state.isPaused()).toBe(true);

    const resumed = await request(app).post('/internal/resume').set('Host', '127.0.0.1:18444').set('Authorization', auth);
    expect(resumed.status).toBe(200);
    expect(resumed.body).toEqual({ paused: false });
    expect(deps.state.isPaused()).toBe(false);

    const audit = readAuditText(deps.dir);
    expect(audit).toContain('"listener":"internal","event":"pause","ok":true');
    expect(audit).toContain('"listener":"internal","event":"resume","ok":true');
  });
});

describe('/admin 多言語化・構成サマリー・警告バナー', () => {
  test('en / ja それぞれの locale で描画され、getConfig のホットリロードに即応する', async () => {
    const deps = makePublicHttpsDeps();
    let currentCfg = { ...deps.cfg, locale: 'en' as 'en' | 'ja' };
    const app = createAdminApp({
      ...deps,
      expectedPort: 18444,
      getConfig: () => currentCfg,
      startedAt: Date.now() - 65_000,
    });

    const enRes = await request(app).get('/admin').set('Host', '127.0.0.1:18444');
    expect(enRes.status).toBe(200);
    expect(enRes.text).toContain('<html lang="en">');
    expect(enRes.text).toContain('Gemini PC Bridge Admin');
    expect(enRes.text).toContain(BRIDGE_VERSION);
    expect(enRes.text).toContain('workspace-only');
    expect(enRes.text).toContain('files-only');
    expect(enRes.text).toContain('public-https');
    expect(enRes.text).not.toContain('<div class="warn-banner">');

    currentCfg = { ...currentCfg, locale: 'ja' };
    const jaRes = await request(app).get('/admin').set('Host', '127.0.0.1:18444');
    expect(jaRes.status).toBe(200);
    expect(jaRes.text).toContain('<html lang="ja">');
    expect(jaRes.text).toContain('Gemini PC Bridge 管理');
    expect(jaRes.text).toContain('最近の操作');
  });

  test('workspace-only + full の組み合わせで warn-banner を表示し、ペアリング開放中は残り時間と閉鎖ボタンを表示する', async () => {
    const nowMs = 1_700_000_000_000;
    const deps = makeDeps({
      v2: {
        locale: 'en',
        exposure: {
          mode: 'public-https',
          publicBaseUrl: 'https://bridge.example.com',
          publicPort: 18443,
          adminPort: 18444,
        },
        security: {
          accessMode: 'workspace-only',
          toolProfile: 'full',
          disabledTools: [],
          extraDeniedPaths: [],
          extraDeniedPatterns: [],
        },
      },
    });
    const app = createAdminApp({ ...deps, expectedPort: 18444, now: () => nowMs, startedAt: nowMs - 12_000 });
    deps.pairing.open(5);

    const res = await request(app).get('/admin').set('Host', '127.0.0.1:18444');
    expect(res.status).toBe(200);
    expect(res.text).toContain('<div class="warn-banner">');
    expect(res.text).toContain('workspace-only');
    expect(res.text).toContain('Close Pairing Now');
    expect(res.text).toContain('remaining');
    expect(res.text).toContain('action="/admin/pair/clear"');

    // English /admin?only=change filter
    deps.audit.append({ listener: 'public', event: 'tool', tool: 'read_text_file', ok: true, args: { path: 'C:\\a.txt' } });
    deps.audit.append({ listener: 'public', event: 'tool', tool: 'write_text_file', ok: true, args: { path: 'C:\\b.txt' } });
    const changeRes = await request(app).get('/admin').query({ only: 'change' }).set('Host', '127.0.0.1:18444');
    expect(changeRes.status).toBe(200);
    expect(changeRes.text).toContain('Mutating tools only');
    expect(changeRes.text).toContain('write_text_file');
    expect(changeRes.text).not.toContain('read_text_file');
  });
});
