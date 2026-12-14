import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import request from 'supertest';
import { beforeEach, describe, expect, test } from 'vitest';
import { createPublicApp } from '../../src/http/public-app.js';
import { TEST_CLIENT_ID, TEST_SECRET } from '../helpers.js';
import { CHALLENGE, issueCode, makeDeps, REDIRECT, VERIFIER } from './fixtures.js';

let deps: ReturnType<typeof makeDeps>;
let app: ReturnType<typeof createPublicApp>;

beforeEach(() => {
  deps = makeDeps();
  app = createPublicApp(deps);
});

function codeGrant(code: string) {
  return { grant_type: 'authorization_code', code, redirect_uri: REDIRECT, code_verifier: VERIFIER, client_id: TEST_CLIENT_ID };
}
const basic = 'Basic ' + Buffer.from(`${TEST_CLIENT_ID}:${TEST_SECRET}`).toString('base64');

describe('メタデータ', () => {
  test('保護リソースのメタデータ（2 つのパス）', async () => {
    for (const p of ['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp']) {
      const r = await request(app).get(p);
      expect(r.status).toBe(200);
      expect(r.body).toMatchObject({
        resource: 'https://h.example:8443/mcp',
        authorization_servers: ['https://h.example:8443'],
        scopes_supported: ['pc'],
        bearer_methods_supported: ['header'],
      });
    }
  });

  test('認可サーバーのメタデータ', async () => {
    const r = await request(app).get('/.well-known/oauth-authorization-server');
    expect(r.status).toBe(200);
    expect(r.body).toEqual({
      issuer: 'https://h.example:8443',
      authorization_endpoint: 'https://h.example:9443/authorize',
      token_endpoint: 'https://h.example:8443/token',
      revocation_endpoint: 'https://h.example:8443/revoke',
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['client_secret_post', 'client_secret_basic'],
      revocation_endpoint_auth_methods_supported: ['client_secret_post', 'client_secret_basic'],
      scopes_supported: ['pc'],
      authorization_response_iss_parameter_supported: true,
    });
  });
});

describe('/token', () => {
  test('authorization_code（client_secret_post）は 200 で Cache-Control: no-store', async () => {
    const r = await request(app).post('/token').type('form').send({ ...codeGrant(issueCode(deps.tokens)), client_secret: TEST_SECRET });
    expect(r.status).toBe(200);
    expect(r.headers['cache-control']).toBe('no-store');
    expect(r.body).toMatchObject({ token_type: 'Bearer', expires_in: 3600, scope: 'pc' });
    expect(deps.tokens.verifyAccessToken(r.body.access_token)).not.toBeNull();
  });

  test('Basic 認証でも通る', async () => {
    const r = await request(app).post('/token').set('Authorization', basic).type('form').send(codeGrant(issueCode(deps.tokens)));
    expect(r.status).toBe(200);
  });

  test('シークレットの誤りは 401 invalid_client', async () => {
    const r = await request(app).post('/token').type('form').send({ ...codeGrant(issueCode(deps.tokens)), client_secret: 'bad' });
    expect(r.status).toBe(401);
    expect(r.body.error).toBe('invalid_client');
  });

  test('コードの誤りは 400 invalid_grant', async () => {
    const r = await request(app).post('/token').set('Authorization', basic).type('form').send(codeGrant('bad'));
    expect(r.status).toBe(400);
    expect(r.body.error).toBe('invalid_grant');
  });

  test('grant_type=password は 400 unsupported_grant_type', async () => {
    const r = await request(app).post('/token').set('Authorization', basic).type('form').send({ grant_type: 'password' });
    expect(r.status).toBe(400);
    expect(r.body.error).toBe('unsupported_grant_type');
  });

  test('refresh_token は同じリフレッシュトークンを返す', async () => {
    const t = await request(app).post('/token').set('Authorization', basic).type('form').send(codeGrant(issueCode(deps.tokens)));
    const r = await request(app)
      .post('/token')
      .set('Authorization', basic)
      .type('form')
      .send({ grant_type: 'refresh_token', refresh_token: t.body.refresh_token });
    expect(r.status).toBe(200);
    expect(r.body.refresh_token).toBe(t.body.refresh_token);
    expect(r.body.access_token).not.toBe(t.body.access_token);
  });

  test('JSON の本文も受け付ける', async () => {
    const r = await request(app).post('/token').set('Authorization', basic).send(codeGrant(issueCode(deps.tokens)));
    expect(r.status).toBe(200);
  });

  test('結果を記録し、scope と resource を含み、トークンの平文を含まない', async () => {
    const code = deps.tokens.issueAuthCode({
      clientId: TEST_CLIENT_ID,
      redirectUri: REDIRECT,
      codeChallenge: VERIFIER ? (await import('../../src/crypto.js')).pkceS256(VERIFIER) : '',
      scope: 'pc',
      resource: 'https://h.example:8443/mcp',
    });
    const r = await request(app)
      .post('/token')
      .set('Authorization', basic)
      .type('form')
      .send({ ...codeGrant(code), scope: 'pc', resource: 'https://h.example:8443/mcp' });
    const dir = join(deps.dir, 'audit');
    const text = readdirSync(dir).map((f) => readFileSync(join(dir, f), 'utf8')).join('');
    expect(text).toContain('"event":"token"');
    expect(text).toContain('scope=pc');
    expect(text).toContain('resource=https://h.example:8443/mcp');
    expect(text).not.toContain(r.body.access_token);
    expect(text).not.toContain(r.body.refresh_token);
    expect(text).not.toContain(TEST_SECRET);
  });

  test('/token で invalid_client を繰り返すと 429 と Retry-After を返す', async () => {
    const { FailureRateLimiter } = await import('../../src/util/limits.js');
    const limitedApp = createPublicApp({ ...deps, authFailureLimiter: new FailureRateLimiter(2, 60_000) });
    for (let i = 0; i < 2; i++) {
      const r = await request(limitedApp).post('/token').type('form').send({ ...codeGrant('x'), client_secret: 'bad' });
      expect(r.status).toBe(401);
    }
    const blocked = await request(limitedApp).post('/token').type('form').send({ ...codeGrant('x'), client_secret: 'bad' });
    expect(blocked.status).toBe(429);
    expect(blocked.headers['retry-after']).toBeTruthy();
  });

  test('不正な認証で制限中でも、正しいクライアント認証の /token と /revoke は通る（第三者に締め出されない）', async () => {
    const { FailureRateLimiter } = await import('../../src/util/limits.js');
    const limitedApp = createPublicApp({ ...deps, authFailureLimiter: new FailureRateLimiter(2, 60_000) });
    for (let i = 0; i < 3; i++) {
      await request(limitedApp).post('/token').type('form').send({ ...codeGrant('x'), client_secret: 'bad' });
      await request(limitedApp).post('/revoke').type('form').send({ token: 'x', client_id: TEST_CLIENT_ID, client_secret: 'bad' });
    }

    const ok = await request(limitedApp).post('/token').set('Authorization', basic).type('form').send(codeGrant(issueCode(deps.tokens)));
    expect(ok.status).toBe(200);
    const refreshed = await request(limitedApp)
      .post('/token')
      .set('Authorization', basic)
      .type('form')
      .send({ grant_type: 'refresh_token', refresh_token: ok.body.refresh_token });
    expect(refreshed.status).toBe(200);
    const revoked = await request(limitedApp).post('/revoke').set('Authorization', basic).type('form').send({ token: ok.body.refresh_token });
    expect(revoked.status).toBe(200);
  });
});

describe('/revoke とそのほか', () => {
  test('クライアント認証があれば 200（未知のトークンでも 200）', async () => {
    const t = await request(app).post('/token').set('Authorization', basic).type('form').send(codeGrant(issueCode(deps.tokens)));
    const r = await request(app).post('/revoke').set('Authorization', basic).type('form').send({ token: t.body.refresh_token });
    expect(r.status).toBe(200);
    expect(deps.tokens.verifyAccessToken(t.body.access_token)).toBeNull();
    const r2 = await request(app).post('/revoke').set('Authorization', basic).type('form').send({ token: 'unknown' });
    expect(r2.status).toBe(200);
  });

  test('クライアント認証がなければ 401', async () => {
    const r = await request(app).post('/revoke').type('form').send({ token: 'x' });
    expect(r.status).toBe(401);
  });

  test('公開用の待受に /authorize と /admin は存在しない（404）', async () => {
    expect((await request(app).get('/authorize?client_id=x')).status).toBe(404);
    expect((await request(app).post('/authorize')).status).toBe(404);
    expect((await request(app).get('/admin')).status).toBe(404);
  });

  test('openid-configuration は置かない（404）', async () => {
    expect((await request(app).get('/.well-known/openid-configuration')).status).toBe(404);
  });

  test('壊れた JSON 本文でパースエラーが起きても、本文の断片を監査ログに残さない', async () => {
    const secretFragment = 'SENSITIVE_MARKER_9999';
    const r = await request(app)
      .post('/token')
      .set('Content-Type', 'application/json')
      .send(`${secretFragment}`);
    expect(r.status).toBe(400);
    const dir = join(deps.dir, 'audit');
    const text = readdirSync(dir).map((f) => readFileSync(join(dir, f), 'utf8')).join('');
    expect(text).toContain('"event":"error"');
    expect(text).not.toContain(secretFragment);
  });
});

describe('アイコン', () => {
  // Gemini Web does not show the icon (checked 2026-12-07), so the internet-facing entrance serves none.
  test('公開側にアイコンは置かない（404）', async () => {
    for (const p of ['/favicon.ico', '/icon.png', '/apple-touch-icon.png', '/icon.svg']) {
      expect((await request(app).get(p)).status, p).toBe(404);
    }
  });
});

describe('public-https モードの /authorize', () => {
  const HOST = 'bridge.example.com';
  const authQuery = new URLSearchParams({
    response_type: 'code',
    client_id: TEST_CLIENT_ID,
    redirect_uri: REDIRECT,
    code_challenge: CHALLENGE,
    code_challenge_method: 'S256',
    state: 'st-1',
  }).toString();

  function setupPublicHttps() {
    const d = makeDeps({
      v2: {
        exposure: {
          mode: 'public-https',
          publicBaseUrl: `https://${HOST}`,
          publicPort: 18443,
          adminPort: 18444,
        },
      },
    });
    const a = createPublicApp(d);
    return { d, a };
  }

  function extractHidden(html: string, name: string): string {
    const m = new RegExp(`name="${name}" value="([^"]+)"`).exec(html);
    expect(m, `hidden ${name}`).not.toBeNull();
    return m![1]!;
  }

  test('メタデータの authorization_endpoint が publicBaseUrl/authorize を指し、未ペアリング・不正 Host は 403', async () => {
    const { a } = setupPublicHttps();
    const meta = await request(a).get('/.well-known/oauth-authorization-server');
    expect(meta.status).toBe(200);
    expect(meta.body.authorization_endpoint).toBe(`https://${HOST}/authorize`);

    const badHost = await request(a).get(`/authorize?${authQuery}`).set('Host', 'evil.example.com');
    expect(badHost.status).toBe(403);

    const closed = await request(a).get(`/authorize?${authQuery}`).set('Host', HOST);
    expect(closed.status).toBe(403);
    expect(closed.headers['cache-control']).toBe('no-store');
    expect(closed.headers['x-frame-options']).toBe('DENY');
    expect(closed.headers['content-security-policy']).toContain("form-action 'self' https:");
    expect(closed.headers['content-security-policy']).toContain("frame-ancestors 'none'");
    expect(closed.text).not.toContain('/icon.svg');
    expect(closed.text).not.toContain('/favicon.ico');
    expect(closed.text).toContain('node dist\\cli.js pair');
    expect(closed.text).not.toContain('gemini-pc-bridge pair');
  });

  test('POST /authorize の 6 段階検証順（Host→pairing→pending→CSRF→誤入力 2 回保持＆3 回破棄→承認）', async () => {
    const { d, a } = setupPublicHttps();
    const opened = d.pairing.open(10);

    const view = await request(a).get(`/authorize?${authQuery}`).set('Host', `${HOST}:443`);
    expect(view.status).toBe(200);
    expect(view.headers['cache-control']).toBe('no-store');
    expect(view.headers['x-frame-options']).toBe('DENY');
    expect(view.headers['content-security-policy']).toContain("form-action 'self' https:");
    expect(view.headers['content-security-policy']).toContain("frame-ancestors 'none'");
    expect(view.text).not.toContain('/icon.svg');

    const requestId = extractHidden(view.text, 'request_id');
    const csrf = extractHidden(view.text, 'csrf');

    // 1. 不正 Host -> 403
    expect(
      (await request(a).post('/authorize').set('Host', 'evil.example.com').type('form').send({ request_id: requestId, csrf, pairing_code: opened.code, decision: 'approve' })).status,
    ).toBe(403);

    // 3. 不在 pending -> 400
    expect(
      (await request(a).post('/authorize').set('Host', HOST).type('form').send({ request_id: 'unknown', csrf, pairing_code: opened.code, decision: 'approve' })).status,
    ).toBe(400);

    // 4. CSRF 不一致 -> 403
    expect(
      (await request(a).post('/authorize').set('Host', HOST).type('form').send({ request_id: requestId, csrf: 'wrong', pairing_code: opened.code, decision: 'approve' })).status,
    ).toBe(403);

    // 5. 1〜2 回目誤入力は pending 保持のまま 403 + 再入力フォーム
    const wrong1 = await request(a)
      .post('/authorize')
      .set('Host', HOST)
      .type('form')
      .send({ request_id: requestId, csrf, pairing_code: 'AAAA-AAAA-AAAA-AAAA-AAAA-AAAA', decision: 'approve' });
    expect(wrong1.status).toBe(403);
    expect(wrong1.text).toContain(`name="request_id" value="${requestId}"`);

    const wrong2 = await request(a)
      .post('/authorize')
      .set('Host', HOST)
      .type('form')
      .send({ request_id: requestId, csrf, pairing_code: 'BBBB-BBBB-BBBB-BBBB-BBBB-BBBB', decision: 'approve' });
    expect(wrong2.status).toBe(403);
    expect(wrong2.text).toContain(`name="request_id" value="${requestId}"`);

    // 3 回目誤入力で即時破棄 + pairing_invalidated 監査ログ
    const wrong3 = await request(a)
      .post('/authorize')
      .set('Host', HOST)
      .type('form')
      .send({ request_id: requestId, csrf, pairing_code: 'CCCC-CCCC-CCCC-CCCC-CCCC-CCCC', decision: 'approve' });
    expect(wrong3.status).toBe(403);
    expect(d.pairing.isActive()).toBe(false);
    const auditText = readdirSync(join(d.dir, 'audit'))
      .map((f) => readFileSync(join(d.dir, 'audit', f), 'utf8'))
      .join('');
    expect(auditText).toContain('"event":"pairing_invalidated"');

    // 4 回目は正しいコードでも 403
    const afterInvalidated = await request(a)
      .post('/authorize')
      .set('Host', HOST)
      .type('form')
      .send({ request_id: requestId, csrf, pairing_code: opened.code, decision: 'approve' });
    expect(afterInvalidated.status).toBe(403);

    // 新たにペアリングを開放して approve -> 302 with code & iss
    const opened2 = d.pairing.open(10);
    const view2 = await request(a).get(`/authorize?${authQuery}`).set('Host', HOST);
    const id2 = extractHidden(view2.text, 'request_id');
    const csrf2 = extractHidden(view2.text, 'csrf');
    const approved = await request(a)
      .post('/authorize')
      .set('Host', HOST)
      .type('form')
      .send({ request_id: id2, csrf: csrf2, pairing_code: opened2.code, decision: 'approve' });
    expect(approved.status).toBe(302);
    const loc = new URL(approved.headers.location!);
    expect(loc.searchParams.get('code')).toBeTruthy();
    expect(loc.searchParams.get('state')).toBe('st-1');
    expect(loc.searchParams.get('iss')).toBe(`https://${HOST}`);
    expect(d.pairing.isActive()).toBe(false);
  });

  test('deny および未知の decision は認可コードを発行せず error=access_denied で 302 リダイレクトする', async () => {
    for (const decision of ['deny', 'unknown_value']) {
      const { d, a } = setupPublicHttps();
      const opened = d.pairing.open(10);
      const view = await request(a).get(`/authorize?${authQuery}`).set('Host', HOST);
      const id = extractHidden(view.text, 'request_id');
      const csrf = extractHidden(view.text, 'csrf');
      const res = await request(a)
        .post('/authorize')
        .set('Host', HOST)
        .type('form')
        .send({ request_id: id, csrf, pairing_code: opened.code, decision });
      expect(res.status, decision).toBe(302);
      const loc = new URL(res.headers.location!);
      expect(loc.searchParams.get('error'), decision).toBe('access_denied');
      expect(loc.searchParams.get('code'), decision).toBeNull();
      expect(loc.searchParams.get('iss'), decision).toBe(`https://${HOST}`);
    }
  });

  test('GET /authorize が locale (en / ja) に応じて描画され、ホットリロードに追従する', async () => {
    const d = makeDeps({
      v2: {
        locale: 'en',
        exposure: {
          mode: 'public-https',
          publicBaseUrl: `https://${HOST}`,
          publicPort: 18443,
          adminPort: 18444,
        },
      },
    });
    let currentCfg = d.cfg;
    const a = createPublicApp({ ...d, getConfig: () => currentCfg });

    const closedEn = await request(a).get(`/authorize?${authQuery}`).set('Host', HOST);
    expect(closedEn.status).toBe(403);
    expect(closedEn.text).toContain('<html lang="en">');
    expect(closedEn.text).toContain('Pairing Window Closed');

    d.pairing.open(10);
    const openEn = await request(a).get(`/authorize?${authQuery}`).set('Host', HOST);
    expect(openEn.status).toBe(200);
    expect(openEn.text).toContain('<html lang="en">');
    expect(openEn.text).toContain('Allow Gemini to connect to this PC?');
    expect(openEn.text).toContain('Approve');

    currentCfg = { ...currentCfg, locale: 'ja' };
    const openJa = await request(a).get(`/authorize?${authQuery}`).set('Host', HOST);
    expect(openJa.status).toBe(200);
    expect(openJa.text).toContain('<html lang="ja">');
    expect(openJa.text).toContain('Gemini からの接続を許可しますか？');
    expect(openJa.text).toContain('許可する');
  });
});
