import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import request from 'supertest';
import { beforeEach, describe, expect, test } from 'vitest';
import { createPublicApp } from '../../src/http/public-app.js';
import { TEST_CLIENT_ID, TEST_SECRET } from '../helpers.js';
import { issueCode, makeDeps, REDIRECT, VERIFIER } from './fixtures.js';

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
