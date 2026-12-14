import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { beforeEach, describe, expect, test } from 'vitest';
import { pkceS256, sha256Hex } from '../../src/crypto.js';
import { EMPTY_TOKEN_DB, TokenService, type TokenDb } from '../../src/oauth/tokens.js';
import { JsonStore } from '../../src/store.js';
import { tempDir } from '../helpers.js';

const R = 'https://oauth-redirect.googleusercontent.com/r/app';
const verifier = 'v'.repeat(43);
const challenge = pkceS256(verifier);
const ttl = { accessTokenTtlSec: 3600, authCodeTtlSec: 300 };

let file: string;
let clock: number;
let svc: TokenService;
const now = () => clock;

beforeEach(() => {
  file = join(tempDir('gpb-tok-'), 'tokens.json');
  clock = 1_700_000_000_000;
  svc = new TokenService(new JsonStore<TokenDb>(file, EMPTY_TOKEN_DB), ttl, now);
});

function issue(extra: Partial<{ scope: string; resource: string }> = {}) {
  return svc.issueAuthCode({ clientId: 'c', redirectUri: R, codeChallenge: challenge, scope: 'pc', ...extra });
}
function exchange(code: string) {
  return svc.exchangeAuthCode({ code, clientId: 'c', redirectUri: R, codeVerifier: verifier });
}

describe('認可コードの交換', () => {
  test('成功する', () => {
    const t = exchange(issue());
    expect(t).toMatchObject({ token_type: 'Bearer', expires_in: 3600, scope: 'pc' });
    expect(t.refresh_token).toBeTruthy();
    expect(svc.verifyAccessToken(t.access_token)).toMatchObject({ clientId: 'c', scope: 'pc' });
    expect(svc.verifyAccessToken(t.access_token)!.tokenId).toMatch(/^[0-9a-f]{8}$/);
  });

  test('コードの再利用は invalid_grant', () => {
    const code = issue();
    exchange(code);
    expect(() => exchange(code)).toThrow(expect.objectContaining({ code: 'invalid_grant' }));
  });

  test('検証値の誤りは invalid_grant', () => {
    const code = issue();
    expect(() => svc.exchangeAuthCode({ code, clientId: 'c', redirectUri: R, codeVerifier: 'w'.repeat(43) })).toThrow(
      expect.objectContaining({ code: 'invalid_grant' }),
    );
  });

  test('redirectUri の不一致は invalid_grant', () => {
    const code = issue();
    expect(() =>
      svc.exchangeAuthCode({ code, clientId: 'c', redirectUri: R + 'x', codeVerifier: verifier }),
    ).toThrow(expect.objectContaining({ code: 'invalid_grant' }));
  });

  test('クライアントの不一致は invalid_grant', () => {
    const code = issue();
    expect(() => svc.exchangeAuthCode({ code, clientId: 'd', redirectUri: R, codeVerifier: verifier })).toThrow(
      expect.objectContaining({ code: 'invalid_grant' }),
    );
  });

  test('301 秒後の期限切れコードは invalid_grant', () => {
    const code = issue();
    clock += 301_000;
    expect(() => exchange(code)).toThrow(expect.objectContaining({ code: 'invalid_grant' }));
  });

  test('未知のコードは invalid_grant', () => {
    expect(() => exchange('nope')).toThrow(expect.objectContaining({ code: 'invalid_grant' }));
  });
});

describe('リフレッシュ・検証・失効', () => {
  test('refresh は同じ refresh_token と新しい access_token を返す', () => {
    const t = exchange(issue());
    const r = svc.refresh({ refreshToken: t.refresh_token, clientId: 'c' });
    expect(r.refresh_token).toBe(t.refresh_token);
    expect(r.access_token).not.toBe(t.access_token);
    expect(svc.verifyAccessToken(r.access_token)).not.toBeNull();
  });

  test('別クライアントの refresh は invalid_grant', () => {
    const t = exchange(issue());
    expect(() => svc.refresh({ refreshToken: t.refresh_token, clientId: 'd' })).toThrow(
      expect.objectContaining({ code: 'invalid_grant' }),
    );
  });

  test('アクセストークンは 3601 秒後に null', () => {
    const t = exchange(issue());
    clock += 3_601_000;
    expect(svc.verifyAccessToken(t.access_token)).toBeNull();
  });

  test('未知のトークンは null', () => {
    expect(svc.verifyAccessToken('unknown')).toBeNull();
  });

  test('refresh を revoke すると refresh が invalid_grant、紐づくアクセストークンも null', () => {
    const t = exchange(issue());
    svc.revoke(t.refresh_token, 'c');
    expect(() => svc.refresh({ refreshToken: t.refresh_token, clientId: 'c' })).toThrow(
      expect.objectContaining({ code: 'invalid_grant' }),
    );
    expect(svc.verifyAccessToken(t.access_token)).toBeNull();
  });

  test('アクセストークンを revoke するとそれだけ無効になる', () => {
    const t = exchange(issue());
    svc.revoke(t.access_token, 'c');
    expect(svc.verifyAccessToken(t.access_token)).toBeNull();
    expect(() => svc.refresh({ refreshToken: t.refresh_token, clientId: 'c' })).not.toThrow();
  });

  test('別クライアントからの revoke は効かない', () => {
    const t = exchange(issue());
    svc.revoke(t.access_token, 'd');
    expect(svc.verifyAccessToken(t.access_token)).not.toBeNull();
  });

  test('revokeAll で全件無効になり、件数を返す', () => {
    const t1 = exchange(issue());
    const t2 = exchange(issue());
    expect(svc.activeCount()).toBe(2);
    expect(svc.revokeAll()).toBeGreaterThanOrEqual(2);
    expect(svc.verifyAccessToken(t1.access_token)).toBeNull();
    expect(svc.verifyAccessToken(t2.access_token)).toBeNull();
    expect(svc.activeCount()).toBe(0);
  });

  test('再起動を模して新しい TokenService を作っても検証とリフレッシュができる', () => {
    const t = exchange(issue());
    const svc2 = new TokenService(new JsonStore<TokenDb>(file, EMPTY_TOKEN_DB), ttl, now);
    expect(svc2.verifyAccessToken(t.access_token)).not.toBeNull();
    expect(svc2.refresh({ refreshToken: t.refresh_token, clientId: 'c' }).refresh_token).toBe(t.refresh_token);
  });

  test('保存ファイルに平文のトークンを含まない', () => {
    const code = issue({ resource: 'https://h.example:8443/mcp' });
    const t = exchange(code);
    const raw = readFileSync(file, 'utf8');
    expect(raw).not.toContain(t.access_token);
    expect(raw).not.toContain(t.refresh_token);
    expect(raw).not.toContain(code);
  });
});

describe('接続の有効期限・一覧・個別失効', () => {
  test('refreshIdleDays を過ぎた未使用の接続は prune され、refresh は invalid_grant になる', () => {
    const idleSvc = new TokenService(
      new JsonStore<TokenDb>(file, EMPTY_TOKEN_DB),
      { ...ttl, refreshIdleDays: 7 },
      now,
    );
    const t = idleSvc.exchangeAuthCode({
      code: idleSvc.issueAuthCode({ clientId: 'c', redirectUri: R, codeChallenge: challenge, scope: 'pc' }),
      clientId: 'c',
      redirectUri: R,
      codeVerifier: verifier,
    });
    // 6 日後にリフレッシュすると lastUsedAt が更新され、さらに 6 日後（計 12 日後）でも有効
    clock += 6 * 86_400_000;
    const t2 = idleSvc.refresh({ refreshToken: t.refresh_token, clientId: 'c' });
    clock += 6 * 86_400_000;
    const t3 = idleSvc.refresh({ refreshToken: t.refresh_token, clientId: 'c' });
    expect(idleSvc.verifyAccessToken(t3.access_token)).not.toBeNull();
    expect(idleSvc.verifyAccessToken(t2.access_token)).toBeNull(); // access_token は 1 時間で失効済み

    // 最終使用から 7 日経過すると接続自体が失効する
    clock += 7 * 86_400_000;
    expect(() => idleSvc.refresh({ refreshToken: t.refresh_token, clientId: 'c' })).toThrow(
      expect.objectContaining({ code: 'invalid_grant' }),
    );
    expect(idleSvc.activeCount()).toBe(0);
  });

  test('lastUsedAt がない旧データでは createdAt を基準に判定し、再リフレッシュで lastUsedAt が記録される', () => {
    const refreshToken = 'legacy-refresh-token-value';
    const refreshHash = sha256Hex(refreshToken);
    writeFileSync(
      file,
      JSON.stringify({
        codes: [],
        refresh: [{ idHash: refreshHash, clientId: 'c', scope: 'pc', createdAt: clock }],
        access: [],
      }),
    );
    const legacySvc = new TokenService(
      new JsonStore<TokenDb>(file, EMPTY_TOKEN_DB),
      { ...ttl, refreshIdleDays: 5 },
      now,
    );
    expect(legacySvc.listConnections()).toEqual([
      {
        id: refreshHash.slice(0, 12),
        clientId: 'c',
        scope: 'pc',
        createdAt: clock,
        lastUsedAt: clock,
        activeAccessTokens: 0,
      },
    ]);
    clock += 4 * 86_400_000;
    legacySvc.refresh({ refreshToken, clientId: 'c' });
    expect(legacySvc.listConnections()[0]!.lastUsedAt).toBe(clock);

    clock += 5 * 86_400_000;
    expect(() => legacySvc.refresh({ refreshToken, clientId: 'c' })).toThrow(
      expect.objectContaining({ code: 'invalid_grant' }),
    );
  });

  test('listConnections と revokeById で指定した接続と紐づくアクセストークンだけが失効する', () => {
    const t1 = exchange(issue({ resource: 'https://h.example:8443/mcp' }));
    clock += 1000;
    const t2 = exchange(issue());
    const conns = svc.listConnections();
    expect(conns).toHaveLength(2);
    expect(conns[0]!.id).toMatch(/^[0-9a-f]{12}$/);
    expect(conns[0]!.activeAccessTokens).toBe(1);
    expect(conns[0]!.resource).toBe('https://h.example:8443/mcp');

    expect(svc.revokeById(conns[0]!.id)).toBe(true);
    expect(svc.revokeById('000000000000')).toBe(false);
    expect(svc.revokeById('not-hex')).toBe(false);
    expect(svc.verifyAccessToken(t1.access_token)).toBeNull();
    expect(svc.verifyAccessToken(t2.access_token)).not.toBeNull();
    expect(() => svc.refresh({ refreshToken: t1.refresh_token, clientId: 'c' })).toThrow(
      expect.objectContaining({ code: 'invalid_grant' }),
    );
    expect(svc.listConnections()).toHaveLength(1);
  });
});
