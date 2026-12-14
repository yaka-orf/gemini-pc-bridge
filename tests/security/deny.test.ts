import { mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, test } from 'vitest';
import {
  assertLocalAbsolutePath,
  defaultDenyRules,
  defaultWriteProtectedPaths,
  DeniedError,
  isPathUnderDirs,
  isReadDenied,
  isWriteDenied,
  matchSimpleGlob,
} from '../../src/security/deny.js';
import { tempDir } from '../helpers.js';

const env = {
  home: 'C:\\Users\\u',
  appData: 'C:\\Users\\u\\AppData\\Roaming',
  localAppData: 'C:\\Users\\u\\AppData\\Local',
  dataDir: 'C:\\TestBridgeData',
};
const rules = defaultDenyRules(env, []);

describe('既定の読み取り制限', () => {
  test.each([
    'C:\\Users\\u\\.ssh\\config',
    'c:\\users\\U\\.SSH\\known_hosts',
    'C:\\Users\\u\\.config\\gh\\hosts.yml',
    'C:\\Users\\u\\.claude\\.credentials.json',
    'C:\\Users\\u\\.gemini\\oauth_creds.json',
    'C:\\Users\\u\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cookies',
    'C:\\Users\\u\\AppData\\Roaming\\Microsoft\\Protect\\x',
    'D:\\proj\\.env',
    'D:\\proj\\.env.local',
    'D:\\proj\\prod.env',
    'D:\\x\\server.pem',
    'D:\\x\\cert.PFX',
    'D:\\x\\id_ed25519',
    'C:\\TestBridgeData\\tokens.json',
    'C:\\TestBridgeData\\config.json',
    'C:\\TestBridgeData\\client-secret.txt',
    'C:\\Users\\u\\Documents\\..\\.ssh\\id_rsa',
    'C:\\Users\\u\\.ssh',
    // ローカルのドライブ文字以外（共有・管理共有・デバイス名前空間）は一律で拒否
    '\\\\localhost\\C$\\Users\\u\\.ssh\\config',
    '\\\\127.0.0.1\\c$\\x',
    '\\\\?\\UNC\\localhost\\C$\\x',
    '\\\\.\\C:\\x',
    '\\\\server\\share\\x',
    '//localhost/C$/x',
    // 代替データストリーム（:$DATA / :$INDEX_ALLOCATION）経由の言い換え
    'D:\\x\\server.pem::$DATA',
    'C:\\Users\\u\\.ssh::$INDEX_ALLOCATION\\config',
    // .env の派生
    'D:\\proj\\.envrc',
    'D:\\proj\\.env-production',
    'D:\\proj\\.env_local',
    // GitHub CLI（%APPDATA% 側）
    'C:\\Users\\u\\AppData\\Roaming\\GitHub CLI\\hosts.yml',
    // そのほかの認証情報ファイル
    'C:\\Users\\u\\.git-credentials',
    'C:\\Users\\u\\.npmrc',
    'D:\\proj\\.npmrc',
    'C:\\Users\\u\\.netrc',
    'C:\\Users\\u\\_netrc',
    'C:\\Users\\u\\.pypirc',
  ])('拒否: %s', (p) => expect(isReadDenied(p, rules)).toBe(true));

  test.each([
    'D:\\proj\\src\\main.ts',
    'C:\\TestBridgeData\\audit\\2026-12-06.jsonl',
    'C:\\Users\\u\\Documents\\envelope.txt',
    'C:\\Users\\u\\.sshkeys-notes.txt',
    'C:\\Users\\u',
    '\\\\?\\C:\\proj\\a.txt',
    'D:\\proj\\environment.ts',
  ])('許可: %s', (p) => expect(isReadDenied(p, rules)).toBe(false));
});

test('extra に指定した場所も拒否する', () => {
  expect(isReadDenied('E:\\Secret\\a.txt', defaultDenyRules(env, ['E:\\Secret']))).toBe(true);
});

test('ジャンクション経由でも拒否する', () => {
  const dir = tempDir('gpb-deny-');
  const secretDir = join(dir, 'secret');
  const linkDir = join(dir, 'link');
  mkdirSync(secretDir);
  writeFileSync(join(secretDir, 'a.txt'), 'x');
  symlinkSync(secretDir, linkDir, 'junction');
  const r = defaultDenyRules({ ...env, dataDir: join(dir, 'data') }, [secretDir]);
  expect(isReadDenied(join(linkDir, 'a.txt'), r)).toBe(true);
  expect(isReadDenied(linkDir, r)).toBe(true);
});

describe('assertLocalAbsolutePath と isPathUnderDirs', () => {
  test.each(['relative.txt', '.\\a.txt', '..\\a.txt', '\\root.txt', 'C:relative.txt', '\\\\server\\share\\a.txt', '\\\\.\\C:\\x', 'C:\\a.txt::$DATA'])(
    '相対パス・UNC・ADS を拒否: %s',
    (p) => {
      expect(() => assertLocalAbsolutePath(p)).toThrow(DeniedError);
      expect(isReadDenied(p, rules)).toBe(true);
    },
  );

  test('ローカル絶対パス（/ 区切り・\\\\?\\ 含む）を正規化して返す', () => {
    expect(assertLocalAbsolutePath('D:/proj/src/main.ts')).toBe('D:\\proj\\src\\main.ts');
    expect(assertLocalAbsolutePath('\\\\?\\C:\\proj\\a.txt')).toBe('C:\\proj\\a.txt');
  });

  test('isPathUnderDirs はジャンクション経由でも保護ディレクトリ配下を検出する', () => {
    const dir = tempDir('gpb-under-');
    const dataDir = join(dir, 'data');
    const linkDir = join(dir, 'data-link');
    mkdirSync(dataDir);
    symlinkSync(dataDir, linkDir, 'junction');
    expect(isPathUnderDirs(join(dataDir, 'config.json'), [dataDir])).toBe(true);
    expect(isPathUnderDirs(join(linkDir, 'tokens.json'), [dataDir])).toBe(true);
    expect(isPathUnderDirs(join(dir, 'work.txt'), [dataDir])).toBe(false);
  });

  test('defaultWriteProtectedPaths は dataDir と認証情報ディレクトリを保護し、通常リポジトリの .env やソースはブロックしない', () => {
    const protectedDirs = defaultWriteProtectedPaths(env);
    expect(isPathUnderDirs(join(env.dataDir, 'config.json'), protectedDirs)).toBe(true);
    expect(isPathUnderDirs(join(env.home, '.ssh', 'authorized_keys'), protectedDirs)).toBe(true);
    expect(isPathUnderDirs(join(env.home, '.aws', 'credentials'), protectedDirs)).toBe(true);
    expect(isPathUnderDirs(join(env.home, '.claude', '.credentials.json'), protectedDirs)).toBe(true);
    expect(isPathUnderDirs(join(env.home, '.gemini', 'oauth_creds.json'), protectedDirs)).toBe(true);
    expect(isPathUnderDirs(join(env.localAppData, 'Google', 'Chrome', 'User Data', 'Default', 'Preferences'), protectedDirs)).toBe(true);
    expect(isPathUnderDirs('D:\\repo\\.env', protectedDirs)).toBe(false);
    expect(isPathUnderDirs('D:\\repo\\src\\main.ts', protectedDirs)).toBe(false);
  });

  test('DeniedError はパス形式不正（invalid_path）と機密・保護パス拒否（restricted_path）で理由と文言を分ける', () => {
    let formatErr: unknown;
    try {
      assertLocalAbsolutePath('relative.txt');
    } catch (e) {
      formatErr = e;
    }
    expect(formatErr).toBeInstanceOf(DeniedError);
    expect((formatErr as DeniedError).reason).toBe('invalid_path');
    expect((formatErr as DeniedError).message).toMatch(/local drive/i);

    const secretErr = new DeniedError('D:\\repo\\.env');
    expect(secretErr.reason).toBe('restricted_path');
    expect(secretErr.message).toMatch(/security policy|credential|protected/i);
    expect(secretErr.message).not.toMatch(/no relative paths/i);
  });
});

describe('v1.5 拡充ルール（DATA_DIR / ブラウザ / クラウド / ファイル名 / glob / 書込保護統一）', () => {
  test.each([
    'C:\\TestBridgeData\\runtime.token',
    'C:\\TestBridgeData\\config.json.v1.bak',
    'C:\\Users\\u\\AppData\\Local\\BraveSoftware\\Brave-Browser\\User Data\\Default\\Cookies',
    'C:\\Users\\u\\AppData\\Local\\Vivaldi\\User Data\\Default\\Login Data',
    'C:\\Users\\u\\AppData\\Roaming\\Opera Software\\Opera Stable\\Cookies',
    'C:\\Users\\u\\AppData\\Roaming\\gcloud\\credentials.db',
    'C:\\Users\\u\\AppData\\Local\\Packages\\TheBrowserCompany.Arc_ttt1ap7aakyb4\\LocalCache\\Local\\Arc\\User Data\\Default\\Cookies',
    'D:\\vault\\passwords.kdbx',
    'D:\\infra\\prod.tfvars',
    'D:\\java\\trust.jks',
    'D:\\android\\release.keystore',
    'D:\\apple\\AuthKey.p8',
    'D:\\gcp\\credentials.json',
  ])('新規拒否対象: %s', (p) => {
    expect(isReadDenied(p, rules)).toBe(true);
  });

  test('dataDir 配下の audit\\*.jsonl は引き続き読取許可', () => {
    expect(isReadDenied('C:\\TestBridgeData\\audit\\2026-12-14.jsonl', rules)).toBe(false);
  });

  test('extraPatterns の単純 glob 照合と ReDoS 入力での線形時間終了', () => {
    const withPatterns = defaultDenyRules(env, [], ['*.secret', 'token_?.txt']);
    expect(isReadDenied('D:\\proj\\api.secret', withPatterns)).toBe(true);
    expect(isReadDenied('D:\\proj\\TOKEN_1.TXT', withPatterns)).toBe(true);
    expect(isReadDenied('D:\\proj\\token_12.txt', withPatterns)).toBe(false);

    // 指数バックトラッキングを起こしやすい入力でも即座に完了すること
    const t0 = Date.now();
    expect(matchSimpleGlob('a'.repeat(500) + 'b', '*a*a*a*a*a*a*a*a*a*a*c')).toBe(false);
    expect(Date.now() - t0).toBeLessThan(100);
  });

  test('isWriteDenied は読取拒否ルール（.env / 秘密鍵 / extraPatterns）と dataDir 全体を統一拒否する', () => {
    const withPatterns = defaultDenyRules(env, [], ['*.secret']);
    expect(isWriteDenied('D:\\proj\\.env', withPatterns, env.dataDir)).toBe(true);
    expect(isWriteDenied('D:\\proj\\server.key', withPatterns, env.dataDir)).toBe(true);
    expect(isWriteDenied('D:\\proj\\passwords.kdbx', withPatterns, env.dataDir)).toBe(true);
    expect(isWriteDenied('D:\\proj\\my.secret', withPatterns, env.dataDir)).toBe(true);
    expect(isWriteDenied('C:\\TestBridgeData\\audit\\2026-12-14.jsonl', withPatterns, env.dataDir)).toBe(true);
    expect(isWriteDenied('D:\\proj\\src\\index.ts', withPatterns, env.dataDir)).toBe(false);
  });

  test('isWriteDenied は .git フォルダーの中（設定・フック）への書き込みを拒否し、読み取りと .gitattributes などは許す', () => {
    for (const p of [
      'D:\\proj\\.git\\config',
      'D:\\proj\\.git\\hooks\\pre-commit',
      'D:\\proj\\.git\\info\\attributes',
      'D:\\proj\\.GIT\\config',
      'D:\\proj\\.git.\\config',
      'D:\\proj\\.git \\config',
      'D:\\proj\\sub\\.git',
    ]) {
      expect(isWriteDenied(p, rules, env.dataDir), p).toBe(true);
    }
    for (const p of ['D:\\proj\\.gitattributes', 'D:\\proj\\.gitignore', 'D:\\proj\\.github\\workflows\\ci.yml', 'D:\\proj\\my.git\\x.txt']) {
      expect(isWriteDenied(p, rules, env.dataDir), p).toBe(false);
    }
    expect(isReadDenied('D:\\proj\\.git\\config', rules)).toBe(false);
  });

  test('拒否ルールや保護ディレクトリ自体がジャンクション（または別名パス）で指定されても実体パス経由を拒否する', () => {
    const base = tempDir('gpb-deny-alias-');
    const realSecret = join(base, 'real-secret');
    const aliasSecret = join(base, 'alias-secret');
    mkdirSync(realSecret, { recursive: true });
    symlinkSync(realSecret, aliasSecret, 'junction');
    const targetInsideReal = join(realSecret, 'token.txt');
    writeFileSync(targetInsideReal, 'secret');

    const rules = defaultDenyRules(
      { home: join(base, 'h'), appData: join(base, 'a'), localAppData: join(base, 'l'), dataDir: join(base, 'd') },
      [aliasSecret],
    );
    expect(isReadDenied(targetInsideReal, rules)).toBe(true);
    expect(isPathUnderDirs(targetInsideReal, [aliasSecret])).toBe(true);
  });
});
