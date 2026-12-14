import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, test } from 'vitest';
import {
  CachedConfigLoader,
  CachedConfigV2Loader,
  configFormat,
  ConfigMissingError,
  defaultDataDir,
  loadConfig,
  loadConfigV2,
  normalizeConfig,
  saveConfig,
  saveConfigV1Patch,
  saveConfigV2,
  toLegacyBridgeConfig,
  validateStartupConfig,
  type BridgeConfig,
} from '../src/config.js';
import { makeConfigV2 } from './helpers.js';

const savedEnv = process.env.GEMINI_PC_BRIDGE_HOME;
const savedLocalAppData = process.env.LOCALAPPDATA;
afterEach(() => {
  if (savedEnv === undefined) delete process.env.GEMINI_PC_BRIDGE_HOME;
  else process.env.GEMINI_PC_BRIDGE_HOME = savedEnv;
  if (savedLocalAppData === undefined) delete process.env.LOCALAPPDATA;
  else process.env.LOCALAPPDATA = savedLocalAppData;
});

function sampleConfig(dataDir: string): BridgeConfig {
  return {
    dataDir,
    publicBaseUrl: 'https://h.example:8443',
    tailnetBaseUrl: 'https://h.example:9443',
    publicListen: { host: '127.0.0.1', port: 18443 },
    tailnetListen: { host: '127.0.0.1', port: 18444 },
    allowedTailscaleLogin: 'owner@example.com',
    clientId: 'gpb-test',
    clientSecretHash: 'a'.repeat(64),
    accessTokenTtlSec: 3600,
    authCodeTtlSec: 300,
    extraDeniedPaths: [],
  };
}

test('設定がなければ ConfigMissingError', () => {
  const dir = mkdtempSync(join(tmpdir(), 'gpb-cfg-'));
  expect(() => loadConfig(dir)).toThrow(ConfigMissingError);
});

test('ConfigMissingError は node dist\\cli.js init を案内する', () => {
  expect(new ConfigMissingError('X').message).toContain('node dist\\cli.js init');
});

test('save → load で往復する', () => {
  const dir = mkdtempSync(join(tmpdir(), 'gpb-cfg-'));
  const cfg = sampleConfig(dir);
  saveConfig(cfg);
  expect(loadConfig(dir)).toEqual(cfg);
});

test('GEMINI_PC_BRIDGE_HOME を優先し、なければ %LOCALAPPDATA%\\gemini-pc-bridge', () => {
  process.env.GEMINI_PC_BRIDGE_HOME = String.raw`X:\t`;
  expect(defaultDataDir()).toBe(String.raw`X:\t`);
  delete process.env.GEMINI_PC_BRIDGE_HOME;
  process.env.LOCALAPPDATA = String.raw`C:\Users\alice\AppData\Local`;
  expect(defaultDataDir()).toBe(String.raw`C:\Users\alice\AppData\Local\gemini-pc-bridge`);
  delete process.env.LOCALAPPDATA;
  expect(defaultDataDir()).toBe(join(homedir(), 'gemini-pc-bridge'));
});

test('CachedConfigLoader は未変更時に stat キャッシュを使い、更新時は再読み込みし、読込失敗時は前回値を保つ', () => {
  const dir = mkdtempSync(join(tmpdir(), 'gpb-cfg-cache-'));
  const cfg1 = sampleConfig(dir);
  saveConfig(cfg1);

  let parses = 0;
  const loader = new CachedConfigLoader(dir, (d) => {
    parses++;
    return loadConfig(d);
  });

  expect(loader.read()).toEqual(cfg1);
  expect(loader.read()).toEqual(cfg1);
  expect(loader.read()).toEqual(cfg1);
  expect(parses).toBe(1);

  // 設定を更新すると stat が変わり再読み込みされる
  const cfg2 = { ...cfg1, clientSecretHash: 'b'.repeat(64), workspaces: [{ name: 'w', path: 'D:\\w' }] };
  saveConfig(cfg2);
  expect(loader.read()).toEqual(cfg2);
  expect(parses).toBe(2);

  // 書き込み途中の破損 JSON でも前回の有効な値を返す
  writeFileSync(join(dir, 'config.json'), '{broken', 'utf8');
  expect(loader.read()).toEqual(cfg2);
});

describe('BridgeConfigV2 / normalizeConfig / validateStartupConfig', () => {
  test('v1 設定の全フィールドを v2 へ自動マッピングし、URL 末尾スラッシュを除去する', () => {
    const dir = mkdtempSync(join(tmpdir(), 'gpb-cfg-v1-'));
    const v1: BridgeConfig = {
      ...sampleConfig(dir),
      publicBaseUrl: 'https://h.example:8443/',
      tailnetBaseUrl: 'https://h.example:9443///',
      extraDeniedPaths: ['E:\\Secret'],
      workspaces: [{ name: 'app', path: 'D:\\work\\app', description: 'Main app' }],
      skillDirs: ['D:\\skills'],
      refreshIdleDays: 14,
      auditRetentionDays: 60,
    };
    const v2 = normalizeConfig(v1, dir);
    expect(v2).toEqual({
      schemaVersion: 2,
      dataDir: dir,
      locale: 'ja',
      exposure: {
        mode: 'tailscale',
        publicBaseUrl: 'https://h.example:8443',
        adminBaseUrl: 'https://h.example:9443',
        publicPort: 18443,
        adminPort: 18444,
        allowedTailscaleLogin: 'owner@example.com',
      },
      security: {
        accessMode: 'full-pc',
        toolProfile: 'full',
        disabledTools: [],
        extraDeniedPaths: ['E:\\Secret'],
        extraDeniedPatterns: [],
      },
      features: { skillDirs: ['D:\\skills'] },
      clientId: 'gpb-test',
      clientSecretHash: 'a'.repeat(64),
      accessTokenTtlSec: 3600,
      authCodeTtlSec: 300,
      refreshIdleDays: 14,
      auditRetentionDays: 60,
      workspaces: [{ name: 'app', path: 'D:\\work\\app', description: 'Main app' }],
    });
    expect(() => validateStartupConfig(v2)).not.toThrow();

    // toLegacyBridgeConfig 往復互換
    const legacy = toLegacyBridgeConfig(v2);
    expect(legacy.publicBaseUrl).toBe('https://h.example:8443');
    expect(legacy.tailnetBaseUrl).toBe('https://h.example:9443');
    expect(legacy.publicListen).toEqual({ host: '127.0.0.1', port: 18443 });
    expect(legacy.tailnetListen).toEqual({ host: '127.0.0.1', port: 18444 });
    expect(legacy.allowedTailscaleLogin).toBe('owner@example.com');
  });

  test('v1/v2 キー混在や必須キー欠損は fail-closed で拒否する', () => {
    const dir = mkdtempSync(join(tmpdir(), 'gpb-cfg-mix-'));
    const v1 = sampleConfig(dir);
    // v1 に v2 キーが混在
    expect(() => normalizeConfig({ ...v1, security: { accessMode: 'full-pc' } }, dir)).toThrow(/mixed/i);
    // v2 に v1 キーが混在
    const v2 = makeConfigV2(dir);
    expect(() => normalizeConfig({ ...v2, tailnetBaseUrl: 'https://x.ts.net:9443' }, dir)).toThrow(/mixed/i);
    // v1 必須キー欠損
    const { allowedTailscaleLogin: _, ...missingLogin } = v1;
    expect(() => normalizeConfig(missingLogin, dir)).toThrow(/allowedTailscaleLogin/);
  });

  test('publicPort === adminPort を拒否し、port: 0（エフェメラル）は許容する', () => {
    const dir = mkdtempSync(join(tmpdir(), 'gpb-cfg-port-'));
    const samePort = makeConfigV2(dir, {
      exposure: { mode: 'public-https', publicBaseUrl: 'https://bridge.example.com', publicPort: 18443, adminPort: 18443 },
    });
    expect(() => validateStartupConfig(samePort)).toThrow(/differ/i);

    const ephemeral = makeConfigV2(dir, {
      exposure: { mode: 'public-https', publicBaseUrl: 'https://bridge.example.com', publicPort: 0, adminPort: 0 },
    });
    expect(() => validateStartupConfig(ephemeral)).not.toThrow();

    const badScheme = makeConfigV2(dir, {
      exposure: { mode: 'public-https', publicBaseUrl: 'http://bridge.example.com', publicPort: 18443, adminPort: 18444 },
    });
    expect(() => validateStartupConfig(badScheme)).toThrow(/https/i);
  });

  test('workspace-only + full は allowShellInWorkspaceOnly: true が必須', () => {
    const dir = mkdtempSync(join(tmpdir(), 'gpb-cfg-shell-'));
    const noFlag = makeConfigV2(dir, {
      security: { accessMode: 'workspace-only', toolProfile: 'full', disabledTools: [], extraDeniedPaths: [], extraDeniedPatterns: [] },
    });
    expect(() => validateStartupConfig(noFlag)).toThrow(/allowShellInWorkspaceOnly/);

    const withFlag = makeConfigV2(dir, {
      security: {
        accessMode: 'workspace-only',
        toolProfile: 'full',
        allowShellInWorkspaceOnly: true,
        disabledTools: [],
        extraDeniedPaths: [],
        extraDeniedPatterns: [],
      },
    });
    expect(() => validateStartupConfig(withFlag)).not.toThrow();
  });

  test('未知の disabledTools・不正な extraDeniedPatterns・非ローカル絶対パス・workspace 外 skillDirs を拒否する', () => {
    const dir = mkdtempSync(join(tmpdir(), 'gpb-cfg-val-'));
    const ws = join(dir, 'ws');
    const outside = join(dir, 'outside');
    mkdirSync(ws, { recursive: true });
    mkdirSync(outside, { recursive: true });

    // 未知ツール名
    expect(() =>
      validateStartupConfig(
        makeConfigV2(dir, {
          security: { accessMode: 'workspace-only', toolProfile: 'files-only', disabledTools: ['no_such_tool'], extraDeniedPaths: [], extraDeniedPatterns: [] },
        }),
      ),
    ).toThrow(/unknown tool/i);

    // extraDeniedPatterns: 空文字・128文字超・100件超・パス区切り
    for (const bad of [[''], ['a'.repeat(129)], Array.from({ length: 101 }, (_, i) => `p${i}`), ['a/b'], ['a\\b'], ['a\nb']]) {
      expect(() =>
        validateStartupConfig(
          makeConfigV2(dir, {
            security: { accessMode: 'workspace-only', toolProfile: 'files-only', disabledTools: [], extraDeniedPaths: [], extraDeniedPatterns: bad },
          }),
        ),
      ).toThrow(/extraDeniedPatterns/);
    }

    // 非ローカル絶対パス
    expect(() =>
      validateStartupConfig(
        makeConfigV2(dir, {
          security: { accessMode: 'full-pc', toolProfile: 'full', disabledTools: [], extraDeniedPaths: ['relative/path'], extraDeniedPatterns: [] },
        }),
      ),
    ).toThrow(/local absolute path/i);
    expect(() =>
      validateStartupConfig(
        makeConfigV2(dir, {
          workspaces: [{ name: 'bad', path: '\\\\server\\share\\proj' }],
        }),
      ),
    ).toThrow(/local absolute path/i);

    // workspace-only で workspace 外の skillDirs を拒否、配下なら許可
    expect(() =>
      validateStartupConfig(
        makeConfigV2(dir, {
          workspaces: [{ name: 'ws', path: ws }],
          features: { skillDirs: [outside] },
        }),
      ),
    ).toThrow(/skillDirs/);

    const insideSkill = join(ws, 'my-skills');
    mkdirSync(insideSkill, { recursive: true });
    expect(() =>
      validateStartupConfig(
        makeConfigV2(dir, {
          workspaces: [{ name: 'ws', path: ws }],
          features: { skillDirs: [insideSkill] },
        }),
      ),
    ).not.toThrow();
  });

  test('saveConfigV1Patch は v1 形式を壊さずに workspaces / clientSecretHash を更新でき、saveConfigV2 / CachedConfigV2Loader も往復する', () => {
    const dir = mkdtempSync(join(tmpdir(), 'gpb-cfg-patch-'));
    const v1 = sampleConfig(dir);
    saveConfig(v1);
    expect(configFormat(dir)).toBe('v1');

    saveConfigV1Patch(dir, {
      clientSecretHash: 'c'.repeat(64),
      workspaces: [{ name: 'repo', path: 'D:\\repo' }],
    });
    expect(configFormat(dir)).toBe('v1');
    const rawAfter = JSON.parse(readFileSync(join(dir, 'config.json'), 'utf8')) as Record<string, unknown>;
    expect(rawAfter.schemaVersion).toBeUndefined();
    expect(rawAfter.clientSecretHash).toBe('c'.repeat(64));
    expect(rawAfter.workspaces).toEqual([{ name: 'repo', path: 'D:\\repo' }]);
    expect(rawAfter.tailnetBaseUrl).toBe('https://h.example:9443');

    // v2 往復と CachedConfigV2Loader
    const dir2 = mkdtempSync(join(tmpdir(), 'gpb-cfg-v2-'));
    const v2 = makeConfigV2(dir2);
    saveConfigV2(v2);
    expect(configFormat(dir2)).toBe('v2');
    expect(loadConfigV2(dir2)).toEqual(v2);
    const loader = new CachedConfigV2Loader(dir2);
    expect(loader.read()).toEqual(v2);
  });
});
