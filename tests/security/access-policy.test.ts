import { mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, test } from 'vitest';
import type { BridgeConfigV2 } from '../../src/config.js';
import { AccessPolicy } from '../../src/security/access-policy.js';
import { DeniedError, resolveNormalizedRealPath } from '../../src/security/deny.js';
import { makeConfigV2, tempDir } from '../helpers.js';

function makeEnv(root: string) {
  return {
    home: join(root, 'home'),
    appData: join(root, 'ad'),
    localAppData: join(root, 'lad'),
    dataDir: join(root, 'data'),
  };
}

describe('AccessPolicy', () => {
  test('workspace-only で workspaces が空なら読み書き・cwd をすべて拒否する（fail-closed）', () => {
    const root = tempDir('gpb-ap-empty-');
    const file = join(root, 'a.txt');
    writeFileSync(file, 'hello', 'utf8');
    const env = makeEnv(root);
    const cfg = makeConfigV2(env.dataDir, {
      security: { accessMode: 'workspace-only', toolProfile: 'files-only', disabledTools: [], extraDeniedPaths: [], extraDeniedPatterns: [] },
      workspaces: [],
    });
    const policy = new AccessPolicy(() => cfg, env);

    expect(policy.isReadAllowed(file)).toBe(false);
    expect(() => policy.assertReadAllowed(file)).toThrow(DeniedError);
    expect(() => policy.assertWriteAllowed(file)).toThrow(DeniedError);
    expect(() => policy.resolveDefaultCwd()).toThrow(DeniedError);
    expect(() => policy.assertCwdAllowed(undefined)).toThrow(DeniedError);
  });

  test('workspace-only でワークスペース内は許可し、外は読み書きともに拒否する', () => {
    const root = tempDir('gpb-ap-ws-');
    const ws = join(root, 'ws');
    const outside = join(root, 'outside');
    mkdirSync(ws, { recursive: true });
    mkdirSync(outside, { recursive: true });
    const inFile = join(ws, 'src', 'index.ts');
    const outFile = join(outside, 'note.txt');
    writeFileSync(outFile, 'outside', 'utf8');

    const env = makeEnv(root);
    const cfg = makeConfigV2(env.dataDir, {
      security: { accessMode: 'workspace-only', toolProfile: 'files-only', disabledTools: [], extraDeniedPaths: [], extraDeniedPatterns: [] },
      workspaces: [{ name: 'ws', path: ws }],
    });
    const policy = new AccessPolicy(() => cfg, env);

    // 既存・未作成ファイルともワークスペース内なら許可
    expect(policy.assertReadAllowed(ws)).toBe(ws);
    expect(policy.assertWriteAllowed(inFile)).toBe(inFile);
    expect(policy.isReadAllowed(inFile)).toBe(true);

    // ワークスペース外は拒否
    expect(policy.isReadAllowed(outFile)).toBe(false);
    expect(() => policy.assertReadAllowed(outFile)).toThrow(DeniedError);
    expect(() => policy.assertWriteAllowed(join(outside, 'new.txt'))).toThrow(DeniedError);

    // ワークスペース内でも .env は読み書き拒否
    expect(policy.isReadAllowed(join(ws, '.env'))).toBe(false);
    expect(() => policy.assertWriteAllowed(join(ws, '.env'))).toThrow(DeniedError);
  });

  test('ジャンクション経由のワークスペース外脱出を読み書きともに拒否する', () => {
    const root = tempDir('gpb-ap-junc-');
    const ws = join(root, 'ws');
    const outside = join(root, 'outside');
    mkdirSync(ws, { recursive: true });
    mkdirSync(outside, { recursive: true });
    writeFileSync(join(outside, 'secret.txt'), 'secret', 'utf8');
    const link = join(ws, 'escape');
    symlinkSync(outside, link, 'junction');

    const env = makeEnv(root);
    const cfg = makeConfigV2(env.dataDir, {
      security: { accessMode: 'workspace-only', toolProfile: 'files-only', disabledTools: [], extraDeniedPaths: [], extraDeniedPatterns: [] },
      workspaces: [{ name: 'ws', path: ws }],
    });
    const policy = new AccessPolicy(() => cfg, env);

    expect(policy.isReadAllowed(join(link, 'secret.txt'))).toBe(false);
    expect(() => policy.assertReadAllowed(join(link, 'secret.txt'))).toThrow(DeniedError);
    expect(() => policy.assertWriteAllowed(join(link, 'new-child', 'a.txt'))).toThrow(DeniedError);

    // isChildReadAllowed は非シンボリックリンクの高速パスとシンボリックリンクのフォールバックを使い分ける
    const wsNorm = resolve(ws).toLowerCase();
    const wsRealNorm = resolveNormalizedRealPath(ws);
    expect(policy.isChildReadAllowed(wsNorm, wsRealNorm, 'ok.txt', false)).toBe(true);
    expect(policy.isChildReadAllowed(wsNorm, wsRealNorm, '.env', false)).toBe(false);
    expect(policy.isChildReadAllowed(wsNorm, wsRealNorm, 'escape', true)).toBe(false);
  });

  test('動的 workspace remove（config 参照変更）が即時反映される', () => {
    const root = tempDir('gpb-ap-dyn-');
    const ws1 = join(root, 'ws1');
    const ws2 = join(root, 'ws2');
    mkdirSync(ws1, { recursive: true });
    mkdirSync(ws2, { recursive: true });
    const env = makeEnv(root);

    let current: BridgeConfigV2 = makeConfigV2(env.dataDir, {
      security: { accessMode: 'workspace-only', toolProfile: 'files-only', disabledTools: [], extraDeniedPaths: [], extraDeniedPatterns: [] },
      workspaces: [
        { name: 'ws1', path: ws1 },
        { name: 'ws2', path: ws2 },
      ],
    });
    const policy = new AccessPolicy(() => current, env);

    expect(policy.isReadAllowed(join(ws2, 'a.txt'))).toBe(true);

    // ws2 を削除した新しい設定参照へ差し替える
    current = { ...current, workspaces: [{ name: 'ws1', path: ws1 }] };
    expect(policy.isReadAllowed(join(ws2, 'a.txt'))).toBe(false);
    expect(policy.isReadAllowed(join(ws1, 'a.txt'))).toBe(true);
  });

  test('resolveDefaultCwd と assertCwdAllowed の挙動（workspace-only vs full-pc）', () => {
    const root = tempDir('gpb-ap-cwd-');
    const ws = join(root, 'ws');
    const outside = join(root, 'outside');
    mkdirSync(ws, { recursive: true });
    mkdirSync(outside, { recursive: true });
    const env = makeEnv(root);

    const wsCfg = makeConfigV2(env.dataDir, {
      security: { accessMode: 'workspace-only', toolProfile: 'full', allowShellInWorkspaceOnly: true, disabledTools: [], extraDeniedPaths: [], extraDeniedPatterns: [] },
      workspaces: [{ name: 'ws', path: ws }],
    });
    const wsPolicy = new AccessPolicy(() => wsCfg, env);
    expect(wsPolicy.resolveDefaultCwd()).toBe(ws);
    expect(wsPolicy.assertCwdAllowed(undefined)).toBe(ws);
    expect(wsPolicy.assertCwdAllowed(ws)).toBe(ws);
    expect(() => wsPolicy.assertCwdAllowed(outside)).toThrow(DeniedError);

    const fullCfg = makeConfigV2(env.dataDir, {
      security: { accessMode: 'full-pc', toolProfile: 'full', disabledTools: [], extraDeniedPaths: [], extraDeniedPatterns: [] },
      workspaces: [{ name: 'ws', path: ws }],
    });
    const fullPolicy = new AccessPolicy(() => fullCfg, env);
    expect(fullPolicy.resolveDefaultCwd()).toBe(homedir());
    expect(fullPolicy.assertCwdAllowed(outside)).toBe(outside);
  });
});
