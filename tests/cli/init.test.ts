import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, test } from 'vitest';
import { runInit } from '../../src/cli/init.js';
import { CONFIG_FILE, loadConfigV2, validateStartupConfig } from '../../src/config.js';
import { tempDir } from '../helpers.js';

function makePrompt(answers: string[]): (q: string) => Promise<string> {
  let idx = 0;
  return async () => {
    if (idx >= answers.length) throw new Error(`unexpected extra prompt #${idx}`);
    return answers[idx++]!;
  };
}

describe('cli init ウィザード', () => {
  test('public-https（workspace-only + files-only + disabledTools: [list_skills]）の v2 config.json を生成し validateStartupConfig を通る', async () => {
    const dataDir = join(tempDir('gpb-init-pub-'), 'data');
    const ws1 = join(tempDir('gpb-init-ws-'), 'my-project');
    mkdirSync(ws1, { recursive: true });
    const lines: string[] = [];
    const aclDirs: string[] = [];

    const code = await runInit({
      dataDir,
      defaultProbePort: async () => false,
      env: { LANG: 'en_US.UTF-8' },
      nodeVersion: '26.6.0',
      io: {
        out: (s) => lines.push(s),
        prompt: makePrompt([
          'en', // language
          'public-https', // exposure mode
          'https://bridge.example.com/', // publicBaseUrl (trailing slash normalized)
          'workspace-only', // accessMode
          '', // 0 件のまま空行 → 再入力要求
          ws1, // 1 件目ワークスペース
          '', // 終了
          'files-only', // toolProfile
          '18443', // publicPort
          '18444', // adminPort
        ]),
        checkCommand: () => true,
        restrictAcl: (d) => aclDirs.push(d),
      },
    });

    expect(code).toBe(0);
    expect(aclDirs).toEqual([dataDir]);
    const cfg = loadConfigV2(dataDir);
    expect(() => validateStartupConfig(cfg)).not.toThrow();
    expect(cfg.locale).toBe('en');
    expect(cfg.exposure).toEqual({
      mode: 'public-https',
      publicBaseUrl: 'https://bridge.example.com',
      publicPort: 18443,
      adminPort: 18444,
    });
    expect(cfg.security.accessMode).toBe('workspace-only');
    expect(cfg.security.toolProfile).toBe('files-only');
    expect(cfg.security.disabledTools).toEqual(['list_skills']);
    expect(cfg.workspaces).toEqual([{ name: 'my-project', path: ws1 }]);
    expect(lines.join('\n')).toContain('At least one workspace is required');
    expect(lines.join('\n')).toContain('Client Secret:');
    expect(lines.join('\n')).toContain('powershell -NoProfile -ExecutionPolicy Bypass -File .\\scripts\\install-task.ps1');
    expect(lines.join('\n')).toContain('node dist\\cli.js serve');
    expect(lines.join('\n')).not.toContain('gemini-pc-bridge');
    expect(readFileSync(join(dataDir, CONFIG_FILE), 'utf8')).not.toContain(
      lines.find((l) => l.startsWith('Client Secret:'))!.split(':').slice(1).join(':').trim(),
    );
  });

  test('tailscale + workspace-only + full（警告同意あり）の v2 config.json を生成し、ポート使用中なら再入力を求める', async () => {
    const dataDir = join(tempDir('gpb-init-ts-'), 'data');
    const ws1 = join(tempDir('gpb-init-ws-'), 'repo');
    mkdirSync(ws1, { recursive: true });
    const lines: string[] = [];

    const code = await runInit({
      dataDir,
      defaultProbePort: async (_h, port) => port === 18443, // 18443 は使用中扱い
      env: { LANG: 'ja_JP.UTF-8' },
      nodeVersion: '26.6.0',
      io: {
        out: (s) => lines.push(s),
        prompt: makePrompt([
          '', // detectCliLocale -> ja
          'tailscale',
          'https://pc.tail.ts.net:8443',
          'https://pc.tail.ts.net:9443',
          'owner@example.com',
          'workspace-only',
          ws1,
          '',
          'full',
          'y', // allowShellInWorkspaceOnly 同意
          '18443', // 使用中 → 警告＋再入力
          '18543',
          '18544',
        ]),
        checkCommand: () => true,
        restrictAcl: () => {},
      },
    });

    expect(code).toBe(0);
    const cfg = loadConfigV2(dataDir);
    expect(() => validateStartupConfig(cfg)).not.toThrow();
    expect(cfg.locale).toBe('ja');
    expect(cfg.exposure).toEqual({
      mode: 'tailscale',
      publicBaseUrl: 'https://pc.tail.ts.net:8443',
      adminBaseUrl: 'https://pc.tail.ts.net:9443',
      publicPort: 18543,
      adminPort: 18544,
      allowedTailscaleLogin: 'owner@example.com',
    });
    expect(cfg.security.toolProfile).toBe('full');
    expect(cfg.security.allowShellInWorkspaceOnly).toBe(true);
    expect(lines.join('\n')).toContain('既に使用中');
  });

  test('workspace-only + full で警告同意を拒否すると files-only にフォールバックする', async () => {
    const dataDir = join(tempDir('gpb-init-fb-'), 'data');
    const ws1 = join(tempDir('gpb-init-ws-'), 'repo');
    mkdirSync(ws1, { recursive: true });

    const code = await runInit({
      dataDir,
      defaultProbePort: async () => false,
      env: { LANG: 'en_US.UTF-8' },
      nodeVersion: '26.6.0',
      io: {
        out: () => {},
        prompt: makePrompt([
          'en',
          'public-https',
          'https://bridge.example.com',
          'workspace-only',
          ws1,
          '',
          'full',
          'n',
          '18443',
          '18444',
        ]),
        checkCommand: () => true,
        restrictAcl: () => {},
      },
    });

    expect(code).toBe(0);
    const cfg = loadConfigV2(dataDir);
    expect(cfg.security.toolProfile).toBe('files-only');
    expect(cfg.security.allowShellInWorkspaceOnly).toBeUndefined();
  });

  test('既設 config.json がある場合は上書きせず終了コード 1 を返す', async () => {
    const dataDir = join(tempDir('gpb-init-exist-'), 'data');
    mkdirSync(dataDir, { recursive: true });
    writeFileSync(join(dataDir, CONFIG_FILE), '{"existing":true}', 'utf8');
    const lines: string[] = [];

    const code = await runInit({
      dataDir,
      defaultProbePort: async () => false,
      env: { LANG: 'en_US.UTF-8' },
      io: { out: (s) => lines.push(s) },
    });

    expect(code).toBe(1);
    expect(readFileSync(join(dataDir, CONFIG_FILE), 'utf8')).toBe('{"existing":true}');
  });
});
