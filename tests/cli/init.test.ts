import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, test } from 'vitest';
import { CLIENT_SECRET_FILE, runInit } from '../../src/cli/init.js';
import { CONFIG_FILE, loadConfigV2, validateStartupConfig } from '../../src/config.js';
import { sha256Hex } from '../../src/crypto.js';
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

describe('init --non-interactive', () => {
  const noPrompt = async (): Promise<string> => {
    throw new Error('prompt must not be called in non-interactive mode');
  };

  function makeWs(name = 'my-project'): string {
    const dir = join(tempDir('gpb-ni-ws-'), name);
    mkdirSync(dir, { recursive: true });
    return dir;
  }

  async function runNI(
    args: string[],
    opts: { probe?: (host: string, port: number) => Promise<boolean>; dataDir?: string; env?: NodeJS.ProcessEnv } = {},
  ) {
    const dataDir = opts.dataDir ?? join(tempDir('gpb-ni-'), 'data');
    const lines: string[] = [];
    const aclDirs: string[] = [];
    const code = await runInit({
      dataDir,
      args,
      defaultProbePort: opts.probe ?? (async () => false),
      env: opts.env ?? { LANG: 'en_US.UTF-8' },
      nodeVersion: '26.6.0',
      io: { out: (s) => lines.push(s), prompt: noPrompt, checkCommand: () => true, restrictAcl: (d) => aclDirs.push(d) },
    });
    return { code, dataDir, lines, out: lines.join('\n'), aclDirs };
  }

  test('public-https: 対話なしで wizard と同じ config を作り、シークレットはファイルだけに出る', async () => {
    const ws1 = makeWs('my-project');
    const r = await runNI([
      '--non-interactive', '--lang', 'en', '--mode', 'public-https',
      '--public-url', 'https://bridge.example.com/', '--workspace', ws1,
    ]);

    expect(r.code).toBe(0);
    const cfg = loadConfigV2(r.dataDir);
    expect(() => validateStartupConfig(cfg)).not.toThrow();
    expect(cfg.locale).toBe('en');
    expect(cfg.exposure).toEqual({ mode: 'public-https', publicBaseUrl: 'https://bridge.example.com', publicPort: 18443, adminPort: 18444 });
    expect(cfg.security.accessMode).toBe('workspace-only');
    expect(cfg.security.toolProfile).toBe('files-only');
    expect(cfg.security.disabledTools).toEqual(['list_skills']);
    expect(cfg.workspaces).toEqual([{ name: 'my-project', path: ws1 }]);
    expect(r.aclDirs).toEqual([r.dataDir]);

    const secretPath = join(r.dataDir, CLIENT_SECRET_FILE);
    const fileText = readFileSync(secretPath, 'utf8');
    const secret = /Client Secret: (\S+)/.exec(fileText)?.[1];
    expect(secret).toBeTruthy();
    expect(sha256Hex(secret!)).toBe(cfg.clientSecretHash);
    expect(fileText).toContain(`Client ID: ${cfg.clientId}`);
    expect(fileText).toContain('MCP Server URL: https://bridge.example.com/mcp');
    expect(r.out).not.toContain(secret!);
    expect(r.out).toContain(secretPath);
    expect(r.out).toContain(`Client ID: ${cfg.clientId}`);
  });

  test('tailscale: --admin-url と --tailscale-login で exposure を作る', async () => {
    const r = await runNI([
      '--non-interactive', '--mode', 'tailscale', '--public-url', 'https://pc.t.ts.net:8443',
      '--admin-url', 'https://pc.t.ts.net:9443', '--tailscale-login', 'owner@example.com', '--workspace', makeWs(),
    ]);

    expect(r.code).toBe(0);
    expect(loadConfigV2(r.dataDir).exposure).toEqual({
      mode: 'tailscale',
      publicBaseUrl: 'https://pc.t.ts.net:8443',
      adminBaseUrl: 'https://pc.t.ts.net:9443',
      publicPort: 18443,
      adminPort: 18444,
      allowedTailscaleLogin: 'owner@example.com',
    });
  });

  test('full-pc の既定は full で disabledTools は空', async () => {
    const r = await runNI(['--non-interactive', '--public-url', 'https://bridge.example.com', '--access', 'full-pc']);

    expect(r.code).toBe(0);
    const cfg = loadConfigV2(r.dataDir);
    expect(cfg.security.toolProfile).toBe('full');
    expect(cfg.security.disabledTools).toEqual([]);
    expect(cfg.workspaces).toEqual([]);
  });

  test('workspace-only + full は --allow-shell-in-workspace-only が必須', async () => {
    const base = ['--non-interactive', '--public-url', 'https://bridge.example.com', '--workspace', makeWs(), '--profile', 'full'];

    const without = await runNI(base);
    expect(without.code).toBe(2);
    expect(without.out).toContain('--allow-shell-in-workspace-only');
    expect(existsSync(without.dataDir)).toBe(false);

    const withFlag = await runNI([...base, '--allow-shell-in-workspace-only']);
    expect(withFlag.code).toBe(0);
    expect(loadConfigV2(withFlag.dataDir).security.allowShellInWorkspaceOnly).toBe(true);
  });

  const WS = '<ws>';
  const URL_OK = ['--public-url', 'https://bridge.example.com'];
  test.each<[string, string[], string[]]>([
    ['--public-url なし', ['--non-interactive', '--workspace', WS], ['--public-url']],
    ['tailscale で --admin-url と --tailscale-login なし', ['--non-interactive', '--mode', 'tailscale', '--public-url', 'https://pc.t.ts.net:8443', '--workspace', WS], ['--admin-url', '--tailscale-login']],
    ['workspace-only で --workspace なし', ['--non-interactive', ...URL_OK], ['--workspace']],
    ['存在しないワークスペース', ['--non-interactive', ...URL_OK, '--workspace', join(tempDir('gpb-ni-missing-'), 'does-not-exist')], ['does-not-exist']],
    ['--mode が不正', ['--non-interactive', '--mode', 'foo', ...URL_OK, '--workspace', WS], ['--mode']],
    ['--profile が不正', ['--non-interactive', '--profile', 'foo', ...URL_OK, '--workspace', WS], ['--profile']],
    ['--public-url が http', ['--non-interactive', '--public-url', 'http://x', '--workspace', WS], ['--public-url']],
    ['--public-url が /mcp で終わる', ['--non-interactive', '--public-url', 'https://bridge.example.com/mcp', '--workspace', WS], ['/mcp']],
    ['--public-url の値がない', ['--non-interactive', '--public-url', '--mode', 'tailscale', '--workspace', WS], ['--public-url']],
    ['--public-port が数字でない', ['--non-interactive', ...URL_OK, '--workspace', WS, '--public-port', '08443x'], ['--public-port']],
    ['--public-port が範囲外', ['--non-interactive', ...URL_OK, '--workspace', WS, '--public-port', '70000'], ['--public-port']],
    ['公開ポートと管理ポートが同じ', ['--non-interactive', ...URL_OK, '--workspace', WS, '--public-port', '18500', '--admin-port', '18500'], ['--admin-port']],
    ['未知のオプション', ['--non-interactive', ...URL_OK, '--workspace', WS, '--foo'], ['--foo']],
    ['--mode の重複', ['--non-interactive', '--mode', 'tailscale', '--mode', 'public-https', ...URL_OK, '--workspace', WS], ['--mode']],
    ['--non-interactive なしのオプション', [...URL_OK, '--workspace', WS], ['--non-interactive']],
    ['--workspace の値が空（カレントフォルダーを登録しない）', ['--non-interactive', ...URL_OK, '--workspace', ''], ['--workspace requires a value']],
    ['--workspace の値が空白だけ', ['--non-interactive', ...URL_OK, '--workspace', WS, '--workspace', '   '], ['--workspace requires a value']],
    ['--tailscale-login の値が空', ['--non-interactive', '--mode', 'tailscale', '--public-url', 'https://pc.t.ts.net:8443', '--admin-url', 'https://pc.t.ts.net:9443', '--tailscale-login', ' ', '--workspace', WS], ['--tailscale-login requires a value']],
  ])('入力エラー（%s）は exit 2 で、まとめて報告し、何も書かない', async (_name, rawArgs, expected) => {
    const ws = makeWs();
    const r = await runNI(rawArgs.map((a) => (a === WS ? ws : a)));

    expect(r.code).toBe(2);
    for (const s of expected) expect(r.out).toContain(s);
    expect(existsSync(r.dataDir)).toBe(false);
  });

  test('値の前後の空白は対話式と同じく取り除く', async () => {
    const ws = makeWs('my-project');
    const r = await runNI(['--non-interactive', '--public-url', ' https://bridge.example.com ', '--workspace', `  ${ws}  `, '--profile', ' read-only ']);

    expect(r.code).toBe(0);
    const cfg = loadConfigV2(r.dataDir);
    expect(cfg.exposure).toMatchObject({ publicBaseUrl: 'https://bridge.example.com' });
    expect(cfg.workspaces).toEqual([{ name: 'my-project', path: ws }]);
    expect(cfg.security.toolProfile).toBe('read-only');
    expect(r.out).toContain('MCP Server URL: https://bridge.example.com/mcp');
  });

  test('使用中のポートは exit 2 で何も書かない', async () => {
    const r = await runNI(['--non-interactive', ...URL_OK, '--workspace', makeWs()], { probe: async (_h, port) => port === 18443 });

    expect(r.code).toBe(2);
    expect(r.out).toContain('18443');
    expect(existsSync(r.dataDir)).toBe(false);
  });

  test('--workspace の相対パスは現在のフォルダー基準で解決し、同名フォルダーは app / app-2 になる', async () => {
    const parentA = tempDir('gpb-ni-a-');
    const parentB = tempDir('gpb-ni-b-');
    mkdirSync(join(parentA, 'app'));
    mkdirSync(join(parentB, 'app'));
    const cwd = process.cwd();
    process.chdir(parentB);
    let r: Awaited<ReturnType<typeof runNI>>;
    try {
      r = await runNI(['--non-interactive', ...URL_OK, '--workspace', join(parentA, 'app'), '--workspace', '.\\app']);
    } finally {
      process.chdir(cwd);
    }

    expect(r.code).toBe(0);
    expect(loadConfigV2(r.dataDir).workspaces).toEqual([
      { name: 'app', path: join(parentA, 'app') },
      { name: 'app-2', path: join(parentB, 'app') },
    ]);
  });

  test('init --help はオプション一覧を出して 0、何も書かない', async () => {
    const r = await runNI(['--help']);

    expect(r.code).toBe(0);
    for (const s of ['--non-interactive', '--public-url', '--workspace', '--allow-shell-in-workspace-only']) expect(r.out).toContain(s);
    expect(existsSync(r.dataDir)).toBe(false);
  });

  test('既存 config.json があれば 1（非対話でも上書きせず、シークレットファイルも作らない）', async () => {
    const dataDir = join(tempDir('gpb-ni-exists-'), 'data');
    mkdirSync(dataDir, { recursive: true });
    writeFileSync(join(dataDir, CONFIG_FILE), '{"existing":true}');

    const r = await runNI(['--non-interactive', ...URL_OK, '--workspace', makeWs()], { dataDir });

    expect(r.code).toBe(1);
    expect(readFileSync(join(dataDir, CONFIG_FILE), 'utf8')).toBe('{"existing":true}');
    expect(existsSync(join(dataDir, CLIENT_SECRET_FILE))).toBe(false);
  });

  test('--lang は環境検出行と既存 config のメッセージにも効く（OS が日本語でも --lang en なら英語）', async () => {
    const ja = { LANG: 'ja_JP.UTF-8' };
    const ok = await runNI(['--non-interactive', '--lang', 'en', ...URL_OK, '--workspace', makeWs()], { env: ja });
    expect(ok.code).toBe(0);
    expect(ok.lines[0]).toMatch(/^Environment: /);

    const bad = await runNI(['--non-interactive', '--lang', 'en', '--workspace', makeWs()], { env: ja });
    expect(bad.code).toBe(2);
    expect(bad.lines[0]).toMatch(/^Environment: /);

    const dataDir = join(tempDir('gpb-ni-exists-lang-'), 'data');
    mkdirSync(dataDir, { recursive: true });
    writeFileSync(join(dataDir, CONFIG_FILE), '{"existing":true}');
    const exists = await runNI(['--non-interactive', '--lang', 'en', ...URL_OK, '--workspace', makeWs()], { dataDir, env: ja });
    expect(exists.code).toBe(1);
    expect(exists.out).toContain('Configuration file already exists');
  });
});
