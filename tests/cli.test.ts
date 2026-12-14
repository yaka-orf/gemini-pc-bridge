import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer, type AddressInfo } from 'node:net';
import { join } from 'node:path';
import { afterEach, beforeEach, expect, test } from 'vitest';
import { probeTcpPort, runCli } from '../src/cli.js';
import { BridgeNotRunningError, IpcClient, IpcHttpError } from '../src/cli/ipc-client.js';
import { configFormat, loadConfig, loadConfigV2, saveConfigV2 } from '../src/config.js';
import { pkceS256 } from '../src/crypto.js';
import { openRuntime } from '../src/runtime.js';
import { makeConfigV2, tempDir } from './helpers.js';

const savedEnv = process.env.GEMINI_PC_BRIDGE_HOME;
let home: string;
let lines: string[];
let aclDirs: string[];

const io = () => ({
  out: (s: string) => lines.push(s),
  readTailscale: () => ({ dnsName: 'pc.t.ts.net', loginName: 'o@e.com' }),
  restrictAcl: (dir: string) => aclDirs.push(dir),
});

beforeEach(() => {
  home = join(tempDir('gpb-cli-'), 'data');
  process.env.GEMINI_PC_BRIDGE_HOME = home;
  lines = [];
  aclDirs = [];
});
afterEach(() => {
  if (savedEnv === undefined) delete process.env.GEMINI_PC_BRIDGE_HOME;
  else process.env.GEMINI_PC_BRIDGE_HOME = savedEnv;
});

function extractSecret(out: string[]): string {
  const line = out.find((l) => l.startsWith('クライアント シークレット:'));
  if (!line) throw new Error('secret line not found');
  return line.split(':').slice(1).join(':').trim();
}

test('setup で設定ができ、シークレットは出力に 1 回だけ出て、ファイルにはハッシュだけが残る', async () => {
  expect(await runCli(['setup'], io())).toBe(0);
  const cfg = loadConfig(home);
  const secret = extractSecret(lines);
  expect(secret).toMatch(/^[A-Za-z0-9_-]{43}$/);
  expect(lines.filter((l) => l.includes(secret))).toHaveLength(1);
  expect(cfg.publicBaseUrl).toBe('https://pc.t.ts.net:8443');
  expect(cfg.tailnetBaseUrl).toBe('https://pc.t.ts.net:9443');
  expect(cfg.publicListen).toEqual({ host: '127.0.0.1', port: 18443 });
  expect(cfg.tailnetListen).toEqual({ host: '127.0.0.1', port: 18444 });
  expect(cfg.allowedTailscaleLogin).toBe('o@e.com');
  expect(cfg.clientId).toMatch(/^gpb-/);
  expect(lines.join('\n')).toContain('https://pc.t.ts.net:8443/mcp');
  expect(lines.join('\n')).toContain(cfg.clientId);
  expect(readFileSync(join(home, 'config.json'), 'utf8')).not.toContain(secret);
  expect(aclDirs).toEqual([home]);
});

test('setup の 2 回目は 1。--rotate-secret ならハッシュが変わり、トークンは失効する', async () => {
  await runCli(['setup'], io());
  const before = loadConfig(home);
  expect(await runCli(['setup'], io())).toBe(1);

  // 有効な接続を 1 件作っておく
  const rt = openRuntime(home);
  const redirectUri = 'https://oauth-redirect.googleusercontent.com/r/a';
  const verifier = 'v'.repeat(43);
  const code = rt.tokens.issueAuthCode({ clientId: before.clientId, redirectUri, codeChallenge: pkceS256(verifier), scope: 'pc' });
  const t = rt.tokens.exchangeAuthCode({ code, clientId: before.clientId, redirectUri, codeVerifier: verifier });

  lines = [];
  expect(await runCli(['setup', '--rotate-secret'], io())).toBe(0);
  const after = loadConfig(home);
  expect(after.clientSecretHash).not.toBe(before.clientSecretHash);
  expect(after.clientId).toBe(before.clientId);
  expect(openRuntime(home).tokens.verifyAccessToken(t.access_token)).toBeNull();
  expect(extractSecret(lines)).toBeTruthy();
});

test('pause / resume / revoke-all / status が動く', async () => {
  await runCli(['setup'], io());
  expect(await runCli(['pause'], io())).toBe(0);
  expect(openRuntime(home).state.isPaused()).toBe(true);
  lines = [];
  expect(await runCli(['status'], io())).toBe(0);
  expect(lines.join('\n')).toContain('一時停止中');
  expect(await runCli(['resume'], io())).toBe(0);
  expect(openRuntime(home).state.isPaused()).toBe(false);
  expect(await runCli(['revoke-all'], io())).toBe(0);
});

test('setup 前の status は 1、未知のコマンドは 2', async () => {
  expect(await runCli(['status'], io())).toBe(1);
  expect(await runCli(['nope'], io())).toBe(2);
});

test('help/usage は node dist\\cli.js を案内する', async () => {
  expect(await runCli(['--help'], io())).toBe(0);
  const out = lines.join('\n');
  expect(out.split('\n')[0]).toBe('usage: node dist\\cli.js <command>');
  expect(out).not.toContain('gemini-pc-bridge ');
});

test('runCli(["init", "--non-interactive", ...]) が引数を init に渡す', async () => {
  const ws = join(tempDir('gpb-cli-ni-'), 'repo');
  mkdirSync(ws, { recursive: true });
  const code = await runCli(['init', '--non-interactive', '--public-url', 'https://bridge.example.com', '--workspace', ws], {
    ...io(),
    probePort: async () => false,
    checkCommand: () => true,
  });
  expect(code).toBe(0);
  expect(existsSync(join(home, 'client-secret.txt'))).toBe(true);
});

test('未設定時は node dist\\cli.js init を案内する', async () => {
  expect(await runCli(['status'], io())).toBe(1);
  expect(lines.join('\n')).toContain('node dist\\cli.js init');
});

test('connections と revoke <id> で接続一覧表示と個別失効ができる', async () => {
  await runCli(['setup'], io());
  const cfg = loadConfig(home);
  const rt = openRuntime(home);
  const redirectUri = 'https://oauth-redirect.googleusercontent.com/r/a';
  const verifier = 'v'.repeat(43);
  const mk = () => {
    const code = rt.tokens.issueAuthCode({
      clientId: cfg.clientId,
      redirectUri,
      codeChallenge: pkceS256(verifier),
      scope: 'pc',
      resource: 'https://pc.t.ts.net:8443/mcp',
    });
    return rt.tokens.exchangeAuthCode({ code, clientId: cfg.clientId, redirectUri, codeVerifier: verifier });
  };
  const t1 = mk();
  const t2 = mk();
  const conns = rt.tokens.listConnections();
  expect(conns).toHaveLength(2);

  lines = [];
  expect(await runCli(['connections'], io())).toBe(0);
  const listed = lines.join('\n');
  expect(listed).toContain(conns[0]!.id);
  expect(listed).toContain(cfg.clientId);
  expect(listed).toContain('https://pc.t.ts.net:8443/mcp');
  expect(listed).not.toContain(t1.refresh_token);

  lines = [];
  expect(await runCli(['revoke', conns[0]!.id], io())).toBe(0);
  const rt2 = openRuntime(home);
  expect(rt2.tokens.verifyAccessToken(t1.access_token)).toBeNull();
  expect(rt2.tokens.verifyAccessToken(t2.access_token)).not.toBeNull();
  expect(rt2.tokens.activeCount()).toBe(1);
  expect(await runCli(['revoke', '000000000000'], io())).toBe(1);
});

test('workspace list / add / remove で作業フォルダーを管理できる', async () => {
  await runCli(['setup'], io());
  const wsDir = join(tempDir('gpb-ws-'), 'repo');
  mkdirSync(wsDir, { recursive: true });
  const deniedDir = join(home); // config.json などを含む dataDir 自体は拒否されないが、config.json 自体は拒否される
  const deniedFile = join(home, 'config.json');
  const envDir = join(tempDir('gpb-ws-env-'), '.env');
  mkdirSync(envDir, { recursive: true });

  lines = [];
  expect(await runCli(['workspace', 'list'], io())).toBe(0);
  expect(lines.join('\n')).toContain('登録されていません');

  // 存在しないパス・ファイル・読み取り制限パスは拒否
  expect(await runCli(['workspace', 'add', 'missing', join(wsDir, 'nope')], io())).toBe(1);
  expect(await runCli(['workspace', 'add', 'file', deniedFile], io())).toBe(1);
  expect(await runCli(['workspace', 'add', 'envdir', envDir], io())).toBe(1);

  lines = [];
  expect(await runCli(['workspace', 'add', 'my-repo', wsDir, '--description', 'メイン'], io())).toBe(0);
  expect(lines.join('\n')).not.toContain('clientSecretHash');
  expect(loadConfig(home).workspaces).toEqual([{ name: 'my-repo', path: wsDir, description: 'メイン' }]);

  // 重複名は拒否
  expect(await runCli(['workspace', 'add', 'my-repo', wsDir], io())).toBe(1);

  lines = [];
  expect(await runCli(['workspace', 'list'], io())).toBe(0);
  expect(lines.join('\n')).toContain('my-repo');
  expect(lines.join('\n')).toContain(wsDir);
  expect(lines.join('\n')).toContain('メイン');

  expect(await runCli(['workspace', 'remove', 'my-repo'], io())).toBe(0);
  expect(loadConfig(home).workspaces).toEqual([]);
  expect(await runCli(['workspace', 'remove', 'my-repo'], io())).toBe(1);
  void deniedDir;
});

test('status は公開側・管理側ポートの待受状態を表示し、probeTcpPort が実ポート疎通を判定する', async () => {
  await runCli(['setup'], io());

  // モックで両方停止中
  lines = [];
  expect(await runCli(['status'], { ...io(), probePort: async () => false })).toBe(0);
  const stoppedText = lines.join('\n');
  expect(stoppedText).toContain('待受状態:');
  expect(stoppedText).toContain('127.0.0.1:18443 (停止中)');
  expect(stoppedText).toContain('127.0.0.1:18444 (停止中)');

  // モックで両方起動中
  lines = [];
  expect(await runCli(['status'], { ...io(), probePort: async () => true })).toBe(0);
  const runningText = lines.join('\n');
  expect(runningText).toContain('127.0.0.1:18443 (起動中)');
  expect(runningText).toContain('127.0.0.1:18444 (起動中)');

  // 実ポート疎通確認
  const srv = createServer();
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  const openPort = (srv.address() as AddressInfo).port;
  try {
    expect(await probeTcpPort('127.0.0.1', openPort)).toBe(true);
  } finally {
    await new Promise<void>((r) => srv.close(() => r()));
  }
  expect(await probeTcpPort('127.0.0.1', openPort)).toBe(false);
});

test('migrate: 未設定は 1、v1→v2 で config.json.v1.bak を作成し、再実行は冪等 0、v1＋既存 .v1.bak は上書きせず 1', async () => {
  // 1. config.json 未存在 -> 1
  expect(await runCli(['migrate'], io())).toBe(1);

  // 2. v1 作成 → migrate で .v1.bak 作成 + v2 変換 -> 0
  await runCli(['setup'], io());
  expect(configFormat(home)).toBe('v1');
  const v1Raw = readFileSync(join(home, 'config.json'), 'utf8');
  expect(await runCli(['migrate'], io())).toBe(0);
  expect(configFormat(home)).toBe('v2');
  expect(existsSync(join(home, 'config.json.v1.bak'))).toBe(true);
  expect(readFileSync(join(home, 'config.json.v1.bak'), 'utf8')).toBe(v1Raw);

  // 3. 既に v2 なら .v1.bak があっても無変更で 0（冪等）
  const v2Raw = readFileSync(join(home, 'config.json'), 'utf8');
  expect(await runCli(['migrate'], io())).toBe(0);
  expect(readFileSync(join(home, 'config.json'), 'utf8')).toBe(v2Raw);

  // 4. v1 + 既存 .v1.bak -> 上書きせず 1
  writeFileSync(join(home, 'config.json'), v1Raw, 'utf8');
  writeFileSync(join(home, 'config.json.v1.bak'), 'KEEP_ME', 'utf8');
  expect(await runCli(['migrate'], io())).toBe(1);
  expect(readFileSync(join(home, 'config.json.v1.bak'), 'utf8')).toBe('KEEP_ME');
  expect(configFormat(home)).toBe('v1');
});

test('pair: 範囲外引数は 2、tailscale / 未起動は 1、成功時は 0 でコードを表示', async () => {
  await runCli(['setup'], io());

  // 範囲外・非整数 -> 2
  expect(await runCli(['pair', '0'], io())).toBe(2);
  expect(await runCli(['pair', '31'], io())).toBe(2);
  expect(await runCli(['pair', 'abc'], io())).toBe(2);

  // tailscale (pairing_not_applicable) -> 1
  const mockTailscaleIpc = {
    pair: async () => {
      throw new IpcHttpError(400, 'pairing_not_applicable');
    },
  } as unknown as IpcClient;
  expect(await runCli(['pair', '5'], { ...io(), ipc: mockTailscaleIpc })).toBe(1);

  // 未起動 -> 1
  const mockDownIpc = {
    pair: async () => {
      throw new BridgeNotRunningError();
    },
  } as unknown as IpcClient;
  lines = [];
  expect(await runCli(['pair'], { ...io(), ipc: mockDownIpc })).toBe(1);
  expect(lines.join('\n')).toContain('node dist\\cli.js serve');
  expect(lines.join('\n')).not.toContain('gemini-pc-bridge');

  // 成功 -> 0
  lines = [];
  const mockOkIpc = {
    pair: async () => ({ code: 'ABCD-EFGH-IJKL-MNOP-QRST-UVWX', expiresAt: '2026-12-14T12:00:00.000Z' }),
  } as unknown as IpcClient;
  expect(await runCli(['pair', '5'], { ...io(), ipc: mockOkIpc })).toBe(0);
  expect(lines.join('\n')).toContain('ABCD-EFGH-IJKL-MNOP-QRST-UVWX');
});

test('pause / resume / status は稼働中ブリッジへ IPC 優先で問い合わせ、未起動時はオフラインフォールバックする', async () => {
  const ws = join(tempDir('gpb-cli-v2ws-'), 'repo');
  mkdirSync(ws, { recursive: true });
  mkdirSync(home, { recursive: true });
  saveConfigV2(
    makeConfigV2(home, {
      locale: 'en',
      exposure: {
        mode: 'public-https',
        publicBaseUrl: 'https://bridge.example.com',
        publicPort: 18443,
        adminPort: 18444,
      },
      workspaces: [{ name: 'repo', path: ws }],
    }),
  );

  const calls: string[] = [];
  const mockIpc = {
    pause: async () => {
      calls.push('pause');
      return { paused: true };
    },
    resume: async () => {
      calls.push('resume');
      return { paused: false };
    },
    status: async () => {
      calls.push('status');
      return {
        paused: true,
        mode: 'public-https' as const,
        accessMode: 'workspace-only',
        toolProfile: 'files-only',
        pairingActive: true,
        pairingExpiresAt: '2026-12-14T12:00:00.000Z',
        uptimeSec: 42,
      };
    },
  } as unknown as IpcClient;

  lines = [];
  expect(await runCli(['pause'], { ...io(), ipc: mockIpc, probePort: async () => true })).toBe(0);
  expect(calls).toEqual(['pause', 'status']);
  // IPC 経由の pause では CLI 側に二重監査ログを書かない
  const auditDir = join(home, 'audit');
  const auditBeforeOffline = existsSync(auditDir)
    ? readdirSync(auditDir)
        .map((f) => readFileSync(join(auditDir, f), 'utf8'))
        .join('')
    : '';
  expect(auditBeforeOffline).not.toContain('"listener":"cli","event":"pause"');
  expect(lines.join('\n')).toContain('Pairing: active');

  // オフラインフォールバック
  const downIpc = {
    pause: async () => {
      throw new BridgeNotRunningError();
    },
    resume: async () => {
      throw new BridgeNotRunningError();
    },
    status: async () => {
      throw new BridgeNotRunningError();
    },
  } as unknown as IpcClient;
  lines = [];
  expect(await runCli(['pause'], { ...io(), ipc: downIpc, probePort: async () => false })).toBe(0);
  expect(openRuntime(home).state.isPaused()).toBe(true);
  expect(lines.join('\n')).toContain('Pairing: inactive');
  const auditAfterOffline = readdirSync(auditDir)
    .map((f) => readFileSync(join(auditDir, f), 'utf8'))
    .join('');
  expect(auditAfterOffline).toContain('"listener":"cli","event":"pause"');
  expect(loadConfigV2(home).schemaVersion).toBe(2);
});
