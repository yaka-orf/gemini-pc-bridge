import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer, type AddressInfo } from 'node:net';
import { join } from 'node:path';
import { afterEach, beforeEach, expect, test } from 'vitest';
import { probeTcpPort, runCli } from '../src/cli.js';
import { loadConfig } from '../src/config.js';
import { pkceS256 } from '../src/crypto.js';
import { openRuntime } from '../src/runtime.js';
import { tempDir } from './helpers.js';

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
