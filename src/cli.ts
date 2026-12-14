import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, statSync } from 'node:fs';
import { createConnection } from 'node:net';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { CONFIG_FILE, DEFAULT_REFRESH_IDLE_DAYS, defaultDataDir, loadConfig, saveConfig, type BridgeConfig } from './config.js';
import { randomToken, sha256Hex } from './crypto.js';
import { openRuntime } from './runtime.js';
import { isReadDenied } from './security/deny.js';
import { readTailscaleSelf, type TailscaleSelf } from './tailscale.js';

export const PUBLIC_HTTPS_PORT = 8443;
export const TAILNET_HTTPS_PORT = 9443;
export const PUBLIC_LOCAL_PORT = 18443;
export const TAILNET_LOCAL_PORT = 18444;

export interface CliIo {
  out: (s: string) => void;
  readTailscale?: () => TailscaleSelf;
  restrictAcl?: (dir: string) => void;
  probePort?: (host: string, port: number) => Promise<boolean>;
}

/** Checks whether a local TCP listener accepts connections within timeoutMs. */
export function probeTcpPort(host: string, port: number, timeoutMs = 400): Promise<boolean> {
  return new Promise((resolvePromise) => {
    let settled = false;
    const done = (ok: boolean) => {
      if (settled) return;
      settled = true;
      sock.destroy();
      resolvePromise(ok);
    };
    const sock = createConnection({ host, port });
    sock.setTimeout(timeoutMs);
    sock.once('connect', () => done(true));
    sock.once('timeout', () => done(false));
    sock.once('error', () => done(false));
  });
}

const USAGE = [
  'usage: npm run cli -- <command>',
  '  setup [--rotate-secret]  初期設定（2 回目以降は --rotate-secret でシークレットを作り直し、全接続を失効）',
  '  status                   状態の表示',
  '  connections              有効な接続の一覧を表示',
  '  revoke <id>              指定した接続（12 文字の識別子）を失効',
  '  workspace list           登録済み作業フォルダーの一覧を表示',
  '  workspace add <name> <path> [--description <説明>]  作業フォルダーを登録',
  '  workspace remove <name>  作業フォルダーの登録を解除',
  '  pause | resume           すべてのツール呼び出しの一時停止 / 再開',
  '  revoke-all               すべての接続（トークン）を失効',
].join('\n');

export async function runCli(argv: string[], io: CliIo): Promise<number> {
  const [command, ...rest] = argv;
  const dataDir = defaultDataDir();
  const configured = existsSync(join(dataDir, CONFIG_FILE));
  switch (command) {
    case 'setup':
      return setup(dataDir, configured, rest.includes('--rotate-secret'), io);
    case 'status':
    case 'pause':
    case 'resume':
    case 'revoke-all': {
      if (!configured) {
        io.out(`まだ設定されていません。先に setup を実行してください（${dataDir}）。`);
        return 1;
      }
      const rt = openRuntime(dataDir);
      if (command === 'pause') rt.state.setPaused(true);
      if (command === 'resume') rt.state.setPaused(false);
      if (command === 'revoke-all') io.out(`失効させた件数: ${rt.tokens.revokeAll()}`);
      if (command !== 'status') rt.audit.append({ listener: 'cli', event: command, ok: true });
      const probe = io.probePort ?? probeTcpPort;
      const [pubUp, tailUp] = await Promise.all([
        probe(rt.cfg.publicListen.host, rt.cfg.publicListen.port),
        probe(rt.cfg.tailnetListen.host, rt.cfg.tailnetListen.port),
      ]);
      io.out(`状態: ${rt.state.isPaused() ? '一時停止中' : '稼働中'}`);
      io.out(
        `待受状態: 公開側 ${rt.cfg.publicListen.host}:${rt.cfg.publicListen.port} (${pubUp ? '起動中' : '停止中'}) / ` +
          `管理側 ${rt.cfg.tailnetListen.host}:${rt.cfg.tailnetListen.port} (${tailUp ? '起動中' : '停止中'})`,
      );
      io.out(`有効な接続: ${rt.tokens.activeCount()}`);
      io.out(`MCP サーバーの URL: ${rt.cfg.publicBaseUrl}/mcp`);
      io.out(`管理画面（tailnet 内）: ${rt.cfg.tailnetBaseUrl}/admin`);
      return 0;
    }
    case 'connections': {
      if (!configured) {
        io.out(`まだ設定されていません。先に setup を実行してください（${dataDir}）。`);
        return 1;
      }
      const rt = openRuntime(dataDir);
      const conns = rt.tokens.listConnections();
      if (conns.length === 0) {
        io.out('有効な接続はありません。');
        return 0;
      }
      for (const c of conns) {
        io.out(
          `${c.id}  client=${c.clientId}  scope=${c.scope}  resource=${c.resource ?? '(none)'}  ` +
            `created=${new Date(c.createdAt).toLocaleString()}  lastUsed=${new Date(c.lastUsedAt).toLocaleString()}  ` +
            `accessTokens=${c.activeAccessTokens}`,
        );
      }
      return 0;
    }
    case 'revoke': {
      if (!configured) {
        io.out(`まだ設定されていません。先に setup を実行してください（${dataDir}）。`);
        return 1;
      }
      const id = rest[0];
      if (!id) {
        io.out(USAGE);
        return 2;
      }
      const rt = openRuntime(dataDir);
      const ok = rt.tokens.revokeById(id);
      rt.audit.append({ listener: 'cli', event: 'revoke', ok, detail: ok ? `revoked ${id}` : `not found: ${id}` });
      io.out(ok ? `接続 ${id} を失効させました。` : `接続が見つかりません: ${id}`);
      return ok ? 0 : 1;
    }
    case 'workspace':
      return workspaceCmd(dataDir, configured, rest, io);
    default:
      io.out(USAGE);
      return 2;
  }
}

function workspaceCmd(dataDir: string, configured: boolean, args: string[], io: CliIo): number {
  if (!configured) {
    io.out(`まだ設定されていません。先に setup を実行してください（${dataDir}）。`);
    return 1;
  }
  const [sub, ...rest] = args;
  const rt = openRuntime(dataDir);
  if (sub === 'list') {
    const list = rt.cfg.workspaces ?? [];
    if (list.length === 0) {
      io.out('作業フォルダーは登録されていません。');
      return 0;
    }
    for (const w of list) {
      io.out(w.description ? `${w.name}: ${w.path} (${w.description})` : `${w.name}: ${w.path}`);
    }
    return 0;
  }
  if (sub === 'add') {
    const name = rest[0]?.trim();
    const rawPath = rest[1];
    if (!name || /\s/.test(name) || !rawPath) {
      io.out(USAGE);
      return 2;
    }
    let description: string | undefined;
    for (let i = 2; i < rest.length; i++) {
      if (rest[i] === '--description' && rest[i + 1] !== undefined) {
        description = rest[++i];
      } else {
        io.out(USAGE);
        return 2;
      }
    }
    const fullPath = resolve(rawPath);
    if (!existsSync(fullPath) || !statSync(fullPath).isDirectory()) {
      io.out(`フォルダーが存在しません: ${fullPath}`);
      return 1;
    }
    if (isReadDenied(fullPath, rt.ctx.deny)) {
      io.out(`読み取り制限の対象に含まれるため登録できません: ${fullPath}`);
      return 1;
    }
    const current = rt.cfg.workspaces ?? [];
    if (current.some((w) => w.name.toLowerCase() === name.toLowerCase())) {
      io.out(`同じ名前の作業フォルダーがすでに登録されています: ${name}`);
      return 1;
    }
    const entry = description ? { name, path: fullPath, description } : { name, path: fullPath };
    saveConfig({ ...rt.cfg, workspaces: [...current, entry] });
    rt.audit.append({ listener: 'cli', event: 'workspace_add', ok: true, detail: `${name}: ${fullPath}` });
    io.out(`作業フォルダーを登録しました: ${name} -> ${fullPath}`);
    return 0;
  }
  if (sub === 'remove') {
    const name = rest[0]?.trim();
    if (!name) {
      io.out(USAGE);
      return 2;
    }
    const current = rt.cfg.workspaces ?? [];
    const next = current.filter((w) => w.name.toLowerCase() !== name.toLowerCase());
    if (next.length === current.length) {
      io.out(`作業フォルダーが見つかりません: ${name}`);
      return 1;
    }
    saveConfig({ ...rt.cfg, workspaces: next });
    rt.audit.append({ listener: 'cli', event: 'workspace_remove', ok: true, detail: name });
    io.out(`作業フォルダーを削除しました: ${name}`);
    return 0;
  }
  io.out(USAGE);
  return 2;
}

function setup(dataDir: string, configured: boolean, rotate: boolean, io: CliIo): number {
  const secret = randomToken(32);
  if (configured) {
    if (!rotate) {
      io.out('すでに設定済みです。シークレットを作り直す場合は setup --rotate-secret を実行してください。');
      return 1;
    }
    const cfg = loadConfig(dataDir);
    saveConfig({ ...cfg, clientSecretHash: sha256Hex(secret) });
    const rt = openRuntime(dataDir);
    rt.tokens.revokeAll();
    rt.audit.append({ listener: 'cli', event: 'rotate_secret', ok: true });
    printCredentials(io, rt.cfg, secret);
    io.out('既存の接続はすべて失効しました。Gemini 側でシークレットを入れ直して再接続してください。');
    return 0;
  }
  const ts = (io.readTailscale ?? readTailscaleSelf)();
  const cfg: BridgeConfig = {
    dataDir,
    publicBaseUrl: `https://${ts.dnsName}:${PUBLIC_HTTPS_PORT}`,
    tailnetBaseUrl: `https://${ts.dnsName}:${TAILNET_HTTPS_PORT}`,
    publicListen: { host: '127.0.0.1', port: PUBLIC_LOCAL_PORT },
    tailnetListen: { host: '127.0.0.1', port: TAILNET_LOCAL_PORT },
    allowedTailscaleLogin: ts.loginName,
    clientId: `gpb-${randomToken(12)}`,
    clientSecretHash: sha256Hex(secret),
    accessTokenTtlSec: 3600,
    authCodeTtlSec: 300,
    refreshIdleDays: DEFAULT_REFRESH_IDLE_DAYS,
    extraDeniedPaths: [],
  };
  mkdirSync(dataDir, { recursive: true });
  (io.restrictAcl ?? restrictAcl)(dataDir);
  saveConfig(cfg);
  openRuntime(dataDir).audit.append({ listener: 'cli', event: 'setup', ok: true });
  printCredentials(io, cfg, secret);
  return 0;
}

function printCredentials(io: CliIo, cfg: BridgeConfig, secret: string): void {
  io.out('Gemini の「MCP サーバーに接続」に次の値を入力してください。シークレットはこの画面にしか表示されません。');
  io.out(`MCP サーバーの URL: ${cfg.publicBaseUrl}/mcp`);
  io.out(`クライアント ID: ${cfg.clientId}`);
  io.out(`クライアント シークレット: ${secret}`);
}

/** Owner and SYSTEM only; inherited entries (Users, etc.) are removed. */
function restrictAcl(dir: string): void {
  const user = process.env.USERNAME;
  if (!user) throw new Error('USERNAME is not set');
  execFileSync('icacls', [dir, '/inheritance:r', '/grant:r', `${user}:(OI)(CI)F`, '*S-1-5-18:(OI)(CI)F'], {
    windowsHide: true,
    stdio: 'ignore',
  });
}

const isDirectRun = process.argv[1] !== undefined && pathToFileURL(resolve(process.argv[1])).href === import.meta.url;

if (isDirectRun) {
  runCli(process.argv.slice(2), { out: (s) => console.log(s) })
    .then((code) => process.exit(code))
    .catch((e: unknown) => {
      console.error(e instanceof Error ? e.message : String(e));
      process.exit(1);
    });
}
