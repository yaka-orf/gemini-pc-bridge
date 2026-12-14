#!/usr/bin/env node
import { copyFileSync, existsSync, mkdirSync, realpathSync, statSync } from 'node:fs';
import { createConnection } from 'node:net';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { runDoctor, type DoctorDeps } from './cli/doctor.js';
import { runInit } from './cli/init.js';
import { BridgeNotRunningError, IpcClient, IpcHttpError, type IpcStatusResult } from './cli/ipc-client.js';
import {
  CONFIG_FILE,
  configFormat,
  DEFAULT_REFRESH_IDLE_DAYS,
  defaultDataDir,
  loadConfigV2,
  saveConfig,
  saveConfigV1Patch,
  saveConfigV2,
  type BridgeConfig,
} from './config.js';
import { randomToken, sha256Hex } from './crypto.js';
import { detectCliLocale, t, type Locale } from './i18n/index.js';
import { runBridgeForeground } from './main.js';
import { restrictDirAcl } from './platform/acl.js';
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
  prompt?: (question: string) => Promise<string>;
  checkCommand?: (cmd: string) => boolean;
  ipc?: IpcClient;
  doctorDeps?: DoctorDeps;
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

function resolveCliLocale(dataDir: string, configured: boolean): Locale {
  if (configured) {
    try {
      return loadConfigV2(dataDir).locale;
    } catch {
      // Fall back to environment detection if config is unreadable.
    }
  }
  return detectCliLocale(process.env);
}

export async function runCli(argv: string[], io: CliIo): Promise<number> {
  const [command, ...rest] = argv;
  const dataDir = defaultDataDir();
  const configured = existsSync(join(dataDir, CONFIG_FILE));
  const loc = resolveCliLocale(dataDir, configured);

  if (command === '--help' || command === '-h' || command === 'help') {
    io.out(t(loc, 'cli.usage'));
    return 0;
  }

  switch (command) {
    case 'serve':
      return serveCmd(dataDir, rest, loc, io);
    case 'init':
      return runInit({ dataDir, io, defaultProbePort: probeTcpPort, args: rest });
    case 'doctor':
      return runDoctor(dataDir, io.out, io.probePort ?? probeTcpPort, io.doctorDeps);
    case 'pair':
      return pairCmd(dataDir, configured, rest, loc, io);
    case 'migrate':
      return migrateCmd(dataDir, loc, io);
    case 'setup':
      return setup(dataDir, configured, rest.includes('--rotate-secret'), io);
    case 'status':
    case 'pause':
    case 'resume':
    case 'revoke-all':
      return statusOrControlCmd(command, dataDir, configured, loc, io);
    case 'connections': {
      if (!configured) {
        io.out(t(loc, 'cli.notConfigured', { dir: dataDir }));
        return 1;
      }
      const rt = openRuntime(dataDir);
      const conns = rt.tokens.listConnections();
      if (conns.length === 0) {
        io.out(t(loc, 'cli.noConnections'));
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
        io.out(t(loc, 'cli.notConfigured', { dir: dataDir }));
        return 1;
      }
      const id = rest[0];
      if (!id) {
        io.out(t(loc, 'cli.usage'));
        return 2;
      }
      const rt = openRuntime(dataDir);
      const ok = rt.tokens.revokeById(id);
      rt.audit.append({ listener: 'cli', event: 'revoke', ok, detail: ok ? `revoked ${id}` : `not found: ${id}` });
      io.out(ok ? t(loc, 'cli.revokedOne', { id }) : t(loc, 'cli.connectionNotFound', { id }));
      return ok ? 0 : 1;
    }
    case 'workspace':
      return workspaceCmd(dataDir, configured, rest, loc, io);
    default:
      io.out(t(loc, 'cli.usage'));
      return 2;
  }
}

async function serveCmd(defaultDir: string, args: string[], loc: Locale, io: CliIo): Promise<number> {
  let targetDir = defaultDir;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--data-dir') {
      const val = args[i + 1];
      if (!val) {
        io.out(t(loc, 'cli.usage'));
        return 2;
      }
      targetDir = resolve(val);
      i++;
    } else {
      io.out(t(loc, 'cli.usage'));
      return 2;
    }
  }
  await runBridgeForeground(targetDir);
  return 0;
}

async function pairCmd(dataDir: string, configured: boolean, args: string[], loc: Locale, io: CliIo): Promise<number> {
  if (!configured) {
    io.out(t(loc, 'cli.notConfigured', { dir: dataDir }));
    return 1;
  }
  if (args.length > 1) {
    io.out(t(loc, 'cli.pairInvalidMinutes'));
    return 2;
  }
  let minutes = 10;
  if (args.length === 1) {
    const raw = args[0]!;
    if (!/^\d+$/.test(raw)) {
      io.out(t(loc, 'cli.pairInvalidMinutes'));
      return 2;
    }
    minutes = Number.parseInt(raw, 10);
    if (!Number.isInteger(minutes) || minutes < 1 || minutes > 30) {
      io.out(t(loc, 'cli.pairInvalidMinutes'));
      return 2;
    }
  }
  const ipc = io.ipc ?? new IpcClient({ dataDir });
  try {
    const res = await ipc.pair(minutes);
    io.out(t(loc, 'cli.pairOpened', { expiresAt: res.expiresAt }));
    io.out(t(loc, 'cli.pairCodeLine', { code: res.code }));
    return 0;
  } catch (e) {
    if (e instanceof IpcHttpError && e.code === 'pairing_not_applicable') {
      io.out(t(loc, 'cli.pairNotApplicable'));
      return 1;
    }
    if (e instanceof BridgeNotRunningError) {
      io.out(t(loc, 'cli.pairBridgeNotRunning'));
      return 1;
    }
    io.out(e instanceof Error ? e.message : String(e));
    return 1;
  }
}

function migrateCmd(dataDir: string, loc: Locale, io: CliIo): number {
  const configPath = join(dataDir, CONFIG_FILE);
  // 1. config.json missing -> 1
  if (!existsSync(configPath)) {
    io.out(t(loc, 'cli.notConfigured', { dir: dataDir }));
    return 1;
  }
  // 2. already v2 -> 0 (idempotent, regardless of .v1.bak)
  if (configFormat(dataDir) === 'v2') {
    io.out(t(loc, 'cli.migrateAlreadyV2'));
    return 0;
  }
  // 3. v1 + .v1.bak already exists -> refuse to overwrite, 1
  const backupPath = join(dataDir, 'config.json.v1.bak');
  if (existsSync(backupPath)) {
    io.out(t(loc, 'cli.migrateBackupExists', { path: backupPath }));
    return 1;
  }
  // 4. v1 + no .v1.bak -> copy + saveConfigV2 -> 0
  const v2 = loadConfigV2(dataDir);
  copyFileSync(configPath, backupPath);
  saveConfigV2(v2);
  io.out(t(loc, 'cli.migrateDone', { backup: backupPath }));
  return 0;
}

async function statusOrControlCmd(
  command: 'status' | 'pause' | 'resume' | 'revoke-all',
  dataDir: string,
  configured: boolean,
  loc: Locale,
  io: CliIo,
): Promise<number> {
  if (!configured) {
    io.out(t(loc, 'cli.notConfigured', { dir: dataDir }));
    return 1;
  }
  const ipc = io.ipc ?? new IpcClient({ dataDir });
  const rt = openRuntime(dataDir);
  const cfgV2 = rt.getConfig();

  if (command === 'pause' || command === 'resume') {
    try {
      if (command === 'pause') await ipc.pause();
      else await ipc.resume();
    } catch (e) {
      if (!(e instanceof BridgeNotRunningError)) throw e;
      rt.state.setPaused(command === 'pause');
      rt.audit.append({ listener: 'cli', event: command, ok: true });
    }
  } else if (command === 'revoke-all') {
    io.out(t(loc, 'cli.revokedCount', { count: rt.tokens.revokeAll() }));
    rt.audit.append({ listener: 'cli', event: 'revoke-all', ok: true });
  }

  let ipcStatus: IpcStatusResult | null = null;
  try {
    ipcStatus = await ipc.status();
  } catch (e) {
    if (!(e instanceof BridgeNotRunningError)) throw e;
  }

  const probe = io.probePort ?? probeTcpPort;
  const [pubUp, adminUp] = await Promise.all([
    probe('127.0.0.1', cfgV2.exposure.publicPort),
    probe('127.0.0.1', cfgV2.exposure.adminPort),
  ]);

  const paused = ipcStatus ? ipcStatus.paused : rt.state.isPaused();
  const mode = ipcStatus ? ipcStatus.mode : cfgV2.exposure.mode;
  const accessMode = ipcStatus ? ipcStatus.accessMode : cfgV2.security.accessMode;
  const toolProfile = ipcStatus ? ipcStatus.toolProfile : cfgV2.security.toolProfile;

  io.out(t(loc, 'cli.statusLine', { state: paused ? t(loc, 'cli.paused') : t(loc, 'cli.running') }));
  io.out(t(loc, 'cli.modeSummary', { mode, accessMode, toolProfile }));
  io.out(
    t(loc, 'cli.listenLine', {
      pub: t(loc, 'cli.listenEndpoint', {
        port: cfgV2.exposure.publicPort,
        state: pubUp ? t(loc, 'cli.runningParen') : t(loc, 'cli.stoppedParen'),
      }),
      admin: t(loc, 'cli.listenEndpoint', {
        port: cfgV2.exposure.adminPort,
        state: adminUp ? t(loc, 'cli.runningParen') : t(loc, 'cli.stoppedParen'),
      }),
    }),
  );
  if (mode === 'public-https') {
    if (ipcStatus?.pairingActive && ipcStatus.pairingExpiresAt) {
      io.out(t(loc, 'cli.pairingActive', { expiresAt: ipcStatus.pairingExpiresAt }));
    } else {
      io.out(t(loc, 'cli.pairingInactive'));
    }
  }
  io.out(t(loc, 'cli.activeConnections', { count: rt.tokens.activeCount() }));
  io.out(t(loc, 'cli.mcpUrl', { url: `${cfgV2.exposure.publicBaseUrl}/mcp` }));
  if (cfgV2.exposure.mode === 'tailscale') {
    io.out(t(loc, 'cli.adminUrlTailnet', { url: `${cfgV2.exposure.adminBaseUrl}/admin` }));
  } else {
    io.out(t(loc, 'cli.adminUrlLocal', { url: `http://127.0.0.1:${cfgV2.exposure.adminPort}/admin` }));
  }
  return 0;
}

function workspaceCmd(dataDir: string, configured: boolean, args: string[], loc: Locale, io: CliIo): number {
  if (!configured) {
    io.out(t(loc, 'cli.notConfigured', { dir: dataDir }));
    return 1;
  }
  const [sub, ...rest] = args;
  const rt = openRuntime(dataDir);
  const cfgV2 = rt.getConfig();
  if (sub === 'list') {
    const list = cfgV2.workspaces;
    if (list.length === 0) {
      io.out(t(loc, 'cli.wsEmpty'));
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
      io.out(t(loc, 'cli.usage'));
      return 2;
    }
    let description: string | undefined;
    for (let i = 2; i < rest.length; i++) {
      if (rest[i] === '--description' && rest[i + 1] !== undefined) {
        description = rest[++i];
      } else {
        io.out(t(loc, 'cli.usage'));
        return 2;
      }
    }
    const fullPath = resolve(rawPath);
    if (!existsSync(fullPath) || !statSync(fullPath).isDirectory()) {
      io.out(t(loc, 'cli.wsNotFoundDir', { path: fullPath }));
      return 1;
    }
    if (isReadDenied(fullPath, rt.ctx.deny)) {
      io.out(t(loc, 'cli.wsDenied', { path: fullPath }));
      return 1;
    }
    const current = cfgV2.workspaces;
    if (current.some((w) => w.name.toLowerCase() === name.toLowerCase())) {
      io.out(t(loc, 'cli.wsDuplicate', { name }));
      return 1;
    }
    const entry = description ? { name, path: fullPath, description } : { name, path: fullPath };
    const next = [...current, entry];
    if (configFormat(dataDir) === 'v1') {
      saveConfigV1Patch(dataDir, { workspaces: next });
    } else {
      saveConfigV2({ ...cfgV2, workspaces: next });
    }
    rt.audit.append({ listener: 'cli', event: 'workspace_add', ok: true, detail: `${name}: ${fullPath}` });
    io.out(t(loc, 'cli.wsAdded', { name, path: fullPath }));
    return 0;
  }
  if (sub === 'remove') {
    const name = rest[0]?.trim();
    if (!name) {
      io.out(t(loc, 'cli.usage'));
      return 2;
    }
    const current = cfgV2.workspaces;
    const next = current.filter((w) => w.name.toLowerCase() !== name.toLowerCase());
    if (next.length === current.length) {
      io.out(t(loc, 'cli.wsNotFoundName', { name }));
      return 1;
    }
    if (configFormat(dataDir) === 'v1') {
      saveConfigV1Patch(dataDir, { workspaces: next });
    } else {
      saveConfigV2({ ...cfgV2, workspaces: next });
    }
    rt.audit.append({ listener: 'cli', event: 'workspace_remove', ok: true, detail: name });
    io.out(t(loc, 'cli.wsRemoved', { name }));
    return 0;
  }
  io.out(t(loc, 'cli.usage'));
  return 2;
}

function setup(dataDir: string, configured: boolean, rotate: boolean, io: CliIo): number {
  const secret = randomToken(32);
  if (configured) {
    const fmt = configFormat(dataDir);
    const v2 = loadConfigV2(dataDir);
    const loc: Locale = fmt === 'v1' ? 'ja' : v2.locale;
    if (!rotate) {
      io.out(t(loc, 'cli.alreadyConfiguredSetup'));
      return 1;
    }
    if (fmt === 'v1') {
      saveConfigV1Patch(dataDir, { clientSecretHash: sha256Hex(secret) });
    } else {
      saveConfigV2({ ...v2, clientSecretHash: sha256Hex(secret) });
    }
    const rt = openRuntime(dataDir);
    rt.tokens.revokeAll();
    rt.audit.append({ listener: 'cli', event: 'rotate_secret', ok: true });
    printCredentials(io, loc, v2.exposure.publicBaseUrl, v2.clientId, secret);
    io.out(t(loc, 'cli.secretRotated'));
    return 0;
  }
  // Non-interactive legacy setup: keep 'ja' output for existing tests even on en-US CI.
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
  (io.restrictAcl ?? restrictDirAcl)(dataDir);
  saveConfig(cfg);
  openRuntime(dataDir).audit.append({ listener: 'cli', event: 'setup', ok: true });
  printCredentials(io, 'ja', cfg.publicBaseUrl, cfg.clientId, secret);
  return 0;
}

function printCredentials(io: CliIo, loc: Locale, publicBaseUrl: string, clientId: string, secret: string): void {
  io.out(t(loc, 'cli.credentialsIntro'));
  io.out(t(loc, 'cli.mcpUrl', { url: `${publicBaseUrl}/mcp` }));
  io.out(t(loc, 'cli.clientId', { id: clientId }));
  io.out(t(loc, 'cli.clientSecretLine', { secret }));
}

let isDirectRun = false;
if (process.argv[1] !== undefined) {
  try {
    isDirectRun = realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    isDirectRun = pathToFileURL(resolve(process.argv[1])).href === import.meta.url;
  }
}

if (isDirectRun) {
  runCli(process.argv.slice(2), { out: (s) => console.log(s) })
    .then((code) => process.exit(code))
    .catch((e: unknown) => {
      console.error(e instanceof Error ? e.message : String(e));
      process.exit(1);
    });
}
