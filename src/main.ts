import { randomBytes } from 'node:crypto';
import { appendFileSync, mkdirSync, unlinkSync } from 'node:fs';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { DEFAULT_AUDIT_RETENTION_DAYS, defaultDataDir } from './config.js';
import { createAdminApp } from './http/admin-app.js';
import { createPublicApp } from './http/public-app.js';
import { createMcpRouter } from './mcp/http.js';
import { restrictFileAcl } from './platform/acl.js';
import { openRuntime } from './runtime.js';
import { writeFileAtomic } from './util/atomic.js';
import { watchParent } from './util/parent-watch.js';

export interface RunningBridge {
  publicAddress: AddressInfo;
  adminAddress: AddressInfo;
  /** Compatibility alias for `adminAddress`. */
  tailnetAddress: AddressInfo;
  close(): Promise<void>;
}

export interface StartBridgeOptions {
  cleanupIntervalMs?: number;
}

const LOOPBACK = '127.0.0.1';
const DEFAULT_CLEANUP_INTERVAL_MS = 24 * 60 * 60_000;

export async function startBridge(
  dataDir: string = defaultDataDir(),
  opts: StartBridgeOptions = {},
): Promise<RunningBridge> {
  const rt = openRuntime(dataDir);
  const cfgV2 = rt.getConfig();
  const runtimeToken = randomBytes(32).toString('hex');
  const startedAt = Date.now();
  const runCleanup = () => {
    rt.ctx.jobs.cleanup();
    rt.audit.cleanup(cfgV2.auditRetentionDays ?? DEFAULT_AUDIT_RETENTION_DAYS);
  };
  runCleanup();
  const publicApp = createPublicApp(
    { ...rt, cfg: cfgV2, getConfig: rt.getConfig, pairing: rt.pairing },
    createMcpRouter({ cfg: cfgV2, tokens: rt.tokens, ctx: rt.ctx }),
  );
  const adminApp = createAdminApp({
    ...rt,
    cfg: cfgV2,
    getConfig: rt.getConfig,
    jobs: rt.ctx.jobs,
    pairing: rt.pairing,
    startedAt,
    runtimeToken,
  });
  // Always bind loopback, whatever the config says.
  let publicServer: Server | undefined;
  let adminServer: Server;
  try {
    publicServer = await listen(publicApp, cfgV2.exposure.publicPort);
    adminServer = await listen(adminApp, cfgV2.exposure.adminPort);
  } catch (e) {
    if (publicServer) await closeServer(publicServer);
    const message = e instanceof Error ? e.message : String(e);
    rt.audit.append({ listener: 'cli', event: 'start', ok: false, detail: message });
    throw e;
  }

  // Write runtime.token ONLY after both listeners succeed so an EADDRINUSE duplicate
  // launch never overwrites or deletes the running bridge's token.
  const tokenPath = join(dataDir, 'runtime.token');
  writeFileAtomic(tokenPath, runtimeToken);
  if (process.platform === 'win32') {
    restrictFileAcl(tokenPath);
  }

  const publicAddress = publicServer.address() as AddressInfo;
  const adminAddress = adminServer.address() as AddressInfo;
  const cleanupIntervalMs = opts.cleanupIntervalMs ?? DEFAULT_CLEANUP_INTERVAL_MS;
  const cleanupTimer = cleanupIntervalMs > 0 ? setInterval(runCleanup, cleanupIntervalMs) : undefined;
  cleanupTimer?.unref();
  const startDetail =
    cfgV2.exposure.mode === 'tailscale'
      ? `${cfgV2.exposure.publicBaseUrl} / ${cfgV2.exposure.adminBaseUrl}`
      : `${cfgV2.exposure.publicBaseUrl} / 127.0.0.1:${adminAddress.port}`;
  rt.audit.append({ listener: 'cli', event: 'start', ok: true, detail: startDetail });
  return {
    publicAddress,
    adminAddress,
    tailnetAddress: adminAddress,
    async close() {
      if (cleanupTimer) clearInterval(cleanupTimer);
      await Promise.all([closeServer(publicServer), closeServer(adminServer)]);
      await rt.ctx.jobs.stopAll();
      try {
        unlinkSync(tokenPath);
      } catch {
        // Already removed or inaccessible.
      }
      rt.audit.append({ listener: 'cli', event: 'stop', ok: true });
    },
  };
}

// Express 5 passes a listen failure (EADDRINUSE and the like) to the callback instead of only emitting 'error'.
function listen(app: { listen: (port: number, host: string, cb: (err?: Error) => void) => Server }, port: number): Promise<Server> {
  return new Promise((resolvePromise, reject) => {
    let settled = false;
    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      const code = (err as NodeJS.ErrnoException).code;
      reject(
        code === 'EADDRINUSE'
          ? new Error(`port ${port} on ${LOOPBACK} is already in use (EADDRINUSE); is another bridge still running?`)
          : err,
      );
    };
    const server = app.listen(port, LOOPBACK, (err?: Error) => {
      if (err) return fail(err);
      if (settled) return;
      settled = true;
      resolvePromise(server);
    });
    server.once('error', fail);
  });
}

function closeServer(server: Server): Promise<void> {
  return new Promise((r) => {
    server.close(() => r());
    server.closeAllConnections();
  });
}

function logLine(dataDir: string, message: string): void {
  try {
    mkdirSync(dataDir, { recursive: true });
    appendFileSync(join(dataDir, 'bridge.log'), `${new Date().toISOString()} ${message}\n`, 'utf8');
  } catch {
    // Logging must never take the bridge down.
  }
  console.log(message);
}

/** Starts the bridge in the foreground, logging to bridge.log and staying alive until a signal or parent exit. */
export async function runBridgeForeground(dataDir: string = defaultDataDir()): Promise<void> {
  try {
    const b = await startBridge(dataDir);
    logLine(dataDir, `gemini-pc-bridge listening: public 127.0.0.1:${b.publicAddress.port}, admin 127.0.0.1:${b.adminAddress.port}`);
    await new Promise<void>((resolveShutdown) => {
      let shuttingDown = false;
      const shutdown = () => {
        if (shuttingDown) return;
        shuttingDown = true;
        stopWatch();
        process.off('SIGINT', shutdown);
        process.off('SIGTERM', shutdown);
        logLine(dataDir, 'shutting down');
        void b.close().finally(() => resolveShutdown());
      };
      const stopWatch = watchParent(process.ppid, () => {
        logLine(dataDir, `parent process ${process.ppid} exited`);
        shutdown();
      });
      process.on('SIGINT', shutdown);
      process.on('SIGTERM', shutdown);
    });
  } catch (e: unknown) {
    logLine(dataDir, `failed to start: ${e instanceof Error ? e.message : String(e)}`);
    process.exit(1);
  }
}

const isDirectRun = process.argv[1] !== undefined && pathToFileURL(resolve(process.argv[1])).href === import.meta.url;

if (isDirectRun) {
  void runBridgeForeground(defaultDataDir()).then(() => process.exit(0));
}
