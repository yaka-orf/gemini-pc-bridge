import { appendFileSync, mkdirSync } from 'node:fs';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { DEFAULT_AUDIT_RETENTION_DAYS, defaultDataDir } from './config.js';
import { createPublicApp } from './http/public-app.js';
import { createTailnetApp } from './http/tailnet-app.js';
import { createMcpRouter } from './mcp/http.js';
import { openRuntime } from './runtime.js';
import { watchParent } from './util/parent-watch.js';

export interface RunningBridge {
  publicAddress: AddressInfo;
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
  const { cfg } = rt;
  const runCleanup = () => {
    rt.ctx.jobs.cleanup();
    rt.audit.cleanup(cfg.auditRetentionDays ?? DEFAULT_AUDIT_RETENTION_DAYS);
  };
  runCleanup();
  const publicApp = createPublicApp(rt, createMcpRouter({ cfg, tokens: rt.tokens, ctx: rt.ctx }));
  const tailnetApp = createTailnetApp({ ...rt, jobs: rt.ctx.jobs });
  // Always bind loopback, whatever the config says: Tailscale is the only way in.
  let publicServer: Server | undefined;
  let tailnetServer: Server;
  try {
    publicServer = await listen(publicApp, cfg.publicListen.port);
    tailnetServer = await listen(tailnetApp, cfg.tailnetListen.port);
  } catch (e) {
    if (publicServer) await closeServer(publicServer);
    const message = e instanceof Error ? e.message : String(e);
    rt.audit.append({ listener: 'cli', event: 'start', ok: false, detail: message });
    throw e;
  }
  const cleanupIntervalMs = opts.cleanupIntervalMs ?? DEFAULT_CLEANUP_INTERVAL_MS;
  const cleanupTimer = cleanupIntervalMs > 0 ? setInterval(runCleanup, cleanupIntervalMs) : undefined;
  cleanupTimer?.unref();
  rt.audit.append({ listener: 'cli', event: 'start', ok: true, detail: `${cfg.publicBaseUrl} / ${cfg.tailnetBaseUrl}` });
  return {
    publicAddress: publicServer.address() as AddressInfo,
    tailnetAddress: tailnetServer.address() as AddressInfo,
    async close() {
      if (cleanupTimer) clearInterval(cleanupTimer);
      await Promise.all([closeServer(publicServer), closeServer(tailnetServer)]);
      await rt.ctx.jobs.stopAll();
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

const isDirectRun = process.argv[1] !== undefined && pathToFileURL(resolve(process.argv[1])).href === import.meta.url;

if (isDirectRun) {
  const dataDir = defaultDataDir();
  startBridge(dataDir)
    .then((b) => {
      logLine(dataDir, `gemini-pc-bridge listening: public 127.0.0.1:${b.publicAddress.port}, tailnet 127.0.0.1:${b.tailnetAddress.port}`);
      const shutdown = () => {
        logLine(dataDir, 'shutting down');
        void b.close().then(() => process.exit(0));
      };
      process.on('SIGINT', shutdown);
      process.on('SIGTERM', shutdown);
      // Stop-ScheduledTask ends only the parent conhost.exe; follow it so the port is released.
      watchParent(process.ppid, () => {
        logLine(dataDir, `parent process ${process.ppid} exited`);
        shutdown();
      });
    })
    .catch((e: unknown) => {
      logLine(dataDir, `failed to start: ${e instanceof Error ? e.message : String(e)}`);
      process.exit(1);
    });
}
