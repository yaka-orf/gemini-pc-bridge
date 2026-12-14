import { writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { describe, expect, test } from 'vitest';
import { BridgeNotRunningError, IpcClient } from '../../src/cli/ipc-client.js';
import { createAdminApp } from '../../src/http/admin-app.js';
import { tempDir } from '../helpers.js';
import { makeDeps } from '../http/fixtures.js';

describe('IpcClient', () => {
  test('実ループバックサーバーに対して pair / clearPair / status / pause / resume を往復できる', async () => {
    const deps = makeDeps({
      v2: {
        exposure: {
          mode: 'public-https',
          publicBaseUrl: 'https://bridge.example.com',
          publicPort: 0,
          adminPort: 0,
        },
      },
    });
    writeFileSync(join(deps.dir, 'runtime.token'), deps.runtimeToken, 'utf8');
    const app = createAdminApp(deps);
    let server!: Server;
    await new Promise<void>((r) => {
      server = app.listen(0, '127.0.0.1', () => r());
    });
    const port = (server.address() as AddressInfo).port;
    try {
      const client = new IpcClient({ dataDir: deps.dir, port });
      const paired = await client.pair(5);
      expect(paired.code).toMatch(/^[A-Z2-7]{4}(-[A-Z2-7]{4}){5}$/);
      expect(Date.parse(paired.expiresAt)).not.toBeNaN();

      const st1 = await client.status();
      expect(st1.pairingActive).toBe(true);
      expect(st1.paused).toBe(false);

      expect(await client.pause()).toEqual({ paused: true });
      expect((await client.status()).paused).toBe(true);
      expect(await client.resume()).toEqual({ paused: false });

      expect(await client.clearPair()).toEqual({ cleared: true });
      expect((await client.status()).pairingActive).toBe(false);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  test('runtime.token 不在およびサーバー未起動時は BridgeNotRunningError を送出する', async () => {
    const dir = tempDir('gpb-ipc-missing-');
    const clientNoToken = new IpcClient({ dataDir: dir, port: 1 });
    await expect(clientNoToken.status()).rejects.toBeInstanceOf(BridgeNotRunningError);

    writeFileSync(join(dir, 'runtime.token'), 'dummy-token', 'utf8');
    // Bind and immediately close to pick a closed port
    const s = createServer();
    await new Promise<void>((r) => s.listen(0, '127.0.0.1', () => r()));
    const closedPort = (s.address() as AddressInfo).port;
    await new Promise<void>((r) => s.close(() => r()));

    const clientClosed = new IpcClient({ dataDir: dir, port: closedPort });
    await expect(clientClosed.status()).rejects.toBeInstanceOf(BridgeNotRunningError);
  });

  test('応答がないサーバーに対して timeoutMs でタイムアウトエラーになる', async () => {
    const dir = tempDir('gpb-ipc-timeout-');
    writeFileSync(join(dir, 'runtime.token'), 'dummy-token', 'utf8');
    const hanging = createServer((_req, _res) => {
      // Deliberately never respond
    });
    await new Promise<void>((r) => hanging.listen(0, '127.0.0.1', () => r()));
    const port = (hanging.address() as AddressInfo).port;
    try {
      const client = new IpcClient({ dataDir: dir, port, timeoutMs: 120 });
      await expect(client.status()).rejects.toThrow(/timed out/i);
    } finally {
      hanging.closeAllConnections();
      await new Promise<void>((r) => hanging.close(() => r()));
    }
  });
});
