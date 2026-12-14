import { existsSync, mkdirSync, readdirSync, readFileSync } from 'node:fs';
import { createServer, type AddressInfo } from 'node:net';
import { join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { expect, test } from 'vitest';
import { runCli } from '../src/cli.js';
import { saveConfig, saveConfigV2 } from '../src/config.js';
import { pkceS256 } from '../src/crypto.js';
import { runBridgeForeground, startBridge } from '../src/main.js';
import { EMPTY_TOKEN_DB, TokenService, type TokenDb } from '../src/oauth/tokens.js';
import { JsonStore } from '../src/store.js';
import { getProcessStartTime } from '../src/tools/jobs.js';
import { killTree } from '../src/tools/powershell.js';
import { makeConfig, makeConfigV2, TEST_CLIENT_ID, TEST_SECRET, tempDir } from './helpers.js';

async function freePort(): Promise<number> {
  const s = createServer();
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', () => r()));
  const port = (s.address() as AddressInfo).port;
  await new Promise<void>((r) => s.close(() => r()));
  return port;
}

function auditEntries(dir: string): Array<{ event: string; ok?: boolean; detail?: string }> {
  const auditDir = join(dir, 'audit');
  if (!existsSync(auditDir)) return [];
  return readdirSync(auditDir).flatMap((f) =>
    readFileSync(join(auditDir, f), 'utf8')
      .split('\n')
      .filter((l) => l.trim())
      .map((l) => JSON.parse(l)),
  );
}

test('ポートが使用中なら分かるエラーで失敗し、起動成功を記録せず、先に開いた入口も閉じる', async () => {
  const blocker = createServer();
  await new Promise<void>((r) => blocker.listen(0, '127.0.0.1', () => r()));
  const busy = (blocker.address() as AddressInfo).port;
  const publicPort = await freePort();
  const dir = join(tempDir('gpb-busy-'), 'data');
  saveConfig(
    makeConfig(dir, { publicListen: { host: '127.0.0.1', port: publicPort }, tailnetListen: { host: '127.0.0.1', port: busy } }),
  );
  try {
    await expect(startBridge(dir)).rejects.toThrow(new RegExp(`port ${busy} .*already in use`));
    const entries = auditEntries(dir).filter((e) => e.event === 'start');
    expect(entries.some((e) => e.ok === true)).toBe(false);
    expect(entries.some((e) => e.ok === false && e.detail?.includes(String(busy)))).toBe(true);

    // 先に開いた公開側の入口は閉じられ、ポートが空いている。
    const probe = createServer();
    await new Promise<void>((resolveListen, rejectListen) => {
      probe.once('error', rejectListen);
      probe.listen(publicPort, '127.0.0.1', () => resolveListen());
    });
    await new Promise<void>((r) => probe.close(() => r()));
  } finally {
    await new Promise<void>((r) => blocker.close(() => r()));
  }
});

test('startBridge は 127.0.0.1 でだけ待ち受け、2 つの入口が応答する', async () => {
  const dir = join(tempDir('gpb-main-'), 'data');
  saveConfig(
    makeConfig(dir, { publicListen: { host: '127.0.0.1', port: 0 }, tailnetListen: { host: '127.0.0.1', port: 0 } }),
  );
  const b = await startBridge(dir);
  try {
    expect(b.publicAddress.address).toBe('127.0.0.1');
    expect(b.tailnetAddress.address).toBe('127.0.0.1');
    const meta = await fetch(`http://127.0.0.1:${b.publicAddress.port}/.well-known/oauth-authorization-server`);
    expect(meta.status).toBe(200);
    const mcp = await fetch(`http://127.0.0.1:${b.publicAddress.port}/mcp`, { method: 'POST', body: '{}', headers: { 'content-type': 'application/json' } });
    expect(mcp.status).toBe(401);
    const admin = await fetch(`http://127.0.0.1:${b.tailnetAddress.port}/admin`);
    expect(admin.status).toBe(403);
  } finally {
    await b.close();
  }
});

test('setup --rotate-secret は動いているブリッジにすぐ反映され、古いシークレットは 401 になる', async () => {
  const dir = join(tempDir('gpb-rotate-'), 'data');
  saveConfig(
    makeConfig(dir, { publicListen: { host: '127.0.0.1', port: 0 }, tailnetListen: { host: '127.0.0.1', port: 0 } }),
  );
  const savedEnv = process.env.GEMINI_PC_BRIDGE_HOME;
  process.env.GEMINI_PC_BRIDGE_HOME = dir;
  const b = await startBridge(dir);
  try {
    // 存在しない認可コードで /token を呼ぶ: クライアント認証が通れば 400 invalid_grant、通らなければ 401 invalid_client。
    const tokenWith = (secret: string) =>
      fetch(`http://127.0.0.1:${b.publicAddress.port}/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: 'no-such-code',
          redirect_uri: 'https://oauth-redirect.googleusercontent.com/r/x',
          code_verifier: 'v',
          client_id: TEST_CLIENT_ID,
          client_secret: secret,
        }),
      });
    expect((await tokenWith(TEST_SECRET)).status).toBe(400);

    const lines: string[] = [];
    expect(await runCli(['setup', '--rotate-secret'], { out: (s) => lines.push(s) })).toBe(0);
    const line = lines.find((l) => l.startsWith('クライアント シークレット:'))!;
    const newSecret = line.split(':').slice(1).join(':').trim();

    expect((await tokenWith(newSecret)).status).toBe(400);
    expect((await tokenWith(TEST_SECRET)).status).toBe(401);
  } finally {
    await b.close();
    if (savedEnv === undefined) delete process.env.GEMINI_PC_BRIDGE_HOME;
    else process.env.GEMINI_PC_BRIDGE_HOME = savedEnv;
  }
});

test('/mcp はトークンがなければ、本文が壊れていても解析前に 401 を返す', async () => {
  const dir = join(tempDir('gpb-mcp-order-'), 'data');
  saveConfig(
    makeConfig(dir, { publicListen: { host: '127.0.0.1', port: 0 }, tailnetListen: { host: '127.0.0.1', port: 0 } }),
  );
  const b = await startBridge(dir);
  try {
    const res = await fetch(`http://127.0.0.1:${b.publicAddress.port}/mcp`, {
      method: 'POST',
      body: '{not json',
      headers: { 'content-type': 'application/json' },
    });
    expect(res.status).toBe(401);
    expect(res.headers.get('www-authenticate')).toContain('resource_metadata=');
  } finally {
    await b.close();
  }
});

test('startBridge().close() は実行中のジョブを停止し、stopped として保存する', async () => {
  const dir = join(tempDir('gpb-close-jobs-'), 'data');
  const cfg = makeConfig(dir, { publicListen: { host: '127.0.0.1', port: 0 }, tailnetListen: { host: '127.0.0.1', port: 0 } });
  saveConfig(cfg);
  const tokens = new TokenService(new JsonStore<TokenDb>(join(dir, 'tokens.json'), EMPTY_TOKEN_DB), cfg);
  const verifier = 'v'.repeat(43);
  const redirectUri = 'https://oauth-redirect.googleusercontent.com/r/x';
  const code = tokens.issueAuthCode({
    clientId: TEST_CLIENT_ID,
    redirectUri,
    codeChallenge: pkceS256(verifier),
    scope: 'pc',
  });
  const issued = tokens.exchangeAuthCode({ code, clientId: TEST_CLIENT_ID, redirectUri, codeVerifier: verifier });

  const b = await startBridge(dir);
  const client = new Client({ name: 'test', version: '0.0.0' });
  let jobPid: number | undefined;
  try {
    await client.connect(
      new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${b.publicAddress.port}/mcp`), {
        requestInit: { headers: { Authorization: `Bearer ${issued.access_token}` } },
      }),
    );
    const res = await client.callTool({ name: 'start_job', arguments: { command: 'Start-Sleep -Seconds 60' } });
    const started = JSON.parse(((res.content as { text: string }[])[0] ?? { text: '' }).text) as { id: string; pid?: number };
    jobPid = started.pid;
    expect(jobPid).toBeTypeOf('number');
    expect(getProcessStartTime(jobPid!)).not.toBeNull();

    await client.close();
    await b.close();

    expect(getProcessStartTime(jobPid!)).toBeNull();
    const saved = JSON.parse(readFileSync(join(dir, 'jobs', `${started.id}.json`), 'utf8')) as { status: string };
    expect(saved.status).toBe('stopped');
  } finally {
    if (jobPid && getProcessStartTime(jobPid) !== null) killTree(jobPid);
  }
});

test('workspace add の変更が動いているブリッジに再起動なしで反映される', async () => {
  const dir = join(tempDir('gpb-ws-live-'), 'data');
  const wsDir = join(tempDir('gpb-ws-target-'), 'repo');
  mkdirSync(wsDir, { recursive: true });
  const cfg = makeConfig(dir, { publicListen: { host: '127.0.0.1', port: 0 }, tailnetListen: { host: '127.0.0.1', port: 0 } });
  saveConfig(cfg);
  const tokens = new TokenService(new JsonStore<TokenDb>(join(dir, 'tokens.json'), EMPTY_TOKEN_DB), cfg);
  const verifier = 'v'.repeat(43);
  const redirectUri = 'https://oauth-redirect.googleusercontent.com/r/x';
  const code = tokens.issueAuthCode({ clientId: TEST_CLIENT_ID, redirectUri, codeChallenge: pkceS256(verifier), scope: 'pc' });
  const issued = tokens.exchangeAuthCode({ code, clientId: TEST_CLIENT_ID, redirectUri, codeVerifier: verifier });

  const savedEnv = process.env.GEMINI_PC_BRIDGE_HOME;
  process.env.GEMINI_PC_BRIDGE_HOME = dir;
  const b = await startBridge(dir);
  try {
    expect(await runCli(['workspace', 'add', 'live-repo', wsDir, '--description', 'Live'], { out: () => {} })).toBe(0);
    const client = new Client({ name: 'test', version: '0.0.0' });
    await client.connect(
      new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${b.publicAddress.port}/mcp`), {
        requestInit: { headers: { Authorization: `Bearer ${issued.access_token}` } },
      }),
    );
    try {
      expect(client.getInstructions()).toContain('live-repo');
      const r = await client.callTool({ name: 'get_system_info', arguments: {} });
      const info = JSON.parse(((r.content as { text: string }[])[0] ?? { text: '' }).text) as { workspaces?: { name: string }[] };
      expect(info.workspaces?.map((w) => w.name)).toContain('live-repo');
    } finally {
      await client.close();
    }
  } finally {
    await b.close();
    if (savedEnv === undefined) delete process.env.GEMINI_PC_BRIDGE_HOME;
    else process.env.GEMINI_PC_BRIDGE_HOME = savedEnv;
  }
});

test('startBridge は起動時および定期クリーンアップで古いジョブログと監査ログを削除する', async () => {
  const { utimesSync, writeFileSync } = await import('node:fs');
  const dir = join(tempDir('gpb-cleanup-loop-'), 'data');
  saveConfig(
    makeConfig(dir, {
      publicListen: { host: '127.0.0.1', port: 0 },
      tailnetListen: { host: '127.0.0.1', port: 0 },
      auditRetentionDays: 30,
    }),
  );
  mkdirSync(join(dir, 'audit'), { recursive: true });
  mkdirSync(join(dir, 'jobs'), { recursive: true });
  const oldAudit = join(dir, 'audit', '2020-01-01.jsonl');
  writeFileSync(oldAudit, '{}\n');

  const b = await startBridge(dir, { cleanupIntervalMs: 100 });
  try {
    expect(existsSync(oldAudit)).toBe(false);

    const laterOldAudit = join(dir, 'audit', '2020-01-02.jsonl');
    const laterOldJob = join(dir, 'jobs', 'oldjob.log');
    writeFileSync(laterOldAudit, '{}\n');
    writeFileSync(laterOldJob, 'old\n');
    const tenDaysAgo = new Date(Date.now() - 10 * 86_400_000);
    utimesSync(laterOldJob, tenDaysAgo, tenDaysAgo);

    const deadline = Date.now() + 2000;
    while ((existsSync(laterOldAudit) || existsSync(laterOldJob)) && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 50));
    }
    expect(existsSync(laterOldAudit)).toBe(false);
    expect(existsSync(laterOldJob)).toBe(false);
  } finally {
    await b.close();
  }
});

test('runtime.token は両リスナー起動後に生成され close() で削除される。EADDRINUSE 時は既存トークンを破壊しない', async () => {
  const dir = join(tempDir('gpb-rt-token-'), 'data');
  saveConfig(makeConfig(dir, { publicListen: { host: '127.0.0.1', port: 0 }, tailnetListen: { host: '127.0.0.1', port: 0 } }));
  const tokenPath = join(dir, 'runtime.token');

  const b = await startBridge(dir, { cleanupIntervalMs: 0 });
  try {
    expect(b.adminAddress).toEqual(b.tailnetAddress);
    expect(existsSync(tokenPath)).toBe(true);
    const liveToken = readFileSync(tokenPath, 'utf8').trim();
    expect(liveToken).toMatch(/^[0-9a-f]{64}$/);

    // EADDRINUSE となる重複起動を試みても既存 runtime.token は上書きも削除もされない
    saveConfig(
      makeConfig(dir, {
        publicListen: { host: '127.0.0.1', port: b.publicAddress.port },
        tailnetListen: { host: '127.0.0.1', port: b.adminAddress.port },
      }),
    );
    await expect(startBridge(dir, { cleanupIntervalMs: 0 })).rejects.toThrow(/already in use/);
    expect(existsSync(tokenPath)).toBe(true);
    expect(readFileSync(tokenPath, 'utf8').trim()).toBe(liveToken);
  } finally {
    await b.close();
  }
  expect(existsSync(tokenPath)).toBe(false);
});

test('public-https 構成で port: 0 起動でき、authorization_endpoint が publicBaseUrl/authorize を返す', async () => {
  const dir = join(tempDir('gpb-public-https-'), 'data');
  const wsDir = join(tempDir('gpb-public-https-ws-'), 'ws');
  mkdirSync(wsDir, { recursive: true });
  saveConfigV2(
    makeConfigV2(dir, {
      exposure: {
        mode: 'public-https',
        publicBaseUrl: 'https://bridge.example.com',
        publicPort: 0,
        adminPort: 0,
      },
      workspaces: [{ name: 'ws', path: wsDir }],
    }),
  );
  const b = await startBridge(dir, { cleanupIntervalMs: 0 });
  try {
    expect(b.publicAddress.address).toBe('127.0.0.1');
    expect(b.adminAddress.address).toBe('127.0.0.1');
    expect(b.tailnetAddress).toEqual(b.adminAddress);
    const meta = await fetch(`http://127.0.0.1:${b.publicAddress.port}/.well-known/oauth-authorization-server`);
    expect(meta.status).toBe(200);
    const json = (await meta.json()) as { authorization_endpoint: string };
    expect(json.authorization_endpoint).toBe('https://bridge.example.com/authorize');
    expect(existsSync(join(dir, 'runtime.token'))).toBe(true);
  } finally {
    await b.close();
  }
  expect(existsSync(join(dir, 'runtime.token'))).toBe(false);
});

test('runBridgeForeground は起動直後に解決せず待ち受けを維持し、SIGINT で安全に終了して runtime.token を削除する', async () => {
  const dir = join(tempDir('gpb-fg-'), 'data');
  saveConfig(makeConfig(dir, { publicListen: { host: '127.0.0.1', port: 0 }, tailnetListen: { host: '127.0.0.1', port: 0 } }));
  const tokenPath = join(dir, 'runtime.token');

  let settled = false;
  const fg = runBridgeForeground(dir).then(() => {
    settled = true;
  });

  // runtime.token が生成されるまで待機
  const deadline = Date.now() + 3000;
  while (!existsSync(tokenPath) && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 30));
  }
  expect(existsSync(tokenPath)).toBe(true);
  await new Promise((r) => setTimeout(r, 150));
  expect(settled).toBe(false);

  process.emit('SIGINT');
  await fg;
  expect(settled).toBe(true);
  expect(existsSync(tokenPath)).toBe(false);
});
