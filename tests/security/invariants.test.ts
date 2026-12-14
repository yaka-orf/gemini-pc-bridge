/**
 * Safety invariants of the bridge, pinned in one place.
 *
 * Gemini can edit this repository through the bridge itself. If a change makes one of these tests
 * fail, it changes what Gemini may do on this PC without asking the owner: review it with the owner
 * instead of updating the expectation.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import express from 'express';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterAll, beforeAll, describe, expect, test } from 'vitest';
import { saveConfig } from '../../src/config.js';
import { createAdminApp } from '../../src/http/admin-app.js';
import { createPublicApp } from '../../src/http/public-app.js';
import { startBridge } from '../../src/main.js';
import { CHANGE_TOOL_NAMES, createMcpServer, READ_ONLY_TOOL_NAMES, type ToolContext } from '../../src/mcp/server.js';
import { defaultDenyRules, isReadDenied } from '../../src/security/deny.js';
import { JobManager } from '../../src/tools/jobs.js';
import { Semaphore } from '../../src/util/limits.js';
import { makeConfig, tempDir, TEST_CLIENT_ID } from '../helpers.js';
import { CHALLENGE, makeDeps, REDIRECT } from '../http/fixtures.js';
import request from 'supertest';

/** Tools that change the PC. Gemini must show its confirmation screen before each call. */
const PINNED_CHANGE_TOOLS = ['run_powershell', 'start_job', 'stop_job', 'write_text_file', 'write_text_files', 'edit_text_file', 'edit_text_files'];

/** Tools Gemini runs without asking. Adding one here is a decision for the owner. */
const PINNED_READ_ONLY_TOOLS = [
  'get_system_info',
  'list_processes',
  'list_ports',
  'list_directory',
  'read_text_file',
  'read_text_files',
  'read_image_file',
  'search_files',
  'list_jobs',
  'get_job',
  'git_inspect',
  'inspect_workspace',
  'list_skills',
  'query_sqlite',
];

describe('ツールの分類と確認画面', () => {
  let deps: ReturnType<typeof makeDeps>;
  let client: Client;
  let tools: Awaited<ReturnType<Client['listTools']>>['tools'];

  beforeAll(async () => {
    deps = makeDeps();
    const deny = defaultDenyRules(
      { home: join(deps.dir, 'home'), appData: join(deps.dir, 'ad'), localAppData: join(deps.dir, 'lad'), dataDir: deps.dir },
      [],
    );
    const ctx: ToolContext = {
      cfg: deps.cfg,
      deny,
      jobs: new JobManager(join(deps.dir, 'jobs')),
      audit: deps.audit,
      state: deps.state,
      changeSem: new Semaphore(2),
    };
    const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
    await createMcpServer(ctx, { tokenId: 'invariant' }).connect(serverSide);
    client = new Client({ name: 'invariants', version: '0.0.0' });
    await client.connect(clientSide);
    tools = (await client.listTools()).tools;
  });

  afterAll(async () => {
    await client?.close();
  });

  test('変更系と読み取り系の一覧は固定したとおり', () => {
    expect([...CHANGE_TOOL_NAMES].sort()).toEqual([...PINNED_CHANGE_TOOLS].sort());
    expect([...READ_ONLY_TOOL_NAMES].sort()).toEqual([...PINNED_READ_ONLY_TOOLS].sort());
    expect(tools.map((t) => t.name).sort()).toEqual([...PINNED_CHANGE_TOOLS, ...PINNED_READ_ONLY_TOOLS].sort());
  });

  test.each(PINNED_CHANGE_TOOLS)('変更系の %s には readOnlyHint を付けず、destructiveHint を付ける', (name) => {
    const tool = tools.find((t) => t.name === name);
    expect(tool, name).toBeDefined();
    expect(tool!.annotations?.readOnlyHint).toBe(false);
    expect(tool!.annotations?.destructiveHint).toBe(true);
  });

  test.each(PINNED_READ_ONLY_TOOLS)('読み取り系の %s は readOnlyHint で、何も変更しない', (name) => {
    const tool = tools.find((t) => t.name === name);
    expect(tool, name).toBeDefined();
    expect(tool!.annotations?.readOnlyHint).toBe(true);
    expect(tool!.annotations?.destructiveHint).toBe(false);
  });

  test('ファイルを書くツールは、ブリッジのデータフォルダーに書き込めない', async () => {
    const target = join(deps.dir, 'config.json');
    writeFileSync(target, '{"keep":true}');
    const write = await client.callTool({ name: 'write_text_file', arguments: { path: target, content: 'x', mode: 'overwrite' } });
    expect(write.isError).toBe(true);
    const edit = await client.callTool({ name: 'edit_text_file', arguments: { path: target, oldText: 'keep', newText: 'gone' } });
    expect(edit.isError).toBe(true);
    const multi = await client.callTool({
      name: 'edit_text_files',
      arguments: { files: [{ path: target, oldText: 'keep', newText: 'gone' }] },
    });
    expect(multi.isError).toBe(true);
    const writeMulti = await client.callTool({
      name: 'write_text_files',
      arguments: { files: [{ path: target, content: 'x', mode: 'overwrite' }] },
    });
    expect(writeMulti.isError).toBe(true);
    expect(readFileSync(target, 'utf8')).toBe('{"keep":true}');
  });

  test('query_sqlite は読み取り専用を強制し、書き込み・ATTACH・制限対象パスを拒否する', async () => {
    const dir = tempDir('gpb-invariant-sqlite-');
    const dbFile = join(dir, 't.sqlite');
    const db = new DatabaseSync(dbFile);
    db.exec("CREATE TABLE t (id INT); INSERT INTO t VALUES (1);");
    db.close();

    const ok = await client.callTool({ name: 'query_sqlite', arguments: { path: dbFile, sql: 'SELECT id FROM t' } });
    expect(ok.isError).toBeFalsy();
    expect(JSON.parse((ok.content as Array<{ text: string }>)[0]!.text)).toMatchObject({ rowCount: 1 });

    const ins = await client.callTool({ name: 'query_sqlite', arguments: { path: dbFile, sql: 'INSERT INTO t VALUES (2)' } });
    expect(ins.isError).toBe(true);

    const attach = await client.callTool({
      name: 'query_sqlite',
      arguments: { path: dbFile, sql: `ATTACH DATABASE '${dbFile.replace(/'/g, "''")}' AS x` },
    });
    expect(attach.isError).toBe(true);

    const denied = await client.callTool({
      name: 'query_sqlite',
      arguments: { path: join(deps.dir, 'config.json'), sql: 'SELECT 1' },
    });
    expect(denied.isError).toBe(true);
  });

  test('edit_text_files は MCP から呼べて、結果を返す', async () => {
    const file = join(tempDir('gpb-invariant-multi-'), 'a.txt');
    writeFileSync(file, 'alpha beta');
    const r = await client.callTool({
      name: 'edit_text_files',
      arguments: { files: [{ path: file, edits: [{ oldText: 'alpha', newText: 'ALPHA' }] }] },
    });
    expect(r.isError).toBeFalsy();
    expect(JSON.parse((r.content as Array<{ text: string }>)[0]!.text)).toMatchObject({ totalReplaced: 1 });
    expect(readFileSync(file, 'utf8')).toBe('ALPHA beta');
  });
});

describe('読み取りを拒否する場所', () => {
  const root = String.raw`C:\gpb-invariants`;
  const env = {
    home: join(root, 'home'),
    appData: join(root, 'ad'),
    localAppData: join(root, 'lad'),
    dataDir: join(root, 'data'),
  };
  const rules = defaultDenyRules(env, []);

  test.each([
    join(env.home, '.ssh', 'id_ed25519'),
    join(env.home, '.aws', 'credentials'),
    join(env.home, '.config', 'gh', 'hosts.yml'),
    join(env.home, '.claude', '.credentials.json'),
    join(env.home, '.gemini', 'oauth_creds.json'),
    join(env.localAppData, 'Google', 'Chrome', 'User Data', 'Default', 'Login Data'),
    join(env.localAppData, 'Microsoft', 'Edge', 'User Data', 'Default', 'Cookies'),
    join(env.appData, 'Mozilla', 'Firefox', 'Profiles', 'x', 'logins.json'),
    join(env.appData, 'GitHub CLI', 'hosts.yml'),
    join(env.dataDir, 'config.json'),
    join(env.dataDir, 'tokens.json'),
    join(env.dataDir, 'state.json'),
  ])('認証情報の置き場所 %s', (p) => {
    expect(isReadDenied(p, rules)).toBe(true);
  });

  test.each(['.env', '.env.local', 'prod.env', 'server.pem', 'server.key', 'cert.pfx', 'cert.p12', 'id_rsa', '.git-credentials', '.npmrc', '.netrc', '_netrc', '.pypirc'])(
    'どのフォルダーにあっても %s',
    (name) => {
      expect(isReadDenied(join(String.raw`D:\anywhere\repo`, name), rules)).toBe(true);
    },
  );

  test.each([
    String.raw`\\server\share\a.txt`,
    String.raw`\\.\C:\a.txt`,
    String.raw`C:\repo\a.txt:hidden`,
    'relative.txt',
    String.raw`C:relative.txt`,
  ])('ローカルドライブの絶対パス以外 %s', (p) => {
    expect(isReadDenied(p, rules)).toBe(true);
  });

  test('普通のソースファイルは読める（制限が広がりすぎていないこと）', () => {
    expect(isReadDenied(String.raw`D:\anywhere\repo\src\main.ts`, rules)).toBe(false);
  });
});

/** Every route of an Express 5 app as "METHOD /path", plus "USE /path" for mounted routers. */
function routeTable(app: express.Express): string[] {
  type Layer = { route?: { path: string | string[]; methods: Record<string, boolean> }; slash?: boolean; rawPath?: string };
  const out: string[] = [];
  for (const layer of (app as unknown as { router: { stack: Layer[] } }).router.stack) {
    if (layer.route) {
      const paths = Array.isArray(layer.route.path) ? layer.route.path : [layer.route.path];
      for (const p of paths) for (const m of Object.keys(layer.route.methods)) out.push(`${m.toUpperCase()} ${p}`);
    } else if (!layer.slash) {
      out.push(`USE ${layer.rawPath}`);
    }
  }
  return out.sort();
}

/** What the internet can reach through Tailscale Funnel. Adding to this list is a decision for the owner. */
const PINNED_PUBLIC_ROUTES = [
  'GET /.well-known/oauth-authorization-server',
  'GET /.well-known/oauth-protected-resource',
  'GET /.well-known/oauth-protected-resource/mcp',
  'POST /revoke',
  'POST /token',
  'USE /mcp',
].sort();

describe('公開側（インターネットから届く入口）の経路', () => {
  test('固定した一覧のとおりで、ほかの経路はない', () => {
    const mcpRouter = express.Router();
    expect(routeTable(createPublicApp(makeDeps(), mcpRouter))).toEqual(PINNED_PUBLIC_ROUTES);
  });
});

describe('待ち受けと入口の分離', () => {
  test('設定に 0.0.0.0 があっても 127.0.0.1 でだけ待ち受け、公開側に同意画面・管理画面はない', async () => {
    const dir = join(tempDir('gpb-invariant-listen-'), 'data');
    // The type only allows 127.0.0.1, but config.json is hand-editable JSON.
    const anyHost = '0.0.0.0' as '127.0.0.1';
    saveConfig(makeConfig(dir, { publicListen: { host: anyHost, port: 0 }, tailnetListen: { host: anyHost, port: 0 } }));
    const b = await startBridge(dir, { cleanupIntervalMs: 0 });
    try {
      expect(b.publicAddress.address).toBe('127.0.0.1');
      expect(b.tailnetAddress.address).toBe('127.0.0.1');
      const pub = `http://127.0.0.1:${b.publicAddress.port}`;
      expect((await fetch(`${pub}/admin`)).status).toBe(404);
      expect((await fetch(`${pub}/authorize?response_type=code`)).status).toBe(404);
      const tail = `http://127.0.0.1:${b.tailnetAddress.port}`;
      expect((await fetch(`${tail}/mcp`, { method: 'POST', body: '{}', headers: { 'content-type': 'application/json' } })).status).toBe(404);
    } finally {
      await b.close();
    }
  });
});

const PINNED_PUBLIC_HTTPS_ROUTES = [
  ...PINNED_PUBLIC_ROUTES,
  'GET /authorize',
  'POST /authorize',
].sort();

describe('public-https モードおよび /internal/* の不変条件（M2）', () => {
  const HOST = 'bridge.example.com';
  const authQuery = new URLSearchParams({
    response_type: 'code',
    client_id: TEST_CLIENT_ID,
    redirect_uri: REDIRECT,
    code_challenge: CHALLENGE,
    code_challenge_method: 'S256',
    state: 'inv-1',
  }).toString();

  function makePublicHttpsFixture() {
    return makeDeps({
      v2: {
        exposure: {
          mode: 'public-https',
          publicBaseUrl: `https://${HOST}`,
          publicPort: 18443,
          adminPort: 18444,
        },
      },
    });
  }

  test('public-https の公開側ルートは 8 ルートに完全固定され、/admin とアイコンは 404', async () => {
    const d = makePublicHttpsFixture();
    const mcpRouter = express.Router();
    const pubApp = createPublicApp(d, mcpRouter);
    expect(routeTable(pubApp)).toEqual(PINNED_PUBLIC_HTTPS_ROUTES);
    for (const p of ['/admin', '/favicon.ico', '/icon.png', '/icon.svg']) {
      expect((await request(pubApp).get(p)).status, p).toBe(404);
    }
  });

  test('未ペアリング時の GET/POST /authorize・不正 Host・3 回誤入力失効・単回消費・Admin 不正 Host を強制する', async () => {
    const d = makePublicHttpsFixture();
    const pubApp = createPublicApp(d);
    const admApp = createAdminApp({ ...d, expectedPort: 18444 });

    expect((await request(pubApp).get(`/authorize?${authQuery}`).set('Host', HOST)).status).toBe(403);
    expect((await request(pubApp).post('/authorize').set('Host', HOST).type('form').send({})).status).toBe(403);
    expect((await request(pubApp).get(`/authorize?${authQuery}`).set('Host', 'evil.example.com')).status).toBe(403);
    expect((await request(admApp).get('/admin').set('Host', HOST)).status).toBe(403);

    // 3 回誤入力で即時失効 -> 4 回目は正しいコードでも 403
    const opened = d.pairing.open(10);
    const view = await request(pubApp).get(`/authorize?${authQuery}`).set('Host', HOST);
    const reqId = /name="request_id" value="([^"]+)"/.exec(view.text)![1]!;
    const csrf = /name="csrf" value="([^"]+)"/.exec(view.text)![1]!;
    for (let i = 0; i < 3; i++) {
      const r = await request(pubApp)
        .post('/authorize')
        .set('Host', HOST)
        .type('form')
        .send({ request_id: reqId, csrf, pairing_code: 'AAAA-BBBB-CCCC-DDDD-EEEE-FFFF', decision: 'approve' });
      expect(r.status).toBe(403);
    }
    expect(
      (await request(pubApp).post('/authorize').set('Host', HOST).type('form').send({ request_id: reqId, csrf, pairing_code: opened.code, decision: 'approve' }))
        .status,
    ).toBe(403);

    // 1 回承認後は再利用不可
    const opened2 = d.pairing.open(10);
    const view2 = await request(pubApp).get(`/authorize?${authQuery}`).set('Host', HOST);
    const reqId2 = /name="request_id" value="([^"]+)"/.exec(view2.text)![1]!;
    const csrf2 = /name="csrf" value="([^"]+)"/.exec(view2.text)![1]!;
    const ok = await request(pubApp)
      .post('/authorize')
      .set('Host', HOST)
      .type('form')
      .send({ request_id: reqId2, csrf: csrf2, pairing_code: opened2.code, decision: 'approve' });
    expect(ok.status).toBe(302);
    expect(
      (await request(pubApp).post('/authorize').set('Host', HOST).type('form').send({ request_id: reqId2, csrf: csrf2, pairing_code: opened2.code, decision: 'approve' }))
        .status,
    ).toBe(403);
  });

  test('/internal/* は両モードで Host・プロキシヘッダー・Bearer runtime.token の 3 重拒否を強制する', async () => {
    for (const d of [makeDeps(), makePublicHttpsFixture()]) {
      const admApp = createAdminApp({ ...d, expectedPort: 18444 });
      const auth = `Bearer ${d.runtimeToken}`;
      expect((await request(admApp).get('/internal/status').set('Host', 'h.example.ts.net:9443').set('Authorization', auth)).status).toBe(403);
      expect(
        (await request(admApp).get('/internal/status').set('Host', '127.0.0.1:18444').set('Tailscale-User-Login', 'owner@example.com').set('Authorization', auth))
          .status,
      ).toBe(403);
      expect(
        (await request(admApp).get('/internal/status').set('Host', '127.0.0.1:18444').set('X-Forwarded-For', '1.2.3.4').set('Authorization', auth)).status,
      ).toBe(403);
      expect((await request(admApp).get('/internal/status').set('Host', '127.0.0.1:18444').set('Authorization', 'Bearer bad')).status).toBe(401);
      expect((await request(admApp).get('/internal/status').set('Host', '127.0.0.1:18444').set('Authorization', auth)).status).toBe(200);
    }
  });

  test('dataDir 内の runtime.token と config.json.v1.bak は常に読取拒否される', () => {
    const root = String.raw`C:\gpb-invariants-m2`;
    const env = {
      home: join(root, 'home'),
      appData: join(root, 'ad'),
      localAppData: join(root, 'lad'),
      dataDir: join(root, 'data'),
    };
    const rules = defaultDenyRules(env, []);
    expect(isReadDenied(join(env.dataDir, 'runtime.token'), rules)).toBe(true);
    expect(isReadDenied(join(env.dataDir, 'config.json.v1.bak'), rules)).toBe(true);
  });
});
