import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { homedir, hostname } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, test } from 'vitest';
import { createPublicApp } from '../../src/http/public-app.js';
import { createTailnetApp } from '../../src/http/tailnet-app.js';
import { createMcpRouter } from '../../src/mcp/http.js';
import { createMcpServer, resolveEnabledTools, TOOL_NAMES, type ToolContext } from '../../src/mcp/server.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { AccessPolicy } from '../../src/security/access-policy.js';
import { defaultDenyRules } from '../../src/security/deny.js';
import { JobManager } from '../../src/tools/jobs.js';
import { SkillCatalog } from '../../src/tools/skills.js';
import { FailureRateLimiter, Semaphore } from '../../src/util/limits.js';
import { makeConfigV2, TEST_CLIENT_ID, TEST_LOGIN, TEST_SECRET, tempDir } from '../helpers.js';
import { CHALLENGE, issueCode, makeDeps, REDIRECT, VERIFIER } from '../http/fixtures.js';

let deps: ReturnType<typeof makeDeps>;
let workDir: string;
let ctx: ToolContext;
let server: Server;
let pub: string;
let secretFile: string;

beforeAll(async () => {
  deps = makeDeps();
  workDir = tempDir('gpb-mcp-work-');
  deps.cfg.workspaces = [{ name: 'sample-repo', path: String.raw`C:\Workspaces\sample-repo`, description: 'Sample' }];
  const secretDir = join(deps.dir, 'secret');
  mkdirSync(secretDir);
  secretFile = join(secretDir, 'note.txt');
  writeFileSync(secretFile, 'hidden');
  const skillsDir = join(deps.dir, 'skills');
  mkdirSync(join(skillsDir, 'sample-repo-development'), { recursive: true });
  writeFileSync(
    join(skillsDir, 'sample-repo-development', 'SKILL.md'),
    '---\nname: sample-repo-development\ndescription: Sample repo workflow\n---\n# Sample Repo Skill\n',
  );
  mkdirSync(join(skillsDir, 'other-skill'), { recursive: true });
  writeFileSync(join(skillsDir, 'other-skill', 'SKILL.md'), '---\nname: other-skill\ndescription: Misc helper\n---\n');
  const deny = defaultDenyRules(
    { home: join(deps.dir, 'home'), appData: join(deps.dir, 'ad'), localAppData: join(deps.dir, 'lad'), dataDir: deps.dir },
    [secretDir],
  );
  ctx = {
    cfg: deps.cfg,
    deny,
    skills: new SkillCatalog(() => [{ dir: skillsDir, source: 'claude-skills', layout: 'direct' }], deny),
    jobs: new JobManager(join(deps.dir, 'jobs')),
    audit: deps.audit,
    state: deps.state,
    changeSem: new Semaphore(2),
  };
  const app = createPublicApp(deps, createMcpRouter({ cfg: deps.cfg, tokens: deps.tokens, ctx }));
  await new Promise<void>((resolve) => {
    server = app.listen(0, '127.0.0.1', () => resolve());
  });
  pub = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise((r) => server.close(r));
});

/** Consent on the tailnet app, then exchange the code on the public listener. */
async function fullOAuthFlow(): Promise<string> {
  const tailnet = createTailnetApp(deps);
  const H = { 'Tailscale-User-Login': TEST_LOGIN };
  const view = await request(tailnet)
    .get('/authorize')
    .query({ response_type: 'code', client_id: TEST_CLIENT_ID, redirect_uri: REDIRECT, code_challenge: CHALLENGE, code_challenge_method: 'S256', state: 's' })
    .set(H);
  const requestId = /name="request_id" value="([^"]+)"/.exec(view.text)![1];
  const approved = await request(tailnet).post('/authorize').type('form').send({ request_id: requestId, decision: 'approve' }).set(H);
  const code = new URL(approved.headers.location).searchParams.get('code')!;
  const res = await fetch(`${pub}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT,
      code_verifier: VERIFIER,
      client_id: TEST_CLIENT_ID,
      client_secret: TEST_SECRET,
    }),
  });
  return ((await res.json()) as { access_token: string }).access_token;
}

async function connect(token: string): Promise<Client> {
  const client = new Client({ name: 'test', version: '0.0.0' });
  await client.connect(
    new StreamableHTTPClientTransport(new URL(`${pub}/mcp`), { requestInit: { headers: { Authorization: `Bearer ${token}` } } }),
  );
  return client;
}

function text(r: unknown): string {
  return ((r as { content: { text: string }[] }).content[0] ?? { text: '' }).text;
}

describe('/mcp の認証', () => {
  test('トークンなしは 401 で、resource_metadata を案内する', async () => {
    const r = await fetch(`${pub}/mcp`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(r.status).toBe(401);
    expect(r.headers.get('www-authenticate')).toContain(
      'resource_metadata="https://h.example:8443/.well-known/oauth-protected-resource/mcp"',
    );
  });

  test('無効なトークンは 401 で error="invalid_token"', async () => {
    const r = await fetch(`${pub}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: 'Bearer nope' },
      body: '{}',
    });
    expect(r.status).toBe(401);
    expect(r.headers.get('www-authenticate')).toContain('error="invalid_token"');
  });

  test('GET /mcp は 405', async () => {
    expect((await fetch(`${pub}/mcp`)).status).toBe(405);
  });

  test('無効なトークンが続くと 429 になるが、有効なトークンの呼び出しは制限中でも通る', async () => {
    const limitedApp = createPublicApp(
      deps,
      createMcpRouter({ cfg: deps.cfg, tokens: deps.tokens, ctx, authFailureLimiter: new FailureRateLimiter(2, 60_000) }),
    );
    const init = {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '0.0.0' } },
    };
    const post = (token: string) =>
      request(limitedApp)
        .post('/mcp')
        .set('Authorization', `Bearer ${token}`)
        .set('Accept', 'application/json, text/event-stream')
        .send(init);
    expect((await post('nope')).status).toBe(401);
    expect((await post('nope')).status).toBe(401);
    expect((await post('nope')).status).toBe(429);

    const code = issueCode(deps.tokens);
    const { access_token } = deps.tokens.exchangeAuthCode({ code, clientId: TEST_CLIENT_ID, redirectUri: REDIRECT, codeVerifier: VERIFIER });
    const ok = await post(access_token);
    expect(ok.status).toBe(200);
    expect(ok.body.result.serverInfo.name).toBe('gemini-pc-bridge');
  });
});

describe('同意からツール呼び出しまで', () => {
  let token: string;
  let client: Client;

  beforeAll(async () => {
    token = await fullOAuthFlow();
    client = await connect(token);
  });
  afterAll(async () => {
    await client.close();
  });

  test('ツール一覧と注釈、instructions', async () => {
    const serverInfo = client.getServerVersion();
    expect(serverInfo).toMatchObject({ name: 'gemini-pc-bridge', title: 'Gemini PC Bridge' });
    // Gemini Web does not show serverInfo icons (checked 2026-12-07), and the public entrance serves none.
    expect(serverInfo).not.toHaveProperty('icons');
    const { tools } = await client.listTools();
    expect(new Set(tools.map((t) => t.name))).toEqual(new Set(TOOL_NAMES));
    expect(tools.find((t) => t.name === 'run_powershell')!.annotations).toMatchObject({ readOnlyHint: false, destructiveHint: true });
    expect(tools.find((t) => t.name === 'write_text_file')!.annotations).toMatchObject({ readOnlyHint: false, destructiveHint: true });
    expect(tools.find((t) => t.name === 'read_text_file')!.annotations).toMatchObject({ readOnlyHint: true });
    expect(tools.find((t) => t.name === 'read_text_files')!.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false });
    expect(tools.find((t) => t.name === 'read_image_file')!.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false });
    expect(tools.find((t) => t.name === 'list_ports')!.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false });
    expect(tools.find((t) => t.name === 'list_skills')!.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false });
    expect(tools.find((t) => t.name === 'git_inspect')!.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false });
    expect(tools.find((t) => t.name === 'query_sqlite')!.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false });
    expect(tools.find((t) => t.name === 'list_jobs')!.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false });
    expect(tools.find((t) => t.name === 'inspect_workspace')!.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false });
    expect(tools.find((t) => t.name === 'write_text_files')!.annotations).toMatchObject({ readOnlyHint: false, destructiveHint: true });
    for (const tool of tools) {
      expect(tool.description).toContain("owner's Windows PC");
    }
    for (const name of ['get_system_info', 'list_directory', 'read_text_file', 'read_text_files', 'read_image_file', 'search_files', 'list_jobs', 'git_inspect', 'inspect_workspace', 'query_sqlite', 'run_powershell', 'start_job', 'write_text_file', 'write_text_files', 'edit_text_file']) {
      const desc = tools.find((t) => t.name === name)!.description ?? '';
      expect(desc).toContain('C:\\');
      expect(desc).toContain('D:\\');
    }
    const instructions = client.getInstructions() ?? '';
    expect(instructions).toBeTruthy();
    expect(instructions).toContain(homedir());
    expect(instructions).toContain('inspect_workspace');
    expect(instructions).toContain('list_jobs');
    expect(instructions).toContain('filterRegex');
    expect(instructions).toContain('query_sqlite');
    expect(instructions).toContain('write_text_files');
    expect(instructions).toContain('read_text_files');
    expect(instructions).toContain('AGENTS.md');
    expect(instructions).toContain('list_skills');
    expect(instructions).toContain('sample-repo-development');
    expect(instructions).toContain('C:\\');
    expect(instructions).toContain('D:\\');
    expect(instructions).toContain('sample-repo');
    expect(instructions).toContain(String.raw`C:\Workspaces\sample-repo`);
    expect(instructions).toContain('Gemini Web cannot view image blocks');
    expect(instructions).not.toContain('screenshots or chart images on the PC, use read_image_file');
    expect(tools.find((t) => t.name === 'get_job')!.description).toContain('max 50');
    expect(tools.find((t) => t.name === 'run_powershell')!.description).toContain('60 s');
    expect(instructions).toContain('60-second');
    expect(instructions).toContain('50 seconds');
    expect(instructions).toContain('max 2 polls per turn');
  });

  test('get_system_info を呼べる', async () => {
    const r = await client.callTool({ name: 'get_system_info', arguments: {} });
    expect(r.isError).toBeFalsy();
    expect(JSON.parse(text(r)).hostname).toBe(hostname());
  });

  test('list_skills でスキル一覧を取得し、返された SKILL.md を read_text_file で読める', async () => {
    const all = await client.callTool({ name: 'list_skills', arguments: {} });
    expect(all.isError).toBeFalsy();
    expect(JSON.parse(text(all)).total).toBe(2);

    const filtered = await client.callTool({ name: 'list_skills', arguments: { query: 'sample' } });
    const body = JSON.parse(text(filtered)) as { matched: number; skills: Array<{ name: string; path: string }> };
    expect(body.matched).toBe(1);
    expect(body.skills[0]!.name).toBe('sample-repo-development');

    const skillDoc = await client.callTool({ name: 'read_text_file', arguments: { path: body.skills[0]!.path } });
    expect(skillDoc.isError).toBeFalsy();
    expect(JSON.parse(text(skillDoc)).text).toContain('# Sample Repo Skill');
  });

  test('run_powershell を呼べる', async () => {
    const r = await client.callTool({ name: 'run_powershell', arguments: { command: 'Write-Output "こんにちは"' } });
    expect(JSON.parse(text(r))).toMatchObject({ exitCode: 0 });
    expect(JSON.parse(text(r)).stdout.trim()).toBe('こんにちは');
  });

  test('制限対象を読もうとすると isError', async () => {
    const r = await client.callTool({ name: 'read_text_file', arguments: { path: secretFile } });
    expect(r.isError).toBe(true);
    expect(text(r)).not.toContain('hidden');
  });

  test('read_text_files で通常ファイルと制限対象をまとめて読んでも全体は成功し、制限対象だけエラーになる', async () => {
    const okFile = join(deps.dir, 'batch-ok.txt');
    writeFileSync(okFile, 'batch content', 'utf8');
    const r = await client.callTool({
      name: 'read_text_files',
      arguments: { files: [{ path: okFile }, { path: secretFile }] },
    });
    expect(r.isError).toBeFalsy();
    const body = JSON.parse(text(r)) as { files: Array<{ ok: boolean; text?: string; error?: string }> };
    expect(body.files[0]).toMatchObject({ ok: true, text: 'batch content' });
    expect(body.files[1]).toMatchObject({ ok: false });
    expect(body.files[1]!.error).not.toContain('hidden');

    const rootDir = join(deps.dir, 'ui-batch');
    mkdirSync(rootDir, { recursive: true });
    writeFileSync(join(rootDir, 'View.tsx'), 'export const View = () => <div />;', 'utf8');
    writeFileSync(join(rootDir, 'View.test.tsx'), 'skip test', 'utf8');
    const rootRes = await client.callTool({
      name: 'read_text_files',
      arguments: { root: rootDir, namePatterns: ['*.tsx'], excludePatterns: ['*.test.*'] },
    });
    expect(rootRes.isError).toBeFalsy();
    const rootBody = JSON.parse(text(rootRes)) as { totalMatched: number; files: Array<{ path: string; text?: string }> };
    expect(rootBody.totalMatched).toBe(1);
    expect(rootBody.files[0]!.text).toContain('export const View');
  });

  test('search_files は検索条件なしでもファイルを一覧できる', async () => {
    const sampleFile = join(deps.dir, 'sample.txt');
    writeFileSync(sampleFile, 'hello');
    const r = await client.callTool({ name: 'search_files', arguments: { root: deps.dir } });
    expect(r.isError).toBeFalsy();
    const body = JSON.parse(text(r)) as { matches: { path: string }[] };
    const paths = body.matches.map((m) => m.path);
    expect(paths).toContain(sampleFile);
    expect(paths).not.toContain(secretFile);
  });

  test('MCP 経由で git_inspect・edit_text_file(edits)・get_job(waitSec) を呼べる', async () => {
    const gitRes = await client.callTool({ name: 'git_inspect', arguments: { path: process.cwd(), action: 'status' } });
    expect(gitRes.isError).toBeFalsy();
    expect(JSON.parse(text(gitRes)).exitCode).toBe(0);

    const editFileTarget = join(workDir, 'mcp-edits.txt');
    writeFileSync(editFileTarget, 'one\r\ntwo\r\nthree\r\n', 'utf8');
    const editRes = await client.callTool({
      name: 'edit_text_file',
      arguments: {
        path: editFileTarget,
        edits: [
          { oldText: 'one\ntwo', newText: 'ONE\nTWO' },
          { oldText: 'three', newText: 'THREE' },
        ],
      },
    });
    expect(editRes.isError).toBeFalsy();
    expect(JSON.parse(text(editRes)).replaced).toBe(2);
    expect(readFileSync(editFileTarget, 'utf8')).toBe('ONE\r\nTWO\r\nTHREE\r\n');

    const startRes = await client.callTool({ name: 'start_job', arguments: { command: 'Start-Sleep -Milliseconds 200; Write-Output mcp_wait_ok' } });
    const jobId = (JSON.parse(text(startRes)) as { id: string }).id;
    const waitRes = await client.callTool({ name: 'get_job', arguments: { jobId, waitSec: 10 } });
    expect(waitRes.isError).toBeFalsy();
    const waitBody = JSON.parse(text(waitRes)) as { status: string; outputTail: string };
    expect(waitBody.status).toBe('exited');
    expect(waitBody.outputTail).toContain('mcp_wait_ok');
  });

  test('dataDir 配下への write_text_file / edit_text_file は isError で拒否される', async () => {
    const w = await client.callTool({
      name: 'write_text_file',
      arguments: { path: join(deps.dir, 'injected.txt'), content: 'bad', mode: 'create' },
    });
    expect(w.isError).toBe(true);

    const e = await client.callTool({
      name: 'edit_text_file',
      arguments: { path: join(deps.dir, 'state.json'), oldText: 'false', newText: 'true' },
    });
    expect(e.isError).toBe(true);
  });

  test('MCP 経由で read_image_file・read_text_file(tailLines)・list_directory(glob/sortBy) を呼べる', async () => {
    const pngBytes = Buffer.from(
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
      'base64',
    );
    const imgPath = join(workDir, 'shot.png');
    writeFileSync(imgPath, pngBytes);
    const imgRes = await client.callTool({ name: 'read_image_file', arguments: { path: imgPath } });
    expect(imgRes.isError).toBeFalsy();
    const content = imgRes.content as Array<{ type: string; data?: string; mimeType?: string; text?: string }>;
    expect(content[0]).toMatchObject({ type: 'image', mimeType: 'image/png', data: pngBytes.toString('base64') });
    expect(JSON.parse(content[1]!.text!)).toMatchObject({ path: imgPath, mimeType: 'image/png', bytes: pngBytes.length });

    const logFile = join(workDir, 'app.log');
    writeFileSync(logFile, 'a\nb\nc\nd\ne\n', 'utf8');
    const tailRes = await client.callTool({ name: 'read_text_file', arguments: { path: logFile, tailLines: 2, includeLineNumbers: true } });
    expect(tailRes.isError).toBeFalsy();
    expect(JSON.parse(text(tailRes))).toMatchObject({ text: '4: d\n5: e', startLine: 4, endLine: 5 });

    const dirRes = await client.callTool({
      name: 'list_directory',
      arguments: { path: workDir, glob: '*.png', sortBy: 'size', descending: true },
    });
    expect(dirRes.isError).toBeFalsy();
    const entries = (JSON.parse(text(dirRes)) as { entries: Array<{ name: string }> }).entries;
    expect(entries.map((e) => e.name)).toEqual(['shot.png']);
  });

  test('MCP 経由で search_files(contextLines) と list_ports を呼べる', async () => {
    const ctxFile = join(workDir, 'ctx-sample.txt');
    writeFileSync(ctxFile, 'before1\ntarget_hit\nafter1\n', 'utf8');
    const searchRes = await client.callTool({
      name: 'search_files',
      arguments: { root: workDir, namePattern: 'ctx-sample.txt', contentRegex: 'target_hit', contextLines: 1 },
    });
    expect(searchRes.isError).toBeFalsy();
    const searchBody = JSON.parse(text(searchRes)) as {
      matches: Array<{ line: number; preview: string; before?: string[]; after?: string[] }>;
    };
    expect(searchBody.matches).toHaveLength(1);
    expect(searchBody.matches[0]).toMatchObject({
      line: 2,
      preview: 'target_hit',
      before: ['before1'],
      after: ['after1'],
    });

    const pubPort = (server.address() as AddressInfo).port;
    const portsRes = await client.callTool({
      name: 'list_ports',
      arguments: { port: pubPort },
    });
    expect(portsRes.isError).toBeFalsy();
    const portsBody = JSON.parse(text(portsRes)) as Array<{ localPort: number; pid: number }>;
    expect(portsBody.some((p) => p.localPort === pubPort && p.pid === process.pid)).toBe(true);
  });

  test('MCP 経由で start_job(waitSec)・get_job(offset)・list_directory(paths/maxDepth)・query_sqlite・write_text_files を呼べる', async () => {
    // start_job(waitSec) で 1 往復完了 + get_job(offset) で増分読み取り
    const oneShot = await client.callTool({
      name: 'start_job',
      arguments: { command: 'Write-Output "phase4_job_line1"; Write-Output "phase4_job_line2"', waitSec: 15 },
    });
    expect(oneShot.isError).toBeFalsy();
    const jobBody = JSON.parse(text(oneShot)) as { id: string; status: string; exitCode: number; outputTail: string; endedAt?: string; logBytes: number };
    expect(jobBody).toMatchObject({ status: 'exited', exitCode: 0 });
    expect(jobBody.endedAt).toBeTruthy();
    expect(jobBody.outputTail).toContain('phase4_job_line2');

    const inc = await client.callTool({ name: 'get_job', arguments: { jobId: jobBody.id, offset: 0, tailChars: 100 } });
    expect(inc.isError).toBeFalsy();
    const incBody = JSON.parse(text(inc)) as { nextOffset: number; logBytes: number; outputTail: string };
    expect(incBody.nextOffset).toBe(incBody.logBytes);
    expect(incBody.outputTail).toContain('phase4_job_line1');

    // write_text_files で複数ファイルを一括作成
    const batchDir = join(workDir, 'batch-write');
    const wf = await client.callTool({
      name: 'write_text_files',
      arguments: {
        files: [
          { path: join(batchDir, 'a.txt'), content: 'alpha', mode: 'create' },
          { path: join(batchDir, 'sub', 'b.txt'), content: 'beta', mode: 'create' },
        ],
      },
    });
    expect(wf.isError).toBeFalsy();
    expect(JSON.parse(text(wf)).files).toHaveLength(2);

    // list_directory(maxDepth) と list_directory(paths)
    const tree = await client.callTool({ name: 'list_directory', arguments: { path: batchDir, maxDepth: 3 } });
    expect(tree.isError).toBeFalsy();
    expect((JSON.parse(text(tree)) as { entries: Array<{ name: string }> }).entries.map((e) => e.name)).toContain(join('sub', 'b.txt'));

    const multiDir = await client.callTool({ name: 'list_directory', arguments: { paths: [batchDir, join(workDir, 'nonexistent')] } });
    expect(multiDir.isError).toBeFalsy();
    const multiBody = JSON.parse(text(multiDir)) as { results: Array<{ ok: boolean }> };
    expect(multiBody.results[0]!.ok).toBe(true);
    expect(multiBody.results[1]!.ok).toBe(false);

    // query_sqlite
    const dbPath = join(workDir, 'mcp-test.sqlite');
    const db = new DatabaseSync(dbPath);
    db.exec("CREATE TABLE kv (k TEXT, v INT); INSERT INTO kv VALUES ('x', 42);");
    db.close();
    const qRes = await client.callTool({ name: 'query_sqlite', arguments: { path: dbPath, sql: 'SELECT k, v FROM kv' } });
    expect(qRes.isError).toBeFalsy();
    expect(JSON.parse(text(qRes))).toMatchObject({ rowCount: 1, rows: [{ k: 'x', v: 42 }] });
  });

  test('一時停止中は isError（paused）、再開すると成功する', async () => {
    deps.state.setPaused(true);
    const r = await client.callTool({ name: 'get_system_info', arguments: {} });
    expect(r.isError).toBe(true);
    expect(text(r)).toContain('paused');
    deps.state.setPaused(false);
    expect((await client.callTool({ name: 'get_system_info', arguments: {} })).isError).toBeFalsy();
  });

  test('実行を始める前に tool_start を記録する（実行中でも記録が残っている）', async () => {
    const pending = client.callTool({ name: 'run_powershell', arguments: { command: 'Start-Sleep -Seconds 3; Write-Output gpb-start-marker' } });
    const dir = join(deps.dir, 'audit');
    const lines = () =>
      readdirSync(dir)
        .map((f) => readFileSync(join(dir, f), 'utf8'))
        .join('')
        .split('\n')
        .filter((l) => l.includes('gpb-start-marker'));
    let seen: string[] = [];
    const end = Date.now() + 2500;
    while (Date.now() < end) {
      seen = lines();
      if (seen.some((l) => l.includes('"event":"tool_start"'))) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    expect(seen.some((l) => l.includes('"event":"tool_start"') && l.includes('"tool":"run_powershell"'))).toBe(true);
    expect(seen.some((l) => l.includes('"event":"tool"'))).toBe(false);
    await pending;
    expect(lines().some((l) => l.includes('"event":"tool"'))).toBe(true);
  });

  test('list_jobs・get_job(filterRegex)・inspect_workspace を MCP 経由で呼べる', async () => {
    const wsDir = join(deps.dir, 'ws-int');
    mkdirSync(wsDir, { recursive: true });
    writeFileSync(join(wsDir, 'AGENTS.md'), '# Int Guide\n', 'utf8');

    const started = await client.callTool({
      name: 'start_job',
      arguments: {
        command: 'Write-Output "step 1 ok"; Write-Output "ERR_CODE_42: boom"; Write-Output "step 3 end"',
        cwd: wsDir,
        waitSec: 15,
      },
    });
    expect(started.isError).toBeFalsy();
    const jobId = (JSON.parse(text(started)) as { id: string }).id;

    const listed = await client.callTool({ name: 'list_jobs', arguments: { cwdPrefix: wsDir } });
    expect(listed.isError).toBeFalsy();
    const listedBody = JSON.parse(text(listed)) as { total: number; jobs: Array<{ id: string }> };
    expect(listedBody.total).toBe(1);
    expect(listedBody.jobs[0]!.id).toBe(jobId);

    const filtered = await client.callTool({
      name: 'get_job',
      arguments: { jobId, filterRegex: 'ERR_CODE_\\d+', contextLines: 1 },
    });
    expect(filtered.isError).toBeFalsy();
    const filteredBody = JSON.parse(text(filtered)) as { totalMatches: number; matches: Array<{ text: string; before?: string[] }> };
    expect(filteredBody.totalMatches).toBe(1);
    expect(filteredBody.matches[0]!.text).toContain('ERR_CODE_42');
    expect(filteredBody.matches[0]!.before?.[0]).toContain('step 1 ok');

    const wsRes = await client.callTool({ name: 'inspect_workspace', arguments: { path: wsDir } });
    expect(wsRes.isError).toBeFalsy();
    const wsBody = JSON.parse(text(wsRes)) as {
      guides: Array<{ name: string }>;
      jobs: { recent: Array<{ id: string }> };
    };
    expect(wsBody.guides.map((g) => g.name)).toEqual(['AGENTS.md']);
    expect(wsBody.jobs.recent.map((j) => j.id)).toContain(jobId);
  });

  test('記録に tool=get_system_info の行があり、アクセストークンの平文を含まない', async () => {
    const dir = join(deps.dir, 'audit');
    const all = readdirSync(dir).map((f) => readFileSync(join(dir, f), 'utf8')).join('');
    expect(all).toContain('"tool":"get_system_info"');
    expect(all).toContain('"resultChars":');
    expect(all).toContain('"event":"mcp_rpc"');
    expect(all).toContain('initialize');
    expect(all).toContain('tools/list');
    expect(all).not.toContain(token);
  });
});

describe('ツールプロファイル・disabledTools・未登録ツール監査ログ・workspace-only instructions', () => {
  test('read-only (14) / files-only (18) / full (21) と disabledTools の件数・instructions 制御', async () => {
    const dir = tempDir('gpb-mcp-prof-');
    const ws = join(dir, 'ws');
    mkdirSync(ws, { recursive: true });
    const skillsDir = join(ws, 'skills');
    mkdirSync(join(skillsDir, 'my-ws-development'), { recursive: true });
    writeFileSync(join(skillsDir, 'my-ws-development', 'SKILL.md'), '---\nname: my-ws-development\ndescription: Dev\n---\n');

    const env = { home: join(dir, 'h'), appData: join(dir, 'a'), localAppData: join(dir, 'l'), dataDir: dir };
    const baseCfg = makeConfigV2(dir, {
      workspaces: [{ name: 'my-ws', path: ws }],
    });

    expect(resolveEnabledTools({ ...baseCfg, security: { ...baseCfg.security, toolProfile: 'read-only', disabledTools: [] } }).size).toBe(14);
    expect(resolveEnabledTools({ ...baseCfg, security: { ...baseCfg.security, toolProfile: 'files-only', disabledTools: [] } }).size).toBe(18);
    expect(
      resolveEnabledTools({
        ...baseCfg,
        security: { ...baseCfg.security, toolProfile: 'full', allowShellInWorkspaceOnly: true, disabledTools: [] },
      }).size,
    ).toBe(21);

    // files-only + disabledTools: ['list_skills'] → 17 ツール、USERPROFILE とスキル一覧が instructions に出ない
    const v2Cfg = makeConfigV2(dir, {
      security: {
        accessMode: 'workspace-only',
        toolProfile: 'files-only',
        disabledTools: ['list_skills'],
        extraDeniedPaths: [],
        extraDeniedPatterns: [],
      },
      workspaces: [{ name: 'my-ws', path: ws }],
    });
    const policy = new AccessPolicy(() => v2Cfg, env);
    const localDeps = makeDeps();
    const localCtx: ToolContext = {
      cfg: v2Cfg,
      getConfig: () => v2Cfg,
      deny: defaultDenyRules(env, []),
      accessPolicy: policy,
      shellEnabled: false,
      skills: new SkillCatalog(() => [{ dir: skillsDir, source: 'workspace:my-ws', layout: 'direct' }], policy),
      jobs: new JobManager(join(dir, 'jobs')),
      audit: localDeps.audit,
      state: localDeps.state,
      changeSem: new Semaphore(2),
    };
    const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
    await createMcpServer(localCtx, { tokenId: 'prof' }).connect(serverSide);
    const profClient = new Client({ name: 'prof-test', version: '0.0.0' });
    await profClient.connect(clientSide);
    try {
      const { tools } = await profClient.listTools();
      expect(tools).toHaveLength(17);
      expect(tools.some((t) => t.name === 'run_powershell')).toBe(false);
      expect(tools.some((t) => t.name === 'list_skills')).toBe(false);
      const instr = profClient.getInstructions() ?? '';
      expect(instr).not.toContain('USERPROFILE');
      expect(instr).not.toContain('my-ws-development');
      expect(instr).toContain(ws);
    } finally {
      await profClient.close();
    }

    // HTTP 経由で無効化ツールを呼ぶとエラーになり、mcp_rpc (tool_disabled) が監査ログへ残る
    const localApp = createPublicApp(localDeps, createMcpRouter({ cfg: v2Cfg, tokens: localDeps.tokens, ctx: localCtx }));
    let localServer!: Server;
    await new Promise<void>((resolve) => {
      localServer = localApp.listen(0, '127.0.0.1', () => resolve());
    });
    try {
      const localUrl = `http://127.0.0.1:${(localServer.address() as AddressInfo).port}`;
      const code = localDeps.tokens.issueAuthCode({
        clientId: TEST_CLIENT_ID,
        redirectUri: REDIRECT,
        codeChallenge: CHALLENGE,
        scope: 'pc',
      });
      const tokRes = localDeps.tokens.exchangeAuthCode({
        code,
        clientId: TEST_CLIENT_ID,
        redirectUri: REDIRECT,
        codeVerifier: VERIFIER,
      });
      const rpcRes = await fetch(`${localUrl}/mcp`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          Authorization: `Bearer ${tokRes.access_token}`,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'run_powershell', arguments: { command: 'Write-Output nope' } },
        }),
      });
      const body = (await rpcRes.json()) as { error?: unknown; result?: { isError?: boolean } };
      expect(Boolean(body.error) || Boolean(body.result?.isError)).toBe(true);
      const auditDir = join(localDeps.dir, 'audit');
      const allAudit = readdirSync(auditDir)
        .map((f) => readFileSync(join(auditDir, f), 'utf8'))
        .join('');
      expect(allAudit).toContain('"event":"mcp_rpc"');
      expect(allAudit).toContain('"tool":"run_powershell"');
      expect(allAudit).toContain('"detail":"tool_disabled"');
    } finally {
      await new Promise((r) => localServer.close(r));
    }
  });
});
