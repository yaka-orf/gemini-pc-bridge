import { existsSync, mkdirSync, readFileSync, utimesSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, expect, test } from 'vitest';
import { AccessPolicy } from '../../src/security/access-policy.js';
import { DeniedError } from '../../src/security/deny.js';
import { clampJobWaitSec, getProcessStartTime, getProcessStartTimeAsync, JobManager, MAX_JOB_WAIT_SEC } from '../../src/tools/jobs.js';
import { killTree, spawnPowerShell } from '../../src/tools/powershell.js';
import { BusyError } from '../../src/util/limits.js';
import { makeConfigV2, tempDir } from '../helpers.js';

const managers: JobManager[] = [];
function makeManager(max?: number) {
  const m = new JobManager(join(tempDir('gpb-jobs-'), 'jobs'), max);
  managers.push(m);
  return m;
}
afterEach(async () => {
  for (const m of managers.splice(0)) for (const j of m.list()) if (j.status === 'running') await m.stop(j.id);
});

async function waitFor(fn: () => boolean, ms = 15000) {
  const end = Date.now() + ms;
  while (!fn()) {
    if (Date.now() > end) throw new Error('timeout');
    await new Promise((r) => setTimeout(r, 100));
  }
}

test('開始 → 終了で exited と exitCode 0、出力に a と b を含む', async () => {
  const m = makeManager();
  const job = m.start('Write-Output a; Start-Sleep -Milliseconds 500; Write-Output b');
  expect(job.status).toBe('running');
  expect(job.id).toMatch(/^[A-Za-z0-9_-]+$/);
  await waitFor(() => m.get(job.id)!.status !== 'running');
  const done = m.get(job.id)!;
  expect(done).toMatchObject({ status: 'exited', exitCode: 0 });
  expect(done.outputTail).toContain('a');
  expect(done.outputTail).toContain('b');
});

test('切り離された孫プロセスがパイプを握っていても、本体が終われば exited になる', async () => {
  const m = makeManager();
  const job = m.start("Start-Process ping -ArgumentList '-n','20','127.0.0.1' -NoNewWindow; Write-Output started");
  await waitFor(() => m.get(job.id)!.status !== 'running', 8000);
  expect(m.get(job.id)).toMatchObject({ status: 'exited', exitCode: 0 });
});

test('stop で stopped になる', async () => {
  const m = makeManager();
  const job = m.start('Start-Sleep -Seconds 60');
  const stopped = await m.stop(job.id);
  expect(stopped!.status).toBe('stopped');
  expect(m.get(job.id)!.status).toBe('stopped');
});

test('実行中が上限に達すると BusyError', async () => {
  const m = makeManager(2);
  m.start('Start-Sleep -Seconds 60');
  m.start('Start-Sleep -Seconds 60');
  expect(() => m.start('Start-Sleep -Seconds 60')).toThrow(BusyError);
});

test('未知の id は null', async () => {
  const m = makeManager();
  expect(m.get('nope')).toBeNull();
  expect(await m.stop('nope')).toBeNull();
});

test('cleanup は 7 日より古いログを消す', () => {
  const m = makeManager();
  const dir = (m as unknown as { jobsDir: string }).jobsDir;
  mkdirSync(dir, { recursive: true });
  const oldLog = join(dir, 'old.log');
  const newLog = join(dir, 'new.log');
  writeFileSync(oldLog, 'x');
  writeFileSync(newLog, 'y');
  const eightDaysAgo = new Date(Date.now() - 8 * 86_400_000);
  utimesSync(oldLog, eightDaysAgo, eightDaysAgo);
  expect(m.cleanup()).toBe(1);
  expect(existsSync(oldLog)).toBe(false);
  expect(existsSync(newLog)).toBe(true);
});

test('ジョブのメタデータは永続化され、別インスタンスでも復元される（running は stopped に補正）', async () => {
  const dir = join(tempDir('gpb-jobs-persist-'), 'jobs');
  const m1 = new JobManager(dir);
  managers.push(m1);
  const job = m1.start('Write-Output persisted_ok');
  await waitFor(() => m1.get(job.id)!.status === 'exited');

  writeFileSync(
    join(dir, 'stalejob.json'),
    JSON.stringify({ id: 'stalejob', command: 'Start-Sleep 99', cwd: dir, startedAt: new Date().toISOString(), status: 'running', exitCode: null }),
  );
  writeFileSync(join(dir, 'stalejob.log'), 'partial output\n');

  const m2 = new JobManager(dir);
  managers.push(m2);
  const restored = m2.get(job.id);
  expect(restored).toMatchObject({ id: job.id, status: 'exited', exitCode: 0 });
  expect(restored!.outputTail).toContain('persisted_ok');
  expect(m2.get('stalejob')).toMatchObject({ id: 'stalejob', status: 'stopped', exitCode: null });
  expect(m2.list().map((j) => j.id)).toContain(job.id);
});

test('wait はジョブ完了まで待機し、タイムアウト時は running のまま返す', async () => {
  const m = makeManager();
  const fast = m.start('Start-Sleep -Milliseconds 300; Write-Output done_fast');
  const rFast = await m.wait(fast.id, 10);
  expect(rFast).toMatchObject({ status: 'exited', exitCode: 0 });
  expect(rFast!.outputTail).toContain('done_fast');

  const slow = m.start('Start-Sleep -Seconds 30');
  const rSlow = await m.wait(slow.id, 1);
  expect(rSlow!.status).toBe('running');
});

test('stopAll で実行中ジョブが停止し、pid と pidStartTime が保存される', async () => {
  const dir = join(tempDir('gpb-jobs-stopall-'), 'jobs');
  const m = new JobManager(dir);
  managers.push(m);
  const job = m.start('Start-Sleep -Seconds 60');
  expect(job.pid).toBeTypeOf('number');
  // 開始時刻は start のあと、バックグラウンドで記録される。
  await waitFor(() => typeof m.get(job.id)!.pidStartTime === 'string');
  expect(getProcessStartTime(job.pid!)).toBe(m.get(job.id)!.pidStartTime);

  await m.stopAll();
  expect(m.get(job.id)!.status).toBe('stopped');
  expect(getProcessStartTime(job.pid!)).toBeNull();
  const saved = JSON.parse(readFileSync(join(dir, `${job.id}.json`), 'utf8')) as { status: string };
  expect(saved.status).toBe('stopped');
});

test('異常終了後に新しい JobManager が生きている孤児ジョブを認識し、stop で止められる', async () => {
  const dir = join(tempDir('gpb-jobs-orphan-'), 'jobs');
  mkdirSync(dir, { recursive: true });
  const child = spawnPowerShell('Start-Sleep -Seconds 60', dir);
  const pid = child.pid!;
  const startTime = getProcessStartTime(pid);
  expect(startTime).toBeTruthy();

  writeFileSync(
    join(dir, 'orphan1.json'),
    JSON.stringify({
      id: 'orphan1',
      command: 'Start-Sleep -Seconds 60',
      cwd: dir,
      startedAt: new Date().toISOString(),
      status: 'running',
      exitCode: null,
      pid,
      pidStartTime: startTime,
    }),
  );
  writeFileSync(join(dir, 'orphan1.log'), 'before restart\n');

  try {
    const m = new JobManager(dir);
    managers.push(m);
    const info = m.get('orphan1');
    expect(info).toMatchObject({ id: 'orphan1', status: 'running', orphaned: true, pid });
    expect(info!.note).toContain('output is no longer being recorded');

    const stopped = await m.stop('orphan1');
    expect(stopped!.status).toBe('stopped');
    expect(getProcessStartTime(pid)).toBeNull();
  } finally {
    if (getProcessStartTime(pid) !== null) killTree(pid);
  }
});

test('PID が一致しても開始時刻が違えば止めずに stopped にする', () => {
  const dir = join(tempDir('gpb-jobs-pidreuse-'), 'jobs');
  mkdirSync(dir, { recursive: true });
  const child = spawnPowerShell('Start-Sleep -Seconds 60', dir);
  const pid = child.pid!;
  expect(getProcessStartTime(pid)).toBeTruthy();

  writeFileSync(
    join(dir, 'reused.json'),
    JSON.stringify({
      id: 'reused',
      command: 'Start-Sleep -Seconds 60',
      cwd: dir,
      startedAt: new Date().toISOString(),
      status: 'running',
      exitCode: null,
      pid,
      pidStartTime: '1999-01-01T00:00:00.0000000Z',
    }),
  );

  try {
    const m = new JobManager(dir);
    managers.push(m);
    expect(m.get('reused')).toMatchObject({ id: 'reused', status: 'stopped', exitCode: null });
    expect(getProcessStartTime(pid)).not.toBeNull();
  } finally {
    killTree(pid);
  }
});

test('存在しない cwd で start すると明確なエラーになり、ジョブも登録されない', () => {
  const m = makeManager();
  const missing = join(tempDir('gpb-jobs-missing-'), 'nope');
  expect(() => m.start('Write-Output hi', missing)).toThrow(/working directory does not exist/i);
  expect(m.list()).toHaveLength(0);
});

test('ジョブ内のネイティブコマンドが非ゼロ終了したとき、その exitCode が記録される', async () => {
  const m = makeManager();
  const job = m.start('cmd /c "exit 4"');
  const done = await m.wait(job.id, 15);
  expect(done).toMatchObject({ status: 'exited', exitCode: 4 });
});

test('start はプロセスの開始時刻の取得を待たずに戻る（ブリッジ全体を止めない）', async () => {
  const m = makeManager();
  const t0 = performance.now();
  const job = m.start('Start-Sleep -Seconds 20');
  const elapsed = performance.now() - t0;
  expect(elapsed).toBeLessThan(150);
  // 開始時刻はあとから記録され、再起動後の孤児判定に使える。
  const metaPath = join((m as unknown as { jobsDir: string }).jobsDir, `${job.id}.json`);
  await waitFor(() => existsSync(metaPath) && typeof JSON.parse(readFileSync(metaPath, 'utf8')).pidStartTime === 'string');
  const meta = JSON.parse(readFileSync(metaPath, 'utf8'));
  expect(meta.pidStartTime).toBe(getProcessStartTime(job.pid!));
  expect(m.get(job.id)).toMatchObject({ status: 'running' });
});

test('getProcessStartTimeAsync は同期版と同じ値を返し、存在しない PID には null', async () => {
  expect(await getProcessStartTimeAsync(process.pid)).toBe(getProcessStartTime(process.pid));
  expect(await getProcessStartTimeAsync(0)).toBeNull();
});

test('ジョブでも、途中の失敗のあとに最後のコマンドが成功すれば exitCode 0', async () => {
  const m = makeManager();
  const job = m.start('cmd /c "exit 4"; Write-Output finished');
  const done = await m.wait(job.id, 15);
  expect(done).toMatchObject({ status: 'exited', exitCode: 0 });
});

test('clampJobWaitSec は waitSec を 0〜MAX_JOB_WAIT_SEC (50) に丸める', () => {
  expect(MAX_JOB_WAIT_SEC).toBe(50);
  expect(clampJobWaitSec(-5)).toBe(0);
  expect(clampJobWaitSec(45)).toBe(45);
  expect(clampJobWaitSec(120)).toBe(50);
});

test('終了したジョブは endedAt・durationMs・logBytes を持ち、永続化後も復元される', async () => {
  const dir = join(tempDir('gpb-jobs-meta-'), 'jobs');
  const m1 = new JobManager(dir);
  managers.push(m1);
  const job = m1.start('Write-Output "meta_ok"');
  expect(typeof job.durationMs).toBe('number');
  expect(job.durationMs).toBeGreaterThanOrEqual(0);
  expect(typeof job.logBytes).toBe('number');

  const done = await m1.wait(job.id, 15);
  expect(done!.status).toBe('exited');
  expect(done!.endedAt).toBeTruthy();
  expect(done!.durationMs).toBeGreaterThanOrEqual(0);
  expect(done!.logBytes).toBeGreaterThan(0);

  const m2 = new JobManager(dir);
  managers.push(m2);
  const restored = m2.get(job.id)!;
  expect(restored.endedAt).toBe(done!.endedAt);
  expect(restored.durationMs).toBe(done!.durationMs);
  expect(restored.logBytes).toBe(done!.logBytes);
});

test('get(id, { offset, maxChars }) で UTF-8 日本語ログを文字化けなく増分取得できる', async () => {
  const dir = join(tempDir('gpb-jobs-offset-'), 'jobs');
  mkdirSync(dir, { recursive: true });
  const content = '一行目あいう\n二行目かきく\n三行目さしす\n';
  writeFileSync(
    join(dir, 'off1.json'),
    JSON.stringify({
      id: 'off1',
      command: 'echo',
      cwd: dir,
      startedAt: '2026-12-13T00:00:00.000Z',
      endedAt: '2026-12-13T00:00:05.000Z',
      status: 'exited',
      exitCode: 0,
    }),
  );
  writeFileSync(join(dir, 'off1.log'), content, 'utf8');

  const m = new JobManager(dir);
  managers.push(m);

  let offset = 0;
  let assembled = '';
  for (let i = 0; i < 10; i++) {
    const chunk = m.get('off1', { offset, maxChars: 8 })!;
    expect(chunk.logBytes).toBe(Buffer.byteLength(content, 'utf8'));
    expect(chunk.durationMs).toBe(5000);
    expect(chunk.outputTail).not.toContain('\uFFFD');
    assembled += chunk.outputTail;
    expect(typeof chunk.nextOffset).toBe('number');
    offset = chunk.nextOffset!;
    if (!chunk.hasMoreOutput) break;
  }
  expect(assembled).toBe(content);
  expect(offset).toBe(Buffer.byteLength(content, 'utf8'));

  // 末尾を超えたオフセットでも安全に空文字を返す
  const atEnd = m.get('off1', { offset: 999999, maxChars: 100 })!;
  expect(atEnd.outputTail).toBe('');
  expect(atEnd.nextOffset).toBe(Buffer.byteLength(content, 'utf8'));
  expect(atEnd.hasMoreOutput).toBe(false);
});

test('listSummaries は running 優先・開始降順で並び、status / cwdPrefix / limit フィルタと AccessPolicy 隔離が効く', async () => {
  const base = tempDir('gpb-jobs-listsum-');
  const dir = join(base, 'jobs');
  mkdirSync(dir, { recursive: true });
  const repoA = join(base, 'repoA');
  const repoASub = join(repoA, 'sub');
  const repoAB = join(base, 'repoAB');
  mkdirSync(repoASub, { recursive: true });
  mkdirSync(repoAB, { recursive: true });

  writeFileSync(
    join(dir, 'j1.json'),
    JSON.stringify({
      id: 'j1',
      command: 'echo old',
      cwd: repoA,
      startedAt: '2026-12-13T00:00:00.000Z',
      endedAt: '2026-12-13T00:00:05.000Z',
      status: 'exited',
      exitCode: 0,
    }),
  );
  writeFileSync(join(dir, 'j1.log'), 'old log\n');

  writeFileSync(
    join(dir, 'j2.json'),
    JSON.stringify({
      id: 'j2',
      command: 'x'.repeat(700),
      cwd: repoASub,
      startedAt: '2026-12-14T00:00:00.000Z',
      endedAt: '2026-12-14T00:00:10.000Z',
      status: 'stopped',
      exitCode: null,
    }),
  );
  writeFileSync(join(dir, 'j2.log'), 'stopped log\n');

  writeFileSync(
    join(dir, 'j3.json'),
    JSON.stringify({
      id: 'j3',
      command: 'echo other',
      cwd: repoAB,
      startedAt: '2026-12-14T01:00:00.000Z',
      endedAt: '2026-12-14T01:00:02.000Z',
      status: 'exited',
      exitCode: 1,
    }),
  );
  writeFileSync(join(dir, 'j3.log'), 'other log\n');

  const m = new JobManager(dir);
  managers.push(m);
  const runningJob = m.start('Start-Sleep -Seconds 30', repoA);

  const all = m.listSummaries();
  expect(all.total).toBe(4);
  expect(all.running).toBe(1);
  expect(all.jobs[0]!.id).toBe(runningJob.id);
  expect(all.jobs[1]!.id).toBe('j3');
  expect(all.jobs[2]!.id).toBe('j2');
  expect(all.jobs[3]!.id).toBe('j1');
  expect('outputTail' in all.jobs[0]!).toBe(false);
  expect(all.jobs[2]!.command.length).toBeLessThanOrEqual(501);
  expect(all.jobs[2]!.command.endsWith('…')).toBe(true);

  const inRepoA = m.listSummaries({ cwdPrefix: repoA.toUpperCase() });
  expect(inRepoA.total).toBe(3);
  expect(inRepoA.jobs.map((j) => j.id)).not.toContain('j3');

  // workspace-only AccessPolicy では許可ワークスペース外のジョブを除外・拒否する
  const wsCfg = makeConfigV2(base, {
    security: {
      accessMode: 'workspace-only',
      toolProfile: 'full',
      allowShellInWorkspaceOnly: true,
      disabledTools: [],
      extraDeniedPaths: [],
      extraDeniedPatterns: [],
    },
    workspaces: [{ name: 'repoA', path: repoA }],
  });
  const wsPolicy = new AccessPolicy(() => wsCfg, {
    home: join(base, 'h'),
    appData: join(base, 'a'),
    localAppData: join(base, 'l'),
    dataDir: base,
  });

  const scoped = m.listSummaries({}, wsPolicy);
  expect(scoped.total).toBe(3);
  expect(scoped.jobs.map((j) => j.id)).not.toContain('j3');
  expect(m.list(wsPolicy).map((j) => j.id)).not.toContain('j3');
  expect(() => m.listSummaries({ cwdPrefix: repoAB }, wsPolicy)).toThrow(DeniedError);
  expect(() => m.get('j3', 1000, wsPolicy)).toThrow(DeniedError);
  expect(m.get('j1', 1000, wsPolicy)?.id).toBe('j1');
});

test('wait(id, 0, { filterRegex, contextLines, maxMatches }) と headChars でログ抽出・先頭末尾取得ができる', async () => {
  const dir = join(tempDir('gpb-jobs-filter-'), 'jobs');
  mkdirSync(dir, { recursive: true });
  const lines = [
    'HEADER_START_MARKER',
    'line 2: compiling a.ts',
    'line 3: ERROR TS2304: Cannot find name foo',
    'line 4:   at src/a.ts:10',
    'line 5: ' + 'x'.repeat(1500),
    'line 6: error TS2345: Argument mismatch',
    'line 7:   at src/b.ts:20',
    'FOOTER_END_MARKER',
  ];
  writeFileSync(
    join(dir, 'flt1.json'),
    JSON.stringify({
      id: 'flt1',
      command: 'npm run typecheck',
      cwd: dir,
      startedAt: '2026-12-14T00:00:00.000Z',
      endedAt: '2026-12-14T00:00:02.000Z',
      status: 'exited',
      exitCode: 1,
    }),
  );
  writeFileSync(join(dir, 'flt1.log'), lines.join('\n') + '\n', 'utf8');

  const m = new JobManager(dir);
  managers.push(m);

  const res = (await m.wait('flt1', 0, { filterRegex: 'error TS\\d+', contextLines: 1, maxMatches: 1 }))!;
  expect(res.outputTail).toBe('');
  expect(res.totalMatches).toBe(2);
  expect(res.truncatedMatches).toBe(true);
  expect(res.matches).toHaveLength(1);
  expect(res.matches![0]).toEqual({
    line: 3,
    text: 'line 3: ERROR TS2304: Cannot find name foo',
    before: ['line 2: compiling a.ts'],
    after: ['line 4:   at src/a.ts:10'],
  });

  const ht = m.get('flt1', { headChars: 100, tailChars: 100 })!;
  expect(ht.outputHead?.startsWith('HEADER_START_MARKER')).toBe(true);
  expect(ht.outputTail).toContain('FOOTER_END_MARKER');
  expect(ht.outputTail).not.toContain('HEADER_START_MARKER');

  await expect(m.wait('flt1', 0, { filterRegex: '[invalid' })).rejects.toThrow(/invalid filterRegex/);
  await expect(m.wait('flt1', 0, { filterRegex: 'err', offset: 0 })).rejects.toThrow();
  expect(() => m.get('flt1', { headChars: 100, offset: 0 })).toThrow();
});

test('filterRegex の照合が時間内に終わらなければ打ち切ってエラーにする（ブリッジを止めない）', async () => {
  const dir = join(tempDir('gpb-jobs-redos-'), 'jobs');
  mkdirSync(dir, { recursive: true });
  writeFileSync(
    join(dir, 'slow1.json'),
    JSON.stringify({
      id: 'slow1',
      command: 'echo',
      cwd: dir,
      startedAt: '2026-12-14T00:00:00.000Z',
      endedAt: '2026-12-14T00:00:01.000Z',
      status: 'exited',
      exitCode: 0,
    }),
  );
  // (a+)+$ backtracks exponentially on a run of 'a' that ends in another character.
  writeFileSync(join(dir, 'slow1.log'), Array.from({ length: 4 }, () => 'a'.repeat(27) + '!').join('\n') + '\n', 'utf8');

  const m = new JobManager(dir, 5, { filterTimeoutMs: 300 });
  managers.push(m);

  const started = Date.now();
  await expect(m.wait('slow1', 0, { filterRegex: '(a+)+$' })).rejects.toThrow(/filterRegex did not finish/);
  expect(Date.now() - started).toBeLessThan(2000);

  // The log can still be read and filtered afterwards.
  const ok = (await m.wait('slow1', 0, { filterRegex: '!$' }))!;
  expect(ok.totalMatches).toBe(4);
});
