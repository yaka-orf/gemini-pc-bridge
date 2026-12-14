import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, test } from 'vitest';
import { AuditLog } from '../src/audit.js';
import { tempDir } from './helpers.js';

test('ローカル日付のファイルに JSON 行を追記し、長い文字列は 2000 文字に切り詰める', () => {
  const dir = tempDir('gpb-audit-');
  const fixed = new Date(2026, 11, 6, 23, 30, 0); // ローカル時刻 2026-12-06
  const log = new AuditLog(dir, () => fixed);
  log.append({ listener: 'public', event: 'tool', tool: 'run_powershell', args: { command: 'x'.repeat(5000) }, ok: true });
  log.append({ listener: 'cli', event: 'pause' });
  const lines = readFileSync(join(dir, '2026-12-06.jsonl'), 'utf8').trim().split('\n');
  expect(lines).toHaveLength(2);
  const first = JSON.parse(lines[0]);
  expect(first).toMatchObject({ listener: 'public', event: 'tool', tool: 'run_powershell', ok: true });
  expect(first.ts).toBe(fixed.toISOString());
  expect(first.args.command.length).toBeLessThanOrEqual(2000 + 30);
  expect(first.args.command).toContain('[truncated');
});

test('readRecent は今日と前日の記録を新しい順で最大 50 件返し、tool_start+tool の組を 1 行にまとめる', () => {
  const dir = tempDir('gpb-audit-recent-');
  let now = new Date(2026, 11, 6, 12, 0, 0);
  const log = new AuditLog(dir, () => now);
  // 2 日前は読まない
  writeFileSync(join(dir, '2026-12-04.jsonl'), JSON.stringify({ ts: '2026-12-04T01:00:00.000Z', listener: 'cli', event: 'old' }) + '\n');
  // 前日
  writeFileSync(
    join(dir, '2026-12-05.jsonl'),
    [
      JSON.stringify({ ts: '2026-12-05T10:00:00.000Z', listener: 'public', event: 'tool_start', tokenId: 't1', tool: 'read_text_file', args: { path: 'C:\\a.txt' } }),
      JSON.stringify({ ts: '2026-12-05T10:00:01.000Z', listener: 'public', event: 'tool', tokenId: 't1', tool: 'read_text_file', args: { path: 'C:\\a.txt' }, ok: true, durationMs: 12 }),
    ].join('\n') + '\n',
  );
  // 今日（ペアにならない tool_start も 1 件残す）
  for (let i = 0; i < 55; i++) {
    now = new Date(2026, 11, 6, 12, 0, i);
    log.append({ listener: 'cli', event: `ev_${i}`, ok: true });
  }
  now = new Date(2026, 11, 6, 12, 1, 0);
  log.append({ listener: 'public', event: 'tool_start', tokenId: 't2', tool: 'run_powershell', args: { command: 'Start-Sleep 5' } });

  const recent = log.readRecent(50);
  expect(recent).toHaveLength(50);
  expect(recent[0]).toMatchObject({ event: 'tool_start', tool: 'run_powershell' });
  expect(recent[1]).toMatchObject({ event: 'ev_54' });
  expect(recent.some((e) => e.event === 'old')).toBe(false);

  // 件数上限を大きくして前日の折りたたみも確認
  const all = log.readRecent(100);
  const readFileEvents = all.filter((e) => e.tool === 'read_text_file');
  expect(readFileEvents).toHaveLength(1);
  expect(readFileEvents[0]!.event).toBe('tool');
});

test('cleanup は保持日数を超えた古い日次ログだけを削除する', () => {
  const dir = tempDir('gpb-audit-cleanup-');
  const now = new Date(2026, 11, 6, 12, 0, 0); // 2026-12-06
  const log = new AuditLog(dir, () => now);
  writeFileSync(join(dir, '2026-10-01.jsonl'), '{}\n');
  writeFileSync(join(dir, '2026-11-05.jsonl'), '{}\n'); // 31日前 -> 削除
  writeFileSync(join(dir, '2026-11-06.jsonl'), '{}\n'); // 30日前 -> 保持
  writeFileSync(join(dir, '2026-12-06.jsonl'), '{}\n'); // 当日 -> 保持
  writeFileSync(join(dir, 'notes.txt'), 'keep\n'); // 対象外 -> 保持

  expect(log.cleanup(30)).toBe(2);
  expect(readFileSync(join(dir, '2026-11-06.jsonl'), 'utf8')).toBe('{}\n');
  expect(readFileSync(join(dir, '2026-12-06.jsonl'), 'utf8')).toBe('{}\n');
  expect(readFileSync(join(dir, 'notes.txt'), 'utf8')).toBe('keep\n');
});

test('readRecent は onlyErrors と query でフィルタしたあとに limit 件を返す', () => {
  const dir = tempDir('gpb-audit-filter-');
  let sec = 0;
  const log = new AuditLog(dir, () => new Date(2026, 11, 6, 12, 0, sec++));
  log.append({ listener: 'public', event: 'tool', tool: 'edit_text_file', ok: false, detail: 'oldText not found', args: { path: 'D:\\a.ts' } });
  log.append({ listener: 'public', event: 'tool', tool: 'run_powershell', ok: true, exitCode: 1, args: { command: 'npm test' } });
  for (let i = 0; i < 60; i++) {
    log.append({ listener: 'public', event: 'tool', tool: 'read_text_file', ok: true, args: { path: `D:\\ok_${i}.ts` } });
  }

  // 正常ログが 60 件続いたあとでも onlyErrors で古いエラー 2 件を拾える
  const errs = log.readRecent({ limit: 10, onlyErrors: true });
  expect(errs).toHaveLength(2);
  expect(errs[0]).toMatchObject({ tool: 'run_powershell', exitCode: 1 });
  expect(errs[1]).toMatchObject({ tool: 'edit_text_file', ok: false });

  // query は tool / detail / args に対し大小非区別で部分一致
  const byTool = log.readRecent({ limit: 10, query: 'EDIT_TEXT' });
  expect(byTool).toHaveLength(1);
  expect(byTool[0]!.detail).toBe('oldText not found');

  const byArgs = log.readRecent({ limit: 10, query: 'npm test' });
  expect(byArgs).toHaveLength(1);
  expect(byArgs[0]!.tool).toBe('run_powershell');

  const combined = log.readRecent({ limit: 10, onlyErrors: true, query: 'oldtext' });
  expect(combined).toHaveLength(1);
  expect(combined[0]!.tool).toBe('edit_text_file');
});

test('readRecent は callId があれば並列呼び出しの終了順が入れ替わっても正しく対応付ける', () => {
  const dir = tempDir('gpb-audit-callid-');
  let sec = 0;
  const log = new AuditLog(dir, () => new Date(2026, 11, 6, 12, 0, sec++));
  log.append({ listener: 'public', event: 'tool_start', callId: 'c1', tokenId: 't1', tool: 'read_text_file', args: { path: 'D:\\1.ts' } });
  log.append({ listener: 'public', event: 'tool_start', callId: 'c2', tokenId: 't1', tool: 'read_text_file', args: { path: 'D:\\2.ts' } });
  log.append({ listener: 'public', event: 'tool', callId: 'c1', tokenId: 't1', tool: 'read_text_file', args: { path: 'D:\\1.ts' }, ok: true });

  const recent = log.readRecent(10);
  expect(recent).toHaveLength(2);
  expect(recent[0]).toMatchObject({ event: 'tool', callId: 'c1' });
  expect(recent[1]).toMatchObject({ event: 'tool_start', callId: 'c2' });
});

test('readRecent は大量の tool_start+tool ペア（2000 件）を O(N) で高速に折りたたみ、resultChars/truncated を保持する', () => {
  const dir = tempDir('gpb-audit-perf-');
  const base = new Date(2026, 11, 6, 12, 0, 0);
  const log = new AuditLog(dir, () => base);
  const lines: string[] = [];
  for (let i = 0; i < 2000; i++) {
    const cid = `c${i}`;
    lines.push(JSON.stringify({ ts: base.toISOString(), listener: 'public', event: 'tool_start', callId: cid, tokenId: 't1', tool: 'read_text_file' }));
    lines.push(
      JSON.stringify({
        ts: base.toISOString(),
        listener: 'public',
        event: 'tool',
        callId: cid,
        tokenId: 't1',
        tool: 'read_text_file',
        ok: true,
        resultChars: 100 + i,
        ...(i === 1999 ? { truncated: true } : {}),
      }),
    );
  }
  writeFileSync(join(dir, '2026-12-06.jsonl'), lines.join('\n') + '\n', 'utf8');

  const t0 = performance.now();
  const recent = log.readRecent(50);
  const elapsed = performance.now() - t0;
  expect(recent).toHaveLength(50);
  expect(recent[0]).toMatchObject({ callId: 'c1999', resultChars: 2099, truncated: true });
  expect(recent.every((e) => e.event === 'tool')).toBe(true);
  expect(elapsed).toBeLessThan(500);
});

test('readRecent は onlyChanges で変更系ツール（CHANGE_TOOL_NAMES）のみを抽出できる', () => {
  const dir = tempDir('gpb-audit-changes-');
  let sec = 0;
  const log = new AuditLog(dir, () => new Date(2026, 11, 14, 12, 0, sec++));
  log.append({ listener: 'public', event: 'tool', tool: 'read_text_file', ok: true, args: { path: 'D:\\a.ts' } });
  log.append({ listener: 'public', event: 'tool', tool: 'write_text_file', ok: true, args: { path: 'D:\\b.ts' } });
  log.append({ listener: 'public', event: 'mcp_rpc', ok: true, detail: 'initialize' });
  log.append({ listener: 'public', event: 'tool', tool: 'list_jobs', ok: true });
  log.append({ listener: 'public', event: 'tool', tool: 'run_powershell', ok: true, exitCode: 0, args: { command: 'npm test' } });

  const changes = log.readRecent({ limit: 10, onlyChanges: true });
  expect(changes.map((e) => e.tool)).toEqual(['run_powershell', 'write_text_file']);
});
