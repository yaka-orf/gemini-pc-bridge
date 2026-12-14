import { mkdirSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { beforeAll, describe, expect, test } from 'vitest';
import { DeniedError, defaultDenyRules } from '../../src/security/deny.js';
import {
  BinaryFileError,
  FileTooLargeError,
  listDirectories,
  listDirectory,
  readTextFile,
  readTextFiles,
  readTextFilesFromRoot,
  searchFiles,
} from '../../src/tools/files-read.js';
import { tempDir } from '../helpers.js';

let root: string;
let jpDir: string;
let rules: ReturnType<typeof defaultDenyRules>;

beforeAll(() => {
  root = tempDir('gpb-files-');
  jpDir = join(root, 'テスト用フォルダ');
  mkdirSync(jpDir);
  writeFileSync(join(jpDir, 'メモ.txt'), '一行目\n検索ワード入り\n三行目\n', 'utf8');
  writeFileSync(join(jpDir, 'sjis.txt'), Buffer.from([0x83, 0x65, 0x83, 0x58, 0x83, 0x67, 0x0d, 0x0a]));
  writeFileSync(join(jpDir, 'lines.txt'), 'l1\nl2\nl3\nl4\nl5\nl6', 'utf8');
  writeFileSync(join(jpDir, '.env'), 'TOKEN=検索ワード入り\n', 'utf8');
  writeFileSync(join(jpDir, 'bin.dat'), Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x00, 0x00, 0x01]));
  writeFileSync(join(jpDir, 'big.txt'), Buffer.alloc(5 * 1024 * 1024 + 1, 0x61));
  mkdirSync(join(jpDir, 'node_modules'));
  writeFileSync(join(jpDir, 'node_modules', 'dep.txt'), '検索ワード入り', 'utf8');
  mkdirSync(join(root, 'secret'));
  writeFileSync(join(root, 'secret', 'note.txt'), '検索ワード入り', 'utf8');
  rules = defaultDenyRules(
    { home: join(root, 'home'), appData: join(root, 'ad'), localAppData: join(root, 'lad'), dataDir: join(root, 'data') },
    [join(root, 'secret')],
  );
});

describe('listDirectory', () => {
  test('日本語のフォルダーを一覧できる', async () => {
    const r = await listDirectory(jpDir, rules);
    expect(r.entries.map((e) => e.name)).toContain('メモ.txt');
    expect(r.entries.find((e) => e.name === 'node_modules')!.type).toBe('dir');
    expect(r.truncated).toBe(false);
  });

  test('limit を超えると truncated', async () => {
    const r = await listDirectory(jpDir, rules, 2);
    expect(r.entries).toHaveLength(2);
    expect(r.truncated).toBe(true);
  });

  test('制限対象のフォルダーの一覧は DeniedError', async () => {
    await expect(listDirectory(join(root, 'secret'), rules)).rejects.toBeInstanceOf(DeniedError);
  });

  test('glob でフィルタし、sortBy (mtime / size / name) と descending で並べ替えできる', async () => {
    const dir = tempDir('gpb-listdir-sort-');
    const fSmall = join(dir, 'a-small.log');
    const fMid = join(dir, 'b-mid.log');
    const fBig = join(dir, 'c-big.log');
    const fOther = join(dir, 'ignore.txt');
    writeFileSync(fSmall, '1', 'utf8');
    writeFileSync(fMid, '12345', 'utf8');
    writeFileSync(fBig, '1234567890', 'utf8');
    writeFileSync(fOther, 'text', 'utf8');

    const t1 = new Date('2026-01-01T00:00:00Z');
    const t2 = new Date('2026-06-01T00:00:00Z');
    const t3 = new Date('2026-12-01T00:00:00Z');
    utimesSync(fSmall, t3, t3);
    utimesSync(fMid, t1, t1);
    utimesSync(fBig, t2, t2);

    const byMtimeDesc = await listDirectory(dir, rules, { glob: '*.LOG', sortBy: 'mtime', descending: true });
    expect(byMtimeDesc.entries.map((e) => e.name)).toEqual(['a-small.log', 'c-big.log', 'b-mid.log']);
    expect(byMtimeDesc.truncated).toBe(false);

    const bySizeDesc = await listDirectory(dir, rules, { glob: '*.log', sortBy: 'size', descending: true, limit: 2 });
    expect(bySizeDesc.entries.map((e) => e.name)).toEqual(['c-big.log', 'b-mid.log']);
    expect(bySizeDesc.truncated).toBe(true);

    const byNameDesc = await listDirectory(dir, rules, { glob: '*.log', sortBy: 'name', descending: true });
    expect(byNameDesc.entries.map((e) => e.name)).toEqual(['c-big.log', 'b-mid.log', 'a-small.log']);

    const partial = await listDirectory(dir, rules, { glob: '*.log', sortBy: 'mtime', maxStatEntries: 2 });
    expect(partial.truncated).toBe(true);
    expect(partial.partialSort).toBe(true);
  });

  test('maxDepth > 1 で再帰ツリー一覧し、ビルドディレクトリ・制限対象・リンク先は辿らない', async () => {
    const dir = tempDir('gpb-listdir-tree-');
    mkdirSync(join(dir, 'src', 'nested'), { recursive: true });
    mkdirSync(join(dir, 'node_modules', 'pkg'), { recursive: true });
    mkdirSync(join(dir, 'secret_sub'));
    writeFileSync(join(dir, 'src', 'a.ts'), 'export const a = 1;', 'utf8');
    writeFileSync(join(dir, 'src', 'nested', 'b.ts'), 'export const b = 2;', 'utf8');
    writeFileSync(join(dir, 'src', '.env'), 'SECRET=1', 'utf8');
    writeFileSync(join(dir, 'node_modules', 'pkg', 'x.js'), 'skip', 'utf8');
    writeFileSync(join(dir, 'secret_sub', 's.txt'), 'secret', 'utf8');
    symlinkSync(join(dir, 'src'), join(dir, 'src-link'), 'junction');
    symlinkSync(join(dir, 'secret_sub'), join(dir, 'secret-link'), 'junction');

    const localRules = defaultDenyRules(
      { home: join(dir, 'h'), appData: join(dir, 'a'), localAppData: join(dir, 'l'), dataDir: join(dir, 'd') },
      [join(dir, 'secret_sub')],
    );

    const r = await listDirectory(dir, localRules, { maxDepth: 3 });
    const names = r.entries.map((e) => e.name);
    expect(names).toContain(join('src', 'a.ts'));
    expect(names).toContain(join('src', 'nested', 'b.ts'));
    expect(names.some((n) => n.includes('.env'))).toBe(false);
    expect(names.some((n) => n.includes('node_modules'))).toBe(false);
    expect(names.some((n) => n.includes('secret_sub'))).toBe(false);
    // リンク自身は出るが、リンクの中へ再帰しない
    const okLink = r.entries.find((e) => e.name === 'src-link');
    expect(okLink?.type).toBe('link');
    expect(okLink?.linkTarget).toBeTruthy();
    expect(names.some((n) => n.startsWith('src-link\\'))).toBe(false);
    // 制限対象へのリンクは除外される
    expect(names).not.toContain('secret-link');
  });

  test('listDirectories で複数フォルダを一括一覧し、1 件の ENOENT や拒否で他を落とさない', async () => {
    const res = await listDirectories([jpDir, join(root, 'missing-dir'), join(root, 'secret')], rules);
    expect(res.results).toHaveLength(3);
    expect(res.results[0]).toMatchObject({ path: jpDir, ok: true });
    expect(res.results[0]!.entries!.map((e) => e.name)).toContain('メモ.txt');
    expect(res.results[1]).toMatchObject({ ok: false });
    expect(res.results[2]).toMatchObject({ ok: false });
  });
});

test('listDirectory / readTextFile も共有パス（UNC）は DeniedError', async () => {
  await expect(listDirectory('\\\\localhost\\C$\\gpb-nonexistent', rules)).rejects.toBeInstanceOf(DeniedError);
  await expect(readTextFile('\\\\localhost\\C$\\gpb-nonexistent\\a.txt', rules)).rejects.toBeInstanceOf(DeniedError);
});

test('相対パスは listDirectory / readTextFile / searchFiles すべてで DeniedError', async () => {
  await expect(listDirectory('.', rules)).rejects.toBeInstanceOf(DeniedError);
  await expect(readTextFile('package.json', rules)).rejects.toBeInstanceOf(DeniedError);
  await expect(searchFiles({ root: 'src' }, rules)).rejects.toBeInstanceOf(DeniedError);
});

describe('readTextFile', () => {
  test('UTF-8 の日本語ファイルを読める', async () => {
    const r = await readTextFile(join(jpDir, 'メモ.txt'), rules);
    expect(r.text).toContain('検索ワード入り');
    expect(r.encoding).toBe('utf-8');
  });

  test('Shift_JIS のファイルを読める', async () => {
    const r = await readTextFile(join(jpDir, 'sjis.txt'), rules);
    expect(r.text).toContain('テスト');
    expect(r.encoding).toBe('shift_jis');
  });

  test('行の範囲を指定して読む', async () => {
    const r = await readTextFile(join(jpDir, 'lines.txt'), rules, { startLine: 3, maxLines: 2 });
    expect(r).toMatchObject({ text: 'l3\nl4', startLine: 3, endLine: 4, totalLines: 6, truncated: true });
  });

  test('includeLineNumbers: true で行番号を付け、maxChars 超過時は切り詰める', async () => {
    const r1 = await readTextFile(join(jpDir, 'lines.txt'), rules, { startLine: 3, maxLines: 2, includeLineNumbers: true });
    expect(r1.text).toBe('3: l3\n4: l4');

    const longLineFile = join(jpDir, 'oneline.txt');
    writeFileSync(longLineFile, 'a'.repeat(500), 'utf8');
    const r2 = await readTextFile(longLineFile, rules, { maxChars: 100 });
    expect(r2.text).toHaveLength(100);
    expect(r2.truncated).toBe(true);
  });

  test('maxLines は 5000 を超えない', async () => {
    const r = await readTextFile(join(jpDir, 'lines.txt'), rules, { maxLines: 99999 });
    expect(r.endLine).toBe(6);
    expect(r.truncated).toBe(false);
  });

  test('バイナリは BinaryFileError', async () => {
    await expect(readTextFile(join(jpDir, 'bin.dat'), rules)).rejects.toBeInstanceOf(BinaryFileError);
  });

  test('5 MiB を超えるものは FileTooLargeError', async () => {
    await expect(readTextFile(join(jpDir, 'big.txt'), rules)).rejects.toBeInstanceOf(FileTooLargeError);
  });

  test('.env は DeniedError', async () => {
    await expect(readTextFile(join(jpDir, '.env'), rules)).rejects.toBeInstanceOf(DeniedError);
  });

  test('tailLines で末尾 N 行を読み、行番号・truncated・maxChars を正しく扱う', async () => {
    const r = await readTextFile(join(jpDir, 'lines.txt'), rules, { tailLines: 2, includeLineNumbers: true });
    expect(r).toMatchObject({
      text: '5: l5\n6: l6',
      startLine: 5,
      endLine: 6,
      totalLines: 6,
      truncated: true,
    });

    const all = await readTextFile(join(jpDir, 'lines.txt'), rules, { tailLines: 10 });
    expect(all).toMatchObject({ text: 'l1\nl2\nl3\nl4\nl5\nl6', startLine: 1, endLine: 6, truncated: false });

    const longTail = join(jpDir, 'tail-long.txt');
    writeFileSync(longTail, 'HEAD_' + 'x'.repeat(300) + '_TAIL', 'utf8');
    const clipped = await readTextFile(longTail, rules, { tailLines: 1, maxChars: 100 });
    expect(clipped.text).toHaveLength(100);
    expect(clipped.text.endsWith('_TAIL')).toBe(true);
    expect(clipped.truncated).toBe(true);
  });

  test('startLine と tailLines の同時指定はエラー', async () => {
    await expect(readTextFile(join(jpDir, 'lines.txt'), rules, { startLine: 1, tailLines: 2 })).rejects.toThrow(/startLine.*tailLines/i);
  });

  test('5 MiB 超のテキストファイルでも tailLines 指定なら末尾シーク読みできる（partialFile: true, 行番号は null）', async () => {
    const dir = tempDir('gpb-bigtail-');
    const bigLog = join(dir, 'large.log');
    const chunk = 'LOG LINE '.padEnd(99, 'x') + '\n';
    const prefix = chunk.repeat(55_000); // > 5.5 MiB
    writeFileSync(bigLog, prefix + '日本語の最後から2行目\nFINAL_TAIL_MARKER\n', 'utf8');

    // tailLines なしは従来どおり FileTooLargeError
    await expect(readTextFile(bigLog, rules)).rejects.toBeInstanceOf(FileTooLargeError);

    // tailLines ありは末尾シークで読める
    const r = await readTextFile(bigLog, rules, { tailLines: 2, includeLineNumbers: true });
    expect(r.partialFile).toBe(true);
    expect(r.fileBytes).toBeGreaterThan(5 * 1024 * 1024);
    expect(r.totalLines).toBeNull();
    expect(r.startLine).toBeNull();
    expect(r.endLine).toBeNull();
    expect(r.truncated).toBe(true);
    expect(r.text).toBe('日本語の最後から2行目\nFINAL_TAIL_MARKER');

    // 5 MiB 超のバイナリファイルは tailLines でも BinaryFileError
    const bigBin = join(dir, 'large.bin');
    const binBuf = Buffer.alloc(5 * 1024 * 1024 + 100, 0x41);
    binBuf[10] = 0x00;
    writeFileSync(bigBin, binBuf);
    await expect(readTextFile(bigBin, rules, { tailLines: 5 })).rejects.toBeInstanceOf(BinaryFileError);
  });
});

describe('searchFiles', () => {
  test('日本語フォルダー内の内容一致を返し、.env・node_modules・制限対象は返さない', async () => {
    const r = await searchFiles({ root, contentRegex: '検索ワード' }, rules);
    const paths = r.matches.map((m) => m.path);
    expect(paths).toContain(join(jpDir, 'メモ.txt'));
    expect(r.matches.find((m) => m.path === join(jpDir, 'メモ.txt'))).toMatchObject({ line: 2, preview: '検索ワード入り' });
    expect(paths.some((p) => p.endsWith('.env'))).toBe(false);
    expect(paths.some((p) => p.includes('node_modules'))).toBe(false);
    expect(paths.some((p) => p.includes('secret'))).toBe(false);
    expect(r.timedOut).toBe(false);
  });

  test('名前の glob（大文字小文字を区別しない）で探す', async () => {
    const r = await searchFiles({ root, namePattern: '*.TXT' }, rules);
    const names = r.matches.map((m) => m.path);
    expect(names).toContain(join(jpDir, 'lines.txt'));
    expect(names.some((p) => p.includes('secret'))).toBe(false);
  });

  test('maxResults で打ち切る', async () => {
    const r = await searchFiles({ root, namePattern: '*', maxResults: 1 }, rules);
    expect(r.matches).toHaveLength(1);
    expect(r.truncated).toBe(true);
  });

  test('重い正規表現でもイベントループを止めず、期限で打ち切る', async () => {
    const dir = tempDir('gpb-redos-');
    writeFileSync(join(dir, 'x.txt'), 'a'.repeat(27) + 'b\n', 'utf8');
    let ticks = 0;
    const iv = setInterval(() => ticks++, 50);
    const started = Date.now();
    const r = await searchFiles({ root: dir, contentRegex: '^(a+)+$', timeoutMs: 1000 }, rules);
    clearInterval(iv);
    expect(r.timedOut).toBe(true);
    expect(Date.now() - started).toBeLessThan(4000);
    expect(ticks).toBeGreaterThanOrEqual(10);
  });

  test('正規表現の構文エラーはすぐにエラーになる（ガード）', async () => {
    await expect(searchFiles({ root: jpDir, contentRegex: '(' }, rules)).rejects.toThrow(SyntaxError);
  });

  test('共有パス（UNC）を root にすると DeniedError', async () => {
    await expect(searchFiles({ root: '\\\\127.0.0.1\\C$\\gpb-nonexistent', namePattern: '*' }, rules)).rejects.toBeInstanceOf(DeniedError);
  });

  test('条件がどちらもなければ配下のファイルを再帰一覧し、.env・node_modules・制限対象は返さない', async () => {
    const r = await searchFiles({ root }, rules);
    const paths = r.matches.map((m) => m.path);
    expect(paths).toContain(join(jpDir, 'メモ.txt'));
    expect(paths).toContain(join(jpDir, 'lines.txt'));
    expect(paths.some((p) => p.endsWith('.env'))).toBe(false);
    expect(paths.some((p) => p.includes('node_modules'))).toBe(false);
    expect(paths.some((p) => p.includes('secret'))).toBe(false);
    expect(r.timedOut).toBe(false);
  });

  test('条件なしでも maxResults で打ち切る', async () => {
    const r = await searchFiles({ root, maxResults: 2 }, rules);
    expect(r.matches).toHaveLength(2);
    expect(r.truncated).toBe(true);
  });

  test('target・dist は既定でスキップし、includeBuildDirs で含め、excludeDirs で追加除外する', async () => {
    const buildDirRoot = tempDir('gpb-skip-');
    mkdirSync(join(buildDirRoot, 'src'));
    mkdirSync(join(buildDirRoot, 'target'));
    mkdirSync(join(buildDirRoot, 'dist'));
    mkdirSync(join(buildDirRoot, 'custom_skip'));
    writeFileSync(join(buildDirRoot, 'src', 'app.ts'), 'ok', 'utf8');
    writeFileSync(join(buildDirRoot, 'target', 'out.txt'), 'skip', 'utf8');
    writeFileSync(join(buildDirRoot, 'dist', 'bundle.js'), 'skip', 'utf8');
    writeFileSync(join(buildDirRoot, 'custom_skip', 'x.txt'), 'skip', 'utf8');

    const r1 = await searchFiles({ root: buildDirRoot, excludeDirs: ['custom_skip'] }, rules);
    const p1 = r1.matches.map((m) => m.path);
    expect(p1).toContain(join(buildDirRoot, 'src', 'app.ts'));
    expect(p1.some((p) => p.includes('target'))).toBe(false);
    expect(p1.some((p) => p.includes('dist'))).toBe(false);
    expect(p1.some((p) => p.includes('custom_skip'))).toBe(false);

    const r2 = await searchFiles({ root: buildDirRoot, includeBuildDirs: true }, rules);
    const p2 = r2.matches.map((m) => m.path);
    expect(p2).toContain(join(buildDirRoot, 'target', 'out.txt'));
    expect(p2).toContain(join(buildDirRoot, 'dist', 'bundle.js'));
  });

  test('contextLines でマッチ行の前後行 (before / after) を取得し、0 時は付与しない', async () => {
    const ctxDir = tempDir('gpb-ctx-');
    const file = join(ctxDir, 'code.ts');
    writeFileSync(file, ['line1', '  line2', '  MATCH_MID', '  line4', 'line5', 'MATCH_END'].join('\n'), 'utf8');

    const plain = await searchFiles({ root: ctxDir, contentRegex: 'MATCH_MID' }, rules);
    expect(plain.matches).toHaveLength(1);
    expect(plain.matches[0]).toEqual({ path: file, line: 3, preview: 'MATCH_MID' });

    const withCtx = await searchFiles({ root: ctxDir, contentRegex: 'MATCH_', contextLines: 2 }, rules);
    expect(withCtx.matches).toHaveLength(2);
    expect(withCtx.matches[0]).toEqual({
      path: file,
      line: 3,
      preview: 'MATCH_MID',
      before: ['line1', '  line2'],
      after: ['  line4', 'line5'],
    });
    // ファイル末尾では after が省略され、before のみ返る
    expect(withCtx.matches[1]).toEqual({
      path: file,
      line: 6,
      preview: 'MATCH_END',
      before: ['  line4', 'line5'],
    });
  });

  test('namePatterns と excludePatterns で複数拡張子フィルタと除外ができる（ファイル一覧・内容検索の両方）', async () => {
    const dir = tempDir('gpb-search-multi-');
    writeFileSync(join(dir, 'a.ts'), 'const TOKEN_HIT = 1;\n', 'utf8');
    writeFileSync(join(dir, 'a.test.ts'), 'const TOKEN_HIT = 2;\n', 'utf8');
    writeFileSync(join(dir, 'b.css'), '/* TOKEN_HIT */\n', 'utf8');
    writeFileSync(join(dir, 'c.md'), 'TOKEN_HIT\n', 'utf8');
    writeFileSync(join(dir, '.env'), 'TOKEN_HIT=secret\n', 'utf8');

    const listOnly = await searchFiles({ root: dir, namePatterns: ['*.ts', '*.css'], excludePatterns: ['*.test.*'] }, rules);
    expect(listOnly.matches.map((m) => m.path).sort()).toEqual([join(dir, 'a.ts'), join(dir, 'b.css')].sort());

    const withRegex = await searchFiles(
      { root: dir, namePatterns: ['*.ts', '*.css'], excludePatterns: ['*.test.*'], contentRegex: 'TOKEN_HIT' },
      rules,
    );
    expect(withRegex.matches.map((m) => m.path).sort()).toEqual([join(dir, 'a.ts'), join(dir, 'b.css')].sort());
  });
});

describe('readTextFiles', () => {
  test('複数ファイルを一度に読み、1 ファイルの失敗・制限拒否でも全体は失敗させない', async () => {
    const res = await readTextFiles(
      [
        { path: join(jpDir, 'メモ.txt') },
        { path: join(root, '.env') },
        { path: join(root, 'missing.txt') },
        { path: join(jpDir, 'lines.txt'), startLine: 2, maxLines: 2, includeLineNumbers: true },
      ],
      rules,
    );
    expect(res.files).toHaveLength(4);
    expect(res.files[0]).toMatchObject({ ok: true, text: '一行目\n検索ワード入り\n三行目' });
    expect(res.files[1]).toMatchObject({ ok: false });
    expect(res.files[1]!.error).toBeTruthy();
    expect(res.files[2]).toMatchObject({ ok: false });
    expect(res.files[2]!.error).toBeTruthy();
    expect(res.files[3]).toMatchObject({ ok: true, text: '2: l2\n3: l3', startLine: 2, endLine: 3 });
  });

  test('51 ファイル以上の指定はエラーになる', async () => {
    const entries = Array.from({ length: 51 }, () => ({ path: join(jpDir, 'メモ.txt') }));
    await expect(readTextFiles(entries, rules)).rejects.toThrow(/50/);
  });

  test('合計文字数上限（既定 300,000 / maxTotalChars で最大 500,000）を超える場合は上限で打ち切る', async () => {
    const dir = tempDir('gpb-batch-limit-');
    const big1 = join(dir, 'big1.txt');
    const big2 = join(dir, 'big2.txt');
    const big3 = join(dir, 'big3.txt');
    writeFileSync(big1, 'a'.repeat(180_000), 'utf8');
    writeFileSync(big2, 'b'.repeat(180_000), 'utf8');
    writeFileSync(big3, 'c'.repeat(100), 'utf8');
    const res = await readTextFiles(
      [
        { path: big1, maxChars: 200_000 },
        { path: big2, maxChars: 200_000 },
        { path: big3 },
      ],
      rules,
    );
    expect(res.files[0]).toMatchObject({ ok: true });
    expect(res.files[0]!.text!.length).toBe(180_000);
    expect(res.files[1]).toMatchObject({ ok: true, truncated: true });
    expect(res.files[1]!.text!.length).toBe(120_000);
    expect(res.files[2]).toMatchObject({ ok: false });
    expect(res.totalChars).toBe(300_000);

    const expanded = await readTextFiles(
      [
        { path: big1, maxChars: 200_000 },
        { path: big2, maxChars: 200_000 },
        { path: big3 },
      ],
      rules,
      { maxTotalChars: 400_000 },
    );
    expect(expanded.files[2]).toMatchObject({ ok: true, text: 'c'.repeat(100) });
    expect(expanded.totalChars).toBe(360_100);
  });

  test('readTextFiles の各要素で tailLines を指定できる', async () => {
    const res = await readTextFiles(
      [{ path: join(jpDir, 'lines.txt'), tailLines: 2, includeLineNumbers: true }],
      rules,
    );
    expect(res.files[0]).toMatchObject({
      ok: true,
      text: '5: l5\n6: l6',
      startLine: 5,
      endLine: 6,
    });
  });

  test('readTextFilesFromRoot は namePatterns / excludePatterns / offset ページングでソース一式を網羅読込できる', async () => {
    const uiRoot = tempDir('gpb-ui-root-');
    mkdirSync(join(uiRoot, 'pages'));
    mkdirSync(join(uiRoot, 'node_modules'));
    writeFileSync(join(uiRoot, '.env'), 'SECRET=1', 'utf8');
    writeFileSync(join(uiRoot, 'node_modules', 'lib.tsx'), 'export const X = 1;', 'utf8');
    writeFileSync(join(uiRoot, 'pages', 'Alpha.tsx'), 'A'.repeat(2000), 'utf8');
    writeFileSync(join(uiRoot, 'pages', 'Alpha.test.tsx'), 'test("skip", () => {});', 'utf8');
    writeFileSync(join(uiRoot, 'pages', 'Beta.tsx'), 'B'.repeat(2000), 'utf8');
    writeFileSync(join(uiRoot, 'pages', 'theme.css'), 'body { color: #111; }', 'utf8');

    const p1 = await readTextFilesFromRoot(
      {
        root: uiRoot,
        namePatterns: ['*.tsx', '*.css'],
        excludePatterns: ['*.test.*'],
        maxTotalChars: 2500,
      },
      rules,
    );
    expect(p1.totalMatched).toBe(3);
    expect(p1.hasMore).toBe(true);
    expect(p1.files.map((f) => f.path)).toEqual([join(uiRoot, 'pages', 'Alpha.tsx')]);
    expect(p1.nextOffset).toBe(1);

    const p2 = await readTextFilesFromRoot(
      {
        root: uiRoot,
        namePatterns: ['*.tsx', '*.css'],
        excludePatterns: ['*.test.*'],
        offset: p1.nextOffset,
        maxTotalChars: 2500,
      },
      rules,
    );
    expect(p2.hasMore).toBe(false);
    expect(p2.files.map((f) => f.path)).toEqual([
      join(uiRoot, 'pages', 'Beta.tsx'),
      join(uiRoot, 'pages', 'theme.css'),
    ]);
  });
});
