import { chmodSync, existsSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, test } from 'vitest';
import { AccessPolicy } from '../../src/security/access-policy.js';
import { DeniedError } from '../../src/security/deny.js';
import { editTextFile, editTextFiles, writeTextFile, writeTextFiles } from '../../src/tools/files-write.js';
import { makeConfigV2, tempDir } from '../helpers.js';

describe('writeTextFile', () => {
  test('create は親フォルダーを作って書く。既存ならエラー', async () => {
    const file = join(tempDir('gpb-w-'), '新規', 'メモ.txt');
    const r = await writeTextFile({ path: file, content: 'あいう', mode: 'create' });
    expect(r.bytesWritten).toBe(Buffer.byteLength('あいう'));
    expect(readFileSync(file, 'utf8')).toBe('あいう');
    await expect(writeTextFile({ path: file, content: 'x', mode: 'create' })).rejects.toThrow();
  });

  test('overwrite と append が動く（BOM なし UTF-8）', async () => {
    const file = join(tempDir('gpb-w-'), 'a.txt');
    await writeTextFile({ path: file, content: 'one', mode: 'overwrite' });
    await writeTextFile({ path: file, content: '\ntwo', mode: 'append' });
    const buf = readFileSync(file);
    expect(buf[0]).not.toBe(0xef);
    expect(buf.toString('utf8')).toBe('one\ntwo');
  });

  test('bom: true で UTF-8 BOM を付け、非空ファイルへの append では二重に付けない', async () => {
    const dir = tempDir('gpb-wbom-');
    const created = join(dir, 'script.ps1');
    const r1 = await writeTextFile({ path: created, content: 'Write-Output "こんにちは"', mode: 'create', bom: true });
    const buf1 = readFileSync(created);
    expect([...buf1.subarray(0, 3)]).toEqual([0xef, 0xbb, 0xbf]);
    expect(r1.bytesWritten).toBe(3 + Buffer.byteLength('Write-Output "こんにちは"', 'utf8'));

    await writeTextFile({ path: created, content: '\nWrite-Output "2"', mode: 'append', bom: true });
    const buf2 = readFileSync(created);
    expect([...buf2.subarray(0, 3)]).toEqual([0xef, 0xbb, 0xbf]);
    expect(buf2.subarray(3).toString('utf8')).toBe('Write-Output "こんにちは"\nWrite-Output "2"');

    const freshAppend = join(dir, 'fresh.ps1');
    await writeTextFile({ path: freshAppend, content: 'a', mode: 'append', bom: true });
    const buf3 = readFileSync(freshAppend);
    expect([...buf3.subarray(0, 3)]).toEqual([0xef, 0xbb, 0xbf]);
    expect(buf3.subarray(3).toString('utf8')).toBe('a');
  });
});

describe('editTextFile', () => {
  test('1 件だけ一致すれば置換し、BOM を残す', async () => {
    const file = join(tempDir('gpb-e-'), 'bom.txt');
    writeFileSync(file, Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('foo bar baz')]));
    expect(await editTextFile({ path: file, oldText: 'bar', newText: 'バー' })).toEqual({ path: file, replaced: 1 });
    const buf = readFileSync(file);
    expect([...buf.subarray(0, 3)]).toEqual([0xef, 0xbb, 0xbf]);
    expect(buf.subarray(3).toString('utf8')).toBe('foo バー baz');
  });

  test('一致が 0 件ならエラー', async () => {
    const file = join(tempDir('gpb-e-'), 'a.txt');
    writeFileSync(file, 'abc');
    await expect(editTextFile({ path: file, oldText: 'zzz', newText: 'y' })).rejects.toThrow(/not found/);
  });

  test('一致が 2 件以上ならエラーで、ファイルは変えない', async () => {
    const file = join(tempDir('gpb-e-'), 'a.txt');
    writeFileSync(file, 'x x');
    await expect(editTextFile({ path: file, oldText: 'x', newText: 'y' })).rejects.toThrow(/2 matches/);
    expect(readFileSync(file, 'utf8')).toBe('x x');
  });

  test('Shift_JIS のファイルはエラー', async () => {
    const file = join(tempDir('gpb-e-'), 'sjis.txt');
    writeFileSync(file, Buffer.from([0x83, 0x65, 0x83, 0x58, 0x83, 0x67]));
    await expect(editTextFile({ path: file, oldText: 'テ', newText: 'x' })).rejects.toThrow(/UTF-8/);
  });

  test('CRLF ファイルに対して LF の複数行 oldText/newText で置換でき、CRLF を維持する', async () => {
    const file = join(tempDir('gpb-e-'), 'crlf.txt');
    writeFileSync(file, 'line1\r\nline2\r\nline3\r\n', 'utf8');
    const r = await editTextFile({ path: file, oldText: 'line1\nline2', newText: 'LINE1\nLINE2' });
    expect(r).toEqual({ path: file, replaced: 1 });
    expect(readFileSync(file, 'utf8')).toBe('LINE1\r\nLINE2\r\nline3\r\n');
  });

  test('edits 配列で複数箇所を一括置換でき、途中失敗時はファイルを変えない', async () => {
    const file = join(tempDir('gpb-e-'), 'multi.txt');
    writeFileSync(file, 'alpha\nbeta\ngamma\n', 'utf8');
    const r = await editTextFile({
      path: file,
      edits: [
        { oldText: 'alpha', newText: 'ALPHA' },
        { oldText: 'gamma', newText: 'GAMMA' },
      ],
    });
    expect(r).toEqual({ path: file, replaced: 2 });
    expect(readFileSync(file, 'utf8')).toBe('ALPHA\nbeta\nGAMMA\n');

    await expect(
      editTextFile({
        path: file,
        edits: [
          { oldText: 'ALPHA', newText: 'changed' },
          { oldText: 'not-exist', newText: 'x' },
        ],
      }),
    ).rejects.toThrow(/edit #2/);
    expect(readFileSync(file, 'utf8')).toBe('ALPHA\nbeta\nGAMMA\n');
  });
});

describe('書き込みツールのパス保護', () => {
  test('相対パス・UNC・ADS は writeTextFile / editTextFile で DeniedError', async () => {
    for (const bad of ['relative.txt', '\\\\localhost\\C$\\gpb-x\\a.txt', 'C:\\tmp\\a.txt::$DATA']) {
      await expect(writeTextFile({ path: bad, content: 'x', mode: 'overwrite' })).rejects.toBeInstanceOf(DeniedError);
      await expect(editTextFile({ path: bad, oldText: 'a', newText: 'b' })).rejects.toBeInstanceOf(DeniedError);
    }
  });

  test('protectedDirs 配下（ジャンクション経由含む）への書き込み・編集は DeniedError', async () => {
    const dir = tempDir('gpb-wprot-');
    const dataDir = join(dir, 'data');
    const linkDir = join(dir, 'link');
    mkdirSync(dataDir);
    writeFileSync(join(dataDir, 'config.json'), '{"a":1}', 'utf8');
    symlinkSync(dataDir, linkDir, 'junction');

    await expect(writeTextFile({ path: join(dataDir, 'new.txt'), content: 'x', mode: 'create', protectedDirs: [dataDir] })).rejects.toBeInstanceOf(DeniedError);
    await expect(writeTextFile({ path: join(linkDir, 'new.txt'), content: 'x', mode: 'overwrite', protectedDirs: [dataDir] })).rejects.toBeInstanceOf(DeniedError);
    await expect(editTextFile({ path: join(dataDir, 'config.json'), oldText: '1', newText: '2', protectedDirs: [dataDir] })).rejects.toBeInstanceOf(DeniedError);
    await expect(editTextFile({ path: join(linkDir, 'config.json'), oldText: '1', newText: '2', protectedDirs: [dataDir] })).rejects.toBeInstanceOf(DeniedError);
    expect(readFileSync(join(dataDir, 'config.json'), 'utf8')).toBe('{"a":1}');
  });

  test('editTextFile と editTextFiles は 5 MiB を超えるファイルを拒否し、変更しない', async () => {
    const big = join(tempDir('gpb-ebig-'), 'huge.txt');
    writeFileSync(big, 'a'.repeat(5 * 1024 * 1024 + 1), 'utf8');
    await expect(editTextFile({ path: big, oldText: 'a', newText: 'b' })).rejects.toThrow(/5242880-byte limit/);
    await expect(editTextFiles({ files: [{ path: big, oldText: 'a', newText: 'b' }] })).rejects.toThrow(/5242880-byte limit/);
  });
});

describe('editTextFiles（複数ファイルをまとめて編集）', () => {
  function setup() {
    const dir = tempDir('gpb-multi-');
    const a = join(dir, 'a.ts');
    const b = join(dir, 'b.ps1');
    writeFileSync(a, 'const x = 1;\nconst y = 2;\n', 'utf8');
    writeFileSync(b, Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('Write-Output "古い"\r\nexit 0\r\n', 'utf8')]));
    return { dir, a, b };
  }

  test('複数ファイルを 1 回で編集し、改行と BOM を保つ', async () => {
    const { a, b } = setup();
    const r = await editTextFiles({
      files: [
        { path: a, edits: [{ oldText: 'x = 1', newText: 'x = 10' }, { oldText: 'y = 2', newText: 'y = 20' }] },
        { path: b, oldText: '"古い"', newText: '"新しい"' },
      ],
    });
    expect(r).toEqual({ files: [{ path: a, replaced: 2 }, { path: b, replaced: 1 }], totalReplaced: 3 });
    expect(readFileSync(a, 'utf8')).toBe('const x = 10;\nconst y = 20;\n');
    const bBytes = readFileSync(b);
    expect([...bBytes.subarray(0, 3)]).toEqual([0xef, 0xbb, 0xbf]);
    expect(bBytes.subarray(3).toString('utf8')).toBe('Write-Output "新しい"\r\nexit 0\r\n');
  });

  test('どれか 1 つでも失敗したら、どのファイルも変更しない（失敗したファイルを示す）', async () => {
    const { a, b } = setup();
    const beforeA = readFileSync(a);
    const beforeB = readFileSync(b);
    await expect(
      editTextFiles({
        files: [
          { path: a, oldText: 'x = 1', newText: 'x = 10' },
          { path: b, oldText: 'no such text', newText: 'z' },
        ],
      }),
    ).rejects.toThrow(/b\.ps1.*oldText not found/);
    expect(readFileSync(a)).toEqual(beforeA);
    expect(readFileSync(b)).toEqual(beforeB);
  });

  test('同じファイルを 2 回指定するとエラーで、何も変更しない', async () => {
    const { a } = setup();
    const before = readFileSync(a);
    await expect(
      editTextFiles({
        files: [
          { path: a, oldText: 'x = 1', newText: 'x = 10' },
          { path: a.toUpperCase(), oldText: 'y = 2', newText: 'y = 20' },
        ],
      }),
    ).rejects.toThrow(/listed more than once/);
    expect(readFileSync(a)).toEqual(before);
  });

  test('保護されたフォルダーが 1 つでも含まれれば DeniedError で、何も変更しない', async () => {
    const { dir, a } = setup();
    const protectedDir = join(dir, 'data');
    mkdirSync(protectedDir);
    const secret = join(protectedDir, 'config.json');
    writeFileSync(secret, '{"k":1}');
    const before = readFileSync(a);
    await expect(
      editTextFiles({
        files: [
          { path: a, oldText: 'x = 1', newText: 'x = 10' },
          { path: secret, oldText: '1', newText: '2' },
        ],
        protectedDirs: [protectedDir],
      }),
    ).rejects.toBeInstanceOf(DeniedError);
    expect(readFileSync(a)).toEqual(before);
    expect(readFileSync(secret, 'utf8')).toBe('{"k":1}');
  });

  test('ファイル数は 1〜20', async () => {
    await expect(editTextFiles({ files: [] })).rejects.toThrow(/between 1 and 20/);
    const { a } = setup();
    const many = Array.from({ length: 21 }, () => ({ path: a, oldText: 'x', newText: 'y' }));
    await expect(editTextFiles({ files: many })).rejects.toThrow(/between 1 and 20/);
  });

  test('書き込みの途中で失敗したら、書き終えたファイルを元に戻す', async () => {
    const { a, b } = setup();
    const beforeA = readFileSync(a);
    chmodSync(b, 0o444); // 読み取り専用にして、置き換えを失敗させる
    try {
      await expect(
        editTextFiles({
          files: [
            { path: a, oldText: 'x = 1', newText: 'x = 10' },
            { path: b, oldText: '"古い"', newText: '"新しい"' },
          ],
        }),
      ).rejects.toThrow(/b\.ps1/);
      expect(readFileSync(a)).toEqual(beforeA);
    } finally {
      chmodSync(b, 0o666);
    }
  });
});

describe('writeTextFiles（複数ファイルをまとめて作成・上書き・追記）', () => {
  test('create / overwrite / append / bom を 1 回でまとめて書き込める', async () => {
    const dir = tempDir('gpb-wmulti-');
    const created = join(dir, 'sub', 'new.ps1');
    const overwritten = join(dir, 'exist.txt');
    const appended = join(dir, 'log.txt');
    writeFileSync(overwritten, 'old', 'utf8');
    writeFileSync(appended, 'line1\n', 'utf8');

    const r = await writeTextFiles({
      files: [
        { path: created, content: 'Write-Output "新規"', mode: 'create', bom: true },
        { path: overwritten, content: 'new-content', mode: 'overwrite' },
        { path: appended, content: 'line2\n', mode: 'append' },
      ],
    });
    expect(r.files).toHaveLength(3);
    expect(r.totalBytesWritten).toBeGreaterThan(0);
    const psBytes = readFileSync(created);
    expect([...psBytes.subarray(0, 3)]).toEqual([0xef, 0xbb, 0xbf]);
    expect(psBytes.subarray(3).toString('utf8')).toBe('Write-Output "新規"');
    expect(readFileSync(overwritten, 'utf8')).toBe('new-content');
    expect(readFileSync(appended, 'utf8')).toBe('line1\nline2\n');
  });

  test('事前検証（既存への create・重複パス・保護フォルダー・件数超過・合計サイズ超過）で失敗したら 1 ファイルも書かない', async () => {
    const dir = tempDir('gpb-wmulti-pre-');
    const fresh = join(dir, 'fresh.txt');
    const existing = join(dir, 'exist.txt');
    const protectedDir = join(dir, 'data');
    mkdirSync(protectedDir);
    writeFileSync(existing, 'keep', 'utf8');

    await expect(
      writeTextFiles({
        files: [
          { path: fresh, content: 'a', mode: 'create' },
          { path: existing, content: 'b', mode: 'create' },
        ],
      }),
    ).rejects.toThrow(/already exists/i);
    expect(existsSync(fresh)).toBe(false);
    expect(readFileSync(existing, 'utf8')).toBe('keep');

    await expect(
      writeTextFiles({
        files: [
          { path: fresh, content: 'a', mode: 'create' },
          { path: fresh.toUpperCase(), content: 'b', mode: 'overwrite' },
        ],
      }),
    ).rejects.toThrow(/listed more than once/);
    expect(existsSync(fresh)).toBe(false);

    await expect(
      writeTextFiles({
        files: [
          { path: fresh, content: 'a', mode: 'create' },
          { path: join(protectedDir, 'config.json'), content: '{}', mode: 'overwrite' },
        ],
        protectedDirs: [protectedDir],
      }),
    ).rejects.toBeInstanceOf(DeniedError);
    expect(existsSync(fresh)).toBe(false);

    await expect(writeTextFiles({ files: [] })).rejects.toThrow(/between 1 and 20/);
    const tooMany = Array.from({ length: 21 }, (_, i) => ({ path: join(dir, `f${i}.txt`), content: 'x', mode: 'create' as const }));
    await expect(writeTextFiles({ files: tooMany })).rejects.toThrow(/between 1 and 20/);

    await expect(
      writeTextFiles({
        files: [
          { path: join(dir, 'big1.txt'), content: 'a'.repeat(2_500_000), mode: 'create' },
          { path: join(dir, 'big2.txt'), content: 'b'.repeat(2_500_000), mode: 'create' },
        ],
      }),
    ).rejects.toThrow(/total/i);
  });

  test('書き込み途中で失敗したら、作成済みファイルは削除し、上書き済みファイルは元に戻す', async () => {
    const dir = tempDir('gpb-wmulti-rb-');
    const created = join(dir, 'created.txt');
    const overwritten = join(dir, 'overwritten.txt');
    const locked = join(dir, 'locked.txt');
    writeFileSync(overwritten, 'original', 'utf8');
    writeFileSync(locked, 'cannot-touch', 'utf8');
    chmodSync(locked, 0o444);
    try {
      await expect(
        writeTextFiles({
          files: [
            { path: created, content: 'temp', mode: 'create' },
            { path: overwritten, content: 'modified', mode: 'overwrite' },
            { path: locked, content: 'fail', mode: 'overwrite' },
          ],
        }),
      ).rejects.toThrow(/locked\.txt/);
      expect(existsSync(created)).toBe(false);
      expect(readFileSync(overwritten, 'utf8')).toBe('original');
    } finally {
      chmodSync(locked, 0o666);
    }
  });
});

describe('AccessPolicy 連携と shellEnabled: false エラー文言', () => {
  test('AccessPolicy はワークスペース外書込と .env / *.kdbx 上書きを拒否する', async () => {
    const root = tempDir('gpb-wap-');
    const ws = join(root, 'ws');
    const outside = join(root, 'outside');
    mkdirSync(ws, { recursive: true });
    mkdirSync(outside, { recursive: true });
    const env = { home: join(root, 'h'), appData: join(root, 'a'), localAppData: join(root, 'l'), dataDir: join(root, 'data') };
    const cfg = makeConfigV2(env.dataDir, { workspaces: [{ name: 'ws', path: ws }] });
    const policy = new AccessPolicy(() => cfg, env);

    // ワークスペース内の通常ファイルは書ける
    const okFile = join(ws, 'ok.txt');
    await expect(writeTextFile({ path: okFile, content: 'hi', mode: 'create', accessPolicy: policy })).resolves.toMatchObject({ path: okFile });

    // ワークスペース外は拒否
    await expect(writeTextFile({ path: join(outside, 'x.txt'), content: 'bad', mode: 'create', accessPolicy: policy })).rejects.toBeInstanceOf(DeniedError);

    // ワークスペース内でも .env / *.kdbx は拒否
    await expect(writeTextFile({ path: join(ws, '.env'), content: 'SECRET=1', mode: 'overwrite', accessPolicy: policy })).rejects.toBeInstanceOf(DeniedError);
    await expect(writeTextFile({ path: join(ws, 'vault.kdbx'), content: 'x', mode: 'overwrite', accessPolicy: policy })).rejects.toBeInstanceOf(DeniedError);
  });

  test('AccessPolicy はワークスペース内でも .git フォルダーへの書き込み・編集を拒否する（Git 設定経由のコマンド実行を防ぐ）', async () => {
    const root = tempDir('gpb-wgit-');
    const ws = join(root, 'ws');
    mkdirSync(join(ws, '.git'), { recursive: true });
    writeFileSync(join(ws, '.git', 'config'), '[core]\n', 'utf8');
    const env = { home: join(root, 'h'), appData: join(root, 'a'), localAppData: join(root, 'l'), dataDir: join(root, 'data') };
    const cfg = makeConfigV2(env.dataDir, { workspaces: [{ name: 'ws', path: ws }] });
    const policy = new AccessPolicy(() => cfg, env);

    await expect(
      writeTextFile({ path: join(ws, '.git', 'config'), content: '[filter "x"]\n', mode: 'append', accessPolicy: policy }),
    ).rejects.toBeInstanceOf(DeniedError);
    await expect(
      writeTextFile({ path: join(ws, '.git', 'hooks', 'pre-commit'), content: 'x', mode: 'create', accessPolicy: policy }),
    ).rejects.toBeInstanceOf(DeniedError);
    await expect(
      editTextFile({ path: join(ws, '.git', 'config'), oldText: '[core]', newText: '[core]\n\tfsmonitor = x', accessPolicy: policy }),
    ).rejects.toBeInstanceOf(DeniedError);
    await expect(
      writeTextFiles({ files: [{ path: join(ws, 'ok.txt'), content: 'ok', mode: 'create' }, { path: join(ws, '.git', 'x'), content: 'x', mode: 'create' }], accessPolicy: policy }),
    ).rejects.toBeInstanceOf(DeniedError);
    expect(existsSync(join(ws, 'ok.txt'))).toBe(false);
    expect(readFileSync(join(ws, '.git', 'config'), 'utf8')).toBe('[core]\n');

    await expect(writeTextFile({ path: join(ws, '.gitattributes'), content: '* text=auto\n', mode: 'create', accessPolicy: policy })).resolves.toBeTruthy();
  });

  test('shellEnabled: false のとき、サイズ超過・非 UTF-8 エラーに use run_powershell が含まれない', async () => {
    const dir = tempDir('gpb-noshell-');
    const sjis = join(dir, 'sjis.txt');
    writeFileSync(sjis, Buffer.from([0x83, 0x65, 0x83, 0x58, 0x83, 0x67]));
    await expect(editTextFile({ path: sjis, oldText: 'a', newText: 'b', shellEnabled: false })).rejects.toThrow(/only UTF-8 text files/);
    await expect(editTextFile({ path: sjis, oldText: 'a', newText: 'b', shellEnabled: false })).rejects.not.toThrow(/run_powershell/);

    const big = join(dir, 'big.txt');
    writeFileSync(big, 'a'.repeat(5 * 1024 * 1024 + 1), 'utf8');
    await expect(editTextFiles({ files: [{ path: big, oldText: 'a', newText: 'b' }], shellEnabled: false })).rejects.toThrow(/5242880-byte limit/);
    await expect(editTextFiles({ files: [{ path: big, oldText: 'a', newText: 'b' }], shellEnabled: false })).rejects.not.toThrow(/run_powershell/);
  });
});
