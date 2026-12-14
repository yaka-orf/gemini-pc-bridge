import { mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { beforeAll, describe, expect, test } from 'vitest';
import { DeniedError, defaultDenyRules } from '../../src/security/deny.js';
import { querySqlite } from '../../src/tools/sqlite.js';
import { tempDir } from '../helpers.js';

let root: string;
let dbPath: string;
let otherDbPath: string;
let walDbPath: string;
let secretDbPath: string;
let rules: ReturnType<typeof defaultDenyRules>;

beforeAll(() => {
  root = tempDir('gpb-sqlite-');
  dbPath = join(root, 'sample.sqlite');
  const db = new DatabaseSync(dbPath);
  db.exec(`
    CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, score REAL, raw BLOB);
    INSERT INTO items (id, name, score, raw) VALUES
      (1, 'りんご', 9.5, X'DEADBEEF'),
      (2, 'みかん', 8.0, zeroblob(2048)),
      (3, 'ぶどう', 7.25, NULL);
  `);
  db.close();

  otherDbPath = join(root, 'other.sqlite');
  const odb = new DatabaseSync(otherDbPath);
  odb.exec("CREATE TABLE secrets (v TEXT); INSERT INTO secrets VALUES ('leaked');");
  odb.close();

  walDbPath = join(root, 'wal.sqlite');
  const wdb = new DatabaseSync(walDbPath);
  wdb.exec("PRAGMA journal_mode = WAL; CREATE TABLE logs (id INTEGER PRIMARY KEY, msg TEXT); INSERT INTO logs (msg) VALUES ('wal-ok');");
  wdb.close();

  const secretDir = join(root, 'secret');
  mkdirSync(secretDir);
  secretDbPath = join(secretDir, 'cred.sqlite');
  const sdb = new DatabaseSync(secretDbPath);
  sdb.exec("CREATE TABLE k (v TEXT); INSERT INTO k VALUES ('top-secret');");
  sdb.close();

  const home = join(root, 'home');
  const lad = join(root, 'lad');
  mkdirSync(join(lad, 'Google', 'Chrome', 'User Data', 'Default'), { recursive: true });
  writeFileSync(join(lad, 'Google', 'Chrome', 'User Data', 'Default', 'Login Data'), 'not-for-reading');

  rules = defaultDenyRules({ home, appData: join(root, 'ad'), localAppData: lad, dataDir: join(root, 'data') }, [secretDir]);
});

describe('querySqlite（正常系）', () => {
  test('SELECT・パラメータバインド・CTE・読み取り専用 PRAGMA を実行できる', async () => {
    const r1 = await querySqlite({ path: dbPath, sql: 'SELECT id, name, score FROM items WHERE id >= ? ORDER BY id', params: [2] }, rules);
    expect(r1.columns).toEqual(['id', 'name', 'score']);
    expect(r1.rowCount).toBe(2);
    expect(r1.truncated).toBe(false);
    expect(r1.rows).toEqual([
      { id: 2, name: 'みかん', score: 8 },
      { id: 3, name: 'ぶどう', score: 7.25 },
    ]);

    const rNamed = await querySqlite({ path: dbPath, sql: 'SELECT name FROM items WHERE id = :id', params: { ':id': 1 } }, rules);
    expect(rNamed.rows).toEqual([{ name: 'りんご' }]);

    const rCte = await querySqlite(
      { path: dbPath, sql: 'WITH top AS (SELECT name FROM items WHERE score > 8) SELECT * FROM top' },
      rules,
    );
    expect(rCte.rows).toEqual([{ name: 'りんご' }]);

    const rPragma = await querySqlite({ path: dbPath, sql: 'PRAGMA table_info(items)' }, rules);
    expect(rPragma.rows.map((r) => r.name)).toEqual(['id', 'name', 'score', 'raw']);
  });

  test('BLOB は既定で summary、hex 指定時は 1 KiB で打ち切る', async () => {
    const sum = await querySqlite({ path: dbPath, sql: 'SELECT id, raw FROM items ORDER BY id' }, rules);
    expect(sum.rows[0]!.raw).toEqual({ __blobBytes: 4 });
    expect(sum.rows[1]!.raw).toEqual({ __blobBytes: 2048 });
    expect(sum.rows[2]!.raw).toBeNull();

    const hex = await querySqlite({ path: dbPath, sql: 'SELECT id, raw FROM items ORDER BY id', blobMode: 'hex' }, rules);
    expect(hex.rows[0]!.raw).toEqual({ __blobBytes: 4, hex: 'deadbeef' });
    expect(hex.rows[1]!.raw).toMatchObject({ __blobBytes: 2048, truncated: true });
    expect((hex.rows[1]!.raw as { hex: string }).hex.length).toBe(2048); // 1024 bytes = 2048 hex chars
  });

  test('maxRows と maxChars で出力を打ち切り truncated: true を返す', async () => {
    const byRows = await querySqlite({ path: dbPath, sql: 'SELECT id, name FROM items ORDER BY id', maxRows: 2 }, rules);
    expect(byRows.rowCount).toBe(2);
    expect(byRows.truncated).toBe(true);

    const byChars = await querySqlite(
      { path: dbPath, sql: "SELECT id, name || 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' AS pad FROM items ORDER BY id", maxChars: 120 },
      rules,
    );
    expect(byChars.truncated).toBe(true);
    expect(byChars.rowCount).toBeLessThan(3);
  });

  test('WAL モードの DB を読み取り専用（および immutable: true）で読める', async () => {
    const r1 = await querySqlite({ path: walDbPath, sql: 'SELECT msg FROM logs' }, rules);
    expect(r1.rows).toEqual([{ msg: 'wal-ok' }]);

    const r2 = await querySqlite({ path: walDbPath, sql: 'SELECT msg FROM logs', immutable: true }, rules);
    expect(r2.rows).toEqual([{ msg: 'wal-ok' }]);
  });
});

describe('querySqlite（セキュリティ・多層防御）', () => {
  test.each([
    "INSERT INTO items (id, name, score) VALUES (99, 'bad', 0)",
    "UPDATE items SET name = 'bad' WHERE id = 1",
    'DELETE FROM items WHERE id = 1',
    'CREATE TABLE evil (a INT)',
    'DROP TABLE items',
    'ALTER TABLE items ADD COLUMN x INT',
    'PRAGMA writable_schema = ON',
    'PRAGMA journal_mode = DELETE',
    'VACUUM',
  ])('書き込み・変更系 SQL (%s) は拒否され DB を変えない', async (sql) => {
    const before = readFileSync(dbPath);
    await expect(querySqlite({ path: dbPath, sql }, rules)).rejects.toThrow();
    expect(readFileSync(dbPath)).toEqual(before);
  });

  test('ATTACH DATABASE による別 DB への迂回読み取りを拒否する', async () => {
    const escaped = otherDbPath.replace(/'/g, "''");
    await expect(querySqlite({ path: dbPath, sql: `ATTACH DATABASE '${escaped}' AS o` }, rules)).rejects.toThrow();
  });

  test('複数ステートメント（セミコロン区切り）を拒否する', async () => {
    await expect(querySqlite({ path: dbPath, sql: 'SELECT 1; SELECT 2' }, rules)).rejects.toThrow(/single/i);
    await expect(querySqlite({ path: dbPath, sql: 'SELECT 1; DROP TABLE items' }, rules)).rejects.toThrow(/single/i);
    // 末尾のセミコロンや文字列リテラル内のセミコロンは許可
    const ok = await querySqlite({ path: dbPath, sql: "SELECT 'a;b' AS v;" }, rules);
    expect(ok.rows).toEqual([{ v: 'a;b' }]);
  });

  test('制限対象パス・相対パス・UNC・ADS・:memory:・ジャンクション経由は拒否する', async () => {
    await expect(querySqlite({ path: secretDbPath, sql: 'SELECT * FROM k' }, rules)).rejects.toBeInstanceOf(DeniedError);
    const linkDir = join(root, 'secret-link');
    symlinkSync(join(root, 'secret'), linkDir, 'junction');
    await expect(querySqlite({ path: join(linkDir, 'cred.sqlite'), sql: 'SELECT * FROM k' }, rules)).rejects.toBeInstanceOf(DeniedError);
    await expect(querySqlite({ path: ':memory:', sql: 'SELECT 1' }, rules)).rejects.toBeInstanceOf(DeniedError);
    await expect(querySqlite({ path: 'relative.sqlite', sql: 'SELECT 1' }, rules)).rejects.toBeInstanceOf(DeniedError);
    await expect(querySqlite({ path: '\\\\localhost\\C$\\x.sqlite', sql: 'SELECT 1' }, rules)).rejects.toBeInstanceOf(DeniedError);
    await expect(querySqlite({ path: `${dbPath}:hidden`, sql: 'SELECT 1' }, rules)).rejects.toBeInstanceOf(DeniedError);
    await expect(querySqlite({ path: root, sql: 'SELECT 1' }, rules)).rejects.toThrow(/not a file/i);
  });

  test('重い再帰クエリは timeoutSec で Worker ごと強制終了し、イベントループを止めない', async () => {
    let ticks = 0;
    const iv = setInterval(() => ticks++, 50);
    const started = Date.now();
    await expect(
      querySqlite(
        {
          path: dbPath,
          sql: 'WITH RECURSIVE c(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM c WHERE x < 100000000) SELECT sum(x) FROM c',
          timeoutSec: 1,
        },
        rules,
      ),
    ).rejects.toThrow(/timed out/i);
    clearInterval(iv);
    expect(Date.now() - started).toBeLessThan(5000);
    expect(ticks).toBeGreaterThanOrEqual(8);
  });
});
