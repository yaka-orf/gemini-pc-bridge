import { spawn } from 'node:child_process';
import { mkdtempSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, test } from 'vitest';
import { CONFIG_FILE, loadConfig, saveConfig } from '../src/config.js';
import { JsonStore } from '../src/store.js';
import { makeConfig } from './helpers.js';

test('update は永続化され、別インスタンスから読める。.tmp は残らない', () => {
  const dir = mkdtempSync(join(tmpdir(), 'gpb-store-'));
  const file = join(dir, 'data.json');
  const s = new JsonStore(file, { n: 0 });
  const result = s.update((d) => {
    d.n = 5;
  });
  expect(result.n).toBe(5);
  expect(new JsonStore(file, { n: 0 }).read().n).toBe(5);
  expect(readdirSync(dir).filter((f) => f.endsWith('.tmp'))).toEqual([]);
});

test('ファイルがなければ initial を返し、initial 自体は書き換えない', () => {
  const dir = mkdtempSync(join(tmpdir(), 'gpb-store-'));
  const initial = { items: [] as number[] };
  const s = new JsonStore(join(dir, 'none.json'), initial);
  s.update((d) => {
    d.items.push(1);
  });
  expect(initial.items).toEqual([]);
  expect(s.read().items).toEqual([1]);
});

test('対象ファイルを別プロセスが一時的に開いていても（共有読み取りのみ）、更新は再試行して成功する', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'gpb-store-'));
  const file = join(dir, 'data.json');
  const s = new JsonStore(file, { n: 0 });
  s.update((d) => {
    d.n = 1;
  });
  // ウイルス対策ソフトやインデクサーのように、FileShare.Read で約 800ms 開いたままにする。
  const holder = spawn(
    'powershell.exe',
    [
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      `$f = [System.IO.File]::Open('${file}', 'Open', 'Read', 'Read'); Write-Output locked; Start-Sleep -Milliseconds 800; $f.Close()`,
    ],
    { windowsHide: true, stdio: ['ignore', 'pipe', 'inherit'] },
  );
  await new Promise<void>((resolve) => holder.stdout.on('data', (b: Buffer) => b.toString().includes('locked') && resolve()));
  s.update((d) => {
    d.n = 2;
  });
  expect(new JsonStore(file, { n: 0 }).read().n).toBe(2);
  await new Promise((r) => holder.on('close', r));
});

test('saveConfig も同じく再試行する', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'gpb-store-'));
  const cfg = makeConfig(dir);
  saveConfig(cfg);
  const file = join(dir, CONFIG_FILE);
  const holder = spawn(
    'powershell.exe',
    [
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      `$f = [System.IO.File]::Open('${file}', 'Open', 'Read', 'Read'); Write-Output locked; Start-Sleep -Milliseconds 800; $f.Close()`,
    ],
    { windowsHide: true, stdio: ['ignore', 'pipe', 'inherit'] },
  );
  await new Promise<void>((resolve) => holder.stdout.on('data', (b: Buffer) => b.toString().includes('locked') && resolve()));
  saveConfig({ ...cfg, clientId: 'gpb-rotated' });
  expect(loadConfig(dir).clientId).toBe('gpb-rotated');
  await new Promise((r) => holder.on('close', r));
});

test('JsonStore は外部からのファイル書き換えを検知して最新の値を読み直す', () => {
  const dir = mkdtempSync(join(tmpdir(), 'gpb-store-cache-'));
  const file = join(dir, 'data.json');
  const s = new JsonStore(file, { n: 0 });
  s.update((d) => {
    d.n = 1;
  });
  // キャッシュされたオブジェクトを書き換えてもキャッシュ本体は壊れない
  const first = s.read();
  first.n = 999;
  expect(s.read().n).toBe(1);

  // 外部からサイズ/内容を変えて書き換えると即座に反映される
  writeFileSync(file, JSON.stringify({ n: 42, extra: 'updated' }), 'utf8');
  expect(s.read().n).toBe(42);
});
