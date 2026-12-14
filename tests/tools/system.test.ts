import { hostname } from 'node:os';
import { expect, test } from 'vitest';
import { getSystemInfo } from '../../src/tools/system.js';

test('getSystemInfo の hostname が os.hostname() と一致し、ドライブに C: を含む', async () => {
  const info = await getSystemInfo();
  expect(info.hostname).toBe(hostname());
  expect(info.drives.map((d) => d.name)).toContain('C:');
  const c = info.drives.find((d) => d.name === 'C:')!;
  expect(c.totalBytes).toBeGreaterThan(c.freeBytes);
  expect(info.uptimeSec).toBeGreaterThan(0);
  expect(info.nodeVersion).toBe(process.version);
});

test('getSystemInfo に渡した workspaces を返す', async () => {
  const ws = [{ name: 'demo', path: String.raw`D:\demo`, description: 'Demo repo' }];
  const info = await getSystemInfo(ws);
  expect(info.workspaces).toEqual(ws);
});
