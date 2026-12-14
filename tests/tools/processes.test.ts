import { expect, test } from 'vitest';
import { listProcesses } from '../../src/tools/processes.js';

test('listProcesses に自分の pid（process.pid）が含まれる', async () => {
  const procs = await listProcesses('node');
  expect(procs.some((p) => p.pid === process.pid)).toBe(true);
  expect(procs.every((p) => p.name.toLowerCase().includes('node'))).toBe(true);
});

test('limit で件数を絞る', async () => {
  expect((await listProcesses(undefined, 3)).length).toBe(3);
});
