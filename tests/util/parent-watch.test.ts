import { spawn, type ChildProcess } from 'node:child_process';
import { afterEach, expect, test } from 'vitest';
import { watchParent } from '../../src/util/parent-watch.js';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
let child: ChildProcess | undefined;

async function spawnIdle(): Promise<ChildProcess> {
  const c = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore', windowsHide: true });
  await new Promise((r) => c.once('spawn', r));
  return c;
}

afterEach(() => {
  if (child && child.exitCode === null) child.kill();
  child = undefined;
});

test('見張っているプロセスが終わると、onGone を 1 回だけ呼ぶ', async () => {
  child = await spawnIdle();
  let calls = 0;
  const stop = watchParent(child.pid!, () => calls++, 50);
  try {
    await sleep(300);
    expect(calls).toBe(0);
    const exited = new Promise((r) => child!.once('exit', r));
    child.kill();
    await exited;
    const t0 = Date.now();
    while (calls === 0 && Date.now() - t0 < 3000) await sleep(25);
    await sleep(200);
    expect(calls).toBe(1);
  } finally {
    stop();
  }
});

test('stop したあとは、プロセスが終わっても呼ばない', async () => {
  child = await spawnIdle();
  let calls = 0;
  const stop = watchParent(child.pid!, () => calls++, 50);
  stop();
  const exited = new Promise((r) => child!.once('exit', r));
  child.kill();
  await exited;
  await sleep(300);
  expect(calls).toBe(0);
});
