import { expect, test } from 'vitest';
import { FailureRateLimiter, Semaphore, truncateTail } from '../../src/util/limits.js';

test('truncateTail は上限以下ならそのまま返す', () => {
  expect(truncateTail('abc', 10)).toEqual({ text: 'abc', truncated: false });
});

test('truncateTail は末尾を残し、先頭に切り詰めの印を付ける', () => {
  const r = truncateTail('a'.repeat(50) + 'END', 10);
  expect(r.truncated).toBe(true);
  expect(r.text.endsWith('aaaaaaaEND')).toBe(true);
  expect(r.text).toMatch(/^…\[truncated 43 chars\]\n/);
});

test('Semaphore(2) は 3 つ目を拒否し、解放すると再び取れる', () => {
  const s = new Semaphore(2);
  const r1 = s.tryAcquire();
  const r2 = s.tryAcquire();
  expect(r1).not.toBeNull();
  expect(r2).not.toBeNull();
  expect(s.tryAcquire()).toBeNull();
  r1!();
  r1!(); // 二重解放しても枠が増えない
  expect(s.tryAcquire()).not.toBeNull();
  expect(s.tryAcquire()).toBeNull();
});

test('FailureRateLimiter は閾値に達すると制限し、時間窓経過後に解除される', () => {
  let clock = 10_000;
  const limiter = new FailureRateLimiter(2, 60_000, () => clock);
  expect(limiter.isLimited('token')).toBe(false);
  expect(limiter.recordFailure('token')).toEqual({ limited: false, justTripped: false });
  expect(limiter.recordFailure('token')).toEqual({ limited: true, justTripped: true });
  expect(limiter.isLimited('token')).toBe(true);
  expect(limiter.retryAfterSec('token')).toBe(60);

  clock += 60_000;
  expect(limiter.isLimited('token')).toBe(false);
});
