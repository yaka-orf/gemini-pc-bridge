import { describe, expect, test } from 'vitest';
import { PairingManager } from '../../src/auth/pairing.js';

describe('PairingManager', () => {
  test('120 bit Base32 24 文字（4 文字×6 グループ）を生成し、大文字小文字・ハイフン・空白を無視して一致する', () => {
    let t = 1_000_000;
    const pm = new PairingManager(() => t);
    expect(pm.isActive()).toBe(false);
    expect(pm.status()).toEqual({ active: false, expiresAt: null });

    const opened = pm.open(10);
    expect(opened.code).toMatch(/^[A-Z2-7]{4}(-[A-Z2-7]{4}){5}$/);
    expect(opened.expiresAt).toBe(t + 10 * 60_000);
    expect(pm.isActive()).toBe(true);
    expect(pm.status()).toEqual({ active: true, expiresAt: opened.expiresAt });

    const mangled = `  ${opened.code.toLowerCase().replace(/-/g, ' ')}  `;
    expect(pm.verifyAndConsume(mangled)).toEqual({ ok: true });
    expect(pm.isActive()).toBe(false);
    // 1 回承認後は再利用できない
    expect(pm.verifyAndConsume(opened.code)).toEqual({ ok: false, invalidated: false });
  });

  test('期限切れで自動失効し、status() と isActive() が非活性になる', () => {
    let t = 5_000_000;
    const pm = new PairingManager(() => t);
    const opened = pm.open(1);
    expect(pm.isActive()).toBe(true);
    t += 60_000;
    expect(pm.isActive()).toBe(false);
    expect(pm.status()).toEqual({ active: false, expiresAt: null });
    expect(pm.verifyAndConsume(opened.code)).toEqual({ ok: false, invalidated: false });
  });

  test('clear() は開放中なら true、未開放なら false を返す', () => {
    const pm = new PairingManager();
    expect(pm.clear()).toBe(false);
    pm.open(5);
    expect(pm.clear()).toBe(true);
    expect(pm.clear()).toBe(false);
    expect(pm.isActive()).toBe(false);
  });

  test('並列 2 要求でも単回消費される', async () => {
    const pm = new PairingManager();
    const { code } = pm.open(5);
    const results = await Promise.all([
      Promise.resolve().then(() => pm.verifyAndConsume(code)),
      Promise.resolve().then(() => pm.verifyAndConsume(code)),
    ]);
    expect(results.filter((r) => r.ok)).toHaveLength(1);
    expect(results.filter((r) => !r.ok)).toHaveLength(1);
  });

  test('1〜2 回目不一致は invalidated: false、3 回連続誤入力で即時破棄し 4 回目は正しいコードでも拒否する', () => {
    const pm = new PairingManager();
    const { code } = pm.open(10);

    expect(pm.verifyAndConsume('AAAA-AAAA-AAAA-AAAA-AAAA-AAAA')).toEqual({ ok: false, invalidated: false });
    expect(pm.isActive()).toBe(true);
    expect(pm.verifyAndConsume('BBBB-BBBB-BBBB-BBBB-BBBB-BBBB')).toEqual({ ok: false, invalidated: false });
    expect(pm.isActive()).toBe(true);
    expect(pm.verifyAndConsume('CCCC-CCCC-CCCC-CCCC-CCCC-CCCC')).toEqual({ ok: false, invalidated: true });
    expect(pm.isActive()).toBe(false);
    expect(pm.verifyAndConsume(code)).toEqual({ ok: false, invalidated: false });
  });

  test('範囲外の minutes（0, 31, 小数）は RangeError', () => {
    const pm = new PairingManager();
    expect(() => pm.open(0)).toThrow(RangeError);
    expect(() => pm.open(31)).toThrow(RangeError);
    expect(() => pm.open(2.5)).toThrow(RangeError);
  });
});
