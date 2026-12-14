import { describe, expect, test } from 'vitest';
import { pkceS256, randomToken, safeEqual, sha256Hex } from '../src/crypto.js';

describe('crypto', () => {
  test('pkceS256 は RFC 7636 付録 B の値と一致する', () => {
    expect(pkceS256('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')).toBe(
      'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    );
  });

  test('randomToken は base64url で毎回異なる', () => {
    const a = randomToken();
    const b = randomToken();
    expect(a).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(a).not.toBe(b);
    expect(randomToken(12)).toMatch(/^[A-Za-z0-9_-]{16}$/);
  });

  test('sha256Hex は 64 桁の 16 進', () => {
    expect(sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });

  test('safeEqual', () => {
    expect(safeEqual('abc', 'abc')).toBe(true);
    expect(safeEqual('abc', 'abd')).toBe(false);
    expect(safeEqual('a', 'ab')).toBe(false);
  });
});
