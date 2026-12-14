import { expect, test } from 'vitest';
import { parseTailscaleStatus } from '../src/tailscale.js';

test('parseTailscaleStatus は DNS 名の末尾の . を除き、ログイン名を引く', () => {
  expect(
    parseTailscaleStatus({ Self: { DNSName: 'pc.tail1.ts.net.', UserID: 7 }, User: { '7': { LoginName: 'o@example.com' } } }),
  ).toEqual({ dnsName: 'pc.tail1.ts.net', loginName: 'o@example.com' });
});

test('必要な項目がなければエラー', () => {
  expect(() => parseTailscaleStatus({ Self: { DNSName: '', UserID: 7 }, User: {} })).toThrow();
  expect(() => parseTailscaleStatus({})).toThrow();
});
