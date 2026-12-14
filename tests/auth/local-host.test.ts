import { describe, expect, test } from 'vitest';
import { hasProxyForwardingHeaders, isExactHost, isLoopbackHost } from '../../src/auth/local-host.js';

describe('isLoopbackHost', () => {
  test('127.0.0.1:<port> と localhost:<port>（大文字小文字無視）のみ許可する', () => {
    expect(isLoopbackHost('127.0.0.1:18444', 18444)).toBe(true);
    expect(isLoopbackHost('localhost:18444', 18444)).toBe(true);
    expect(isLoopbackHost('LOCALHOST:18444', 18444)).toBe(true);
  });

  test('ポート不一致・ポート省略・外部ドメイン・欠落を拒否する', () => {
    expect(isLoopbackHost('127.0.0.1:18443', 18444)).toBe(false);
    expect(isLoopbackHost('localhost', 18444)).toBe(false);
    expect(isLoopbackHost('127.0.0.1', 18444)).toBe(false);
    expect(isLoopbackHost('host.ts.net:9443', 18444)).toBe(false);
    expect(isLoopbackHost('evil.example.com:18444', 18444)).toBe(false);
    expect(isLoopbackHost(undefined, 18444)).toBe(false);
    expect(isLoopbackHost('127.0.0.1:18444', 0)).toBe(false);
  });
});

describe('hasProxyForwardingHeaders', () => {
  test('4 種のプロキシ／tailnet 転送ヘッダーを検出する', () => {
    expect(hasProxyForwardingHeaders({ 'tailscale-user-login': 'owner@example.com' })).toBe(true);
    expect(hasProxyForwardingHeaders({ 'x-forwarded-for': '203.0.113.1' })).toBe(true);
    expect(hasProxyForwardingHeaders({ 'x-forwarded-host': 'bridge.example.com' })).toBe(true);
    expect(hasProxyForwardingHeaders({ forwarded: 'for=203.0.113.1' })).toBe(true);
  });

  test('通常ヘッダーのみなら false', () => {
    expect(hasProxyForwardingHeaders({ host: '127.0.0.1:18444', authorization: 'Bearer abc' })).toBe(false);
    expect(hasProxyForwardingHeaders({ 'x-forwarded-for': '' })).toBe(false);
  });
});

describe('isExactHost', () => {
  test('大文字小文字および HTTPS 既定ポート :443 を正規化して完全一致を判定する', () => {
    expect(isExactHost('bridge.example.com', 'bridge.example.com')).toBe(true);
    expect(isExactHost('BRIDGE.EXAMPLE.COM', 'bridge.example.com')).toBe(true);
    expect(isExactHost('bridge.example.com:443', 'bridge.example.com')).toBe(true);
    expect(isExactHost('bridge.example.com', 'bridge.example.com:443')).toBe(true);
    expect(isExactHost('bridge.example.com:8443', 'bridge.example.com:8443')).toBe(true);
  });

  test('ポート不一致・別ドメイン・欠落を拒否する', () => {
    expect(isExactHost('bridge.example.com:8443', 'bridge.example.com')).toBe(false);
    expect(isExactHost('evil.example.com', 'bridge.example.com')).toBe(false);
    expect(isExactHost('bridge.example.com.evil.com', 'bridge.example.com')).toBe(false);
    expect(isExactHost(undefined, 'bridge.example.com')).toBe(false);
    expect(isExactHost('', 'bridge.example.com')).toBe(false);
  });
});
