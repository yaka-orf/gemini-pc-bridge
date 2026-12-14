import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, test } from 'vitest';
import { runDoctor } from '../../src/cli/doctor.js';
import { saveConfigV2 } from '../../src/config.js';
import { restrictDirAcl } from '../../src/platform/acl.js';
import { makeConfigV2, tempDir } from '../helpers.js';

function setupV2Dir(overrides: Parameters<typeof makeConfigV2>[1] = {}) {
  const dir = join(tempDir('gpb-doc-'), 'data');
  mkdirSync(dir, { recursive: true });
  const ws = join(tempDir('gpb-doc-ws-'), 'repo');
  mkdirSync(ws, { recursive: true });
  const cfg = makeConfigV2(dir, {
    exposure: {
      mode: 'public-https',
      publicBaseUrl: 'https://bridge.example.com',
      publicPort: 18443,
      adminPort: 18444,
    },
    workspaces: [{ name: 'repo', path: ws }],
    ...overrides,
  });
  saveConfigV2(cfg);
  return { dir, cfg };
}

describe('cli doctor', () => {
  test('全項目 PASS で終了コード 0 を返す', async () => {
    const { dir } = setupV2Dir();
    const lines: string[] = [];
    const code = await runDoctor(dir, (s) => lines.push(s), async () => true, {
      nodeVersion: '26.6.0',
      checkAcl: async () => ({ ok: true, detail: 'restricted' }),
      checkCommand: () => true,
      fetchUrl: async (url) => {
        if (url.endsWith('/admin')) return { status: 404, ok: false };
        if (url.endsWith('/authorize')) return { status: 403, ok: false };
        return { status: 200, ok: true };
      },
    });
    expect(code).toBe(0);
    expect(lines.every((l) => l.startsWith('[PASS]'))).toBe(true);
  });

  test('public-https で公開側 /admin が 200 なら FAIL（終了コード 1）', async () => {
    const { dir } = setupV2Dir();
    const lines: string[] = [];
    const code = await runDoctor(dir, (s) => lines.push(s), async () => true, {
      nodeVersion: '26.6.0',
      checkAcl: async () => ({ ok: true, detail: 'restricted' }),
      checkCommand: () => true,
      fetchUrl: async (url) => {
        if (url.endsWith('/admin')) return { status: 200, ok: true };
        if (url.endsWith('/authorize')) return { status: 403, ok: false };
        return { status: 200, ok: true };
      },
    });
    expect(code).toBe(1);
    expect(lines.join('\n')).toContain('[FAIL] exposure:');
  });

  test('public-https で /authorize が 200・未待ち受け・rg 不在は WARN（終了コード 0）', async () => {
    const { dir } = setupV2Dir();
    const lines: string[] = [];
    const code = await runDoctor(dir, (s) => lines.push(s), async () => false, {
      nodeVersion: '26.6.0',
      checkAcl: async () => ({ ok: true, detail: 'restricted' }),
      checkCommand: () => false,
      fetchUrl: async (url) => {
        if (url.endsWith('/admin')) return { status: 404, ok: false };
        if (url.endsWith('/authorize')) return { status: 200, ok: true };
        return { status: 200, ok: true };
      },
    });
    expect(code).toBe(0);
    const text = lines.join('\n');
    expect(text).toContain('[WARN] ports:');
    expect(text).toContain('[WARN] exposure:');
    expect(text).toContain('[WARN] ripgrep:');
  });

  test('ACL に S-1-1-0 が混入していれば FAIL（終了コード 1）', async () => {
    const { dir } = setupV2Dir();
    const lines: string[] = [];
    const code = await runDoctor(dir, (s) => lines.push(s), async () => true, {
      nodeVersion: '26.6.0',
      checkAcl: async () => ({ ok: false, detail: 'broad Allow ACE detected: S-1-1-0' }),
      checkCommand: () => true,
      fetchUrl: async (url) => {
        if (url.endsWith('/admin')) return { status: 404, ok: false };
        if (url.endsWith('/authorize')) return { status: 403, ok: false };
        return { status: 200, ok: true };
      },
    });
    expect(code).toBe(1);
    expect(lines.join('\n')).toContain('[FAIL] acl:');
  });

  test('tailscale モードで tailscale funnel が管理ポートを公開していれば FAIL（終了コード 1）', async () => {
    const { dir } = setupV2Dir({
      exposure: {
        mode: 'tailscale',
        publicBaseUrl: 'https://pc.tail.ts.net:8443',
        adminBaseUrl: 'https://pc.tail.ts.net:9443',
        publicPort: 18443,
        adminPort: 18444,
        allowedTailscaleLogin: 'owner@example.com',
      },
    });
    const lines: string[] = [];
    const code = await runDoctor(dir, (s) => lines.push(s), async () => true, {
      nodeVersion: '26.6.0',
      checkAcl: async () => ({ ok: true, detail: 'restricted' }),
      checkCommand: () => true,
      fetchUrl: async () => ({ status: 200, ok: true }),
      readTailscaleFunnelJson: async () =>
        JSON.stringify({
          AllowFunnel: { 'pc.tail.ts.net:9443': true },
          Web: { 'pc.tail.ts.net:9443': { Handlers: { '/': { Proxy: 'http://127.0.0.1:18444' } } } },
        }),
    });
    expect(code).toBe(1);
    expect(lines.join('\n')).toContain('[FAIL] exposure:');
  });

  test('実機 Windows ACL 検査（restrictDirAcl 適用済みディレクトリ）で PASS する', async () => {
    const { dir } = setupV2Dir();
    if (process.platform === 'win32') restrictDirAcl(dir);
    const lines: string[] = [];
    const code = await runDoctor(dir, (s) => lines.push(s), async () => true, {
      nodeVersion: '26.6.0',
      checkCommand: () => true,
      fetchUrl: async (url) => {
        if (url.endsWith('/admin')) return { status: 404, ok: false };
        if (url.endsWith('/authorize')) return { status: 403, ok: false };
        return { status: 200, ok: true };
      },
    });
    expect(code).toBe(0);
    expect(lines.join('\n')).toContain('[PASS] acl:');
  });
});
