import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { BridgeConfig, BridgeConfigV2 } from '../src/config.js';
import { sha256Hex } from '../src/crypto.js';

export const TEST_SECRET = 'test-secret-value-0123456789';
export const TEST_CLIENT_ID = 'gpb-test-client';
export const TEST_LOGIN = 'owner@example.com';

export function tempDir(prefix = 'gpb-'): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

export function makeConfig(dataDir: string, overrides: Partial<BridgeConfig> = {}): BridgeConfig {
  return {
    dataDir,
    publicBaseUrl: 'https://h.example:8443',
    tailnetBaseUrl: 'https://h.example:9443',
    publicListen: { host: '127.0.0.1', port: 18443 },
    tailnetListen: { host: '127.0.0.1', port: 18444 },
    allowedTailscaleLogin: TEST_LOGIN,
    clientId: TEST_CLIENT_ID,
    clientSecretHash: sha256Hex(TEST_SECRET),
    accessTokenTtlSec: 3600,
    authCodeTtlSec: 300,
    extraDeniedPaths: [],
    ...overrides,
  };
}

export function makeConfigV2(dataDir: string, overrides: Partial<BridgeConfigV2> = {}): BridgeConfigV2 {
  return {
    schemaVersion: 2,
    dataDir,
    locale: 'en',
    exposure: {
      mode: 'public-https',
      publicBaseUrl: 'https://bridge.example.com',
      publicPort: 18443,
      adminPort: 18444,
    },
    security: {
      accessMode: 'workspace-only',
      toolProfile: 'files-only',
      disabledTools: ['list_skills'],
      extraDeniedPaths: [],
      extraDeniedPatterns: [],
    },
    features: {},
    clientId: TEST_CLIENT_ID,
    clientSecretHash: sha256Hex(TEST_SECRET),
    accessTokenTtlSec: 3600,
    authCodeTtlSec: 300,
    refreshIdleDays: 30,
    auditRetentionDays: 30,
    workspaces: [],
    ...overrides,
  };
}
