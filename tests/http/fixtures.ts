import { join } from 'node:path';
import { AuditLog } from '../../src/audit.js';
import { PairingManager } from '../../src/auth/pairing.js';
import { toBridgeConfigV2, type BridgeConfig, type BridgeConfigV2 } from '../../src/config.js';
import { pkceS256 } from '../../src/crypto.js';
import { EMPTY_TOKEN_DB, TokenService, type TokenDb } from '../../src/oauth/tokens.js';
import { BridgeState, INITIAL_STATE } from '../../src/state.js';
import { JsonStore } from '../../src/store.js';
import { makeConfig, makeConfigV2, tempDir, TEST_CLIENT_ID } from '../helpers.js';

export const REDIRECT = 'https://oauth-redirect.googleusercontent.com/r/app';
export const VERIFIER = 'v'.repeat(43);
export const CHALLENGE = pkceS256(VERIFIER);

export interface MakeDepsOptions {
  v2?: Partial<BridgeConfigV2>;
  pairing?: PairingManager;
  runtimeToken?: string;
  now?: () => number;
}

export interface HttpTestDeps<C extends BridgeConfig | BridgeConfigV2 = BridgeConfig> {
  dir: string;
  cfg: C;
  getConfig: () => BridgeConfigV2;
  tokens: TokenService;
  audit: AuditLog;
  state: BridgeState;
  pairing: PairingManager;
  runtimeToken: string;
}

export function makeDeps(opts: MakeDepsOptions & { v2: Partial<BridgeConfigV2> }): HttpTestDeps<BridgeConfigV2>;
export function makeDeps(opts?: MakeDepsOptions): HttpTestDeps<BridgeConfig>;
export function makeDeps(opts?: MakeDepsOptions): HttpTestDeps<BridgeConfig | BridgeConfigV2> {
  const dir = tempDir('gpb-http-');
  const cfg: BridgeConfig | BridgeConfigV2 = opts?.v2 ? makeConfigV2(dir, opts.v2) : makeConfig(dir);
  const cfgV2 = toBridgeConfigV2(cfg);
  const tokens = new TokenService(new JsonStore<TokenDb>(join(dir, 'tokens.json'), EMPTY_TOKEN_DB), cfgV2);
  const audit = new AuditLog(join(dir, 'audit'));
  const state = new BridgeState(new JsonStore(join(dir, 'state.json'), INITIAL_STATE));
  const pairing = opts?.pairing ?? new PairingManager(opts?.now);
  const runtimeToken = opts?.runtimeToken ?? 'test-runtime-token-0123456789abcdef';
  return { dir, cfg, getConfig: () => cfgV2, tokens, audit, state, pairing, runtimeToken };
}

export function issueCode(tokens: TokenService): string {
  return tokens.issueAuthCode({ clientId: TEST_CLIENT_ID, redirectUri: REDIRECT, codeChallenge: CHALLENGE, scope: 'pc' });
}
