import { join } from 'node:path';
import { AuditLog } from '../../src/audit.js';
import { pkceS256 } from '../../src/crypto.js';
import { EMPTY_TOKEN_DB, TokenService, type TokenDb } from '../../src/oauth/tokens.js';
import { BridgeState, INITIAL_STATE } from '../../src/state.js';
import { JsonStore } from '../../src/store.js';
import { makeConfig, tempDir, TEST_CLIENT_ID } from '../helpers.js';

export const REDIRECT = 'https://oauth-redirect.googleusercontent.com/r/app';
export const VERIFIER = 'v'.repeat(43);
export const CHALLENGE = pkceS256(VERIFIER);

export function makeDeps() {
  const dir = tempDir('gpb-http-');
  const cfg = makeConfig(dir);
  const tokens = new TokenService(new JsonStore<TokenDb>(join(dir, 'tokens.json'), EMPTY_TOKEN_DB), cfg);
  const audit = new AuditLog(join(dir, 'audit'));
  const state = new BridgeState(new JsonStore(join(dir, 'state.json'), INITIAL_STATE));
  return { dir, cfg, tokens, audit, state };
}

export function issueCode(tokens: TokenService): string {
  return tokens.issueAuthCode({ clientId: TEST_CLIENT_ID, redirectUri: REDIRECT, codeChallenge: CHALLENGE, scope: 'pc' });
}
