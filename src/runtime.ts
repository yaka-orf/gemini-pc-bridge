import { homedir } from 'node:os';
import { join } from 'node:path';
import { AuditLog } from './audit.js';
import { PairingManager } from './auth/pairing.js';
import {
  CachedConfigV2Loader,
  toLegacyBridgeConfig,
  validateStartupConfig,
  type BridgeConfig,
  type BridgeConfigV2,
} from './config.js';
import { resolveEnabledTools, type ToolContext } from './mcp/server.js';
import { EMPTY_TOKEN_DB, TokenService, type TokenDb } from './oauth/tokens.js';
import { AccessPolicy } from './security/access-policy.js';
import { defaultDenyRules, defaultWriteProtectedPaths } from './security/deny.js';
import { BridgeState, INITIAL_STATE } from './state.js';
import { JsonStore } from './store.js';
import { JobManager } from './tools/jobs.js';
import { resolveSkillRoots, SkillCatalog } from './tools/skills.js';
import { Semaphore } from './util/limits.js';

export const MAX_CONCURRENT_CHANGES = 2;
export const MAX_RUNNING_JOBS = 5;

export interface Runtime {
  cfg: BridgeConfig;
  getConfig: () => BridgeConfigV2;
  accessPolicy: AccessPolicy;
  /** Re-reads config.json so `setup --rotate-secret` takes effect without restarting the bridge. */
  clientSecretHash: () => string;
  tokens: TokenService;
  audit: AuditLog;
  state: BridgeState;
  pairing: PairingManager;
  ctx: ToolContext;
}

/** Wires every service from the data folder; shared by the server and the CLI. */
export function openRuntime(dataDir: string): Runtime {
  const configLoader = new CachedConfigV2Loader(dataDir);
  const cfgV2 = configLoader.read();
  validateStartupConfig(cfgV2);
  const cfg = toLegacyBridgeConfig(cfgV2);
  const getConfig = () => configLoader.read();
  const tokens = new TokenService(new JsonStore<TokenDb>(join(dataDir, 'tokens.json'), EMPTY_TOKEN_DB), cfgV2);
  const audit = new AuditLog(join(dataDir, 'audit'));
  const state = new BridgeState(new JsonStore(join(dataDir, 'state.json'), INITIAL_STATE));
  const pairing = new PairingManager();
  const home = homedir();
  const denyEnv = {
    home,
    appData: process.env.APPDATA || join(home, 'AppData', 'Roaming'),
    localAppData: process.env.LOCALAPPDATA || join(home, 'AppData', 'Local'),
    dataDir,
  };
  const deny = defaultDenyRules(denyEnv, cfgV2.security.extraDeniedPaths, cfgV2.security.extraDeniedPatterns);
  const accessPolicy = new AccessPolicy(getConfig, denyEnv);
  const enabledTools = resolveEnabledTools(cfgV2);
  const ctx: ToolContext = {
    cfg,
    getConfig,
    deny,
    accessPolicy,
    shellEnabled: enabledTools.has('run_powershell'),
    writeProtectedDirs: defaultWriteProtectedPaths(denyEnv),
    jobs: new JobManager(join(dataDir, 'jobs'), MAX_RUNNING_JOBS),
    audit,
    state,
    changeSem: new Semaphore(MAX_CONCURRENT_CHANGES),
  };
  const clientSecretHash = () => configLoader.read().clientSecretHash;
  const getWorkspaces = () => configLoader.read().workspaces;
  ctx.skills = new SkillCatalog(() => resolveSkillRoots(configLoader.read(), home), accessPolicy);
  ctx.getWorkspaces = getWorkspaces;
  return { cfg, getConfig, accessPolicy, clientSecretHash, tokens, audit, state, pairing, ctx };
}
