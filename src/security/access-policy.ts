import { existsSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { resolve, sep } from 'node:path';
import type { BridgeConfigV2 } from '../config.js';
import {
  defaultDenyRules,
  DeniedError,
  isChildReadDenied,
  isReadDenied,
  isWriteDenied,
  realPathOf,
  resolveNormalizedRealPath,
  toLocalDrivePath,
  type DenyEnv,
  type DenyRule,
} from './deny.js';

export type PathGuard = AccessPolicy | DenyRule[];

function isUnderNormDir(candNorm: string, dirNorm: string): boolean {
  return candNorm === dirNorm || candNorm.startsWith(dirNorm.endsWith(sep) ? dirNorm : dirNorm + sep);
}

/**
 * Dynamic path access controller shared across all read, write, git, sqlite, skill, and cwd paths.
 * Rebuilds DenyRule[] and normalized workspace roots only when getConfig() returns a new object reference.
 */
export class AccessPolicy {
  private lastCfg: BridgeConfigV2 | null = null;
  private cachedRules: DenyRule[] = [];
  private cachedWorkspaceRealNorms: string[] = [];
  private readonly staticRules: DenyRule[] | null;

  constructor(
    private readonly getConfig: () => BridgeConfigV2,
    private readonly env?: DenyEnv,
    staticRules?: DenyRule[],
  ) {
    this.staticRules = staticRules ?? null;
  }

  /** Compatibility adapter for unit tests passing a static DenyRule[] without a v2 config. */
  static fromRules(rules: DenyRule[], dataDir = ''): AccessPolicy {
    const syntheticCfg: BridgeConfigV2 = {
      schemaVersion: 2,
      dataDir,
      locale: 'en',
      exposure: {
        mode: 'public-https',
        publicBaseUrl: 'https://localhost',
        publicPort: 18443,
        adminPort: 18444,
      },
      security: {
        accessMode: 'full-pc',
        toolProfile: 'full',
        disabledTools: [],
        extraDeniedPaths: [],
        extraDeniedPatterns: [],
      },
      features: {},
      clientId: '',
      clientSecretHash: '',
      accessTokenTtlSec: 3600,
      authCodeTtlSec: 300,
      refreshIdleDays: 30,
      auditRetentionDays: 30,
      workspaces: [],
    };
    return new AccessPolicy(() => syntheticCfg, undefined, rules);
  }

  /** Returns the current config object reference (used by SkillCatalog for cache invalidation). */
  configRef(): BridgeConfigV2 {
    return this.getConfig();
  }

  private sync(): { cfg: BridgeConfigV2; rules: DenyRule[]; wsNorms: string[] } {
    const cfg = this.getConfig();
    if (cfg !== this.lastCfg) {
      this.lastCfg = cfg;
      this.cachedRules = this.staticRules
        ? this.staticRules
        : defaultDenyRules(
            this.env ?? defaultDenyEnv(cfg.dataDir),
            cfg.security.extraDeniedPaths,
            cfg.security.extraDeniedPatterns,
          );
      this.cachedWorkspaceRealNorms = cfg.workspaces
        .map((w) => resolveNormalizedRealPath(w.path))
        .filter((p): p is string => p !== null);
    }
    return { cfg, rules: this.cachedRules, wsNorms: this.cachedWorkspaceRealNorms };
  }

  private isWithinWorkspaces(realNorm: string, wsNorms: string[]): boolean {
    if (wsNorms.length === 0) return false;
    return wsNorms.some((ws) => isUnderNormDir(realNorm, ws));
  }

  assertReadAllowed(target: string): string {
    const full = toLocalDrivePath(target);
    if (full === null) throw new DeniedError(target, 'invalid_path');
    const real = realPathOf(full);
    if (real === null) throw new DeniedError(full, 'restricted_path');
    const { cfg, rules, wsNorms } = this.sync();
    if (cfg.security.accessMode === 'workspace-only') {
      const realNorm = resolve(real).toLowerCase();
      if (!this.isWithinWorkspaces(realNorm, wsNorms)) {
        throw new DeniedError(full, 'restricted_path');
      }
    }
    if (isReadDenied(full, rules)) throw new DeniedError(full, 'restricted_path');
    return full;
  }

  isReadAllowed(target: string): boolean {
    const full = toLocalDrivePath(target);
    if (full === null) return false;
    const real = realPathOf(full);
    if (real === null) return false;
    const { cfg, rules, wsNorms } = this.sync();
    if (cfg.security.accessMode === 'workspace-only') {
      const realNorm = resolve(real).toLowerCase();
      if (!this.isWithinWorkspaces(realNorm, wsNorms)) return false;
    }
    return !isReadDenied(full, rules);
  }

  assertWriteAllowed(target: string): string {
    const full = toLocalDrivePath(target);
    if (full === null) throw new DeniedError(target, 'invalid_path');
    const real = realPathOf(full);
    if (real === null) throw new DeniedError(full, 'restricted_path');
    const { cfg, rules, wsNorms } = this.sync();
    if (cfg.security.accessMode === 'workspace-only') {
      const realNorm = resolve(real).toLowerCase();
      if (!this.isWithinWorkspaces(realNorm, wsNorms)) {
        throw new DeniedError(full, 'restricted_path');
      }
    }
    if (isWriteDenied(full, rules, cfg.dataDir)) throw new DeniedError(full, 'restricted_path');
    return full;
  }

  isChildReadAllowed(
    parentNorm: string,
    parentRealNorm: string | null,
    childName: string,
    isSymlink: boolean,
  ): boolean {
    if (isSymlink) {
      const childFull = parentNorm.endsWith(sep) ? parentNorm + childName : parentNorm + sep + childName;
      return this.isReadAllowed(childFull);
    }
    const { cfg, rules, wsNorms } = this.sync();
    if (cfg.security.accessMode === 'workspace-only') {
      if (!parentRealNorm || !this.isWithinWorkspaces(parentRealNorm, wsNorms)) return false;
    }
    return !isChildReadDenied(parentNorm, parentRealNorm, childName, rules);
  }

  resolveDefaultCwd(): string {
    const { cfg } = this.sync();
    if (cfg.security.accessMode === 'workspace-only') {
      if (cfg.workspaces.length === 0) throw new DeniedError('', 'restricted_path');
      return cfg.workspaces[0]!.path;
    }
    return homedir();
  }

  assertCwdAllowed(cwd?: string): string {
    const raw = cwd === undefined ? this.resolveDefaultCwd() : cwd;
    const full = this.assertReadAllowed(raw);
    if (!existsSync(full) || !statSync(full).isDirectory()) {
      throw new Error(`working directory does not exist: ${full}`);
    }
    return full;
  }
}

export function asAccessPolicy(guard: PathGuard, dataDir = ''): AccessPolicy {
  return guard instanceof AccessPolicy ? guard : AccessPolicy.fromRules(guard, dataDir);
}

function defaultDenyEnv(dataDir: string): DenyEnv {
  const home = homedir();
  return {
    home,
    appData: process.env.APPDATA || resolve(home, 'AppData', 'Roaming'),
    localAppData: process.env.LOCALAPPDATA || resolve(home, 'AppData', 'Local'),
    dataDir,
  };
}
