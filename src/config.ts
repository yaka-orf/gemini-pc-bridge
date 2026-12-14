import { existsSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, sep } from 'node:path';
import { CLI_COMMAND } from './cli/command.js';
import { resolveNormalizedRealPath, toLocalDrivePath } from './security/deny.js';
import { writeFileAtomic } from './util/atomic.js';

export const READ_ONLY_TOOL_NAMES = [
  'get_system_info',
  'list_processes',
  'list_ports',
  'list_directory',
  'read_text_file',
  'read_text_files',
  'read_image_file',
  'search_files',
  'list_jobs',
  'get_job',
  'git_inspect',
  'inspect_workspace',
  'list_skills',
  'query_sqlite',
] as const;

export const FILE_WRITE_TOOL_NAMES = [
  'write_text_file',
  'write_text_files',
  'edit_text_file',
  'edit_text_files',
] as const;

export const SHELL_TOOL_NAMES = [
  'run_powershell',
  'start_job',
  'stop_job',
] as const;

export const CHANGE_TOOL_NAMES = [
  ...SHELL_TOOL_NAMES,
  ...FILE_WRITE_TOOL_NAMES,
] as const;

export const TOOL_NAMES = [...READ_ONLY_TOOL_NAMES, ...CHANGE_TOOL_NAMES] as const;

const KNOWN_TOOLS: ReadonlySet<string> = new Set(TOOL_NAMES);

export interface ListenAddress {
  host: '127.0.0.1';
  port: number;
}

export interface WorkspaceEntry {
  name: string;
  path: string;
  description?: string;
}

export const DEFAULT_REFRESH_IDLE_DAYS = 30;
export const DEFAULT_AUDIT_RETENTION_DAYS = 30;

export interface BridgeConfig {
  dataDir: string;
  /** e.g. https://<node>.ts.net:8443 (Funnel, public) */
  publicBaseUrl: string;
  /** e.g. https://<node>.ts.net:9443 (tailnet-only serve) */
  tailnetBaseUrl: string;
  publicListen: ListenAddress;
  tailnetListen: ListenAddress;
  allowedTailscaleLogin: string;
  clientId: string;
  clientSecretHash: string;
  accessTokenTtlSec: number;
  authCodeTtlSec: number;
  refreshIdleDays?: number;
  auditRetentionDays?: number;
  extraDeniedPaths: string[];
  workspaces?: WorkspaceEntry[];
  skillDirs?: string[];
}

export type ExposureConfigV2 =
  | {
      mode: 'tailscale';
      publicBaseUrl: string;
      adminBaseUrl: string;
      publicPort: number;
      adminPort: number;
      allowedTailscaleLogin: string;
    }
  | {
      mode: 'public-https';
      publicBaseUrl: string;
      publicPort: number;
      adminPort: number;
    };

export type AccessMode = 'workspace-only' | 'full-pc';
export type ToolProfile = 'read-only' | 'files-only' | 'full';

export interface SecurityConfigV2 {
  accessMode: AccessMode;
  toolProfile: ToolProfile;
  allowShellInWorkspaceOnly?: boolean;
  disabledTools: string[];
  extraDeniedPaths: string[];
  extraDeniedPatterns: string[];
}

export interface FeaturesConfigV2 {
  skillDirs?: string[];
}

export interface BridgeConfigV2 {
  schemaVersion: 2;
  dataDir: string;
  locale: 'en' | 'ja';
  exposure: ExposureConfigV2;
  security: SecurityConfigV2;
  features: FeaturesConfigV2;
  clientId: string;
  clientSecretHash: string;
  accessTokenTtlSec: number;
  authCodeTtlSec: number;
  refreshIdleDays: number;
  auditRetentionDays: number;
  workspaces: WorkspaceEntry[];
}

export class ConfigMissingError extends Error {
  constructor(path: string) {
    super(`config not found: ${path} (run "${CLI_COMMAND} init" first)`);
    this.name = 'ConfigMissingError';
  }
}

export const CONFIG_FILE = 'config.json';

export function defaultDataDir(): string {
  return process.env.GEMINI_PC_BRIDGE_HOME?.trim() || join(process.env.LOCALAPPDATA || homedir(), 'gemini-pc-bridge');
}

export function loadConfig(dataDir: string): BridgeConfig {
  const file = join(dataDir, CONFIG_FILE);
  if (!existsSync(file)) throw new ConfigMissingError(file);
  return JSON.parse(readFileSync(file, 'utf8')) as BridgeConfig;
}

export function saveConfig(cfg: BridgeConfig): void {
  writeFileAtomic(join(cfg.dataDir, CONFIG_FILE), JSON.stringify(cfg, null, 2));
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function stripTrailingSlashes(url: string): string {
  return url.replace(/\/+$/, '');
}

function assertNonEmptyString(v: unknown, field: string): string {
  if (typeof v !== 'string' || v.trim().length === 0) {
    throw new Error(`config error: ${field} must be a non-empty string`);
  }
  return v.trim();
}

function assertStringArray(v: unknown, field: string): string[] {
  if (!Array.isArray(v) || !v.every((x) => typeof x === 'string')) {
    throw new Error(`config error: ${field} must be an array of strings`);
  }
  return v;
}

function assertWorkspaces(v: unknown): WorkspaceEntry[] {
  if (!Array.isArray(v)) throw new Error('config error: workspaces must be an array');
  return v.map((item, idx) => {
    if (!isRecord(item)) throw new Error(`config error: workspaces[${idx}] must be an object`);
    const name = assertNonEmptyString(item.name, `workspaces[${idx}].name`);
    const path = assertNonEmptyString(item.path, `workspaces[${idx}].path`);
    if (item.description !== undefined && typeof item.description !== 'string') {
      throw new Error(`config error: workspaces[${idx}].description must be a string`);
    }
    return item.description !== undefined ? { name, path, description: item.description } : { name, path };
  });
}

function assertPortNumber(v: unknown, field: string): number {
  if (typeof v !== 'number' || !Number.isInteger(v) || v < 0 || v > 65535) {
    throw new Error(`config error: ${field} must be an integer between 0 and 65535`);
  }
  return v;
}

function assertPositiveNumber(v: unknown, field: string): number {
  if (typeof v !== 'number' || !Number.isFinite(v) || v <= 0) {
    throw new Error(`config error: ${field} must be a positive number`);
  }
  return v;
}

function assertHttpsUrl(url: string, field: string): void {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`config error: ${field} is not a valid URL: ${url}`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`config error: ${field} must use https:// scheme: ${url}`);
  }
}

const V2_ONLY_KEYS = ['exposure', 'security', 'features'] as const;
const V1_ONLY_KEYS = ['publicBaseUrl', 'tailnetBaseUrl', 'publicListen', 'tailnetListen', 'allowedTailscaleLogin', 'extraDeniedPaths', 'skillDirs'] as const;

export function normalizeConfig(raw: unknown, dataDir: string): BridgeConfigV2 {
  if (!isRecord(raw)) throw new Error('config error: root must be a JSON object');

  if (raw.schemaVersion === undefined) {
    for (const key of V2_ONLY_KEYS) {
      if (raw[key] !== undefined) {
        throw new Error(`config error: mixed v1/v2 keys detected (found "${key}" without schemaVersion: 2)`);
      }
    }
    const publicBaseUrl = stripTrailingSlashes(assertNonEmptyString(raw.publicBaseUrl, 'publicBaseUrl'));
    const adminBaseUrl = stripTrailingSlashes(assertNonEmptyString(raw.tailnetBaseUrl, 'tailnetBaseUrl'));
    if (!isRecord(raw.publicListen)) throw new Error('config error: publicListen is required in v1 config');
    if (!isRecord(raw.tailnetListen)) throw new Error('config error: tailnetListen is required in v1 config');
    const publicPort = assertPortNumber(raw.publicListen.port, 'publicListen.port');
    const adminPort = assertPortNumber(raw.tailnetListen.port, 'tailnetListen.port');
    const allowedTailscaleLogin = assertNonEmptyString(raw.allowedTailscaleLogin, 'allowedTailscaleLogin');
    const clientId = assertNonEmptyString(raw.clientId, 'clientId');
    const clientSecretHash = assertNonEmptyString(raw.clientSecretHash, 'clientSecretHash');
    const accessTokenTtlSec = assertPositiveNumber(raw.accessTokenTtlSec, 'accessTokenTtlSec');
    const authCodeTtlSec = assertPositiveNumber(raw.authCodeTtlSec, 'authCodeTtlSec');
    const refreshIdleDays =
      raw.refreshIdleDays === undefined ? DEFAULT_REFRESH_IDLE_DAYS : assertPositiveNumber(raw.refreshIdleDays, 'refreshIdleDays');
    const auditRetentionDays =
      raw.auditRetentionDays === undefined ? DEFAULT_AUDIT_RETENTION_DAYS : assertPositiveNumber(raw.auditRetentionDays, 'auditRetentionDays');
    const extraDeniedPaths =
      raw.extraDeniedPaths === undefined ? [] : assertStringArray(raw.extraDeniedPaths, 'extraDeniedPaths');
    const workspaces = raw.workspaces === undefined ? [] : assertWorkspaces(raw.workspaces);
    const skillDirs = raw.skillDirs === undefined ? undefined : assertStringArray(raw.skillDirs, 'skillDirs');
    const resolvedDataDir = typeof raw.dataDir === 'string' && raw.dataDir.trim().length > 0 ? raw.dataDir : dataDir;

    return {
      schemaVersion: 2,
      dataDir: resolvedDataDir,
      locale: 'ja',
      exposure: {
        mode: 'tailscale',
        publicBaseUrl,
        adminBaseUrl,
        publicPort,
        adminPort,
        allowedTailscaleLogin,
      },
      security: {
        accessMode: 'full-pc',
        toolProfile: 'full',
        disabledTools: [],
        extraDeniedPaths,
        extraDeniedPatterns: [],
      },
      features: skillDirs !== undefined ? { skillDirs } : {},
      clientId,
      clientSecretHash,
      accessTokenTtlSec,
      authCodeTtlSec,
      refreshIdleDays,
      auditRetentionDays,
      workspaces,
    };
  }

  if (raw.schemaVersion !== 2) {
    throw new Error(`config error: unsupported schemaVersion ${String(raw.schemaVersion)}`);
  }

  for (const key of V1_ONLY_KEYS) {
    if (raw[key] !== undefined) {
      throw new Error(`config error: mixed v1/v2 keys detected (found v1 key "${key}" with schemaVersion: 2)`);
    }
  }

  const resolvedDataDir = typeof raw.dataDir === 'string' && raw.dataDir.trim().length > 0 ? raw.dataDir : dataDir;
  if (raw.locale !== 'en' && raw.locale !== 'ja') {
    throw new Error(`config error: locale must be "en" or "ja"`);
  }
  if (!isRecord(raw.exposure)) throw new Error('config error: exposure must be an object');
  let exposure: ExposureConfigV2;
  if (raw.exposure.mode === 'tailscale') {
    exposure = {
      mode: 'tailscale',
      publicBaseUrl: stripTrailingSlashes(assertNonEmptyString(raw.exposure.publicBaseUrl, 'exposure.publicBaseUrl')),
      adminBaseUrl: stripTrailingSlashes(assertNonEmptyString(raw.exposure.adminBaseUrl, 'exposure.adminBaseUrl')),
      publicPort: assertPortNumber(raw.exposure.publicPort, 'exposure.publicPort'),
      adminPort: assertPortNumber(raw.exposure.adminPort, 'exposure.adminPort'),
      allowedTailscaleLogin: assertNonEmptyString(raw.exposure.allowedTailscaleLogin, 'exposure.allowedTailscaleLogin'),
    };
  } else if (raw.exposure.mode === 'public-https') {
    exposure = {
      mode: 'public-https',
      publicBaseUrl: stripTrailingSlashes(assertNonEmptyString(raw.exposure.publicBaseUrl, 'exposure.publicBaseUrl')),
      publicPort: assertPortNumber(raw.exposure.publicPort, 'exposure.publicPort'),
      adminPort: assertPortNumber(raw.exposure.adminPort, 'exposure.adminPort'),
    };
  } else {
    throw new Error(`config error: invalid exposure.mode "${String(raw.exposure.mode)}"`);
  }

  if (!isRecord(raw.security)) throw new Error('config error: security must be an object');
  if (raw.security.accessMode !== 'workspace-only' && raw.security.accessMode !== 'full-pc') {
    throw new Error(`config error: invalid security.accessMode "${String(raw.security.accessMode)}"`);
  }
  if (raw.security.toolProfile !== 'read-only' && raw.security.toolProfile !== 'files-only' && raw.security.toolProfile !== 'full') {
    throw new Error(`config error: invalid security.toolProfile "${String(raw.security.toolProfile)}"`);
  }
  if (raw.security.allowShellInWorkspaceOnly !== undefined && typeof raw.security.allowShellInWorkspaceOnly !== 'boolean') {
    throw new Error('config error: security.allowShellInWorkspaceOnly must be a boolean');
  }
  const security: SecurityConfigV2 = {
    accessMode: raw.security.accessMode,
    toolProfile: raw.security.toolProfile,
    ...(raw.security.allowShellInWorkspaceOnly !== undefined
      ? { allowShellInWorkspaceOnly: raw.security.allowShellInWorkspaceOnly }
      : {}),
    disabledTools: assertStringArray(raw.security.disabledTools ?? [], 'security.disabledTools'),
    extraDeniedPaths: assertStringArray(raw.security.extraDeniedPaths ?? [], 'security.extraDeniedPaths'),
    extraDeniedPatterns: assertStringArray(raw.security.extraDeniedPatterns ?? [], 'security.extraDeniedPatterns'),
  };

  if (raw.features !== undefined && !isRecord(raw.features)) {
    throw new Error('config error: features must be an object');
  }
  const featuresObj = isRecord(raw.features) ? raw.features : {};
  const features: FeaturesConfigV2 =
    featuresObj.skillDirs !== undefined
      ? { skillDirs: assertStringArray(featuresObj.skillDirs, 'features.skillDirs') }
      : {};

  const clientId = assertNonEmptyString(raw.clientId, 'clientId');
  const clientSecretHash = assertNonEmptyString(raw.clientSecretHash, 'clientSecretHash');
  const accessTokenTtlSec = assertPositiveNumber(raw.accessTokenTtlSec, 'accessTokenTtlSec');
  const authCodeTtlSec = assertPositiveNumber(raw.authCodeTtlSec, 'authCodeTtlSec');
  const refreshIdleDays =
    raw.refreshIdleDays === undefined ? DEFAULT_REFRESH_IDLE_DAYS : assertPositiveNumber(raw.refreshIdleDays, 'refreshIdleDays');
  const auditRetentionDays =
    raw.auditRetentionDays === undefined ? DEFAULT_AUDIT_RETENTION_DAYS : assertPositiveNumber(raw.auditRetentionDays, 'auditRetentionDays');
  const workspaces = raw.workspaces === undefined ? [] : assertWorkspaces(raw.workspaces);

  return {
    schemaVersion: 2,
    dataDir: resolvedDataDir,
    locale: raw.locale,
    exposure,
    security,
    features,
    clientId,
    clientSecretHash,
    accessTokenTtlSec,
    authCodeTtlSec,
    refreshIdleDays,
    auditRetentionDays,
    workspaces,
  };
}

export function toBridgeConfigV2(cfg: BridgeConfig | BridgeConfigV2): BridgeConfigV2 {
  return normalizeConfig(cfg, cfg.dataDir);
}

export function toLegacyBridgeConfig(cfgV2: BridgeConfigV2): BridgeConfig {
  const exp = cfgV2.exposure;
  return {
    dataDir: cfgV2.dataDir,
    publicBaseUrl: exp.publicBaseUrl,
    tailnetBaseUrl: exp.mode === 'tailscale' ? exp.adminBaseUrl : `http://127.0.0.1:${exp.adminPort}`,
    publicListen: { host: '127.0.0.1', port: exp.publicPort },
    tailnetListen: { host: '127.0.0.1', port: exp.adminPort },
    allowedTailscaleLogin: exp.mode === 'tailscale' ? exp.allowedTailscaleLogin : '',
    clientId: cfgV2.clientId,
    clientSecretHash: cfgV2.clientSecretHash,
    accessTokenTtlSec: cfgV2.accessTokenTtlSec,
    authCodeTtlSec: cfgV2.authCodeTtlSec,
    refreshIdleDays: cfgV2.refreshIdleDays,
    auditRetentionDays: cfgV2.auditRetentionDays,
    extraDeniedPaths: cfgV2.security.extraDeniedPaths,
    workspaces: cfgV2.workspaces,
    ...(cfgV2.features.skillDirs !== undefined ? { skillDirs: cfgV2.features.skillDirs } : {}),
  };
}

export function validateStartupConfig(cfg: BridgeConfigV2): void {
  // 1. Schema / required fields & ports
  if (cfg.schemaVersion !== 2) throw new Error('startup config error: schemaVersion must be 2');
  assertNonEmptyString(cfg.dataDir, 'dataDir');
  assertNonEmptyString(cfg.clientId, 'clientId');
  assertNonEmptyString(cfg.clientSecretHash, 'clientSecretHash');
  assertPositiveNumber(cfg.accessTokenTtlSec, 'accessTokenTtlSec');
  assertPositiveNumber(cfg.authCodeTtlSec, 'authCodeTtlSec');
  assertPositiveNumber(cfg.refreshIdleDays, 'refreshIdleDays');
  assertPositiveNumber(cfg.auditRetentionDays, 'auditRetentionDays');

  const { publicPort, adminPort } = cfg.exposure;
  assertPortNumber(publicPort, 'exposure.publicPort');
  assertPortNumber(adminPort, 'exposure.adminPort');
  if (publicPort !== 0 && publicPort === adminPort) {
    throw new Error(`startup config error: publicPort and adminPort must differ (both ${publicPort})`);
  }

  // 2. publicBaseUrl must be https://
  assertHttpsUrl(cfg.exposure.publicBaseUrl, 'exposure.publicBaseUrl');

  // 3. tailscale mode requires https:// adminBaseUrl and non-empty allowedTailscaleLogin
  if (cfg.exposure.mode === 'tailscale') {
    assertHttpsUrl(cfg.exposure.adminBaseUrl, 'exposure.adminBaseUrl');
    assertNonEmptyString(cfg.exposure.allowedTailscaleLogin, 'exposure.allowedTailscaleLogin');
  } else if (cfg.exposure.mode !== 'public-https') {
    throw new Error(`startup config error: unsupported exposure.mode`);
  }

  // 4. workspace-only + full requires allowShellInWorkspaceOnly === true
  if (
    cfg.security.accessMode === 'workspace-only' &&
    cfg.security.toolProfile === 'full' &&
    cfg.security.allowShellInWorkspaceOnly !== true
  ) {
    throw new Error(
      'startup config error: security.allowShellInWorkspaceOnly must be true when combining workspace-only with toolProfile "full"',
    );
  }

  // 5. disabledTools must only contain known tool names
  for (const name of cfg.security.disabledTools) {
    if (!KNOWN_TOOLS.has(name)) {
      throw new Error(`startup config error: unknown tool name in security.disabledTools: ${name}`);
    }
  }

  // 6. extraDeniedPatterns constraints (<= 100 entries, 1..128 chars, no control chars or path separators)
  if (cfg.security.extraDeniedPatterns.length > 100) {
    throw new Error('startup config error: security.extraDeniedPatterns exceeds 100 entries');
  }
  for (const pat of cfg.security.extraDeniedPatterns) {
    if (typeof pat !== 'string' || pat.length === 0 || pat.length > 128) {
      throw new Error(`startup config error: invalid extraDeniedPatterns entry length: "${String(pat)}"`);
    }
    if (/[\x00-\x1f\x7f\\/]/.test(pat)) {
      throw new Error(`startup config error: extraDeniedPatterns entry contains forbidden characters: "${pat}"`);
    }
  }

  // 8. extraDeniedPaths & workspaces[].path must be local absolute paths
  for (const p of cfg.security.extraDeniedPaths) {
    if (toLocalDrivePath(p) === null) {
      throw new Error(`startup config error: security.extraDeniedPaths entry is not a local absolute path: ${p}`);
    }
  }
  for (const w of cfg.workspaces) {
    assertNonEmptyString(w.name, 'workspaces[].name');
    if (toLocalDrivePath(w.path) === null) {
      throw new Error(`startup config error: workspace path is not a local absolute path: ${w.path}`);
    }
  }

  // 7. workspace-only + features.skillDirs must all reside within registered workspaces
  if (cfg.features.skillDirs && cfg.features.skillDirs.length > 0) {
    for (const dir of cfg.features.skillDirs) {
      if (toLocalDrivePath(dir) === null) {
        throw new Error(`startup config error: features.skillDirs entry is not a local absolute path: ${dir}`);
      }
    }
    if (cfg.security.accessMode === 'workspace-only') {
      const wsNorms = cfg.workspaces
        .map((w) => resolveNormalizedRealPath(w.path))
        .filter((p): p is string => p !== null);
      for (const dir of cfg.features.skillDirs) {
        const dirNorm = resolveNormalizedRealPath(dir);
        const inside =
          dirNorm !== null &&
          wsNorms.some((ws) => dirNorm === ws || dirNorm.startsWith(ws.endsWith(sep) ? ws : ws + sep));
        if (!inside) {
          throw new Error(`startup config error: features.skillDirs entry must be inside a registered workspace in workspace-only mode: ${dir}`);
        }
      }
    }
  }
}

export function loadConfigV2(dataDir: string): BridgeConfigV2 {
  const file = join(dataDir, CONFIG_FILE);
  if (!existsSync(file)) throw new ConfigMissingError(file);
  return normalizeConfig(JSON.parse(readFileSync(file, 'utf8')), dataDir);
}

export function saveConfigV2(cfg: BridgeConfigV2): void {
  writeFileAtomic(join(cfg.dataDir, CONFIG_FILE), JSON.stringify(cfg, null, 2));
}

export function configFormat(dataDir: string): 'v1' | 'v2' {
  const file = join(dataDir, CONFIG_FILE);
  if (!existsSync(file)) throw new ConfigMissingError(file);
  const raw = JSON.parse(readFileSync(file, 'utf8')) as unknown;
  if (isRecord(raw) && raw.schemaVersion === 2) return 'v2';
  return 'v1';
}

export function saveConfigV1Patch(
  dataDir: string,
  patch: Partial<Pick<BridgeConfig, 'workspaces' | 'clientSecretHash'>>,
): void {
  const file = join(dataDir, CONFIG_FILE);
  if (!existsSync(file)) throw new ConfigMissingError(file);
  const raw = JSON.parse(readFileSync(file, 'utf8')) as unknown;
  if (!isRecord(raw) || raw.schemaVersion === 2) {
    throw new Error('saveConfigV1Patch can only be called on a v1 config.json');
  }
  const updated: Record<string, unknown> = { ...raw };
  if (patch.workspaces !== undefined) updated.workspaces = patch.workspaces;
  if (patch.clientSecretHash !== undefined) updated.clientSecretHash = patch.clientSecretHash;
  writeFileAtomic(file, JSON.stringify(updated, null, 2));
}

/**
 * Stat-cached reader for config.json (v2 normalized). Avoids reading and parsing the file on every request
 * while still picking up live updates (e.g. `setup --rotate-secret` or `workspace add`).
 */
export class CachedConfigV2Loader {
  private readonly filePath: string;
  private cachedSig: string | null = null;
  private cachedValue: BridgeConfigV2 | undefined;

  constructor(
    private readonly dataDir: string,
    private readonly loadFn: (dir: string) => BridgeConfigV2 = loadConfigV2,
  ) {
    this.filePath = join(dataDir, CONFIG_FILE);
  }

  read(): BridgeConfigV2 {
    const sig = this.fileSig();
    if (sig !== null && sig === this.cachedSig && this.cachedValue !== undefined) {
      return this.cachedValue;
    }
    try {
      const cfg = this.loadFn(this.dataDir);
      this.cachedSig = this.fileSig();
      this.cachedValue = cfg;
      return cfg;
    } catch (e) {
      if (this.cachedValue !== undefined) return this.cachedValue;
      throw e;
    }
  }

  private fileSig(): string | null {
    try {
      const s = statSync(this.filePath);
      return `${s.ino}:${s.size}:${s.mtimeMs}:${s.ctimeMs}`;
    } catch {
      return null;
    }
  }
}

/**
 * Stat-cached reader for config.json. Avoids reading and parsing the file on every request
 * while still picking up live updates (e.g. `setup --rotate-secret` or `workspace add`).
 */
export class CachedConfigLoader {
  private readonly filePath: string;
  private cachedSig: string | null = null;
  private cachedValue: BridgeConfig | undefined;

  constructor(
    private readonly dataDir: string,
    private readonly loadFn: (dir: string) => BridgeConfig = loadConfig,
  ) {
    this.filePath = join(dataDir, CONFIG_FILE);
  }

  read(): BridgeConfig {
    const sig = this.fileSig();
    if (sig !== null && sig === this.cachedSig && this.cachedValue !== undefined) {
      return this.cachedValue;
    }
    try {
      const cfg = this.loadFn(this.dataDir);
      this.cachedSig = this.fileSig();
      this.cachedValue = cfg;
      return cfg;
    } catch (e) {
      if (this.cachedValue !== undefined) return this.cachedValue;
      throw e;
    }
  }

  private fileSig(): string | null {
    try {
      const s = statSync(this.filePath);
      return `${s.ino}:${s.size}:${s.mtimeMs}:${s.ctimeMs}`;
    } catch {
      return null;
    }
  }
}
