import { existsSync, realpathSync } from 'node:fs';
import { basename, dirname, join, resolve, sep } from 'node:path';

export type DenyRule =
  | { kind: 'path'; path: string }
  | { kind: 'path-prefix'; prefix: string }
  | { kind: 'name'; pattern: RegExp }
  | { kind: 'glob'; pattern: string };

export type DeniedReason = 'invalid_path' | 'restricted_path';

export class DeniedError extends Error {
  readonly reason: DeniedReason;

  constructor(target: string, reason: DeniedReason = 'restricted_path') {
    super(
      reason === 'invalid_path'
        ? `path is not a valid absolute local drive path (expected C:\\..., no relative paths, network shares, devices, or streams): ${target}`
        : `access to this path is blocked by the bridge's security policy (credential or protected location): ${target}`,
    );
    this.name = 'DeniedError';
    this.reason = reason;
  }
}

export interface DenyEnv {
  home: string;
  appData: string;
  localAppData: string;
  dataDir: string;
}

const HOME_ENTRIES = ['.ssh', '.gnupg', '.aws', '.azure', '.kube', '.docker', '.config\\gh', '.claude\\.credentials.json', '.gemini\\oauth_creds.json'];
const LOCAL_APPDATA_ENTRIES = [
  'Google\\Chrome\\User Data',
  'Microsoft\\Edge\\User Data',
  'BraveSoftware\\Brave-Browser\\User Data',
  'Vivaldi\\User Data',
  'Microsoft\\Credentials',
  '1Password',
];
const LOCAL_APPDATA_PREFIX_ENTRIES = ['Packages\\TheBrowserCompany.Arc'];
const APPDATA_ENTRIES = ['Mozilla\\Firefox\\Profiles', 'Opera Software', 'gcloud', 'Microsoft\\Credentials', 'Microsoft\\Protect', 'Bitwarden', 'GitHub CLI'];
const DATA_DIR_ENTRIES = ['config.json', 'tokens.json', 'state.json', 'runtime.token', 'config.json.v1.bak', 'client-secret.txt'];
const NAME_PATTERNS = [
  /^\.env/i,
  /\.env$/i,
  /\.(pem|key|pfx|p12|kdbx|tfvars|jks|keystore|p8)$/i,
  /^id_/i,
  /^\.git-credentials$/i,
  /^\.npmrc$/i,
  /^[._]netrc$/i,
  /^\.pypirc$/i,
  /^credentials\.json$/i,
];

/** Non-backtracking iterative 2-pointer glob matcher (`*` and `?` only, case-insensitive, immune to ReDoS). */
export function matchSimpleGlob(name: string, pattern: string): boolean {
  const s = name.toLowerCase();
  const p = pattern.toLowerCase();
  let si = 0;
  let pi = 0;
  let starIdx = -1;
  let matchIdx = 0;
  while (si < s.length) {
    if (pi < p.length && (p[pi] === '?' || p[pi] === s[si])) {
      si++;
      pi++;
    } else if (pi < p.length && p[pi] === '*') {
      starIdx = pi;
      matchIdx = si;
      pi++;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx++;
      si = matchIdx;
    } else {
      return false;
    }
  }
  while (pi < p.length && p[pi] === '*') pi++;
  return pi === p.length;
}

export function defaultDenyRules(env: DenyEnv, extra: string[], extraPatterns: string[] = []): DenyRule[] {
  const paths = [
    ...HOME_ENTRIES.map((e) => join(env.home, e)),
    ...LOCAL_APPDATA_ENTRIES.map((e) => join(env.localAppData, e)),
    ...APPDATA_ENTRIES.map((e) => join(env.appData, e)),
    ...DATA_DIR_ENTRIES.map((e) => join(env.dataDir, e)),
    ...extra,
  ];
  return [
    ...paths.flatMap((p) => expandPathVariants(p).map((path): DenyRule => ({ kind: 'path', path }))),
    ...LOCAL_APPDATA_PREFIX_ENTRIES.flatMap((e) =>
      expandPathVariants(join(env.localAppData, e)).map((prefix): DenyRule => ({ kind: 'path-prefix', prefix })),
    ),
    ...NAME_PATTERNS.map((pattern): DenyRule => ({ kind: 'name', pattern })),
    ...extraPatterns.map((pattern): DenyRule => ({ kind: 'glob', pattern })),
  ];
}

/** Directories and credential files that write/edit tools must never touch. */
export function defaultWriteProtectedPaths(env: DenyEnv): string[] {
  return [
    env.dataDir,
    ...HOME_ENTRIES.map((e) => join(env.home, e)),
    ...LOCAL_APPDATA_ENTRIES.map((e) => join(env.localAppData, e)),
    ...APPDATA_ENTRIES.map((e) => join(env.appData, e)),
  ];
}

/**
 * True when the path (or what it really points to through links/junctions) is blocked.
 * Anything that is not an explicit absolute local drive path (relative paths, UNC shares,
 * admin shares, \\.\ devices, alternate data streams) is blocked before the filesystem is touched.
 */
export function isReadDenied(target: string, rules: DenyRule[]): boolean {
  const local = toLocalDrivePath(target);
  if (local === null) return true;
  const candidates = new Set([normalize(local)]);
  const real = realPathOf(local);
  if (real) candidates.add(normalize(real));
  for (const cand of candidates) {
    if (isNormalizedPathDenied(cand, rules)) return true;
  }
  return false;
}

/** Resolves the realpath of a local path (via nearest existing ancestor), normalized to lowercase. */
export function resolveNormalizedRealPath(target: string): string | null {
  const real = realPathOf(target);
  return real ? normalize(real) : null;
}

/**
 * Fast deny check for a non-symlink child inside a directory whose normalized logical path and
 * normalized realpath are already known. Avoids per-file realpathSync syscalls during scans.
 */
export function isChildReadDenied(
  parentNorm: string,
  parentRealNorm: string | null,
  childName: string,
  rules: DenyRule[],
): boolean {
  const childLower = childName.toLowerCase();
  const logical = parentNorm.endsWith(sep) ? parentNorm + childLower : parentNorm + sep + childLower;
  if (isNormalizedPathDenied(logical, rules)) return true;
  if (parentRealNorm && parentRealNorm !== parentNorm) {
    const real = parentRealNorm.endsWith(sep) ? parentRealNorm + childLower : parentRealNorm + sep + childLower;
    if (isNormalizedPathDenied(real, rules)) return true;
  }
  return false;
}

function isNormalizedPathDenied(cand: string, rules: DenyRule[]): boolean {
  for (const rule of rules) {
    if (rule.kind === 'path') {
      if (cand === rule.path || cand.startsWith(rule.path.endsWith(sep) ? rule.path : rule.path + sep)) return true;
    } else if (rule.kind === 'path-prefix') {
      if (cand.startsWith(rule.prefix)) return true;
    } else if (rule.kind === 'name') {
      if (rule.pattern.test(basename(cand))) return true;
    } else if (matchSimpleGlob(basename(cand), rule.pattern)) {
      return true;
    }
  }
  return false;
}

/**
 * True when writing/editing `target` is blocked: all read-deny rules, anything inside `dataDir`, and
 * anything inside a `.git` folder (or a `.git` file), whose config and hooks can make git run commands.
 */
export function isWriteDenied(target: string, rules: DenyRule[], dataDir: string): boolean {
  if (isReadDenied(target, rules)) return true;
  if (dataDir && isPathUnderDirs(target, [dataDir])) return true;
  if (isInGitDir(target)) return true;
  return false;
}

/** Windows ignores trailing dots and spaces in a path segment, so `.git.` and `.git ` name the same folder. */
function isGitSegment(segment: string): boolean {
  return segment.replace(/[. ]+$/, '') === '.git';
}

function isInGitDir(target: string): boolean {
  const local = toLocalDrivePath(target);
  if (local === null) return true;
  const candidates = [normalize(local)];
  const real = realPathOf(local);
  if (real) candidates.push(normalize(real));
  return candidates.some((c) => c.split(sep).some(isGitSegment));
}

/** Validates that `target` is an explicit absolute local drive path and returns the normalized path. */
export function assertLocalAbsolutePath(target: string): string {
  const local = toLocalDrivePath(target);
  if (local === null) throw new DeniedError(target, 'invalid_path');
  return local;
}

/** True when `target` (including through junctions/symlinks) resolves inside any of `dirs`. */
export function isPathUnderDirs(target: string, dirs: string[]): boolean {
  const local = toLocalDrivePath(target);
  if (local === null) return true;
  const candidates = new Set([normalize(local)]);
  const real = realPathOf(local);
  if (real) candidates.add(normalize(real));
  const normalizedDirs = dirs.flatMap((d) => expandPathVariants(d));
  for (const cand of candidates) {
    for (const dir of normalizedDirs) {
      if (cand === dir || cand.startsWith(dir.endsWith(sep) ? dir : dir + sep)) return true;
    }
  }
  return false;
}

/** `C:\...` (also `C:/...` and `\\?\C:\...`) → absolute drive path; relative paths, UNC, devices, ADS → null. */
export function toLocalDrivePath(target: string): string | null {
  let p = target.replace(/\//g, '\\');
  if (/^\\\\\?\\[a-z]:\\/i.test(p)) p = p.slice(4);
  else if (p.startsWith('\\\\')) return null;
  if (!/^[a-z]:\\/i.test(p)) return null;
  const full = resolve(p);
  if (!/^[a-z]:\\/i.test(full)) return null;
  // A colon after the drive letter can only name a stream (file::$DATA, dir::$INDEX_ALLOCATION).
  if (full.indexOf(':', 2) !== -1) return null;
  return full;
}

function normalize(p: string): string {
  return resolve(p).toLowerCase();
}

/** Includes both logical path and native realpath so Windows 8.3 short paths (e.g. RUNNER~1) and symlinked roots always match. */
function expandPathVariants(p: string): string[] {
  const out = new Set([normalize(p)]);
  const real = realPathOf(p);
  if (real) out.add(normalize(real));
  return [...out];
}

/** Resolves links via the nearest existing ancestor, so not-yet-existing children are covered too. */
export function realPathOf(target: string): string | null {
  let current = resolve(target);
  const rest: string[] = [];
  for (;;) {
    if (existsSync(current)) {
      try {
        return join(realpathSync.native(current), ...rest);
      } catch {
        return null;
      }
    }
    const parent = dirname(current);
    if (parent === current) return null;
    rest.unshift(basename(current));
    current = parent;
  }
}
