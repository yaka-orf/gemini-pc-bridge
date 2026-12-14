import { spawn } from 'node:child_process';
import { resolve } from 'node:path';
import { asAccessPolicy, type AccessPolicy, type PathGuard } from '../security/access-policy.js';
import { DeniedError } from '../security/deny.js';
import { killTree } from './powershell.js';

export type GitAction = 'status' | 'diff' | 'log' | 'branch' | 'show';

export interface GitInspectOptions {
  path: string;
  action: GitAction;
  ref?: string;
  staged?: boolean;
  stat?: boolean;
  limit?: number;
  paths?: string[];
  maxOutputChars?: number;
  timeoutMs?: number;
}

export interface GitInspectResult {
  action: GitAction;
  path: string;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  truncated: boolean;
}

const SAFE_GIT_REF = /^[A-Za-z0-9._/~^:@{}\-]+$/;

// リポジトリの設定で外部プログラムが動かないようにする（fsmonitor・pager・外部 diff・textconv）。
const BASE_ARGS = ['-c', 'core.fsmonitor=false', '-c', 'core.pager=cat', '-c', 'core.quotePath=false'];
const DIFF_SAFETY = ['--no-ext-diff', '--no-textconv'];

interface GitRun {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  truncated: boolean;
}

export const DEFAULT_GIT_TIMEOUT_MS = 30_000;
export const MAX_GIT_TIMEOUT_MS = 50_000;

function formatTimeoutError(action: GitAction, timeoutMs: number): Error {
  const sec = timeoutMs >= 1000 ? `${Math.round(timeoutMs / 1000)}s` : `${timeoutMs}ms`;
  return new Error(`git ${action} timed out after ${sec}`);
}

function runGit(args: string[], cwd: string, maxChars: number, remainingMs: number, timeoutError: () => Error): Promise<GitRun> {
  if (remainingMs <= 0) return Promise.reject(timeoutError());
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn('git', [...BASE_ARGS, ...args], {
      cwd,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';
    let truncated = false;
    let timedOut = false;

    child.stdout.setEncoding('utf8').on('data', (chunk: string) => {
      if (stdout.length >= maxChars) {
        truncated = true;
        return;
      }
      const remaining = maxChars - stdout.length;
      if (chunk.length > remaining) {
        stdout += chunk.slice(0, remaining);
        truncated = true;
      } else {
        stdout += chunk;
      }
    });

    child.stderr.setEncoding('utf8').on('data', (chunk: string) => {
      if (stderr.length < 10_000) stderr += chunk.slice(0, 10_000 - stderr.length);
    });

    const timer = setTimeout(() => {
      timedOut = true;
      if (child.pid) killTree(child.pid);
    }, remainingMs);

    child.on('error', (err) => {
      clearTimeout(timer);
      rejectPromise(err);
    });

    child.on('close', (code) => {
      clearTimeout(timer);
      if (timedOut) {
        rejectPromise(timeoutError());
        return;
      }
      resolvePromise({ exitCode: code, stdout, stderr, truncated });
    });
  });
}

/** `A..B` / `A...B` の両側を取り出す。 */
function refParts(ref: string): string[] {
  return ref.split(/\.{2,3}/).filter((p) => p.length > 0);
}

/**
 * `HEAD:.env`、`:.env`、`:0:.env` のように、ref でファイルを直接指す形を読み取り制限で確認する。
 * パスはリポジトリのルートから（`./` や `../` で始まるときは作業フォルダーから）解決する。
 */
function checkRefPaths(ref: string, repoPath: string, topLevel: string, policy: AccessPolicy): void {
  for (const part of refParts(ref)) {
    const colon = part.lastIndexOf(':');
    if (colon < 0) continue;
    const inRepo = part.slice(colon + 1);
    if (inRepo === '') continue;
    const base = inRepo.startsWith('./') || inRepo.startsWith('../') ? repoPath : topLevel;
    const target = resolve(base, inRepo);
    if (!policy.isReadAllowed(target)) throw new DeniedError(target);
  }
}

async function objectType(spec: string, cwd: string, remainingMs: () => number, timeoutError: () => Error): Promise<string | undefined> {
  const r = await runGit(['cat-file', '-t', `${spec}^{}`], cwd, 1000, remainingMs(), timeoutError);
  return r.exitCode === 0 ? r.stdout.trim() : undefined;
}

/**
 * ブロブ（ファイルの中身）を ID で直接指すことは許さない。
 * rev:path の形なら checkRefPaths で確認済みなので通す。
 */
async function rejectBareBlobs(ref: string, cwd: string, remainingMs: () => number, timeoutError: () => Error): Promise<void> {
  for (const part of refParts(ref)) {
    if (part.includes(':')) continue;
    if ((await objectType(part, cwd, remainingMs, timeoutError)) === 'blob') {
      throw new Error('git_inspect does not show a blob by object id; use rev:path instead');
    }
  }
}

/** 読み取り制限に当たるファイルを、出力から外すための除外パススペックを作る。 */
async function deniedExcludes(
  listArgs: string[],
  cwd: string,
  topLevel: string,
  policy: AccessPolicy,
  remainingMs: () => number,
  timeoutError: () => Error,
): Promise<string[]> {
  const r = await runGit(listArgs, cwd, 5_000_000, remainingMs(), timeoutError);
  if (r.exitCode !== 0) return [];
  if (r.truncated) throw new Error('too many changed files to check against the read restrictions');
  const names = new Set(r.stdout.split('\0').filter((n) => n.length > 0));
  const excludes: string[] = [];
  for (const name of names) {
    if (!policy.isReadAllowed(resolve(topLevel, name))) excludes.push(`:(top,exclude,literal)${name}`);
  }
  return excludes;
}

export async function gitInspect(o: GitInspectOptions, guard: PathGuard): Promise<GitInspectResult> {
  const policy = asAccessPolicy(guard);
  const repoPath = policy.assertReadAllowed(o.path);

  if (o.ref !== undefined) {
    if (!o.ref || o.ref.startsWith('-') || !SAFE_GIT_REF.test(o.ref)) {
      throw new Error('invalid git ref');
    }
  }

  const paths = o.paths?.filter((p) => p.length > 0);
  if (paths) {
    for (const p of paths) {
      const target = resolve(repoPath, p);
      if (!policy.isReadAllowed(target)) throw new DeniedError(target);
    }
  }

  const maxChars = Math.min(200_000, Math.max(1000, Math.floor(o.maxOutputChars ?? 50_000)));
  const timeoutMs = Math.min(MAX_GIT_TIMEOUT_MS, Math.max(1, Math.floor(o.timeoutMs ?? DEFAULT_GIT_TIMEOUT_MS)));
  const deadline = Date.now() + timeoutMs;
  const remainingMs = () => deadline - Date.now();
  const timeoutError = () => formatTimeoutError(o.action, timeoutMs);

  let topLevel = repoPath;
  const top = await runGit(['rev-parse', '--show-toplevel'], repoPath, 10_000, remainingMs(), timeoutError);
  if (top.exitCode === 0 && top.stdout.trim()) {
    topLevel = resolve(top.stdout.trim());
    policy.assertReadAllowed(topLevel);
  }
  if (o.ref) {
    checkRefPaths(o.ref, repoPath, topLevel, policy);
    await rejectBareBlobs(o.ref, repoPath, remainingMs, timeoutError);
  }

  const pathspec = paths ?? [];
  const args: string[] = [];
  switch (o.action) {
    case 'status':
      args.push('status', '--short', '--branch');
      break;
    case 'diff': {
      const revs = [...(o.staged ? ['--cached'] : []), ...(o.ref ? [o.ref] : [])];
      const excludes = await deniedExcludes(
        ['diff', ...DIFF_SAFETY, '--name-only', '--no-renames', '-z', ...revs, '--', ...pathspec],
        repoPath,
        topLevel,
        policy,
        remainingMs,
        timeoutError,
      );
      args.push('diff', ...DIFF_SAFETY, ...revs);
      if (o.stat) args.push('--stat');
      if (pathspec.length || excludes.length) args.push('--', ...pathspec, ...excludes);
      break;
    }
    case 'log': {
      const limit = Math.min(100, Math.max(1, Math.floor(o.limit ?? 20)));
      args.push('log', '-n', String(limit), '--oneline', '--decorate');
      if (o.ref) args.push(o.ref);
      if (pathspec.length) args.push('--', ...pathspec);
      break;
    }
    case 'branch':
      args.push('branch', '--list', '-vv');
      break;
    case 'show': {
      const ref = o.ref ?? 'HEAD';
      let excludes: string[] = [];
      if ((await objectType(ref, repoPath, remainingMs, timeoutError)) === 'commit') {
        excludes = await deniedExcludes(
          ['show', ...DIFF_SAFETY, '--name-only', '--no-renames', '-z', '--format=', ref, '--', ...pathspec],
          repoPath,
          topLevel,
          policy,
          remainingMs,
          timeoutError,
        );
      }
      args.push('show', ...DIFF_SAFETY);
      if (o.stat) args.push('--stat');
      args.push(ref);
      if (pathspec.length || excludes.length) args.push('--', ...pathspec, ...excludes);
      break;
    }
  }

  const r = await runGit(args, repoPath, maxChars, remainingMs(), timeoutError);
  return { action: o.action, path: repoPath, ...r };
}
