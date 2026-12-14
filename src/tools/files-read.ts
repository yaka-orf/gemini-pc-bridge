import { spawn } from 'node:child_process';
import { type Dirent } from 'node:fs';
import { lstat, open, readdir, readFile, readlink, stat } from 'node:fs/promises';
import { dirname, join, matchesGlob, resolve } from 'node:path';
import { Worker } from 'node:worker_threads';
import { asAccessPolicy, type AccessPolicy, type PathGuard } from '../security/access-policy.js';
import { resolveNormalizedRealPath } from '../security/deny.js';
import { decodeText } from '../util/text.js';
import { killTree } from './powershell.js';

export const MAX_READ_BYTES = 5 * 1024 * 1024;
export const DEFAULT_MAX_READ_CHARS = 100_000;
export const MAX_READ_LINES = 5000;
const ALWAYS_SKIP_DIRS = new Set(['.git', 'node_modules']);
const DEFAULT_SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'target',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.venv',
  'venv',
  '__pycache__',
  '.pytest_cache',
  '.mypy_cache',
  '.turbo',
  '.cache',
  'coverage',
  'out',
]);

export class BinaryFileError extends Error {
  constructor(path: string) {
    super(`binary file, not readable as text: ${path}`);
    this.name = 'BinaryFileError';
  }
}

export class FileTooLargeError extends Error {
  constructor(path: string, size: number, shellEnabled = true) {
    super(
      shellEnabled
        ? `file is ${size} bytes, larger than the ${MAX_READ_BYTES}-byte limit; use run_powershell to inspect it: ${path}`
        : `file is ${size} bytes, larger than the ${MAX_READ_BYTES}-byte limit: ${path}`,
    );
    this.name = 'FileTooLargeError';
  }
}

export interface DirEntry {
  name: string;
  type: 'file' | 'dir' | 'link';
  size: number;
  mtime: string;
  linkTarget?: string;
}

export type ListDirectorySortBy = 'name' | 'mtime' | 'size';

export interface ListDirectoryOptions {
  limit?: number;
  glob?: string;
  sortBy?: ListDirectorySortBy;
  descending?: boolean;
  maxDepth?: number;
  includeBuildDirs?: boolean;
  excludeDirs?: string[];
  /** Internal cap for stat-based sorting (defaults to MAX_STAT_ENTRIES). */
  maxStatEntries?: number;
}

export interface ListDirectoriesItemResult {
  path: string;
  ok: boolean;
  entries?: DirEntry[];
  truncated?: boolean;
  partialSort?: boolean;
  error?: string;
}

export const MAX_LIST_DIRECTORIES = 20;
const MAX_STAT_ENTRIES = 5000;
const MAX_TREE_DEPTH = 5;
const MAX_TREE_SCAN = 20_000;

async function safeLinkTarget(full: string, policy: AccessPolicy): Promise<string | undefined> {
  try {
    const raw = await readlink(full);
    const resolved = resolve(dirname(full), raw);
    if (!policy.isReadAllowed(resolved)) return undefined;
    return raw;
  } catch {
    return undefined;
  }
}

export async function listDirectory(
  dir: string,
  guard: PathGuard,
  opts: number | ListDirectoryOptions = 500,
): Promise<{ entries: DirEntry[]; truncated: boolean; partialSort?: boolean }> {
  const policy = asAccessPolicy(guard);
  const full = policy.assertReadAllowed(dir);
  const o: ListDirectoryOptions = typeof opts === 'number' ? { limit: opts } : opts;
  const limit = Math.min(5000, Math.max(1, Math.floor(o.limit ?? 500)));
  const sortBy: ListDirectorySortBy = o.sortBy ?? 'name';
  const descending = Boolean(o.descending);
  const glob = o.glob?.toLowerCase();
  const maxDepth = Math.min(MAX_TREE_DEPTH, Math.max(1, Math.floor(o.maxDepth ?? 1)));

  if (maxDepth > 1) {
    return listDirectoryTree(full, policy, {
      limit,
      glob,
      sortBy,
      descending,
      maxDepth,
      includeBuildDirs: o.includeBuildDirs,
      excludeDirs: o.excludeDirs,
      maxStatEntries: o.maxStatEntries,
    });
  }

  let dirents = await readdir(full, { withFileTypes: true });
  if (glob) {
    dirents = dirents.filter((d) => matchesGlob(d.name.toLowerCase(), glob));
  }
  const totalMatched = dirents.length;

  if (sortBy === 'name') {
    dirents.sort((a, b) => (descending ? b.name.localeCompare(a.name) : a.name.localeCompare(b.name)));
    const entries: DirEntry[] = [];
    for (const d of dirents.slice(0, limit)) {
      const entryPath = join(full, d.name);
      let size = 0;
      let mtime = '';
      try {
        const s = await lstat(entryPath);
        size = s.isFile() ? s.size : 0;
        mtime = s.mtime.toISOString();
      } catch {
        // Locked or vanished entries still appear by name.
      }
      const linkTarget = d.isSymbolicLink() ? await safeLinkTarget(entryPath, policy) : undefined;
      entries.push({ name: d.name, type: typeOf(d), size, mtime, ...(linkTarget ? { linkTarget } : {}) });
    }
    return { entries, truncated: totalMatched > limit };
  }

  dirents.sort((a, b) => a.name.localeCompare(b.name));
  const statCap = Math.min(MAX_STAT_ENTRIES, Math.max(1, Math.floor(o.maxStatEntries ?? MAX_STAT_ENTRIES)));
  const partialSort = totalMatched > statCap;
  const items: Array<DirEntry & { mtimeMs: number }> = [];
  for (const d of dirents.slice(0, statCap)) {
    const entryPath = join(full, d.name);
    let size = 0;
    let mtime = '';
    let mtimeMs = 0;
    try {
      const s = await lstat(entryPath);
      size = s.isFile() ? s.size : 0;
      mtime = s.mtime.toISOString();
      mtimeMs = s.mtimeMs;
    } catch {
      // Locked or vanished entries still appear by name.
    }
    const linkTarget = d.isSymbolicLink() ? await safeLinkTarget(entryPath, policy) : undefined;
    items.push({ name: d.name, type: typeOf(d), size, mtime, mtimeMs, ...(linkTarget ? { linkTarget } : {}) });
  }
  items.sort((a, b) => {
    const diff = sortBy === 'mtime' ? a.mtimeMs - b.mtimeMs : a.size - b.size;
    if (diff !== 0) return descending ? -diff : diff;
    return a.name.localeCompare(b.name);
  });
  const entries: DirEntry[] = items
    .slice(0, limit)
    .map(({ name, type, size, mtime, linkTarget }) => ({ name, type, size, mtime, ...(linkTarget ? { linkTarget } : {}) }));
  return { entries, truncated: totalMatched > limit || partialSort, ...(partialSort ? { partialSort: true } : {}) };
}

async function listDirectoryTree(
  root: string,
  policy: AccessPolicy,
  o: {
    limit: number;
    glob?: string;
    sortBy: ListDirectorySortBy;
    descending: boolean;
    maxDepth: number;
    includeBuildDirs?: boolean;
    excludeDirs?: string[];
    maxStatEntries?: number;
  },
): Promise<{ entries: DirEntry[]; truncated: boolean; partialSort?: boolean }> {
  const skipDirs = new Set(o.includeBuildDirs ? ALWAYS_SKIP_DIRS : DEFAULT_SKIP_DIRS);
  if (o.excludeDirs) {
    for (const d of o.excludeDirs) skipDirs.add(d.toLowerCase());
  }

  interface Candidate {
    rel: string;
    full: string;
    type: DirEntry['type'];
    isLink: boolean;
  }

  const matched: Candidate[] = [];
  let scanTruncated = false;
  let scanned = 0;
  const queue: Array<{ dir: string; relPrefix: string; depth: number }> = [{ dir: root, relPrefix: '', depth: 1 }];

  while (queue.length > 0 && !scanTruncated) {
    const { dir, relPrefix, depth } = queue.shift()!;
    let dirents: Dirent[];
    try {
      dirents = await readdir(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    dirents.sort((a, b) => a.name.localeCompare(b.name));
    const parentNorm = resolve(dir).toLowerCase();
    const parentRealNorm = resolveNormalizedRealPath(dir);

    for (const d of dirents) {
      if (scanned >= MAX_TREE_SCAN) {
        scanTruncated = true;
        break;
      }
      scanned++;
      const entryFull = join(dir, d.name);
      const isLink = d.isSymbolicLink();
      if (!policy.isChildReadAllowed(parentNorm, parentRealNorm, d.name, isLink)) continue;

      const isDir = d.isDirectory() && !isLink;
      if (isDir && skipDirs.has(d.name.toLowerCase())) continue;

      const rel = relPrefix ? join(relPrefix, d.name) : d.name;
      if (!o.glob || matchesGlob(d.name.toLowerCase(), o.glob)) {
        matched.push({ rel, full: entryFull, type: typeOf(d), isLink });
      }
      if (isDir && depth < o.maxDepth) {
        queue.push({ dir: entryFull, relPrefix: rel, depth: depth + 1 });
      }
    }
  }

  const totalMatched = matched.length;
  if (o.sortBy === 'name') {
    matched.sort((a, b) => (o.descending ? b.rel.localeCompare(a.rel) : a.rel.localeCompare(b.rel)));
    const entries: DirEntry[] = [];
    for (const c of matched.slice(0, o.limit)) {
      let size = 0;
      let mtime = '';
      try {
        const s = await lstat(c.full);
        size = s.isFile() ? s.size : 0;
        mtime = s.mtime.toISOString();
      } catch {
        // Ignore vanished/locked entry.
      }
      const linkTarget = c.isLink ? await safeLinkTarget(c.full, policy) : undefined;
      entries.push({ name: c.rel, type: c.type, size, mtime, ...(linkTarget ? { linkTarget } : {}) });
    }
    return { entries, truncated: totalMatched > o.limit || scanTruncated };
  }

  matched.sort((a, b) => a.rel.localeCompare(b.rel));
  const statCap = Math.min(MAX_STAT_ENTRIES, Math.max(1, Math.floor(o.maxStatEntries ?? MAX_STAT_ENTRIES)));
  const partialSort = totalMatched > statCap;
  const items: Array<DirEntry & { mtimeMs: number }> = [];
  for (const c of matched.slice(0, statCap)) {
    let size = 0;
    let mtime = '';
    let mtimeMs = 0;
    try {
      const s = await lstat(c.full);
      size = s.isFile() ? s.size : 0;
      mtime = s.mtime.toISOString();
      mtimeMs = s.mtimeMs;
    } catch {
      // Ignore vanished/locked entry.
    }
    const linkTarget = c.isLink ? await safeLinkTarget(c.full, policy) : undefined;
    items.push({ name: c.rel, type: c.type, size, mtime, mtimeMs, ...(linkTarget ? { linkTarget } : {}) });
  }
  items.sort((a, b) => {
    const diff = o.sortBy === 'mtime' ? a.mtimeMs - b.mtimeMs : a.size - b.size;
    if (diff !== 0) return o.descending ? -diff : diff;
    return a.name.localeCompare(b.name);
  });
  const entries: DirEntry[] = items
    .slice(0, o.limit)
    .map(({ name, type, size, mtime, linkTarget }) => ({ name, type, size, mtime, ...(linkTarget ? { linkTarget } : {}) }));
  return {
    entries,
    truncated: totalMatched > o.limit || partialSort || scanTruncated,
    ...(partialSort ? { partialSort: true } : {}),
  };
}

export async function listDirectories(
  paths: string[],
  guard: PathGuard,
  opts: ListDirectoryOptions = {},
): Promise<{ results: ListDirectoriesItemResult[] }> {
  if (paths.length < 1 || paths.length > MAX_LIST_DIRECTORIES) {
    throw new Error(`paths must contain between 1 and ${MAX_LIST_DIRECTORIES} entries`);
  }
  const results: ListDirectoriesItemResult[] = [];
  for (const p of paths) {
    try {
      const r = await listDirectory(p, guard, opts);
      results.push({ path: p, ok: true, ...r });
    } catch (e) {
      results.push({ path: p, ok: false, error: e instanceof Error ? e.message : String(e) });
    }
  }
  return { results };
}

export interface ReadTextFileResult {
  text: string;
  encoding: string;
  totalLines: number | null;
  startLine: number | null;
  endLine: number | null;
  truncated: boolean;
  partialFile?: boolean;
  fileBytes?: number;
}

export async function readTextFile(
  file: string,
  guard: PathGuard,
  opts: {
    startLine?: number;
    maxLines?: number;
    tailLines?: number;
    maxChars?: number;
    includeLineNumbers?: boolean;
    shellEnabled?: boolean;
  } = {},
): Promise<ReadTextFileResult> {
  if (opts.startLine !== undefined && opts.tailLines !== undefined) {
    throw new Error('specify either startLine or tailLines, not both');
  }
  const policy = asAccessPolicy(guard);
  const full = policy.assertReadAllowed(file);
  const s = await stat(full);
  if (s.size > MAX_READ_BYTES) {
    if (opts.tailLines !== undefined) {
      return readTextFileTailSeek(full, s.size, opts);
    }
    throw new FileTooLargeError(full, s.size, opts.shellEnabled ?? true);
  }
  const decoded = decodeText(await readFile(full));
  if (!decoded) throw new BinaryFileError(full);
  const lines = decoded.text.split(/\r?\n/);
  if (lines.length > 1 && lines[lines.length - 1] === '') lines.pop();
  const total = lines.length;
  const isTail = opts.tailLines !== undefined;
  let startLine: number;
  let slice: string[];
  let endLine: number;
  if (isTail) {
    const tailCount = Math.min(MAX_READ_LINES, Math.max(1, Math.floor(opts.tailLines!)));
    startLine = Math.max(1, total - tailCount + 1);
    slice = lines.slice(startLine - 1, total);
    endLine = total;
  } else {
    startLine = Math.max(1, Math.floor(opts.startLine ?? 1));
    const maxLines = Math.min(MAX_READ_LINES, Math.max(1, Math.floor(opts.maxLines ?? 400)));
    slice = lines.slice(startLine - 1, startLine - 1 + maxLines);
    endLine = slice.length === 0 ? Math.min(total, startLine - 1) : startLine + slice.length - 1;
  }
  const formatted = opts.includeLineNumbers ? slice.map((line, idx) => `${startLine + idx}: ${line}`) : slice;
  let text = formatted.join('\n');
  const maxChars = Math.min(200_000, Math.max(100, Math.floor(opts.maxChars ?? DEFAULT_MAX_READ_CHARS)));
  let charTruncated = false;
  if (text.length > maxChars) {
    text = isTail ? text.slice(text.length - maxChars) : text.slice(0, maxChars);
    charTruncated = true;
  }
  return {
    text,
    encoding: decoded.encoding,
    totalLines: total,
    startLine,
    endLine,
    truncated: (isTail ? startLine > 1 : endLine < total) || charTruncated,
  };
}

/** Reads the last MAX_READ_BYTES of a >5 MiB file when tailLines is requested. */
async function readTextFileTailSeek(
  full: string,
  fileSize: number,
  opts: { tailLines?: number; maxChars?: number; shellEnabled?: boolean },
): Promise<ReadTextFileResult> {
  const fh = await open(full, 'r');
  try {
    // Inspect file head first for binary / UTF-16LE detection.
    const headBuf = Buffer.alloc(Math.min(8192, fileSize));
    const headRes = await fh.read(headBuf, 0, headBuf.length, 0);
    const head = headBuf.subarray(0, headRes.bytesRead);
    if (head.length >= 2 && head[0] === 0xff && head[1] === 0xfe) {
      throw new FileTooLargeError(full, fileSize, opts.shellEnabled ?? true);
    }
    if (head.includes(0)) {
      throw new BinaryFileError(full);
    }

    const windowSize = Math.min(MAX_READ_BYTES, fileSize);
    const tailBuf = Buffer.alloc(windowSize);
    const tailRes = await fh.read(tailBuf, 0, windowSize, fileSize - windowSize);
    let raw = tailBuf.subarray(0, tailRes.bytesRead);
    if (raw.subarray(0, 8192).includes(0)) {
      throw new BinaryFileError(full);
    }
    // Skip any leading UTF-8 continuation bytes so we start at a clean character boundary.
    let skip = 0;
    while (skip < raw.length && skip < 4 && (raw[skip]! & 0xc0) === 0x80) skip++;
    raw = raw.subarray(skip);

    const decoded = decodeText(raw);
    if (!decoded) throw new BinaryFileError(full);
    const lines = decoded.text.split(/\r?\n/);
    if (lines.length > 1 && lines[lines.length - 1] === '') lines.pop();
    // Drop the first line because the seek window starts mid-line.
    if (lines.length > 1) lines.shift();

    const tailCount = Math.min(MAX_READ_LINES, Math.max(1, Math.floor(opts.tailLines!)));
    const slice = lines.slice(Math.max(0, lines.length - tailCount));
    let text = slice.join('\n');
    const maxChars = Math.min(200_000, Math.max(100, Math.floor(opts.maxChars ?? DEFAULT_MAX_READ_CHARS)));
    if (text.length > maxChars) {
      text = text.slice(text.length - maxChars);
    }
    return {
      text,
      encoding: decoded.encoding,
      totalLines: null,
      startLine: null,
      endLine: null,
      truncated: true,
      partialFile: true,
      fileBytes: fileSize,
    };
  } finally {
    await fh.close();
  }
}

export const MAX_BATCH_FILES = 50;
export const DEFAULT_BATCH_CHARS = 300_000;
export const MAX_BATCH_CHARS = DEFAULT_BATCH_CHARS;
export const MAX_BATCH_CHARS_LIMIT = 500_000;

export interface ReadTextFilesEntry {
  path: string;
  startLine?: number;
  maxLines?: number;
  tailLines?: number;
  maxChars?: number;
  includeLineNumbers?: boolean;
}

export interface ReadTextFilesItemResult {
  path: string;
  ok: boolean;
  text?: string;
  encoding?: string;
  totalLines?: number | null;
  startLine?: number | null;
  endLine?: number | null;
  truncated?: boolean;
  truncatedByTotalLimit?: boolean;
  partialFile?: boolean;
  fileBytes?: number;
  error?: string;
}

export interface ReadTextFilesResult {
  files: ReadTextFilesItemResult[];
  totalChars: number;
}

export async function readTextFiles(
  entries: ReadTextFilesEntry[],
  guard: PathGuard,
  opts: {
    includeLineNumbers?: boolean;
    maxLines?: number;
    maxCharsPerFile?: number;
    maxTotalChars?: number;
    shellEnabled?: boolean;
  } = {},
): Promise<ReadTextFilesResult> {
  if (entries.length < 1 || entries.length > MAX_BATCH_FILES) {
    throw new Error(`files must contain between 1 and ${MAX_BATCH_FILES} entries`);
  }
  const totalBudget = Math.min(MAX_BATCH_CHARS_LIMIT, Math.max(100, Math.floor(opts.maxTotalChars ?? DEFAULT_BATCH_CHARS)));
  const files: ReadTextFilesItemResult[] = [];
  let totalChars = 0;
  for (const entry of entries) {
    const remaining = totalBudget - totalChars;
    if (remaining <= 0) {
      files.push({ path: entry.path, ok: false, error: `total character limit (${totalBudget}) reached` });
      continue;
    }
    try {
      const res = await readTextFile(entry.path, guard, {
        startLine: entry.startLine,
        maxLines: entry.maxLines ?? opts.maxLines,
        tailLines: entry.tailLines,
        maxChars: entry.maxChars ?? opts.maxCharsPerFile,
        includeLineNumbers: entry.includeLineNumbers ?? opts.includeLineNumbers,
        shellEnabled: opts.shellEnabled,
      });
      if (res.text.length > remaining) {
        const sliced = entry.tailLines !== undefined ? res.text.slice(res.text.length - remaining) : res.text.slice(0, remaining);
        totalChars += sliced.length;
        files.push({
          path: entry.path,
          ok: true,
          ...res,
          text: sliced,
          truncated: true,
          truncatedByTotalLimit: true,
        });
      } else {
        totalChars += res.text.length;
        files.push({ path: entry.path, ok: true, ...res });
      }
    } catch (e) {
      files.push({ path: entry.path, ok: false, error: e instanceof Error ? e.message : String(e) });
    }
  }
  return { files, totalChars };
}

export interface ReadTextFilesFromRootOptions {
  root: string;
  namePattern?: string;
  namePatterns?: string[];
  excludePatterns?: string[];
  excludeDirs?: string[];
  includeBuildDirs?: boolean;
  offset?: number;
  maxFiles?: number;
  maxLines?: number;
  maxCharsPerFile?: number;
  maxTotalChars?: number;
  includeLineNumbers?: boolean;
  shellEnabled?: boolean;
}

export interface ReadTextFilesFromRootResult {
  root: string;
  totalMatched: number;
  offset: number;
  files: ReadTextFilesItemResult[];
  totalChars: number;
  hasMore: boolean;
  nextOffset?: number;
}

export async function readTextFilesFromRoot(
  o: ReadTextFilesFromRootOptions,
  guard: PathGuard,
): Promise<ReadTextFilesFromRootResult> {
  const policy = asAccessPolicy(guard);
  const root = policy.assertReadAllowed(o.root);

  const includePatterns = [...(o.namePattern ? [o.namePattern] : []), ...(o.namePatterns ?? [])]
    .map((p) => p.trim().toLowerCase())
    .filter(Boolean);
  const excludePatterns = (o.excludePatterns ?? []).map((p) => p.trim().toLowerCase()).filter(Boolean);
  const skipDirs = new Set(o.includeBuildDirs ? ALWAYS_SKIP_DIRS : DEFAULT_SKIP_DIRS);
  if (o.excludeDirs) {
    for (const d of o.excludeDirs) skipDirs.add(d.toLowerCase());
  }

  const matchedPaths: string[] = [];
  const queue = [root];
  while (queue.length > 0) {
    const dir = queue.shift()!;
    let dirents: Dirent[];
    try {
      dirents = await readdir(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    dirents.sort((a, b) => a.name.localeCompare(b.name));
    const parentNorm = resolve(dir).toLowerCase();
    const parentRealNorm = resolveNormalizedRealPath(dir);
    for (const d of dirents) {
      const full = join(dir, d.name);
      if (!policy.isChildReadAllowed(parentNorm, parentRealNorm, d.name, d.isSymbolicLink())) continue;
      if (d.isDirectory()) {
        if (!skipDirs.has(d.name.toLowerCase())) queue.push(full);
        continue;
      }
      if (!d.isFile()) continue;
      const lowerName = d.name.toLowerCase();
      if (includePatterns.length > 0 && !includePatterns.some((pat) => matchesGlob(lowerName, pat))) continue;
      if (excludePatterns.some((pat) => matchesGlob(lowerName, pat))) continue;
      matchedPaths.push(full);
    }
  }
  matchedPaths.sort((a, b) => a.localeCompare(b));

  const offset = Math.max(0, Math.floor(o.offset ?? 0));
  const maxFiles = Math.min(MAX_BATCH_FILES, Math.max(1, Math.floor(o.maxFiles ?? MAX_BATCH_FILES)));
  const totalBudget = Math.min(MAX_BATCH_CHARS_LIMIT, Math.max(100, Math.floor(o.maxTotalChars ?? DEFAULT_BATCH_CHARS)));
  const perFileMaxLines = Math.min(MAX_READ_LINES, Math.max(1, Math.floor(o.maxLines ?? 1500)));

  const files: ReadTextFilesItemResult[] = [];
  let totalChars = 0;
  let index = offset;

  while (index < matchedPaths.length && files.length < maxFiles) {
    const remaining = totalBudget - totalChars;
    if (remaining <= 0) break;
    const filePath = matchedPaths[index]!;
    try {
      const res = await readTextFile(filePath, policy, {
        maxLines: perFileMaxLines,
        maxChars: o.maxCharsPerFile,
        includeLineNumbers: o.includeLineNumbers,
        shellEnabled: o.shellEnabled,
      });
      if (res.text.length > remaining) {
        if (files.length > 0 && remaining < 1000) break;
        const sliced = res.text.slice(0, remaining);
        totalChars += sliced.length;
        files.push({
          path: filePath,
          ok: true,
          ...res,
          text: sliced,
          truncated: true,
          truncatedByTotalLimit: true,
        });
        index++;
        break;
      }
      totalChars += res.text.length;
      files.push({ path: filePath, ok: true, ...res });
    } catch (e) {
      files.push({ path: filePath, ok: false, error: e instanceof Error ? e.message : String(e) });
    }
    index++;
  }

  const hasMore = index < matchedPaths.length;
  return {
    root,
    totalMatched: matchedPaths.length,
    offset,
    files,
    totalChars,
    hasMore,
    ...(hasMore ? { nextOffset: index } : {}),
  };
}

export interface SearchOptions {
  root: string;
  namePattern?: string;
  namePatterns?: string[];
  excludePatterns?: string[];
  contentRegex?: string;
  contextLines?: number;
  maxResults?: number;
  timeoutMs?: number;
  includeBuildDirs?: boolean;
  excludeDirs?: string[];
}

export interface SearchMatch {
  path: string;
  line?: number;
  preview?: string;
  before?: string[];
  after?: string[];
}

export async function searchFiles(
  o: SearchOptions,
  guard: PathGuard,
): Promise<{ matches: SearchMatch[]; truncated: boolean; timedOut: boolean }> {
  const policy = asAccessPolicy(guard);
  const root = policy.assertReadAllowed(o.root);
  const maxResults = o.maxResults ?? 200;
  const timeoutMs = o.timeoutMs ?? 20_000;
  const deadline = Date.now() + timeoutMs;
  const includePatterns = [...(o.namePattern ? [o.namePattern] : []), ...(o.namePatterns ?? [])]
    .map((p) => p.trim().toLowerCase())
    .filter(Boolean);
  const excludePatterns = (o.excludePatterns ?? []).map((p) => p.trim().toLowerCase()).filter(Boolean);
  const skipDirs = new Set(o.includeBuildDirs ? ALWAYS_SKIP_DIRS : DEFAULT_SKIP_DIRS);
  if (o.excludeDirs) {
    for (const dirName of o.excludeDirs) skipDirs.add(dirName.toLowerCase());
  }
  // Compiled here first so a JS syntax error is reported at once.
  const contextLines = Math.min(5, Math.max(0, Math.floor(o.contextLines ?? 0)));
  const regex = o.contentRegex ? new RegExp(o.contentRegex, 'i') : undefined;

  if (regex && o.contentRegex) {
    const rgRes = await searchWithRipgrep(
      {
        root,
        pattern: o.contentRegex,
        includePatterns,
        excludePatterns,
        skipDirs,
        contextLines,
        maxResults,
        deadline,
      },
      policy,
    );
    if (rgRes !== 'fallback') return rgRes;
  }

  const matcher = regex ? new LineMatcher(regex.source, regex.flags, contextLines) : undefined;
  const matches: SearchMatch[] = [];
  const queue = [root];
  let truncated = false;
  let timedOut = false;

  try {
    outer: while (queue.length > 0) {
      const dir = queue.shift()!;
      let dirents: Dirent[];
      try {
        dirents = await readdir(dir, { withFileTypes: true });
      } catch {
        continue;
      }
      dirents.sort((a, b) => a.name.localeCompare(b.name));
      const parentNorm = resolve(dir).toLowerCase();
      const parentRealNorm = resolveNormalizedRealPath(dir);
      for (const d of dirents) {
        if (Date.now() > deadline) {
          timedOut = true;
          break outer;
        }
        const full = join(dir, d.name);
        if (!policy.isChildReadAllowed(parentNorm, parentRealNorm, d.name, d.isSymbolicLink())) continue;
        if (d.isDirectory()) {
          if (!skipDirs.has(d.name.toLowerCase())) queue.push(full);
          continue;
        }
        if (!d.isFile()) continue;
        const lowerName = d.name.toLowerCase();
        if (includePatterns.length > 0 && !includePatterns.some((pat) => matchesGlob(lowerName, pat))) continue;
        if (excludePatterns.some((pat) => matchesGlob(lowerName, pat))) continue;
        if (!matcher) {
          matches.push({ path: full });
        } else {
          const found = await grepFile(full, matcher, deadline);
          if (found === 'timeout') {
            timedOut = true;
            break outer;
          }
          for (const m of found) {
            matches.push(m);
            if (matches.length >= maxResults) break;
          }
        }
        if (matches.length >= maxResults) {
          truncated = true;
          break outer;
        }
      }
    }
  } finally {
    matcher?.close();
  }
  return { matches: matches.slice(0, maxResults), truncated, timedOut };
}

interface RipgrepSearchParams {
  root: string;
  pattern: string;
  includePatterns: string[];
  excludePatterns: string[];
  skipDirs: Set<string>;
  contextLines: number;
  maxResults: number;
  deadline: number;
}

/**
 * Fast ripgrep backend for contentRegex searches. Security is enforced by running
 * isReadDenied on every returned file path (plus --no-follow). Falls back to the
 * Node.js implementation if rg is unavailable or exits with code 2 (regex/PCRE2 error).
 */
function searchWithRipgrep(
  p: RipgrepSearchParams,
  policy: AccessPolicy,
): Promise<{ matches: SearchMatch[]; truncated: boolean; timedOut: boolean } | 'fallback'> {
  const budgetMs = p.deadline - Date.now();
  if (budgetMs <= 0) return Promise.resolve({ matches: [], truncated: false, timedOut: true });

  const args: string[] = [
    '--json',
    '--no-ignore',
    '--hidden',
    '--no-follow',
    '--ignore-case',
    '--pcre2',
    '--max-filesize',
    '5M',
  ];
  if (p.contextLines > 0) {
    args.push('-B', String(p.contextLines), '-A', String(p.contextLines));
  }
  for (const dirName of p.skipDirs) {
    args.push('--iglob', `!**/${dirName}/**`);
  }
  for (const pat of p.includePatterns) {
    args.push('--iglob', pat);
  }
  for (const pat of p.excludePatterns) {
    args.push('--iglob', `!${pat}`);
  }
  args.push('-e', p.pattern, '--', p.root);

  return new Promise((resolvePromise) => {
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn('rg', args, { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    } catch {
      resolvePromise('fallback');
      return;
    }

    const matches: SearchMatch[] = [];
    let truncated = false;
    let timedOut = false;
    let stoppedEarly = false;
    let spawnFailed = false;
    let lineBuf = '';

    // Per-file state for assembling before/after context lines.
    let currentPath = '';
    let currentDenied = true;
    let fileLines = new Map<number, string>();
    let fileMatchLines: number[] = [];

    const flushFile = () => {
      if (currentDenied || !currentPath || fileMatchLines.length === 0) {
        fileLines = new Map();
        fileMatchLines = [];
        return;
      }
      for (const ln of fileMatchLines) {
        if (matches.length >= p.maxResults) {
          truncated = true;
          break;
        }
        const rawLine = fileLines.get(ln) ?? '';
        const item: SearchMatch = {
          path: currentPath,
          line: ln,
          preview: rawLine.trim().slice(0, 200),
        };
        if (p.contextLines > 0) {
          const before: string[] = [];
          for (let i = ln - p.contextLines; i < ln; i++) {
            const v = fileLines.get(i);
            if (v !== undefined) before.push(v.trimEnd().slice(0, 200));
          }
          const after: string[] = [];
          for (let i = ln + 1; i <= ln + p.contextLines; i++) {
            const v = fileLines.get(i);
            if (v !== undefined) after.push(v.trimEnd().slice(0, 200));
          }
          if (before.length > 0) item.before = before;
          if (after.length > 0) item.after = after;
        }
        matches.push(item);
      }
      fileLines = new Map();
      fileMatchLines = [];
    };

    const stopChild = () => {
      if (stoppedEarly) return;
      stoppedEarly = true;
      if (child.pid) killTree(child.pid);
    };

    const handleJsonLine = (line: string) => {
      if (!line || stoppedEarly) return;
      let ev: { type?: string; data?: Record<string, unknown> };
      try {
        ev = JSON.parse(line) as { type?: string; data?: Record<string, unknown> };
      } catch {
        return;
      }
      if (ev.type === 'begin') {
        flushFile();
        const rawPath = (ev.data?.path as { text?: string } | undefined)?.text ?? '';
        currentPath = rawPath ? resolve(p.root, rawPath) : '';
        currentDenied = !currentPath || !policy.isReadAllowed(currentPath);
      } else if (ev.type === 'context' || ev.type === 'match') {
        if (currentDenied) return;
        const ln = ev.data?.line_number as number | undefined;
        const txt = (ev.data?.lines as { text?: string } | undefined)?.text;
        if (typeof ln !== 'number' || typeof txt !== 'string') return;
        const clean = txt.replace(/\r?\n$/, '');
        fileLines.set(ln, clean);
        if (ev.type === 'match') {
          fileMatchLines.push(ln);
          if (matches.length + fileMatchLines.length > p.maxResults) {
            flushFile();
            truncated = true;
            stopChild();
          }
        }
      } else if (ev.type === 'end') {
        flushFile();
        currentPath = '';
        currentDenied = true;
        if (matches.length >= p.maxResults && truncated) {
          stopChild();
        }
      }
    };

    const timer = setTimeout(() => {
      timedOut = true;
      stopChild();
    }, budgetMs);

    child.stdout?.setEncoding('utf8').on('data', (chunk: string) => {
      lineBuf += chunk;
      for (;;) {
        const nl = lineBuf.indexOf('\n');
        if (nl < 0) break;
        const line = lineBuf.slice(0, nl).trim();
        lineBuf = lineBuf.slice(nl + 1);
        handleJsonLine(line);
      }
    });

    child.stderr?.resume();

    child.on('error', () => {
      spawnFailed = true;
      clearTimeout(timer);
      resolvePromise('fallback');
    });

    child.on('close', (code) => {
      clearTimeout(timer);
      if (spawnFailed) return;
      if (lineBuf.trim()) handleJsonLine(lineBuf.trim());
      flushFile();
      if (timedOut) {
        resolvePromise({ matches: matches.slice(0, p.maxResults), truncated, timedOut: true });
        return;
      }
      if (stoppedEarly) {
        resolvePromise({ matches: matches.slice(0, p.maxResults), truncated: true, timedOut: false });
        return;
      }
      // Exit code 0 = matches found, 1 = no matches, 2 = error (e.g. PCRE2 backtrack limit / syntax difference).
      if (code !== 0 && code !== 1) {
        resolvePromise('fallback');
        return;
      }
      resolvePromise({ matches: matches.slice(0, p.maxResults), truncated, timedOut: false });
    });
  });
}

async function grepFile(full: string, matcher: LineMatcher, deadline: number): Promise<SearchMatch[] | 'timeout'> {
  let text: string;
  try {
    const s = await stat(full);
    if (s.size > MAX_READ_BYTES) return [];
    const decoded = decodeText(await readFile(full));
    if (!decoded) return [];
    text = decoded.text;
  } catch {
    return [];
  }
  const hits = await matcher.match(text, deadline - Date.now());
  return hits === 'timeout'
    ? hits
    : hits.map((h) => ({
        path: full,
        line: h.line,
        preview: h.preview,
        ...(h.before && h.before.length > 0 ? { before: h.before } : {}),
        ...(h.after && h.after.length > 0 ? { after: h.after } : {}),
      }));
}

interface LineHit {
  line: number;
  preview: string;
  before?: string[];
  after?: string[];
}

/** Runs in the worker: tests each line against the user's regex. */
const MATCHER_SOURCE = `
const { parentPort, workerData } = require('node:worker_threads');
const re = new RegExp(workerData.source, workerData.flags);
const ctx = workerData.contextLines || 0;
parentPort.on('message', (m) => {
  const hits = [];
  const lines = m.text.split(/\\r?\\n/);
  if (lines.length > 1 && lines[lines.length - 1] === '') lines.pop();
  for (let i = 0; i < lines.length; i++) {
    if (re.test(lines[i])) {
      const hit = { line: i + 1, preview: lines[i].trim().slice(0, 200) };
      if (ctx > 0) {
        const before = lines.slice(Math.max(0, i - ctx), i).map((l) => l.trimEnd().slice(0, 200));
        const after = lines.slice(i + 1, Math.min(lines.length, i + 1 + ctx)).map((l) => l.trimEnd().slice(0, 200));
        if (before.length > 0) hit.before = before;
        if (after.length > 0) hit.after = after;
      }
      hits.push(hit);
    }
  }
  parentPort.postMessage({ id: m.id, hits });
});
`;

/**
 * Matches the user's regex in a worker thread, so catastrophic backtracking cannot block the
 * bridge's event loop; a file that is not done by the deadline ends the search (the worker is terminated).
 */
class LineMatcher {
  private readonly worker: Worker;
  private nextId = 0;
  private readonly waiting = new Map<number, (hits: LineHit[]) => void>();
  private broken = false;

  constructor(source: string, flags: string, contextLines = 0) {
    this.worker = new Worker(MATCHER_SOURCE, { eval: true, workerData: { source, flags, contextLines } });
    this.worker.on('message', (m: { id: number; hits: LineHit[] }) => {
      this.waiting.get(m.id)?.(m.hits);
      this.waiting.delete(m.id);
    });
    this.worker.on('error', () => {
      this.broken = true;
      for (const done of this.waiting.values()) done([]);
      this.waiting.clear();
    });
  }

  match(text: string, budgetMs: number): Promise<LineHit[] | 'timeout'> {
    if (this.broken) return Promise.resolve([]);
    if (budgetMs <= 0) return Promise.resolve('timeout');
    const id = this.nextId++;
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.waiting.delete(id);
        resolve('timeout');
      }, budgetMs);
      this.waiting.set(id, (hits) => {
        clearTimeout(timer);
        resolve(hits);
      });
      this.worker.postMessage({ id, text });
    });
  }

  close(): void {
    void this.worker.terminate();
  }
}

function typeOf(d: Dirent): DirEntry['type'] {
  if (d.isSymbolicLink()) return 'link';
  if (d.isDirectory()) return 'dir';
  return 'file';
}
