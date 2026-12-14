import { execFile, spawnSync, type ChildProcess } from 'node:child_process';
import { closeSync, createWriteStream, existsSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, statSync, unlinkSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { Worker } from 'node:worker_threads';
import { randomToken } from '../crypto.js';
import type { AccessPolicy } from '../security/access-policy.js';
import { assertLocalAbsolutePath, DeniedError } from '../security/deny.js';
import { writeFileAtomic } from '../util/atomic.js';
import { BusyError, truncateTail } from '../util/limits.js';
import { killTree, resolveValidCwd, spawnPowerShell } from './powershell.js';

export interface JobLogMatch {
  line: number;
  text: string;
  before?: string[];
  after?: string[];
}

export interface JobInfo {
  id: string;
  command: string;
  cwd: string;
  startedAt: string;
  endedAt?: string;
  durationMs: number;
  status: 'running' | 'exited' | 'stopped';
  exitCode: number | null;
  pid?: number;
  pidStartTime?: string;
  orphaned?: boolean;
  note?: string;
  logBytes: number;
  nextOffset?: number;
  hasMoreOutput?: boolean;
  outputHead?: string;
  outputTail: string;
  matches?: JobLogMatch[];
  totalMatches?: number;
  truncatedMatches?: boolean;
  scannedBytes?: number;
}

export interface JobSummary {
  id: string;
  status: 'running' | 'exited' | 'stopped';
  command: string;
  cwd: string;
  startedAt: string;
  endedAt?: string;
  durationMs: number;
  exitCode: number | null;
  pid?: number;
  orphaned?: boolean;
  note?: string;
  logBytes: number;
}

export interface ListJobsOptions {
  status?: 'all' | 'running' | 'exited' | 'stopped';
  cwdPrefix?: string;
  limit?: number;
}

export interface ListJobsResult {
  total: number;
  running: number;
  jobs: JobSummary[];
}

export interface GetJobOptions {
  tailChars?: number;
  offset?: number;
  maxChars?: number;
  headChars?: number;
  filterRegex?: string;
  contextLines?: number;
  maxMatches?: number;
}

type PersistedJobInfo = Omit<
  JobInfo,
  | 'outputTail'
  | 'outputHead'
  | 'note'
  | 'durationMs'
  | 'logBytes'
  | 'nextOffset'
  | 'hasMoreOutput'
  | 'matches'
  | 'totalMatches'
  | 'truncatedMatches'
  | 'scannedBytes'
>;

const ORPHAN_NOTE = 'This job survived a bridge restart; output is no longer being recorded.';
const ORPHAN_CHECK_TTL_MS = 5_000;
const MAX_FILTER_REGEX_LEN = 200;
const MAX_FILTER_SCAN_BYTES = 2 * 1024 * 1024;
const MAX_FILTER_SCAN_LINES = 50_000;
const MAX_MATCH_LINE_CHARS = 1000;
const MAX_SUMMARY_COMMAND_CHARS = 500;
const DEFAULT_FILTER_TIMEOUT_MS = 5_000;
export const MAX_JOB_WAIT_SEC = 50;

export function clampJobWaitSec(waitSec: number): number {
  if (!Number.isFinite(waitSec)) return 0;
  return Math.min(MAX_JOB_WAIT_SEC, Math.max(0, waitSec));
}

function startTimeArgs(pid: number): string[] {
  return [
    '-NoProfile',
    '-NonInteractive',
    '-Command',
    `try { (Get-Process -Id ${pid} -ErrorAction Stop).StartTime.ToUniversalTime().ToString('o') } catch {}`,
  ];
}

function processMissing(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return true;
  try {
    process.kill(pid, 0);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ESRCH') return true;
  }
  return false;
}

/**
 * Returns the UTC ISO-8601 start time of the process, or null if it does not exist / cannot be queried.
 * Blocks while powershell.exe runs (about 0.25 s); prefer getProcessStartTimeAsync on request paths.
 */
export function getProcessStartTime(pid: number): string | null {
  if (processMissing(pid)) return null;
  const r = spawnSync('powershell.exe', startTimeArgs(pid), { windowsHide: true, encoding: 'utf8', timeout: 5000 });
  if (r.status !== 0) return null;
  const out = r.stdout.trim();
  return out.length > 0 ? out : null;
}

/** Same as getProcessStartTime without blocking the event loop. */
export function getProcessStartTimeAsync(pid: number): Promise<string | null> {
  if (processMissing(pid)) return Promise.resolve(null);
  return new Promise((resolvePromise) => {
    execFile('powershell.exe', startTimeArgs(pid), { windowsHide: true, encoding: 'utf8', timeout: 5000 }, (err, stdout) => {
      const out = err ? '' : stdout.trim();
      resolvePromise(out.length > 0 ? out : null);
    });
  });
}

interface Job {
  info: PersistedJobInfo;
  child?: ChildProcess;
  logPath: string;
  done?: Promise<void>;
  lastOrphanCheckAt?: number;
}

export interface JobManagerOptions {
  /** How long a filterRegex may run over a log before it is stopped (default 5 s). */
  filterTimeoutMs?: number;
}

/** A validated filterRegex request. */
interface LogFilter {
  source: string;
  contextLines: number;
  maxMatches: number;
}

/** Long-running PowerShell commands whose output is written to jobs\<id>.log. */
export class JobManager {
  private readonly jobs = new Map<string, Job>();
  private readonly filterTimeoutMs: number;

  constructor(
    private readonly jobsDir: string,
    private readonly maxRunning = 5,
    options: JobManagerOptions = {},
  ) {
    this.filterTimeoutMs = options.filterTimeoutMs ?? DEFAULT_FILTER_TIMEOUT_MS;
    this.loadPersisted();
  }

  start(command: string, cwd?: string, accessPolicy?: AccessPolicy): JobInfo {
    const running = [...this.jobs.values()].filter((j) => j.info.status === 'running').length;
    if (running >= this.maxRunning) throw new BusyError('background jobs');
    const workDir = resolveValidCwd(cwd, accessPolicy);
    mkdirSync(this.jobsDir, { recursive: true });
    const id = randomToken(9);
    const logPath = join(this.jobsDir, `${id}.log`);
    const log = createWriteStream(logPath);
    const child = spawnPowerShell(command, workDir, accessPolicy);
    child.stdout.pipe(log, { end: false });
    child.stderr.pipe(log, { end: false });
    const pid = child.pid;
    const job: Job = {
      info: {
        id,
        command,
        cwd: workDir,
        startedAt: new Date().toISOString(),
        status: 'running',
        exitCode: null,
        ...(pid !== undefined ? { pid } : {}),
      },
      child,
      logPath,
      done: new Promise((resolve) => {
        const finish = (code: number | null) => {
          if (job.info.status === 'running') {
            job.info.status = 'exited';
            job.info.exitCode = code;
            job.info.endedAt = new Date().toISOString();
            this.persist(job.info);
          }
          log.end(() => resolve());
        };
        child.on('close', finish);
        child.on('error', (e) => {
          log.write(`\n[bridge] failed to start: ${e.message}\n`);
          finish(null);
        });
      }),
    };
    this.jobs.set(id, job);
    this.persist(job.info);
    // Recorded in the background: only needed to recognise this process after a bridge restart.
    if (pid !== undefined) {
      void getProcessStartTimeAsync(pid).then((startTime) => {
        if (!startTime || job.info.status !== 'running') return;
        job.info.pidStartTime = startTime;
        this.persist(job.info);
      });
    }
    return this.snapshot(job, 20_000);
  }

  get(id: string, opts: number | GetJobOptions = 20_000, accessPolicy?: AccessPolicy): JobInfo | null {
    const job = this.jobs.get(id);
    if (!job) return null;
    assertJobVisible(job.info.cwd, accessPolicy);
    this.refreshOrphan(job);
    return this.snapshot(job, opts);
  }

  /** Like get(), and also the only way to use filterRegex: the regex runs in a worker with a time limit. */
  async wait(id: string, waitSec: number, opts: number | GetJobOptions = 20_000, accessPolicy?: AccessPolicy): Promise<JobInfo | null> {
    const job = this.jobs.get(id);
    if (!job) return null;
    assertJobVisible(job.info.cwd, accessPolicy);
    const o: GetJobOptions = typeof opts === 'number' ? { tailChars: opts } : opts;
    const filter = o.filterRegex !== undefined ? parseLogFilter(o) : undefined;
    this.refreshOrphan(job);
    if (job.info.status === 'running' && job.done && waitSec > 0) {
      const ms = clampJobWaitSec(waitSec) * 1000;
      let timer: ReturnType<typeof setTimeout> | undefined;
      await Promise.race([
        job.done,
        new Promise<void>((r) => {
          timer = setTimeout(r, ms);
        }),
      ]);
      if (timer) clearTimeout(timer);
    }
    if (filter) return this.filteredSnapshot(job, filter);
    return this.snapshot(job, o);
  }

  async stop(id: string): Promise<JobInfo | null> {
    const job = this.jobs.get(id);
    if (!job) return null;
    if (job.info.status === 'running') {
      const endedAt = new Date().toISOString();
      if (job.child?.pid) {
        job.info.status = 'stopped';
        job.info.endedAt = endedAt;
        this.persist(job.info);
        killTree(job.child.pid);
        if (job.done) await Promise.race([job.done, new Promise((r) => setTimeout(r, 5000))]);
      } else if (job.info.orphaned && typeof job.info.pid === 'number') {
        if (this.isSameProcessAlive(job.info)) killTree(job.info.pid);
        job.info.status = 'stopped';
        job.info.endedAt = endedAt;
        this.persist(job.info);
      } else {
        job.info.status = 'stopped';
        job.info.endedAt = endedAt;
        this.persist(job.info);
      }
    }
    return this.snapshot(job, 20_000);
  }

  async stopAll(): Promise<void> {
    const runningIds = [...this.jobs.values()].filter((j) => j.info.status === 'running').map((j) => j.info.id);
    await Promise.all(runningIds.map((id) => this.stop(id)));
  }

  list(accessPolicy?: AccessPolicy): JobInfo[] {
    return [...this.jobs.values()]
      .filter((j) => isJobVisible(j.info.cwd, accessPolicy))
      .map((j) => {
        this.refreshOrphan(j);
        return this.snapshot(j, 0);
      });
  }

  listSummaries(opts: ListJobsOptions = {}, accessPolicy?: AccessPolicy): ListJobsResult {
    const statusFilter = opts.status ?? 'all';
    const limit = Math.min(100, Math.max(1, Math.floor(opts.limit ?? 20)));
    const normalizedPrefix =
      opts.cwdPrefix !== undefined
        ? normalizeWinDir(accessPolicy ? accessPolicy.assertReadAllowed(opts.cwdPrefix) : assertLocalAbsolutePath(opts.cwdPrefix))
        : null;

    const filtered = this.list(accessPolicy).filter((j) => {
      if (statusFilter !== 'all' && j.status !== statusFilter) return false;
      if (normalizedPrefix !== null && !isUnderWinDir(j.cwd, normalizedPrefix)) return false;
      return true;
    });

    filtered.sort((a, b) => {
      if (a.status === 'running' && b.status !== 'running') return -1;
      if (a.status !== 'running' && b.status === 'running') return 1;
      return b.startedAt.localeCompare(a.startedAt);
    });

    const running = filtered.filter((j) => j.status === 'running').length;
    const jobs: JobSummary[] = filtered.slice(0, limit).map((j) => ({
      id: j.id,
      status: j.status,
      command:
        j.command.length > MAX_SUMMARY_COMMAND_CHARS
          ? `${j.command.slice(0, MAX_SUMMARY_COMMAND_CHARS)}…`
          : j.command,
      cwd: j.cwd,
      startedAt: j.startedAt,
      ...(j.endedAt !== undefined ? { endedAt: j.endedAt } : {}),
      durationMs: j.durationMs,
      exitCode: j.exitCode,
      ...(j.pid !== undefined ? { pid: j.pid } : {}),
      ...(j.orphaned ? { orphaned: true } : {}),
      ...(j.note !== undefined ? { note: j.note } : {}),
      logBytes: j.logBytes,
    }));

    return { total: filtered.length, running, jobs };
  }

  /** Deletes log and metadata files older than the given number of days (except running jobs). */
  cleanup(olderThanDays = 7): number {
    let removed = 0;
    const cutoff = Date.now() - olderThanDays * 86_400_000;
    const runningIds = new Set([...this.jobs.values()].filter((j) => j.info.status === 'running').map((j) => j.info.id));
    let files: string[];
    try {
      files = readdirSync(this.jobsDir);
    } catch {
      return 0;
    }
    for (const f of files) {
      if (!f.endsWith('.log')) continue;
      const id = f.slice(0, -4);
      if (runningIds.has(id)) continue;
      const full = join(this.jobsDir, f);
      try {
        if (statSync(full).mtimeMs < cutoff) {
          unlinkSync(full);
          removed++;
          const meta = this.metaPath(id);
          if (existsSync(meta)) unlinkSync(meta);
          this.jobs.delete(id);
        }
      } catch {
        // In use or already gone.
      }
    }
    for (const f of files) {
      if (!f.endsWith('.json')) continue;
      const id = f.slice(0, -5);
      if (runningIds.has(id) || existsSync(join(this.jobsDir, `${id}.log`))) continue;
      const meta = join(this.jobsDir, f);
      try {
        if (statSync(meta).mtimeMs < cutoff) {
          unlinkSync(meta);
          this.jobs.delete(id);
        }
      } catch {
        // Ignore.
      }
    }
    return removed;
  }

  private metaPath(id: string): string {
    return join(this.jobsDir, `${id}.json`);
  }

  private persist(info: PersistedJobInfo): void {
    try {
      writeFileAtomic(this.metaPath(info.id), JSON.stringify(info, null, 2));
    } catch {
      // Metadata persistence failure must not break job execution.
    }
  }

  private loadPersisted(): void {
    if (!existsSync(this.jobsDir)) return;
    let files: string[];
    try {
      files = readdirSync(this.jobsDir);
    } catch {
      return;
    }
    for (const f of files) {
      if (!f.endsWith('.json')) continue;
      try {
        const info = JSON.parse(readFileSync(join(this.jobsDir, f), 'utf8')) as PersistedJobInfo;
        if (!info?.id) continue;
        if (info.status === 'running') {
          if (this.isSameProcessAlive(info)) {
            info.orphaned = true;
            this.persist(info);
          } else {
            info.status = 'stopped';
            info.exitCode = null;
            info.endedAt ??= new Date().toISOString();
            delete info.orphaned;
            this.persist(info);
          }
        }
        this.jobs.set(info.id, { info, logPath: join(this.jobsDir, `${info.id}.log`) });
      } catch {
        // Ignore malformed metadata files.
      }
    }
  }

  private isSameProcessAlive(info: PersistedJobInfo): boolean {
    return typeof info.pid === 'number' && typeof info.pidStartTime === 'string' && getProcessStartTime(info.pid) === info.pidStartTime;
  }

  private refreshOrphan(job: Job): void {
    if (job.info.status !== 'running' || !job.info.orphaned || job.child) return;
    const now = Date.now();
    if (job.lastOrphanCheckAt !== undefined && now - job.lastOrphanCheckAt < ORPHAN_CHECK_TTL_MS) return;
    job.lastOrphanCheckAt = now;
    if (!this.isSameProcessAlive(job.info)) {
      job.info.status = 'stopped';
      job.info.exitCode = null;
      job.info.endedAt ??= new Date().toISOString();
      this.persist(job.info);
    }
  }

  private async filteredSnapshot(job: Job, filter: LogFilter): Promise<JobInfo> {
    const filtered = await filterJobLog(job.logPath, filter, this.filterTimeoutMs);
    return {
      ...job.info,
      durationMs: computeDurationMs(job.info.startedAt, job.info.endedAt),
      logBytes: fileSizeOrZero(job.logPath),
      ...(job.info.orphaned ? { note: ORPHAN_NOTE } : {}),
      outputTail: '',
      matches: filtered.matches,
      totalMatches: filtered.totalMatches,
      truncatedMatches: filtered.truncatedMatches,
      scannedBytes: filtered.scannedBytes,
    };
  }

  private snapshot(job: Job, opts: number | GetJobOptions): JobInfo {
    const o: GetJobOptions = typeof opts === 'number' ? { tailChars: opts } : opts;
    if (o.filterRegex !== undefined) {
      // A user regex must not run on the main thread: see wait().
      throw new Error('filterRegex is only supported by wait()');
    }
    if (o.offset !== undefined && o.headChars !== undefined) {
      throw new Error('offset cannot be combined with headChars');
    }
    const durationMs = computeDurationMs(job.info.startedAt, job.info.endedAt);
    const logBytes = fileSizeOrZero(job.logPath);
    if (o.offset !== undefined) {
      const maxChars = Math.min(200_000, Math.max(1, Math.floor(o.maxChars ?? o.tailChars ?? 20_000)));
      const chunk = readFromOffset(job.logPath, o.offset, maxChars);
      return {
        ...job.info,
        durationMs,
        logBytes: chunk.logBytes,
        nextOffset: chunk.nextOffset,
        hasMoreOutput: chunk.hasMore,
        ...(job.info.orphaned ? { note: ORPHAN_NOTE } : {}),
        outputTail: chunk.text,
      };
    }
    const tailChars = o.tailChars ?? o.maxChars ?? 20_000;
    const headChars = o.headChars !== undefined ? Math.min(50_000, Math.max(100, Math.floor(o.headChars))) : undefined;
    return {
      ...job.info,
      durationMs,
      logBytes,
      ...(job.info.orphaned ? { note: ORPHAN_NOTE } : {}),
      ...(headChars !== undefined ? { outputHead: readHead(job.logPath, headChars) } : {}),
      outputTail: tailChars > 0 ? readTail(job.logPath, tailChars) : '',
    };
  }
}

function computeDurationMs(startedAt: string, endedAt?: string): number {
  const start = Date.parse(startedAt);
  const end = endedAt ? Date.parse(endedAt) : Date.now();
  if (!Number.isFinite(start) || !Number.isFinite(end)) return 0;
  return Math.max(0, end - start);
}

function fileSizeOrZero(path: string): number {
  try {
    return statSync(path).size;
  } catch {
    return 0;
  }
}

function trimIncompleteUtf8Tail(buf: Buffer): Buffer {
  const len = buf.length;
  if (len === 0) return buf;
  // Walk back at most 3 bytes to find the start of the last UTF-8 character.
  let lead = len - 1;
  while (lead > 0 && lead >= len - 4 && (buf[lead]! & 0xc0) === 0x80) {
    lead--;
  }
  const b = buf[lead]!;
  let expected = 1;
  if ((b & 0x80) === 0) expected = 1;
  else if ((b & 0xe0) === 0xc0) expected = 2;
  else if ((b & 0xf0) === 0xe0) expected = 3;
  else if ((b & 0xf8) === 0xf0) expected = 4;
  else return buf.subarray(0, lead); // Stray continuation byte.
  return len - lead < expected ? buf.subarray(0, lead) : buf;
}

function readFromOffset(
  path: string,
  offset: number,
  maxChars: number,
): { text: string; logBytes: number; nextOffset: number; hasMore: boolean } {
  try {
    const size = statSync(path).size;
    const start = Math.min(size, Math.max(0, Math.floor(offset)));
    if (start >= size) return { text: '', logBytes: size, nextOffset: size, hasMore: false };
    const toRead = Math.min(size - start, Math.max(1024, maxChars * 4 + 4));
    const buf = Buffer.alloc(toRead);
    const fd = openSync(path, 'r');
    let bytesRead = 0;
    try {
      bytesRead = readSync(fd, buf, 0, toRead, start);
    } finally {
      closeSync(fd);
    }
    const raw = buf.subarray(0, bytesRead);
    const complete = start + bytesRead < size ? trimIncompleteUtf8Tail(raw) : raw;
    let text = complete.toString('utf8');
    let consumedBytes = complete.length;
    if (text.length > maxChars) {
      let cut = maxChars;
      // Avoid splitting a UTF-16 surrogate pair.
      const lastCode = text.charCodeAt(cut - 1);
      if (cut > 1 && lastCode >= 0xd800 && lastCode <= 0xdbff) cut--;
      text = text.slice(0, cut);
      consumedBytes = Buffer.byteLength(text, 'utf8');
    }
    const nextOffset = Math.min(size, start + consumedBytes);
    return { text, logBytes: size, nextOffset, hasMore: nextOffset < size };
  } catch {
    return { text: '', logBytes: 0, nextOffset: 0, hasMore: false };
  }
}

function readTail(path: string, chars: number): string {
  try {
    const size = statSync(path).size;
    const bytes = Math.min(size, chars * 4);
    const buf = Buffer.alloc(bytes);
    const fd = openSync(path, 'r');
    try {
      readSync(fd, buf, 0, bytes, size - bytes);
    } finally {
      closeSync(fd);
    }
    const text = buf.toString('utf8').replace(/^�+/, '');
    return truncateTail(text, chars).text;
  } catch {
    return '';
  }
}

function isJobVisible(cwd: string, accessPolicy?: AccessPolicy): boolean {
  if (!accessPolicy) return true;
  if (accessPolicy.configRef().security.accessMode !== 'workspace-only') return true;
  return accessPolicy.isReadAllowed(cwd);
}

function assertJobVisible(cwd: string, accessPolicy?: AccessPolicy): void {
  if (!isJobVisible(cwd, accessPolicy)) {
    throw new DeniedError(cwd, 'restricted_path');
  }
}

function readHead(path: string, chars: number): string {
  try {
    const size = statSync(path).size;
    if (size === 0) return '';
    const toRead = Math.min(size, Math.max(1024, chars * 4 + 4));
    const buf = Buffer.alloc(toRead);
    const fd = openSync(path, 'r');
    let bytesRead = 0;
    try {
      bytesRead = readSync(fd, buf, 0, toRead, 0);
    } finally {
      closeSync(fd);
    }
    const raw = buf.subarray(0, bytesRead);
    const complete = bytesRead < size ? trimIncompleteUtf8Tail(raw) : raw;
    let text = complete.toString('utf8');
    if (text.length > chars) {
      let cut = chars;
      const lastCode = text.charCodeAt(cut - 1);
      if (cut > 1 && lastCode >= 0xd800 && lastCode <= 0xdbff) cut--;
      text = text.slice(0, cut);
    }
    return text;
  } catch {
    return '';
  }
}

/** Validates the filterRegex options; throws on a bad request before anything waits or reads. */
function parseLogFilter(o: GetJobOptions): LogFilter {
  if (o.offset !== undefined || o.headChars !== undefined) {
    throw new Error('filterRegex cannot be combined with offset or headChars');
  }
  const source = o.filterRegex ?? '';
  if (source.length === 0 || source.length > MAX_FILTER_REGEX_LEN) {
    throw new Error(`filterRegex must be 1..${MAX_FILTER_REGEX_LEN} characters`);
  }
  try {
    new RegExp(source, 'i');
  } catch (e) {
    throw new Error(`invalid filterRegex: ${e instanceof Error ? e.message : String(e)}`);
  }
  return {
    source,
    contextLines: Math.min(5, Math.max(0, Math.floor(o.contextLines ?? 0))),
    maxMatches: Math.min(200, Math.max(1, Math.floor(o.maxMatches ?? 50))),
  };
}

type LogFilterResult = { matches: JobLogMatch[]; totalMatches: number; truncatedMatches: boolean; scannedBytes: number };

/** Reads the last 2 MiB of a job log and filters its lines in a worker. */
async function filterJobLog(path: string, filter: LogFilter, timeoutMs: number): Promise<LogFilterResult> {
  let text: string;
  let bytesRead = 0;
  try {
    const size = statSync(path).size;
    if (size === 0) return { matches: [], totalMatches: 0, truncatedMatches: false, scannedBytes: 0 };
    const bytes = Math.min(size, MAX_FILTER_SCAN_BYTES);
    const buf = Buffer.alloc(bytes);
    const fd = openSync(path, 'r');
    try {
      bytesRead = readSync(fd, buf, 0, bytes, size - bytes);
    } finally {
      closeSync(fd);
    }
    text = buf.subarray(0, bytesRead).toString('utf8');
    if (bytes < size) text = text.replace(/^\uFFFD+/, '');
  } catch {
    return { matches: [], totalMatches: 0, truncatedMatches: false, scannedBytes: 0 };
  }
  const { matches, totalMatches } = await runLogFilter(text, filter, timeoutMs);
  return { matches, totalMatches, truncatedMatches: totalMatches > matches.length, scannedBytes: bytesRead };
}

/** Runs in the worker: matches each log line against the user's regex. */
const LOG_FILTER_SOURCE = `
const { parentPort, workerData } = require('node:worker_threads');
const { text, source, contextLines, maxMatches, maxLines, maxLineChars } = workerData;
const re = new RegExp(source, 'i');
const clip = (l) => (l.length > maxLineChars ? l.slice(0, maxLineChars) + '\\u2026' : l);
const all = text.split(/\\r?\\n/);
if (all.length > 0 && all[all.length - 1] === '') all.pop();
const lines = all.length > maxLines ? all.slice(-maxLines) : all;
const matches = [];
let totalMatches = 0;
for (let i = 0; i < lines.length; i++) {
  if (!re.test(lines[i])) continue;
  totalMatches++;
  if (matches.length < maxMatches) {
    const entry = { line: i + 1, text: clip(lines[i]) };
    if (contextLines > 0) {
      entry.before = lines.slice(Math.max(0, i - contextLines), i).map(clip);
      entry.after = lines.slice(i + 1, Math.min(lines.length, i + 1 + contextLines)).map(clip);
    }
    matches.push(entry);
  }
}
parentPort.postMessage({ matches, totalMatches });
`;

/**
 * Matches the user's regex in a worker thread, so a pattern with catastrophic backtracking cannot block
 * the bridge's event loop. A worker that is not done in time is terminated.
 */
function runLogFilter(
  text: string,
  filter: LogFilter,
  timeoutMs: number,
): Promise<{ matches: JobLogMatch[]; totalMatches: number }> {
  return new Promise((resolvePromise, rejectPromise) => {
    const worker = new Worker(LOG_FILTER_SOURCE, {
      eval: true,
      workerData: {
        text,
        source: filter.source,
        contextLines: filter.contextLines,
        maxMatches: filter.maxMatches,
        maxLines: MAX_FILTER_SCAN_LINES,
        maxLineChars: MAX_MATCH_LINE_CHARS,
      },
    });
    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      void worker.terminate();
      fn();
    };
    const timer = setTimeout(() => {
      finish(() =>
        rejectPromise(new Error(`filterRegex did not finish within ${timeoutMs / 1000}s; use a simpler pattern`)),
      );
    }, timeoutMs);
    worker.on('message', (m: { matches: JobLogMatch[]; totalMatches: number }) => finish(() => resolvePromise(m)));
    worker.on('error', (e: Error) => finish(() => rejectPromise(new Error(`filterRegex failed: ${e.message}`))));
    worker.on('exit', () => finish(() => rejectPromise(new Error('filterRegex failed: worker exited early'))));
  });
}

export function normalizeWinDir(p: string): string {
  const resolved = resolve(p).toLowerCase();
  if (resolved.length > 3 && resolved.endsWith('\\')) return resolved.slice(0, -1);
  return resolved;
}

export function isUnderWinDir(targetPath: string, normalizedPrefix: string): boolean {
  const norm = normalizeWinDir(targetPath);
  if (norm === normalizedPrefix) return true;
  if (normalizedPrefix.endsWith('\\')) return norm.startsWith(normalizedPrefix);
  return norm.startsWith(`${normalizedPrefix}\\`);
}
