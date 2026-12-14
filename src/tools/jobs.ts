import { execFile, spawnSync, type ChildProcess } from 'node:child_process';
import { closeSync, createWriteStream, existsSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, statSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { randomToken } from '../crypto.js';
import type { AccessPolicy } from '../security/access-policy.js';
import { writeFileAtomic } from '../util/atomic.js';
import { BusyError, truncateTail } from '../util/limits.js';
import { killTree, resolveValidCwd, spawnPowerShell } from './powershell.js';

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
  outputTail: string;
}

export interface GetJobOptions {
  tailChars?: number;
  offset?: number;
  maxChars?: number;
}

type PersistedJobInfo = Omit<JobInfo, 'outputTail' | 'note' | 'durationMs' | 'logBytes' | 'nextOffset' | 'hasMoreOutput'>;

const ORPHAN_NOTE = 'This job survived a bridge restart; output is no longer being recorded.';
const ORPHAN_CHECK_TTL_MS = 5_000;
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

/** Long-running PowerShell commands whose output is written to jobs\<id>.log. */
export class JobManager {
  private readonly jobs = new Map<string, Job>();

  constructor(
    private readonly jobsDir: string,
    private readonly maxRunning = 5,
  ) {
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

  get(id: string, opts: number | GetJobOptions = 20_000): JobInfo | null {
    const job = this.jobs.get(id);
    if (!job) return null;
    this.refreshOrphan(job);
    return this.snapshot(job, opts);
  }

  async wait(id: string, waitSec: number, opts: number | GetJobOptions = 20_000): Promise<JobInfo | null> {
    const job = this.jobs.get(id);
    if (!job) return null;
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
    return this.snapshot(job, opts);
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

  list(): JobInfo[] {
    return [...this.jobs.values()].map((j) => {
      this.refreshOrphan(j);
      return this.snapshot(j, 0);
    });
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

  private snapshot(job: Job, opts: number | GetJobOptions): JobInfo {
    const o: GetJobOptions = typeof opts === 'number' ? { tailChars: opts } : opts;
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
    return {
      ...job.info,
      durationMs,
      logBytes,
      ...(job.info.orphaned ? { note: ORPHAN_NOTE } : {}),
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
