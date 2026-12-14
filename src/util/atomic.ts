import { randomBytes } from 'node:crypto';
import { mkdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

/** Errors Windows returns while another process (antivirus, indexer, backup) has the target open. */
const RETRYABLE = new Set(['EPERM', 'EACCES', 'EBUSY']);
const RETRY_FOR_MS = 2000;
const RETRY_STEP_MS = 50;

/**
 * Writes to a temp file and renames it over the target, so a crash never leaves a half-written
 * file. On Windows the rename is retried for about two seconds while the target is held open.
 */
export function writeFileAtomic(file: string, data: string | Uint8Array): void {
  mkdirSync(dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
  if (typeof data === 'string') writeFileSync(tmp, data, 'utf8');
  else writeFileSync(tmp, data);
  const giveUpAt = Date.now() + RETRY_FOR_MS;
  for (;;) {
    try {
      renameSync(tmp, file);
      return;
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code ?? '';
      if (!RETRYABLE.has(code) || Date.now() >= giveUpAt) {
        rmSync(tmp, { force: true });
        throw e;
      }
      sleepSync(RETRY_STEP_MS);
    }
  }
}

function sleepSync(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}
