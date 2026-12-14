import { existsSync, rmSync } from 'node:fs';
import { mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import type { AccessPolicy } from '../security/access-policy.js';
import { assertLocalAbsolutePath, DeniedError, isPathUnderDirs } from '../security/deny.js';
import { writeFileAtomic } from '../util/atomic.js';
import { decodeText } from '../util/text.js';

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);
export const MAX_WRITE_FILES = 20;
export const MAX_WRITE_BATCH_BYTES = 4 * 1024 * 1024;

function validateWriteTarget(target: string, protectedDirs?: string[], accessPolicy?: AccessPolicy): string {
  const full = accessPolicy ? accessPolicy.assertWriteAllowed(target) : assertLocalAbsolutePath(target);
  if (protectedDirs && protectedDirs.length > 0 && isPathUnderDirs(full, protectedDirs)) {
    throw new DeniedError(full);
  }
  return full;
}

export async function writeTextFile(p: {
  path: string;
  content: string;
  mode: 'create' | 'overwrite' | 'append';
  bom?: boolean;
  protectedDirs?: string[];
  accessPolicy?: AccessPolicy;
}): Promise<{ path: string; bytesWritten: number }> {
  const full = validateWriteTarget(p.path, p.protectedDirs, p.accessPolicy);
  await mkdir(dirname(full), { recursive: true });
  let prependBom = Boolean(p.bom);
  if (prependBom && p.mode === 'append') {
    try {
      const s = await stat(full);
      if (s.size > 0) prependBom = false;
    } catch {
      // File does not exist yet; prepend BOM.
    }
  }
  const body = Buffer.from(p.content, 'utf8');
  const payload = prependBom ? Buffer.concat([UTF8_BOM, body]) : body;
  if (p.mode === 'overwrite') {
    writeFileAtomic(full, payload);
  } else {
    const flag = p.mode === 'create' ? 'wx' : 'a';
    await writeFile(full, payload, { flag });
  }
  return { path: full, bytesWritten: payload.length };
}

export interface WriteTextFileEntry {
  path: string;
  content: string;
  mode: 'create' | 'overwrite' | 'append';
  bom?: boolean;
}

export interface WriteTextFilesOptions {
  files: WriteTextFileEntry[];
  protectedDirs?: string[];
  accessPolicy?: AccessPolicy;
}

interface WritePlan {
  path: string;
  mode: 'create' | 'overwrite' | 'append';
  payload: Buffer;
  existed: boolean;
  before?: Buffer;
}

/**
 * Writes up to 20 files as one change: validates every entry before writing anything,
 * and rolls back created/overwritten/appended files if a write fails partway through.
 */
export async function writeTextFiles(
  p: WriteTextFilesOptions,
): Promise<{ files: { path: string; bytesWritten: number; mode: 'create' | 'overwrite' | 'append' }[]; totalBytesWritten: number }> {
  if (p.files.length < 1 || p.files.length > MAX_WRITE_FILES) {
    throw new Error(`files must contain between 1 and ${MAX_WRITE_FILES} entries`);
  }
  const plans: WritePlan[] = [];
  const seen = new Set<string>();
  let totalPayloadBytes = 0;

  for (const f of p.files) {
    const full = validateWriteTarget(f.path, p.protectedDirs, p.accessPolicy);
    const key = full.toLowerCase();
    if (seen.has(key)) {
      throw new Error(`${full}: listed more than once`);
    }
    seen.add(key);

    const existed = existsSync(full);
    if (f.mode === 'create' && existed) {
      throw new Error(`${full}: file already exists`);
    }

    let before: Buffer | undefined;
    if (existed) {
      const s = await stat(full);
      if (s.size > MAX_EDIT_BYTES) {
        throw new Error(`${full}: existing file is ${s.size} bytes, larger than the ${MAX_EDIT_BYTES}-byte rollback limit; use write_text_file instead`);
      }
      before = await readFile(full);
    }

    let prependBom = Boolean(f.bom);
    if (prependBom && f.mode === 'append' && before && before.length > 0) {
      prependBom = false;
    }
    const body = Buffer.from(f.content, 'utf8');
    const payload = prependBom ? Buffer.concat([UTF8_BOM, body]) : body;
    totalPayloadBytes += payload.length;
    if (totalPayloadBytes > MAX_WRITE_BATCH_BYTES) {
      throw new Error(`total payload exceeds the ${MAX_WRITE_BATCH_BYTES}-byte batch limit`);
    }

    plans.push({ path: full, mode: f.mode, payload, existed, before });
  }

  const applied: WritePlan[] = [];
  for (const plan of plans) {
    try {
      await mkdir(dirname(plan.path), { recursive: true });
      if (plan.mode === 'create') {
        await writeFile(plan.path, plan.payload, { flag: 'wx' });
      } else if (plan.mode === 'overwrite') {
        writeFileAtomic(plan.path, plan.payload);
      } else {
        const combined = plan.before ? Buffer.concat([plan.before, plan.payload]) : plan.payload;
        writeFileAtomic(plan.path, combined);
      }
      applied.push(plan);
    } catch (e) {
      const notRestored: string[] = [];
      for (const done of applied.reverse()) {
        try {
          if (done.existed && done.before !== undefined) {
            writeFileAtomic(done.path, done.before);
          } else {
            rmSync(done.path, { force: true });
          }
        } catch {
          notRestored.push(done.path);
        }
      }
      const reason = e instanceof Error ? e.message : String(e);
      const restoreNote = notRestored.length ? `; could not restore: ${notRestored.join(', ')}` : '; earlier files were rolled back';
      throw new Error(`${plan.path}: write failed (${reason})${restoreNote}`);
    }
  }

  const files = plans.map((x) => ({ path: x.path, bytesWritten: x.payload.length, mode: x.mode }));
  return { files, totalBytesWritten: files.reduce((n, f) => n + f.bytesWritten, 0) };
}

export interface TextEdit {
  oldText: string;
  newText: string;
}

export interface EditTextFileOptions {
  path: string;
  oldText?: string;
  newText?: string;
  edits?: TextEdit[];
  protectedDirs?: string[];
  accessPolicy?: AccessPolicy;
  shellEnabled?: boolean;
}

/** Replaces exact occurrences atomically while preserving CRLF/LF and UTF-8 BOM. */
export async function editTextFile(p: EditTextFileOptions): Promise<{ path: string; replaced: number }> {
  const plan = await prepareEdit(p);
  writeFileAtomic(plan.path, plan.after);
  return { path: plan.path, replaced: plan.replaced };
}

export const MAX_EDIT_FILES = 20;
export const MAX_EDIT_BYTES = 5 * 1024 * 1024;

export interface EditTextFilesOptions {
  files: Omit<EditTextFileOptions, 'protectedDirs' | 'accessPolicy' | 'shellEnabled'>[];
  protectedDirs?: string[];
  accessPolicy?: AccessPolicy;
  shellEnabled?: boolean;
}

/**
 * Edits several files as one change: every edit is checked before anything is written, and if a
 * write still fails, the files already written are put back. A file may appear only once.
 */
export async function editTextFiles(
  p: EditTextFilesOptions,
): Promise<{ files: { path: string; replaced: number }[]; totalReplaced: number }> {
  if (p.files.length < 1 || p.files.length > MAX_EDIT_FILES) {
    throw new Error(`files must contain between 1 and ${MAX_EDIT_FILES} entries`);
  }
  const plans: EditPlan[] = [];
  const seen = new Set<string>();
  for (const f of p.files) {
    let plan: EditPlan;
    try {
      plan = await prepareEdit({ ...f, protectedDirs: p.protectedDirs, accessPolicy: p.accessPolicy, shellEnabled: p.shellEnabled });
    } catch (e) {
      if (e instanceof DeniedError) throw e;
      throw new Error(`${f.path}: ${e instanceof Error ? e.message : String(e)}`);
    }
    const key = plan.path.toLowerCase();
    if (seen.has(key)) throw new Error(`${plan.path}: listed more than once; put all its changes in one edits array`);
    seen.add(key);
    plans.push(plan);
  }

  const written: EditPlan[] = [];
  for (const plan of plans) {
    try {
      writeFileAtomic(plan.path, plan.after);
      written.push(plan);
    } catch (e) {
      const notRestored: string[] = [];
      for (const done of written.reverse()) {
        try {
          writeFileAtomic(done.path, done.before);
        } catch {
          notRestored.push(done.path);
        }
      }
      const reason = e instanceof Error ? e.message : String(e);
      const restoreNote = notRestored.length ? `; could not restore: ${notRestored.join(', ')}` : '; files written before it were restored';
      throw new Error(`${plan.path}: write failed (${reason})${restoreNote}`);
    }
  }
  const files = plans.map((x) => ({ path: x.path, replaced: x.replaced }));
  return { files, totalReplaced: files.reduce((n, f) => n + f.replaced, 0) };
}

interface EditPlan {
  path: string;
  before: Buffer;
  after: Buffer;
  replaced: number;
}

/** Reads the file and applies the edits in memory; throws without touching the file on any problem. */
async function prepareEdit(p: EditTextFileOptions): Promise<EditPlan> {
  const full = validateWriteTarget(p.path, p.protectedDirs, p.accessPolicy);
  if (p.edits !== undefined && p.oldText !== undefined) {
    throw new Error('specify either oldText/newText or edits, not both');
  }
  let edits: TextEdit[];
  if (p.edits !== undefined) {
    if (p.edits.length === 0) throw new Error('edits must not be empty');
    edits = p.edits;
  } else {
    if (!p.oldText) throw new Error('oldText must not be empty');
    if (p.newText === undefined) throw new Error('newText is required with oldText');
    edits = [{ oldText: p.oldText, newText: p.newText }];
  }

  const shellHint = p.shellEnabled === false ? '' : '; use run_powershell instead';
  const s = await stat(full);
  if (s.size > MAX_EDIT_BYTES) {
    throw new Error(`file is ${s.size} bytes, larger than the ${MAX_EDIT_BYTES}-byte limit${shellHint}`);
  }
  const before = await readFile(full);
  const decoded = decodeText(before);
  if (!decoded || (decoded.encoding !== 'utf-8' && decoded.encoding !== 'utf-8-bom')) {
    throw new Error(`only UTF-8 text files can be edited (found ${decoded?.encoding ?? 'binary'})${shellHint}`);
  }

  const hasCrlf = decoded.text.includes('\r\n');
  let normalized = decoded.text.replace(/\r\n/g, '\n');

  for (let i = 0; i < edits.length; i++) {
    const e = edits[i]!;
    if (!e.oldText) throw new Error('oldText must not be empty');
    const normOld = e.oldText.replace(/\r\n/g, '\n');
    const normNew = e.newText.replace(/\r\n/g, '\n');
    const count = countOccurrences(normalized, normOld);
    const prefix = edits.length > 1 ? `edit #${i + 1}: ` : '';
    if (count === 0) throw new Error(`${prefix}oldText not found`);
    if (count > 1) throw new Error(`${prefix}ambiguous: ${count} matches; include more surrounding text in oldText`);
    normalized = normalized.replace(normOld, () => normNew);
  }

  const finalText = hasCrlf ? normalized.replace(/\n/g, '\r\n') : normalized;
  const body = Buffer.from(finalText, 'utf8');
  const after = decoded.encoding === 'utf-8-bom' ? Buffer.concat([UTF8_BOM, body]) : body;
  return { path: full, before, after, replaced: edits.length };
}

function countOccurrences(haystack: string, needle: string): number {
  let count = 0;
  for (let i = haystack.indexOf(needle); i >= 0; i = haystack.indexOf(needle, i + needle.length)) count++;
  return count;
}
