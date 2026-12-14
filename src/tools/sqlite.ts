import { stat } from 'node:fs/promises';
import { Worker } from 'node:worker_threads';
import { asAccessPolicy, type PathGuard } from '../security/access-policy.js';

export const DEFAULT_SQLITE_MAX_ROWS = 200;
export const MAX_SQLITE_ROWS = 2000;
export const DEFAULT_SQLITE_MAX_CHARS = 100_000;
export const MAX_SQLITE_CHARS = 200_000;
export const DEFAULT_SQLITE_TIMEOUT_SEC = 10;
export const MAX_SQLITE_TIMEOUT_SEC = 30;
export const MAX_BLOB_HEX_BYTES = 1024;

export type SqliteParamValue = string | number | null;
export type SqliteParams = SqliteParamValue[] | Record<string, SqliteParamValue>;
export type SqliteBlobMode = 'summary' | 'hex';

export interface QuerySqliteOptions {
  path: string;
  sql: string;
  params?: SqliteParams;
  maxRows?: number;
  maxChars?: number;
  timeoutSec?: number;
  blobMode?: SqliteBlobMode;
  immutable?: boolean;
}

export interface QuerySqliteResult {
  path: string;
  columns: string[];
  rows: Array<Record<string, unknown>>;
  rowCount: number;
  truncated: boolean;
  durationMs: number;
}

/** Rejects multi-statement SQL strings while allowing semicolons inside quotes/comments and a single trailing semicolon. */
export function assertSingleStatement(sql: string): string {
  const trimmed = sql.trim();
  if (!trimmed) throw new Error('sql must not be empty');
  let i = 0;
  const n = trimmed.length;
  let seenSemicolon = false;
  while (i < n) {
    const ch = trimmed[i]!;
    const next = i + 1 < n ? trimmed[i + 1]! : '';
    // Skip whitespace
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    // Line comment: -- ... \n
    if (ch === '-' && next === '-') {
      i += 2;
      while (i < n && trimmed[i] !== '\n') i++;
      continue;
    }
    // Block comment: /* ... */
    if (ch === '/' && next === '*') {
      i += 2;
      while (i + 1 < n && !(trimmed[i] === '*' && trimmed[i + 1] === '/')) i++;
      i = Math.min(n, i + 2);
      continue;
    }
    if (seenSemicolon) {
      throw new Error('only a single SQL statement is allowed');
    }
    // Quoted strings / identifiers
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      i++;
      while (i < n) {
        if (trimmed[i] === quote) {
          if (i + 1 < n && trimmed[i + 1] === quote) {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (ch === '[') {
      i++;
      while (i < n && trimmed[i] !== ']') i++;
      i = Math.min(n, i + 1);
      continue;
    }
    if (ch === ';') {
      seenSemicolon = true;
      i++;
      continue;
    }
    i++;
  }
  return trimmed;
}

const SQLITE_WORKER_SOURCE = `
const { parentPort, workerData } = require('node:worker_threads');
const { pathToFileURL } = require('node:url');
const { DatabaseSync, constants } = require('node:sqlite');

const NO_VALUE_PRAGMAS = new Set([
  'database_list',
  'journal_mode',
  'page_size',
  'page_count',
  'user_version',
  'schema_version',
  'encoding',
  'compile_options',
  'integrity_check',
  'quick_check',
]);

const ARG_READ_PRAGMAS = new Set([
  'table_info',
  'table_xinfo',
  'table_list',
  'index_list',
  'index_info',
  'index_xinfo',
  'foreign_key_list',
]);

function convertValue(val, blobMode, maxHexBytes) {
  if (val === null || val === undefined) return null;
  if (typeof val === 'bigint') {
    const num = Number(val);
    return Number.isSafeInteger(num) ? num : val.toString();
  }
  if (val instanceof Uint8Array) {
    if (blobMode === 'hex') {
      const slice = val.length > maxHexBytes ? val.subarray(0, maxHexBytes) : val;
      const out = { __blobBytes: val.length, hex: Buffer.from(slice).toString('hex') };
      if (val.length > maxHexBytes) out.truncated = true;
      return out;
    }
    return { __blobBytes: val.length };
  }
  return val;
}

let db;
try {
  const { path, sql, params, maxRows, maxChars, timeoutMs, blobMode, maxHexBytes, immutable } = workerData;
  const target = immutable ? (pathToFileURL(path).href + '?mode=ro&immutable=1') : path;
  db = new DatabaseSync(target, {
    readOnly: true,
    defensive: true,
    allowExtension: false,
    timeout: Math.min(5000, timeoutMs),
  });
  try {
    db.exec('PRAGMA query_only = ON');
  } catch {
    // Some read-only/immutable opens already reject any PRAGMA write; authorizer still enforces read-only.
  }

  db.setAuthorizer((actionCode, arg1, arg2) => {
    if (
      actionCode === constants.SQLITE_SELECT ||
      actionCode === constants.SQLITE_READ ||
      actionCode === constants.SQLITE_RECURSIVE
    ) {
      return constants.SQLITE_OK;
    }
    if (actionCode === constants.SQLITE_FUNCTION) {
      const fn1 = typeof arg1 === 'string' ? arg1.toLowerCase() : '';
      const fn2 = typeof arg2 === 'string' ? arg2.toLowerCase() : '';
      if (fn1 === 'load_extension' || fn2 === 'load_extension') return constants.SQLITE_DENY;
      return constants.SQLITE_OK;
    }
    if (actionCode === constants.SQLITE_PRAGMA) {
      const name = typeof arg1 === 'string' ? arg1.toLowerCase() : '';
      if (ARG_READ_PRAGMAS.has(name)) return constants.SQLITE_OK;
      if (NO_VALUE_PRAGMAS.has(name) && (arg2 === null || arg2 === undefined)) return constants.SQLITE_OK;
      return constants.SQLITE_DENY;
    }
    return constants.SQLITE_DENY;
  });

  const stmt = db.prepare(sql);
  let columns = [];
  if (typeof stmt.columns === 'function') {
    try {
      columns = stmt.columns().map((c) => c.name);
    } catch {
      columns = [];
    }
  }
  const iter = Array.isArray(params)
    ? stmt.iterate(...params)
    : params && typeof params === 'object'
      ? stmt.iterate(params)
      : stmt.iterate();

  const rows = [];
  let truncated = false;
  let approxChars = 2; // '[]'

  for (const rawRow of iter) {
    if (rows.length >= maxRows) {
      truncated = true;
      break;
    }
    const row = {};
    for (const [k, v] of Object.entries(rawRow)) {
      row[k] = convertValue(v, blobMode, maxHexBytes);
    }
    if (columns.length === 0) columns = Object.keys(row);
    const rowLen = JSON.stringify(row).length + 2;
    if (rows.length > 0 && approxChars + rowLen > maxChars) {
      truncated = true;
      break;
    }
    approxChars += rowLen;
    rows.push(row);
    if (approxChars >= maxChars) {
      // Peek whether another row exists to set truncated accurately.
      const next = iter.next();
      if (!next.done) truncated = true;
      break;
    }
  }

  parentPort.postMessage({ ok: true, columns, rows, rowCount: rows.length, truncated });
} catch (err) {
  parentPort.postMessage({ ok: false, error: err instanceof Error ? err.message : String(err) });
} finally {
  try {
    db?.close();
  } catch {}
}
`;

/** Executes a single read-only SQLite query inside an isolated Worker thread with 6-layer defense. */
export async function querySqlite(o: QuerySqliteOptions, guard: PathGuard): Promise<QuerySqliteResult> {
  const policy = asAccessPolicy(guard);
  const full = policy.assertReadAllowed(o.path);
  const s = await stat(full);
  if (!s.isFile()) throw new Error(`target is not a file: ${full}`);

  const sql = assertSingleStatement(o.sql);
  const maxRows = Math.min(MAX_SQLITE_ROWS, Math.max(1, Math.floor(o.maxRows ?? DEFAULT_SQLITE_MAX_ROWS)));
  const maxChars = Math.min(MAX_SQLITE_CHARS, Math.max(100, Math.floor(o.maxChars ?? DEFAULT_SQLITE_MAX_CHARS)));
  const timeoutSec = Math.min(MAX_SQLITE_TIMEOUT_SEC, Math.max(1, Math.floor(o.timeoutSec ?? DEFAULT_SQLITE_TIMEOUT_SEC)));
  const timeoutMs = timeoutSec * 1000;
  const blobMode: SqliteBlobMode = o.blobMode === 'hex' ? 'hex' : 'summary';
  const started = Date.now();

  return new Promise((resolvePromise, rejectPromise) => {
    const worker = new Worker(SQLITE_WORKER_SOURCE, {
      eval: true,
      workerData: {
        path: full,
        sql,
        params: o.params,
        maxRows,
        maxChars,
        timeoutMs,
        blobMode,
        maxHexBytes: MAX_BLOB_HEX_BYTES,
        immutable: Boolean(o.immutable),
      },
    });

    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn();
    };

    const timer = setTimeout(() => {
      finish(() => {
        void worker.terminate();
        rejectPromise(new Error(`sqlite query timed out after ${timeoutSec}s`));
      });
    }, timeoutMs);

    worker.on(
      'message',
      (msg: { ok: boolean; columns?: string[]; rows?: Array<Record<string, unknown>>; rowCount?: number; truncated?: boolean; error?: string }) => {
        finish(() => {
          void worker.terminate();
          if (!msg.ok) {
            rejectPromise(new Error(msg.error || 'sqlite query failed'));
            return;
          }
          resolvePromise({
            path: full,
            columns: msg.columns ?? [],
            rows: msg.rows ?? [],
            rowCount: msg.rowCount ?? 0,
            truncated: Boolean(msg.truncated),
            durationMs: Date.now() - started,
          });
        });
      },
    );

    worker.on('error', (err) => {
      finish(() => {
        void worker.terminate();
        rejectPromise(err);
      });
    });

    worker.on('exit', (code) => {
      if (!settled) {
        finish(() => {
          rejectPromise(new Error(`sqlite worker exited unexpectedly (code ${code})`));
        });
      }
    });
  });
}
