import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { CHANGE_TOOL_NAMES, DEFAULT_AUDIT_RETENTION_DAYS } from './config.js';

const CHANGE_TOOL_SET: ReadonlySet<string> = new Set(CHANGE_TOOL_NAMES);

export interface AuditEntry {
  ts: string;
  listener: 'public' | 'tailnet' | 'admin' | 'internal' | 'cli';
  event: string;
  callId?: string;
  tokenId?: string;
  tool?: string;
  args?: unknown;
  ok?: boolean;
  exitCode?: number | null;
  durationMs?: number;
  resultChars?: number;
  truncated?: boolean;
  detail?: string;
}

export interface ReadRecentOptions {
  limit?: number;
  onlyErrors?: boolean;
  onlyChanges?: boolean;
  query?: string;
}

const MAX_STRING = 2000;

/** Append-only JSONL log, one file per local day. Never pass secrets in. */
export class AuditLog {
  constructor(
    private readonly dir: string,
    private readonly now: () => Date = () => new Date(),
  ) {}

  append(e: Omit<AuditEntry, 'ts'>): void {
    const d = this.now();
    const entry = clip({ ts: d.toISOString(), ...e });
    mkdirSync(this.dir, { recursive: true });
    appendFileSync(join(this.dir, `${localDate(d)}.jsonl`), JSON.stringify(entry) + '\n', 'utf8');
  }

  /** Reads today's and yesterday's logs, collapses paired tool_start+tool rows, filters, and returns newest first. */
  readRecent(opts: number | ReadRecentOptions = 50): AuditEntry[] {
    const o: ReadRecentOptions = typeof opts === 'number' ? { limit: opts } : opts;
    const limit = Math.min(500, Math.max(1, Math.floor(o.limit ?? 50)));
    const onlyErrors = Boolean(o.onlyErrors);
    const onlyChanges = Boolean(o.onlyChanges);
    const needle = o.query?.trim().toLowerCase() ?? '';
    const today = this.now();
    const yesterday = new Date(today.getFullYear(), today.getMonth(), today.getDate() - 1);
    const files = [localDate(yesterday), localDate(today)].map((d) => join(this.dir, `${d}.jsonl`));
    const slots: Array<AuditEntry | null> = [];
    const startByCallId = new Map<string, number>();
    const startLegacy = new Map<string, number[]>();

    for (const file of files) {
      if (!existsSync(file)) continue;
      let raw: string;
      try {
        raw = readFileSync(file, 'utf8');
      } catch {
        continue;
      }
      for (const line of raw.split('\n')) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const entry = JSON.parse(trimmed) as AuditEntry;
          const idx = slots.length;
          if (entry.event === 'tool_start') {
            if (entry.callId) {
              startByCallId.set(entry.callId, idx);
            } else {
              const legacyKey = `${entry.tokenId ?? ''}\0${entry.tool ?? ''}`;
              const arr = startLegacy.get(legacyKey);
              if (arr) arr.push(idx);
              else startLegacy.set(legacyKey, [idx]);
            }
          } else if (entry.event === 'tool') {
            if (entry.callId) {
              const prevIdx = startByCallId.get(entry.callId);
              if (prevIdx !== undefined) {
                slots[prevIdx] = null;
                startByCallId.delete(entry.callId);
              }
            } else {
              const legacyKey = `${entry.tokenId ?? ''}\0${entry.tool ?? ''}`;
              const arr = startLegacy.get(legacyKey);
              if (arr && arr.length > 0) {
                const prevIdx = arr.pop()!;
                slots[prevIdx] = null;
              }
            }
          }
          slots.push(entry);
        } catch {
          // Ignore malformed lines.
        }
      }
    }

    const out: AuditEntry[] = [];
    for (let i = slots.length - 1; i >= 0 && out.length < limit; i--) {
      const e = slots[i];
      if (!e) continue;
      if (onlyErrors && !(e.ok === false || (typeof e.exitCode === 'number' && e.exitCode !== 0))) {
        continue;
      }
      if (onlyChanges && (!e.tool || !CHANGE_TOOL_SET.has(e.tool))) {
        continue;
      }
      if (needle) {
        let argsText = '';
        if (e.args !== undefined) {
          try {
            argsText = JSON.stringify(e.args);
          } catch {
            argsText = String(e.args);
          }
        }
        const hay = `${e.event}\n${e.tool ?? ''}\n${e.detail ?? ''}\n${argsText}`.toLowerCase();
        if (!hay.includes(needle)) continue;
      }
      out.push(e);
    }
    return out;
  }

  /** Deletes daily YYYY-MM-DD.jsonl files older than retentionDays (relative to local today). */
  cleanup(retentionDays = DEFAULT_AUDIT_RETENTION_DAYS): number {
    if (!existsSync(this.dir)) return 0;
    const days = Math.max(1, Math.floor(Number.isFinite(retentionDays) ? retentionDays : DEFAULT_AUDIT_RETENTION_DAYS));
    const today = this.now();
    const cutoff = localDate(new Date(today.getFullYear(), today.getMonth(), today.getDate() - days));
    let files: string[];
    try {
      files = readdirSync(this.dir);
    } catch {
      return 0;
    }
    let removed = 0;
    for (const f of files) {
      const m = /^(\d{4}-\d{2}-\d{2})\.jsonl$/.exec(f);
      if (!m) continue;
      if (m[1]! < cutoff) {
        try {
          unlinkSync(join(this.dir, f));
          removed++;
        } catch {
          // Ignore locked or already deleted files.
        }
      }
    }
    return removed;
  }
}

function localDate(d: Date): string {
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

function clip(v: unknown): any {
  if (typeof v === 'string') {
    return v.length > MAX_STRING ? `${v.slice(0, MAX_STRING)}…[truncated ${v.length - MAX_STRING} chars]` : v;
  }
  if (Array.isArray(v)) return v.map(clip);
  if (v && typeof v === 'object') {
    return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, clip(x)]));
  }
  return v;
}
