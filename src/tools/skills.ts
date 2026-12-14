import { closeSync, existsSync, openSync, readdirSync, readSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import type { BridgeConfigV2, WorkspaceEntry } from '../config.js';
import { AccessPolicy, asAccessPolicy, type PathGuard } from '../security/access-policy.js';

export interface SkillRoot {
  dir: string;
  source: string;
  layout: 'direct' | 'plugins';
}

export interface SkillSummary {
  name: string;
  description: string;
  path: string;
  source: string;
}

export interface ListSkillsResult {
  total: number;
  matched: number;
  skills: SkillSummary[];
}

const HEAD_BYTES = 4096;
const DEFAULT_TTL_MS = 30_000;
const DEFAULT_LIMIT = 50;
const MAX_LIMIT = 200;

export function defaultSkillRoots(home = homedir()): SkillRoot[] {
  return [
    { dir: join(home, '.gemini', 'config', 'skills'), source: 'gemini-skills', layout: 'direct' },
    { dir: join(home, '.gemini', 'config', 'plugins'), source: 'gemini-plugins', layout: 'plugins' },
    { dir: join(home, '.claude', 'skills'), source: 'claude-skills', layout: 'direct' },
  ];
}

export function resolveSkillRoots(cfg: BridgeConfigV2, home = homedir()): SkillRoot[] {
  const customDirs = cfg.features.skillDirs ?? [];
  const customRoots: SkillRoot[] = customDirs.map((dir) => ({ dir, source: 'custom', layout: 'direct' }));
  if (cfg.security.accessMode === 'workspace-only') {
    const roots: SkillRoot[] = [...customRoots];
    for (const ws of cfg.workspaces) {
      const claudeDir = join(ws.path, '.claude', 'skills');
      if (existsSync(claudeDir)) roots.push({ dir: claudeDir, source: `workspace:${ws.name}`, layout: 'direct' });
      const skillsDir = join(ws.path, 'skills');
      if (existsSync(skillsDir)) roots.push({ dir: skillsDir, source: `workspace:${ws.name}`, layout: 'direct' });
    }
    return roots;
  }
  return [...defaultSkillRoots(home), ...customRoots];
}

/** Extracts `name` and `description` from leading YAML frontmatter without external dependencies. */
export function parseSkillFrontmatter(content: string): { name?: string; description?: string } {
  const clean = content.replace(/^\uFEFF/, '');
  const match = /^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/.exec(clean);
  if (!match) return {};
  const lines = match[1]!.split(/\r?\n/);
  const out: { name?: string; description?: string } = {};
  for (let i = 0; i < lines.length; i++) {
    const m = /^([A-Za-z0-9_-]+):\s*(.*)$/.exec(lines[i]!);
    if (!m) continue;
    const key = m[1]!;
    if (key !== 'name' && key !== 'description') continue;
    let val = m[2]!.trim();
    const blockMatch = /^([>|])([+-])?$/.exec(val);
    if (blockMatch) {
      const style = blockMatch[1]!;
      const block: string[] = [];
      while (i + 1 < lines.length) {
        const next = lines[i + 1]!;
        if (/^[ \t]+/.test(next)) {
          i++;
          block.push(next.trim());
        } else if (next.trim() === '' && i + 2 < lines.length && /^[ \t]+/.test(lines[i + 2]!)) {
          i++;
          if (style === '|') block.push('');
        } else {
          break;
        }
      }
      val = block.join(style === '>' ? ' ' : '\n').trim();
    } else {
      val = stripQuotes(val);
    }
    if (val) out[key] = val;
  }
  return out;
}

function stripQuotes(s: string): string {
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

function readHeadUtf8(file: string): string | null {
  try {
    const fd = openSync(file, 'r');
    try {
      const buf = Buffer.alloc(HEAD_BYTES);
      const n = readSync(fd, buf, 0, HEAD_BYTES, 0);
      return buf.subarray(0, n).toString('utf8');
    } finally {
      closeSync(fd);
    }
  } catch {
    return null;
  }
}

function safeDirs(parent: string): string[] {
  try {
    return readdirSync(parent, { withFileTypes: true })
      .filter((d) => !d.name.startsWith('.'))
      .filter((d) => {
        if (d.isDirectory()) return true;
        if (!d.isSymbolicLink()) return false;
        try {
          return statSync(join(parent, d.name)).isDirectory();
        } catch {
          return false;
        }
      })
      .map((d) => d.name)
      .sort((a, b) => a.localeCompare(b));
  } catch {
    return [];
  }
}

export function discoverSkills(roots: SkillRoot[], guard: PathGuard): SkillSummary[] {
  const policy = asAccessPolicy(guard);
  const seen = new Set<string>();
  const skills: SkillSummary[] = [];

  const tryAdd = (dirName: string, skillFile: string, source: string) => {
    const full = resolve(skillFile);
    if (!existsSync(full) || !policy.isReadAllowed(full)) return;
    const head = readHeadUtf8(full);
    if (!head) return;
    const fm = parseSkillFrontmatter(head);
    const name = (fm.name || dirName).trim();
    const key = name.toLowerCase();
    if (!name || seen.has(key)) return;
    seen.add(key);
    skills.push({
      name,
      description: fm.description ?? '',
      path: full,
      source,
    });
  };

  for (const root of roots) {
    if (!existsSync(root.dir)) continue;
    if (root.layout === 'direct') {
      for (const name of safeDirs(root.dir)) {
        if (name.toLowerCase() === 'synced') continue;
        tryAdd(name, join(root.dir, name, 'SKILL.md'), root.source);
      }
    } else {
      for (const plugin of safeDirs(root.dir)) {
        const skillsSub = join(root.dir, plugin, 'skills');
        if (!existsSync(skillsSub)) continue;
        for (const name of safeDirs(skillsSub)) {
          tryAdd(name, join(skillsSub, name, 'SKILL.md'), `plugin:${plugin}`);
        }
      }
    }
  }

  return skills.sort((a, b) => a.name.localeCompare(b.name));
}

function normName(s: string): string {
  return s.replace(/_/g, '-').toLowerCase();
}

export class SkillCatalog {
  private cachedAt = 0;
  private cached: SkillSummary[] | null = null;
  private lastConfigRef: unknown = undefined;

  constructor(
    private readonly getRoots: () => SkillRoot[],
    private readonly guard: PathGuard,
    private readonly ttlMs = DEFAULT_TTL_MS,
    private readonly now: () => number = Date.now,
  ) {}

  all(): SkillSummary[] {
    const t = this.now();
    const currentRef = this.guard instanceof AccessPolicy ? this.guard.configRef() : undefined;
    const refChanged = this.guard instanceof AccessPolicy && currentRef !== this.lastConfigRef;
    if (this.cached && !refChanged && t - this.cachedAt < this.ttlMs) return this.cached;
    this.lastConfigRef = currentRef;
    this.cached = discoverSkills(this.getRoots(), this.guard);
    this.cachedAt = t;
    return this.cached;
  }

  list(opts: { query?: string; limit?: number } = {}): ListSkillsResult {
    const all = this.all();
    const tokens = (opts.query ?? '')
      .trim()
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);
    const matched =
      tokens.length === 0
        ? all
        : all.filter((s) => {
            const hay = `${s.name}\n${s.description}\n${s.source}`.toLowerCase();
            return tokens.every((tok) => hay.includes(tok));
          });
    const limit = Math.min(MAX_LIMIT, Math.max(1, Math.floor(opts.limit ?? DEFAULT_LIMIT)));
    return {
      total: all.length,
      matched: matched.length,
      skills: matched.slice(0, limit),
    };
  }

  featuredDevSkills(workspaces?: WorkspaceEntry[], max = 12): SkillSummary[] {
    const all = this.all();
    const wsNorms = (workspaces ?? []).map((w) => normName(w.name)).filter(Boolean);
    const picked: SkillSummary[] = [];
    const seen = new Set<string>();
    const push = (s: SkillSummary) => {
      if (seen.has(s.name) || picked.length >= max) return;
      seen.add(s.name);
      picked.push(s);
    };

    for (const s of all) {
      const sn = normName(s.name);
      if (wsNorms.some((w) => sn.startsWith(w) || sn.includes(w))) push(s);
    }
    for (const s of all) {
      const sn = normName(s.name);
      if (sn.endsWith('-development')) push(s);
    }
    return picked;
  }
}
