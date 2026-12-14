import { existsSync } from 'node:fs';
import { join } from 'node:path';
import type { WorkspaceEntry } from '../config.js';
import { asAccessPolicy, type PathGuard } from '../security/access-policy.js';
import { listDirectory, readTextFile, type DirEntry } from './files-read.js';
import { gitInspect } from './git.js';
import type { JobManager, JobSummary } from './jobs.js';

export interface InspectWorkspaceOptions {
  workspace?: string;
  path?: string;
  includeGuideFiles?: boolean;
  logLimit?: number;
  maxEntries?: number;
}

export interface InspectWorkspaceContext {
  workspaces?: WorkspaceEntry[];
  guard: PathGuard;
  jobs: JobManager;
}

export interface WorkspaceGuideFile {
  name: string;
  path: string;
  text: string;
  truncated: boolean;
  totalLines: number | null;
}

export type WorkspaceGitSummary =
  | {
      isGitRepo: true;
      branch?: string;
      status: string;
      statusTruncated: boolean;
      recentCommits?: string;
      commitsTruncated?: boolean;
    }
  | {
      isGitRepo: false;
      note?: string;
    };

export interface InspectWorkspaceResult {
  workspaceName?: string;
  path: string;
  directory: {
    entries: DirEntry[];
    truncated: boolean;
  };
  git: WorkspaceGitSummary;
  guides: WorkspaceGuideFile[];
  jobs: {
    runningCount: number;
    recent: JobSummary[];
  };
}

const GUIDE_FILE_NAMES = ['AGENTS.md', 'CLAUDE.md'] as const;
const MAX_GUIDE_CHARS = 16_000;
const MAX_GUIDE_LINES = 500;
const OVERALL_TIMEOUT_MS = 15_000;
const MAX_RECENT_FINISHED_JOBS = 5;

export async function inspectWorkspace(
  opts: InspectWorkspaceOptions,
  ctx: InspectWorkspaceContext,
): Promise<InspectWorkspaceResult> {
  const hasWorkspace = opts.workspace !== undefined && opts.workspace.trim().length > 0;
  const hasPath = opts.path !== undefined && opts.path.trim().length > 0;
  if (hasWorkspace === hasPath) {
    throw new Error('specify either workspace or path, not both');
  }

  let workspaceName: string | undefined;
  let rawPath: string;
  if (hasWorkspace) {
    const targetName = opts.workspace!.trim().toLowerCase();
    const match = (ctx.workspaces ?? []).find((w) => w.name.toLowerCase() === targetName);
    if (!match) {
      throw new Error(`unknown workspace: ${opts.workspace}`);
    }
    workspaceName = match.name;
    rawPath = match.path;
  } else {
    rawPath = opts.path!;
  }

  const policy = asAccessPolicy(ctx.guard);
  const rootPath = policy.assertReadAllowed(rawPath);

  const maxEntries = Math.min(200, Math.max(1, Math.floor(opts.maxEntries ?? 80)));
  const logLimit = Math.min(20, Math.max(0, Math.floor(opts.logLimit ?? 5)));
  const includeGuideFiles = opts.includeGuideFiles !== false;
  const deadline = Date.now() + OVERALL_TIMEOUT_MS;
  const remainingMs = () => Math.max(500, deadline - Date.now());

  const dirPromise = listDirectory(rootPath, policy, { limit: maxEntries });

  const gitPromise = (async (): Promise<WorkspaceGitSummary> => {
    try {
      const st = await gitInspect(
        { path: rootPath, action: 'status', maxOutputChars: 20_000, timeoutMs: remainingMs() },
        policy,
      );
      if (st.exitCode !== 0) {
        const note = st.stderr.trim() || `git status exited with ${st.exitCode}`;
        return { isGitRepo: false, note };
      }
      const firstLine = st.stdout.split(/\r?\n/)[0] ?? '';
      const branch = firstLine.startsWith('## ') ? firstLine.slice(3).trim() : undefined;
      if (logLimit === 0) {
        return {
          isGitRepo: true,
          ...(branch ? { branch } : {}),
          status: st.stdout,
          statusTruncated: st.truncated,
        };
      }
      const lg = await gitInspect(
        { path: rootPath, action: 'log', limit: logLimit, maxOutputChars: 20_000, timeoutMs: remainingMs() },
        policy,
      );
      return {
        isGitRepo: true,
        ...(branch ? { branch } : {}),
        status: st.stdout,
        statusTruncated: st.truncated,
        ...(lg.exitCode === 0 ? { recentCommits: lg.stdout, commitsTruncated: lg.truncated } : {}),
      };
    } catch (e) {
      return { isGitRepo: false, note: e instanceof Error ? e.message : String(e) };
    }
  })();

  const guidesPromise = (async (): Promise<WorkspaceGuideFile[]> => {
    if (!includeGuideFiles) return [];
    const results: WorkspaceGuideFile[] = [];
    for (const name of GUIDE_FILE_NAMES) {
      const filePath = join(rootPath, name);
      if (!existsSync(filePath) || !policy.isReadAllowed(filePath)) continue;
      try {
        const read = await readTextFile(filePath, policy, {
          maxChars: MAX_GUIDE_CHARS,
          maxLines: MAX_GUIDE_LINES,
        });
        results.push({
          name,
          path: filePath,
          text: read.text,
          truncated: read.truncated,
          totalLines: read.totalLines,
        });
      } catch {
        // Skip unreadable guide files without failing the overall workspace snapshot.
      }
    }
    return results;
  })();

  const [dirResult, gitResult, guidesResult] = await Promise.all([dirPromise, gitPromise, guidesPromise]);

  const allJobs = ctx.jobs.listSummaries({ cwdPrefix: rootPath, limit: 100 }, policy);
  const runningJobs = allJobs.jobs.filter((j) => j.status === 'running');
  const finishedJobs = allJobs.jobs.filter((j) => j.status !== 'running').slice(0, MAX_RECENT_FINISHED_JOBS);

  return {
    ...(workspaceName !== undefined ? { workspaceName } : {}),
    path: rootPath,
    directory: {
      entries: dirResult.entries,
      truncated: dirResult.truncated,
    },
    git: gitResult,
    guides: guidesResult,
    jobs: {
      runningCount: allJobs.running,
      recent: [...runningJobs, ...finishedJobs],
    },
  };
}
