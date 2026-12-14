import { homedir } from 'node:os';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import type { AuditLog } from '../audit.js';
import {
  CHANGE_TOOL_NAMES,
  FILE_WRITE_TOOL_NAMES,
  READ_ONLY_TOOL_NAMES,
  toBridgeConfigV2,
  TOOL_NAMES,
  type BridgeConfig,
  type BridgeConfigV2,
  type WorkspaceEntry,
} from '../config.js';
import { randomToken } from '../crypto.js';
import { asAccessPolicy, type AccessPolicy } from '../security/access-policy.js';
import type { DenyRule } from '../security/deny.js';
import type { BridgeState } from '../state.js';
import { editTextFile, editTextFiles, writeTextFile, writeTextFiles } from '../tools/files-write.js';
import { readImageFile } from '../tools/files-image.js';
import { listDirectories, listDirectory, readTextFile, readTextFiles, readTextFilesFromRoot, searchFiles } from '../tools/files-read.js';
import { gitInspect } from '../tools/git.js';
import { MAX_JOB_WAIT_SEC, type JobManager } from '../tools/jobs.js';
import { listPorts } from '../tools/ports.js';
import { runPowerShell } from '../tools/powershell.js';
import { listProcesses } from '../tools/processes.js';
import type { SkillCatalog } from '../tools/skills.js';
import { querySqlite } from '../tools/sqlite.js';
import { getSystemInfo } from '../tools/system.js';
import { inspectWorkspace } from '../tools/workspace.js';
import type { Semaphore } from '../util/limits.js';
import { BRIDGE_VERSION } from '../version.js';
import { buildServerInstructions } from './instructions.js';

export { CHANGE_TOOL_NAMES, READ_ONLY_TOOL_NAMES, TOOL_NAMES };

export const READ_ONLY_TOOLS: ReadonlySet<string> = new Set(READ_ONLY_TOOL_NAMES);

export function resolveEnabledTools(cfg: BridgeConfig | BridgeConfigV2): ReadonlySet<string> {
  const v2 = toBridgeConfigV2(cfg);
  const base: readonly string[] =
    v2.security.toolProfile === 'read-only'
      ? READ_ONLY_TOOL_NAMES
      : v2.security.toolProfile === 'files-only'
        ? [...READ_ONLY_TOOL_NAMES, ...FILE_WRITE_TOOL_NAMES]
        : TOOL_NAMES;
  const enabled = new Set<string>(base);
  for (const name of v2.security.disabledTools) {
    enabled.delete(name);
  }
  return enabled;
}

export interface ToolContext {
  cfg: BridgeConfig | BridgeConfigV2;
  getConfig?: () => BridgeConfigV2;
  getWorkspaces?: () => WorkspaceEntry[] | undefined;
  deny: DenyRule[];
  accessPolicy?: AccessPolicy;
  shellEnabled?: boolean;
  writeProtectedDirs?: string[];
  skills?: SkillCatalog;
  jobs: JobManager;
  audit: AuditLog;
  state: BridgeState;
  changeSem: Semaphore;
}

type Kind = 'read' | 'change' | 'change-open';

const ANNOTATIONS = {
  read: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  change: { readOnlyHint: false, destructiveHint: true, openWorldHint: false },
  'change-open': { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
} as const;

/** One server per HTTP request (stateless Streamable HTTP). */
export function createMcpServer(ctx: ToolContext, caller: { tokenId: string }): McpServer {
  const cfgV2 = ctx.getConfig ? ctx.getConfig() : toBridgeConfigV2(ctx.cfg);
  const enabledTools = resolveEnabledTools(cfgV2);
  const policy = ctx.accessPolicy ?? asAccessPolicy(ctx.deny, cfgV2.dataDir);
  const shellEnabled = ctx.shellEnabled ?? enabledTools.has('run_powershell');
  const currentWorkspaces = () => (ctx.getWorkspaces ? ctx.getWorkspaces() : cfgV2.workspaces);
  const ws = currentWorkspaces();
  const devSkills = enabledTools.has('list_skills') ? ctx.skills?.featuredDevSkills(ws) : undefined;
  const envInfo =
    cfgV2.security.accessMode === 'workspace-only'
      ? { accessMode: 'workspace-only' as const }
      : { homeDir: homedir(), accessMode: 'full-pc' as const };
  const server = new McpServer(
    {
      name: 'gemini-pc-bridge',
      title: 'Gemini PC Bridge',
      version: BRIDGE_VERSION,
    },
    { instructions: buildServerInstructions(ws, devSkills, envInfo) },
  );

  function define<S extends z.ZodRawShape, R = unknown>(
    name: (typeof TOOL_NAMES)[number],
    kind: Kind,
    title: string,
    description: string,
    shape: S,
    run: (args: z.infer<z.ZodObject<S>>, releaseChangeLock: () => void) => Promise<R>,
    formatResult?: (result: R) => CallToolResult['content'],
  ): void {
    if (!enabledTools.has(name)) return;
    server.registerTool(
      name,
      { title, description, inputSchema: shape, annotations: { title, ...ANNOTATIONS[kind] } },
      (async (args: z.infer<z.ZodObject<S>>): Promise<CallToolResult> => {
        const started = Date.now();
        const callId = randomToken(6);
        const log = (
          ok: boolean,
          extra: { exitCode?: number | null; detail?: string; resultChars?: number; truncated?: boolean } = {},
        ) =>
          ctx.audit.append({
            listener: 'public',
            event: 'tool',
            callId,
            tokenId: caller.tokenId,
            tool: name,
            args,
            ok,
            durationMs: Date.now() - started,
            ...extra,
          });
        if (ctx.state.isPaused()) {
          log(false, { detail: 'paused' });
          return fail('The bridge is paused by the PC owner. Ask them to resume it from the admin page.');
        }
        let release: (() => void) | null = null;
        const releaseChangeLock = () => {
          release?.();
          release = null;
        };
        if (kind !== 'read') {
          release = ctx.changeSem.tryAcquire();
          if (!release) {
            log(false, { detail: 'busy' });
            return fail('busy: too many changing operations are running; wait and retry.');
          }
        }
        // Written before the work starts, so the call is on record even if the bridge dies mid-command.
        ctx.audit.append({ listener: 'public', event: 'tool_start', callId, tokenId: caller.tokenId, tool: name, args });
        try {
          const result = await run(args, releaseChangeLock);
          const content = formatResult ? formatResult(result) : [{ type: 'text' as const, text: JSON.stringify(result, null, 2) }];
          const resultChars = content.reduce((sum, item) => {
            if (item.type === 'text') return sum + item.text.length;
            if (item.type === 'image') return sum + item.data.length;
            return sum;
          }, 0);
          const obj = result as { exitCode?: number | null; truncated?: unknown; timedOut?: unknown } | null;
          const exitCode = obj?.exitCode;
          const truncated = Boolean(obj?.truncated || obj?.timedOut);
          log(true, {
            ...(exitCode === undefined ? {} : { exitCode }),
            resultChars,
            ...(truncated ? { truncated: true } : {}),
          });
          return { content };
        } catch (e) {
          const message = e instanceof Error ? e.message : String(e);
          log(false, { detail: message });
          return fail(message);
        } finally {
          releaseChangeLock();
        }
      }) as never,
    );
  }

  const path = z
    .string()
    .min(1)
    .describe(String.raw`Absolute Windows local drive path on the owner's PC, e.g. C:\Users\me\file.txt or D:\docs\file.txt`);

  define(
    'get_system_info',
    'read',
    'System info',
    String.raw`Host name, Windows version, uptime, logged-on user and free space per local drive (C:\, D:\, etc.) on the owner's Windows PC.`,
    {},
    () => getSystemInfo(currentWorkspaces()),
  );

  define(
    'list_processes',
    'read',
    'List processes',
    "Running processes on the owner's Windows PC sorted by memory use (pid, name, memoryMB, startTime). Optional case-insensitive name filter.",
    { filter: z.string().optional(), limit: z.number().int().min(1).max(1000).optional() },
    (a) => listProcesses(a.filter, a.limit),
  );

  define(
    'list_ports',
    'read',
    'List listening ports',
    "Listening TCP ports on the owner's Windows PC sorted by port (localAddress, localPort, pid, processName). Optional exact port or process name filter.",
    {
      port: z.number().int().min(1).max(65535).optional().describe('Exact local TCP port number to filter'),
      processFilter: z.string().min(1).optional().describe('Case-insensitive substring filter on process name'),
      limit: z.number().int().min(1).max(500).optional(),
    },
    (a) => listPorts({ port: a.port, processFilter: a.processFilter, limit: a.limit }),
  );

  define(
    'list_directory',
    'read',
    'List directory',
    String.raw`Entries of a folder (or up to 20 folders via paths) on the owner's Windows PC local drives (C:\, D:\, etc.) (name, type, size, mtime, linkTarget), with optional glob filter, sorting (name, mtime, or size), and recursive tree listing (maxDepth 1-5).`,
    {
      path: path.optional().describe('Single folder path to list (mutually exclusive with paths)'),
      paths: z.array(path).min(1).max(20).optional().describe('Multiple folder paths (up to 20) to list in one call'),
      limit: z.number().int().min(1).max(5000).optional(),
      glob: z.string().min(1).optional().describe('Case-insensitive glob filter on entry names, e.g. *.log'),
      sortBy: z.enum(['name', 'mtime', 'size']).optional().describe('Sort key (default: name)'),
      descending: z.boolean().optional().describe('Sort in descending order (default: false)'),
      maxDepth: z.number().int().min(1).max(5).optional().describe('Recursive tree depth (1-5, default 1; skips .git/node_modules/build dirs when > 1)'),
      includeBuildDirs: z.boolean().optional().describe('Include target/dist/build/.venv when maxDepth > 1'),
      excludeDirs: z.array(z.string().min(1)).max(50).optional().describe('Additional directory names to skip when maxDepth > 1'),
    },
    async (a) => {
      if ((a.path !== undefined) === (a.paths !== undefined)) {
        throw new Error('specify either path or paths, not both');
      }
      const opts = {
        limit: a.limit,
        glob: a.glob,
        sortBy: a.sortBy,
        descending: a.descending,
        maxDepth: a.maxDepth,
        includeBuildDirs: a.includeBuildDirs,
        excludeDirs: a.excludeDirs,
      };
      if (a.paths !== undefined) {
        return listDirectories(a.paths, policy, opts);
      }
      return listDirectory(a.path!, policy, opts);
    },
  );

  define(
    'read_text_file',
    'read',
    'Read text file',
    String.raw`Reads a text file on the owner's Windows PC local drives (C:\, D:\, etc.) by line range or tailLines (UTF-8, UTF-16 or Shift_JIS detected automatically). Max 5 MiB (tailLines also supports >5 MiB files via tail seek) and 100,000 chars by default; binary files are refused.`,
    {
      path,
      startLine: z.number().int().min(1).optional(),
      maxLines: z.number().int().min(1).max(5000).optional(),
      tailLines: z.number().int().min(1).max(5000).optional().describe('Read the last N lines (cannot be combined with startLine; works on >5 MiB logs via tail seek)'),
      maxChars: z.number().int().min(100).max(200_000).optional(),
      includeLineNumbers: z.boolean().optional(),
    },
    (a) =>
      readTextFile(a.path, policy, {
        startLine: a.startLine,
        maxLines: a.maxLines,
        tailLines: a.tailLines,
        maxChars: a.maxChars,
        includeLineNumbers: a.includeLineNumbers,
        shellEnabled,
      }),
  );

  define(
    'read_text_files',
    'read',
    'Read multiple text files',
    String.raw`Reads up to 50 text files on the owner's Windows PC local drives (C:\, D:\, etc.) in one call (default 300,000 chars, max 500,000 chars total; maxLines up to 5,000). Pass either files (explicit list) or root (directory + namePatterns/excludePatterns + offset pagination) for exhaustive codebase/UI reviews. Per-file read restrictions and errors are reported per entry without failing the whole batch.`,
    {
      files: z
        .array(
          z.object({
            path,
            startLine: z.number().int().min(1).optional(),
            maxLines: z.number().int().min(1).max(5000).optional(),
            tailLines: z.number().int().min(1).max(5000).optional(),
            maxChars: z.number().int().min(100).max(200_000).optional(),
            includeLineNumbers: z.boolean().optional(),
          }),
        )
        .min(1)
        .max(50)
        .optional(),
      root: path.optional().describe('Directory to scan recursively instead of specifying files'),
      namePattern: z.string().optional().describe('Single glob on file name, e.g. *.tsx'),
      namePatterns: z.array(z.string().min(1)).max(20).optional().describe('Multiple globs on file name, e.g. ["*.tsx", "*.css"]'),
      excludePatterns: z.array(z.string().min(1)).max(20).optional().describe('Globs to exclude, e.g. ["*.test.*", "*.spec.*"]'),
      excludeDirs: z.array(z.string().min(1)).max(50).optional().describe('Additional directory names to skip'),
      includeBuildDirs: z.boolean().optional(),
      offset: z.number().int().min(0).optional().describe('0-based file offset for pagination (use nextOffset from previous call)'),
      maxFiles: z.number().int().min(1).max(50).optional().describe('Max files to read per page in root mode (default 50)'),
      maxLines: z.number().int().min(1).max(5000).optional().describe('Max lines per file (default 1500 in root mode, 400 in files mode)'),
      maxCharsPerFile: z.number().int().min(100).max(200_000).optional(),
      maxTotalChars: z.number().int().min(100).max(500_000).optional().describe('Total character budget across the batch (default 300,000, max 500,000)'),
      includeLineNumbers: z.boolean().optional(),
    },
    async (a) => {
      if ((a.files !== undefined) === (a.root !== undefined)) {
        throw new Error('specify either files or root, not both');
      }
      if (a.root !== undefined) {
        return readTextFilesFromRoot(
          {
            root: a.root,
            namePattern: a.namePattern,
            namePatterns: a.namePatterns,
            excludePatterns: a.excludePatterns,
            excludeDirs: a.excludeDirs,
            includeBuildDirs: a.includeBuildDirs,
            offset: a.offset,
            maxFiles: a.maxFiles,
            maxLines: a.maxLines,
            maxCharsPerFile: a.maxCharsPerFile,
            maxTotalChars: a.maxTotalChars,
            includeLineNumbers: a.includeLineNumbers,
            shellEnabled,
          },
          policy,
        );
      }
      return readTextFiles(a.files!, policy, {
        includeLineNumbers: a.includeLineNumbers,
        maxLines: a.maxLines,
        maxCharsPerFile: a.maxCharsPerFile,
        maxTotalChars: a.maxTotalChars,
        shellEnabled,
      });
    },
  );

  define(
    'read_image_file',
    'read',
    'Read image file',
    String.raw`Reads an image file (PNG, JPEG, WebP, or GIF) on the owner's Windows PC local drives (C:\, D:\, etc.) and returns it as MCP image content. Default max 4 MiB (up to 10 MiB).`,
    {
      path,
      maxBytes: z.number().int().min(1024).max(10 * 1024 * 1024).optional().describe('Maximum file size in bytes (default 4 MiB, max 10 MiB)'),
    },
    (a) => readImageFile(a.path, policy, { maxBytes: a.maxBytes }),
    (r) => [
      { type: 'image', data: r.base64, mimeType: r.mimeType },
      { type: 'text', text: JSON.stringify({ path: r.path, mimeType: r.mimeType, bytes: r.bytes }) },
    ],
  );

  define(
    'search_files',
    'read',
    'Search files',
    String.raw`Finds files under a folder on the owner's Windows PC local drives (C:\, D:\, etc.) by optional name glob(s) (case-insensitive), excludePatterns, and/or content regex (ripgrep-accelerated); omitting all lists files recursively. Skips .git, node_modules, target, dist, build, .venv, etc. by default.`,
    {
      root: path,
      namePattern: z.string().optional().describe('Single glob on the file name, e.g. *.ts'),
      namePatterns: z.array(z.string().min(1)).max(20).optional().describe('Multiple globs on file name, e.g. ["*.ts", "*.css"]'),
      excludePatterns: z.array(z.string().min(1)).max(20).optional().describe('Globs to exclude, e.g. ["*.test.*", "*.lock"]'),
      contentRegex: z.string().optional().describe('Regular expression, case-insensitive'),
      contextLines: z.number().int().min(0).max(5).optional().describe('Lines of context before and after each contentRegex match (0-5, default 0)'),
      maxResults: z.number().int().min(1).max(1000).optional(),
      timeoutSec: z.number().int().min(1).max(120).optional(),
      includeBuildDirs: z.boolean().optional().describe('Include target, dist, build, .venv, etc. (still skips .git and node_modules)'),
      excludeDirs: z.array(z.string().min(1)).max(50).optional().describe('Additional directory names to skip'),
    },
    (a) =>
      searchFiles(
        {
          root: a.root,
          namePattern: a.namePattern,
          namePatterns: a.namePatterns,
          excludePatterns: a.excludePatterns,
          contentRegex: a.contentRegex,
          contextLines: a.contextLines,
          maxResults: a.maxResults,
          timeoutMs: a.timeoutSec ? a.timeoutSec * 1000 : undefined,
          includeBuildDirs: a.includeBuildDirs,
          excludeDirs: a.excludeDirs,
        },
        policy,
      ),
  );

  define(
    'list_jobs',
    'read',
    'List background jobs',
    String.raw`Lists running and recent background jobs on the owner's Windows PC (local drives C:\, D:\, etc.) sorted with running jobs first, then newest start time. Supports optional status, cwdPrefix, and limit filters without returning full log output.`,
    {
      status: z.enum(['all', 'running', 'exited', 'stopped']).optional().describe('Filter by job status (default: all)'),
      cwdPrefix: path.optional().describe('Optional folder path prefix filter (case-insensitive on Windows)'),
      limit: z.number().int().min(1).max(100).optional().describe('Max jobs to return (default 20, max 100)'),
    },
    async (a) => ctx.jobs.listSummaries({ status: a.status, cwdPrefix: a.cwdPrefix, limit: a.limit }, policy),
  );

  define(
    'get_job',
    'read',
    'Get background job',
    "Status, duration, and output (tail, head+tail, byte-offset incremental, or regex-filtered lines) of a background job on the owner's Windows PC started with start_job. Omit jobId to list all jobs. Optional waitSec (max 50) waits for completion.",
    {
      jobId: z.string().optional(),
      tailChars: z.number().int().min(100).max(200_000).optional().describe('Max chars to return (from tail by default, or from offset when offset is set)'),
      headChars: z.number().int().min(100).max(50_000).optional().describe('Also return up to N chars from the start of the log (mutually exclusive with offset and filterRegex)'),
      offset: z.number().int().min(0).optional().describe('Byte offset for incremental log reading (pass nextOffset from previous call)'),
      filterRegex: z.string().min(1).max(200).optional().describe('Case-insensitive regex to extract matching lines from the last 2 MiB of the log (mutually exclusive with offset and headChars)'),
      contextLines: z.number().int().min(0).max(5).optional().describe('Lines of before/after context around each filterRegex match (0-5, default 0)'),
      maxMatches: z.number().int().min(1).max(200).optional().describe('Max matches returned for filterRegex (default 50, max 200)'),
      waitSec: z.number().int().min(0).max(MAX_JOB_WAIT_SEC).optional().describe('Wait up to N seconds (max 50) for a running job to finish before returning'),
    },
    async (a) => {
      if (!a.jobId) return { jobs: ctx.jobs.list(policy) };
      const opts = {
        tailChars: a.tailChars,
        headChars: a.headChars,
        offset: a.offset,
        filterRegex: a.filterRegex,
        contextLines: a.contextLines,
        maxMatches: a.maxMatches,
      };
      const job = a.waitSec ? await ctx.jobs.wait(a.jobId, a.waitSec, opts, policy) : ctx.jobs.get(a.jobId, opts, policy);
      if (!job) throw new Error(`no job with id ${a.jobId}`);
      return job;
    },
  );

  define(
    'git_inspect',
    'read',
    'Git inspect',
    String.raw`Read-only git inspection (status, diff, log, branch, show) on a repository on the owner's Windows PC local drives (C:\, D:\, etc.).`,
    {
      path,
      action: z.enum(['status', 'diff', 'log', 'branch', 'show']),
      ref: z.string().min(1).optional().describe('Commit, branch, tag, or range (e.g. HEAD~1, main..HEAD)'),
      staged: z.boolean().optional().describe('For diff: show staged changes (--cached)'),
      stat: z.boolean().optional().describe('For diff/show: show diffstat summary'),
      limit: z.number().int().min(1).max(100).optional().describe('For log: max commits (default 20)'),
      paths: z.array(z.string().min(1)).max(50).optional().describe('Optional path filters within the repo'),
      maxOutputChars: z.number().int().min(1000).max(200_000).optional(),
      timeoutSec: z.number().int().min(1).max(50).optional().describe('Total timeout in seconds (default 30, max 50)'),
    },
    (a) =>
      gitInspect(
        {
          path: a.path,
          action: a.action,
          ref: a.ref,
          staged: a.staged,
          stat: a.stat,
          limit: a.limit,
          paths: a.paths,
          maxOutputChars: a.maxOutputChars,
          timeoutMs: a.timeoutSec ? a.timeoutSec * 1000 : undefined,
        },
        policy,
      ),
  );

  define(
    'inspect_workspace',
    'read',
    'Inspect workspace',
    String.raw`One-call bootstrap snapshot of a repository or folder on the owner's Windows PC local drives (C:\, D:\, etc.): returns top-level directory entries, git status and recent commits (if a git repo), AGENTS.md/CLAUDE.md contents (if present), and active/recent background jobs for that workspace.`,
    {
      workspace: z.string().min(1).optional().describe('Registered workspace name from config (mutually exclusive with path)'),
      path: path.optional().describe('Absolute local drive folder path (mutually exclusive with workspace)'),
      includeGuideFiles: z.boolean().optional().describe('Include root AGENTS.md / CLAUDE.md contents up to 16,000 chars each (default true)'),
      logLimit: z.number().int().min(0).max(20).optional().describe('Number of recent git commits to include (0-20, default 5)'),
      maxEntries: z.number().int().min(1).max(200).optional().describe('Max top-level directory entries to return (1-200, default 80)'),
    },
    (a) =>
      inspectWorkspace(
        {
          workspace: a.workspace,
          path: a.path,
          includeGuideFiles: a.includeGuideFiles,
          logLimit: a.logLimit,
          maxEntries: a.maxEntries,
        },
        {
          workspaces: currentWorkspaces(),
          guard: policy,
          jobs: ctx.jobs,
        },
      ),
  );

  define(
    'list_skills',
    'read',
    'List installed skills',
    "Lists installed skills on the owner's Windows PC (name, description, SKILL.md path, source). Optional space-separated keyword query filters by name/description/source.",
    {
      query: z.string().optional().describe('Space-separated keywords to filter skills'),
      limit: z.number().int().min(1).max(200).optional(),
    },
    async (a) => (ctx.skills ? ctx.skills.list({ query: a.query, limit: a.limit }) : { total: 0, matched: 0, skills: [] }),
  );

  const sqliteParam = z.union([z.string(), z.number(), z.null()]);
  define(
    'query_sqlite',
    'read',
    'Query SQLite (read-only)',
    String.raw`Runs a single read-only SQLite query (SELECT, WITH, EXPLAIN, or read-only PRAGMA such as PRAGMA table_list / table_info) on a local SQLite database file on the owner's Windows PC local drives (C:\, D:\, etc.). Enforces path read restrictions, read-only open, SQLite authorizer (blocks all writes and ATTACH), worker timeout, and row/char limits.`,
    {
      path,
      sql: z.string().min(1).describe('Single read-only SQL statement (SELECT / WITH / EXPLAIN / read-only PRAGMA)'),
      params: z.union([z.array(sqliteParam), z.record(z.string(), sqliteParam)]).optional().describe('Optional bound query parameters (positional array or named object)'),
      maxRows: z.number().int().min(1).max(2000).optional().describe('Maximum rows to return (default 200, max 2000)'),
      maxChars: z.number().int().min(100).max(200_000).optional().describe('Maximum JSON output characters (default 100,000, max 200,000)'),
      timeoutSec: z.number().int().min(1).max(30).optional().describe('Query timeout in seconds (default 10, max 30)'),
      blobMode: z.enum(['summary', 'hex']).optional().describe('How to format BLOB columns: summary (default, byte count only) or hex (up to 1 KiB)'),
      immutable: z.boolean().optional().describe('Open with ?mode=ro&immutable=1 when a WAL database cannot be opened normally read-only'),
    },
    (a) =>
      querySqlite(
        {
          path: a.path,
          sql: a.sql,
          params: a.params,
          maxRows: a.maxRows,
          maxChars: a.maxChars,
          timeoutSec: a.timeoutSec,
          blobMode: a.blobMode,
          immutable: a.immutable,
        },
        policy,
      ),
  );

  define(
    'run_powershell',
    'change-open',
    'Run PowerShell',
    String.raw`Runs a Windows PowerShell 5.1 command on the owner's Windows PC (local drives C:\, D:\, etc.) as the owner and returns stdout, stderr and exit code. PYTHONUTF8=1 and PYTHONIOENCODING=utf-8 are set by default. The exit code follows the last statement, like powershell -Command: 0 when it succeeded (even if an earlier command failed), the native exit code when a native command failed last, otherwise 1. Non-interactive: prompts fail immediately. Default timeout 55 s, max 600 s. Note: Gemini Web enforces a 60 s per-call MCP timeout, so use start_job (with waitSec up to 50) for commands that may take over ~50 s.`,
    {
      command: z.string().min(1),
      cwd: z.string().optional().describe('Working folder (default: the user profile folder)'),
      timeoutSec: z.number().int().min(1).max(600).optional(),
    },
    (a) => runPowerShell(a.command, { cwd: a.cwd, timeoutSec: a.timeoutSec, accessPolicy: policy }),
  );

  define(
    'start_job',
    'change-open',
    'Start background job',
    String.raw`Starts a long-running PowerShell command in the background on the owner's Windows PC (local drives C:\, D:\, etc.) and returns a jobId to poll with get_job. Optional waitSec (up to 50) waits for completion in the same call so sub-50s jobs finish in one round-trip.`,
    {
      command: z.string().min(1),
      cwd: z.string().optional(),
      waitSec: z.number().int().min(0).max(MAX_JOB_WAIT_SEC).optional().describe('Wait up to N seconds (max 50) after starting before returning'),
      tailChars: z.number().int().min(100).max(200_000).optional().describe('Max output chars to return when waitSec is used (default 20,000)'),
    },
    async (a, releaseChangeLock) => {
      const started = ctx.jobs.start(a.command, a.cwd, policy);
      // Release the change semaphore once the process is spawned so waiting does not block other changes.
      releaseChangeLock();
      if (a.waitSec && a.waitSec > 0) {
        return (await ctx.jobs.wait(started.id, a.waitSec, { tailChars: a.tailChars })) ?? started;
      }
      return started;
    },
  );

  define(
    'stop_job',
    'change',
    'Stop background job',
    "Stops a background job and its child processes on the owner's Windows PC.",
    { jobId: z.string() },
    async (a) => {
      const job = await ctx.jobs.stop(a.jobId);
      if (!job) throw new Error(`no job with id ${a.jobId}`);
      return job;
    },
  );

  define(
    'write_text_file',
    'change',
    'Write text file',
    String.raw`Writes UTF-8 text to a file on the owner's Windows PC local drives (C:\, D:\, etc.). mode=create fails if the file exists; overwrite replaces it; append adds to the end. Parent folders are created.`,
    {
      path,
      content: z.string(),
      mode: z.enum(['create', 'overwrite', 'append']),
      bom: z.boolean().optional().describe('Prepend UTF-8 BOM (recommended for .ps1 files on Windows PowerShell 5.1)'),
    },
    (a) => writeTextFile({ path: a.path, content: a.content, mode: a.mode, bom: a.bom, protectedDirs: ctx.writeProtectedDirs ?? [cfgV2.dataDir], accessPolicy: policy }),
  );

  define(
    'write_text_files',
    'change',
    'Write multiple text files',
    String.raw`Writes UTF-8 text to up to 20 files on the owner's Windows PC local drives (C:\, D:\, etc.) as one change (create, overwrite, or append). Validates every target first and rolls back earlier files if a write fails partway through.`,
    {
      files: z
        .array(
          z.object({
            path,
            content: z.string(),
            mode: z.enum(['create', 'overwrite', 'append']),
            bom: z.boolean().optional().describe('Prepend UTF-8 BOM (recommended for .ps1 files on Windows PowerShell 5.1)'),
          }),
        )
        .min(1)
        .max(20),
    },
    (a) => writeTextFiles({ files: a.files, protectedDirs: ctx.writeProtectedDirs ?? [cfgV2.dataDir], accessPolicy: policy }),
  );

  define(
    'edit_text_file',
    'change',
    'Edit text file',
    String.raw`Replaces exact text in a UTF-8 file on the owner's Windows PC local drives (C:\, D:\, etc.), preserving CRLF/LF and BOM. Supports single oldText/newText or atomic multi-edit via edits array.`,
    {
      path,
      oldText: z.string().min(1).optional(),
      newText: z.string().optional(),
      edits: z
        .array(
          z.object({
            oldText: z.string().min(1),
            newText: z.string(),
          }),
        )
        .min(1)
        .optional()
        .describe('Multiple sequential edits applied atomically'),
    },
    (a) => editTextFile({ path: a.path, oldText: a.oldText, newText: a.newText, edits: a.edits, protectedDirs: ctx.writeProtectedDirs ?? [cfgV2.dataDir], accessPolicy: policy, shellEnabled }),
  );

  const textEdit = z.object({ oldText: z.string().min(1), newText: z.string() });
  define(
    'edit_text_files',
    'change',
    'Edit multiple text files',
    String.raw`Replaces exact text in up to 20 UTF-8 files on the owner's Windows PC local drives (C:\, D:\, etc.) as one change, preserving CRLF/LF and BOM. Every edit is checked first: if any oldText is missing or ambiguous, no file is changed. List each file once; put several changes to one file in its edits array.`,
    {
      files: z
        .array(
          z.object({
            path,
            oldText: z.string().min(1).optional(),
            newText: z.string().optional(),
            edits: z.array(textEdit).min(1).optional().describe('Multiple sequential edits for this file'),
          }),
        )
        .min(1)
        .max(20),
    },
    (a) => editTextFiles({ files: a.files, protectedDirs: ctx.writeProtectedDirs ?? [cfgV2.dataDir], accessPolicy: policy, shellEnabled }),
  );

  return server;
}

function fail(message: string): CallToolResult {
  return { isError: true, content: [{ type: 'text', text: message }] };
}
