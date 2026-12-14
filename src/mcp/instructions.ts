import type { WorkspaceEntry } from '../config.js';

export const SERVER_INSTRUCTIONS = [
  String.raw`This server operates the owner's Windows 11 PC and its local drives (C:\, D:\, etc.); shell commands run in Windows PowerShell 5.1 as the owner (not admin) with PYTHONUTF8=1 and PYTHONIOENCODING=utf-8 set by default.`,
  'Tools that change anything (run_powershell, start_job, stop_job, write_text_file, write_text_files, edit_text_file, edit_text_files) need the user\'s confirmation each time, so batch related steps into one call.',
  'When one change touches several files, use a single edit_text_files (up to 20 files) or write_text_files (up to 20 files, all-or-nothing with rollback) call instead of many single-file calls, so the user confirms once.',
  'Read tools refuse credential locations (SSH keys, tokens, browser profiles, .env, key files); do not try to work around this.',
  'Paths may contain non-ASCII characters (for example Japanese or accented folder names); pass them exactly. Text output is UTF-8.',
  'Gemini Web has a 60-second per-call MCP timeout: run_powershell defaults to 55 seconds; for builds/tests that may take longer than ~50 seconds, use start_job (with waitSec up to 50 to finish sub-50s jobs in one round-trip) and poll get_job (waitSec up to 50, optional offset for incremental output, max 2 polls per turn; if still running, report jobId and partial output and stop the turn).',
  'Start servers and watchers that keep running with start_job; inside run_powershell, a child that keeps its output open (for example cmd /c start /b) holds the call until its timeout.',
  'Use list_directory with maxDepth (up to 5) or paths (up to 20 folders) to inspect directory structures in one call instead of repeated single-folder calls.',
  'When reading multiple files or auditing a codebase (such as UI reviews), prefer read_text_files with either files (up to 50 files) or root + namePatterns/excludePatterns + offset pagination (up to 500,000 chars per call, maxLines up to 5,000) to minimize tool calls.',
  'To inspect the end of a log file (including >5 MiB logs via tail seek), pass tailLines to read_text_file. Note that Gemini Web cannot view image blocks returned by read_image_file (only metadata); ask the owner to attach images directly when visual inspection is needed.',
  'To query local SQLite databases (.sqlite/.db) read-only without confirmation, use query_sqlite instead of Python/PowerShell one-liners.',
  'To check which local TCP ports are listening without confirmation, use list_ports; pass namePatterns/excludePatterns/contextLines to search_files.',
  'Before working in a repository, start with inspect_workspace (by registered workspace name or path) to load git status, recent commits, top-level files, AGENTS.md/CLAUDE.md, and active jobs in one call, and follow AGENTS.md rules.',
  'Use list_jobs to discover running or recent background jobs across turns or Tasks, and pass filterRegex (with optional contextLines) or headChars to get_job to pinpoint build/test errors in large logs.',
  'In autonomous Gemini Tasks (where mutating tools may run without interactive confirmation), end with a concise structured handoff listing changed files, verification commands/results, any remaining jobId, and open items.',
  'Before starting a task, call list_skills (with a keyword query) to check for relevant installed skills, then read matching SKILL.md files with read_text_file and follow them.',
  "If a skill mentions Antigravity-only tools (such as chrome-devtools, agy-dart, or invoke_subagent) that are unavailable here, apply the parts achievable with this bridge's tools.",
].join('\n');

export interface ServerEnvInfo {
  homeDir?: string;
  accessMode?: 'workspace-only' | 'full-pc';
}

export function buildServerInstructions(
  workspaces?: WorkspaceEntry[],
  devSkills?: { name: string; path: string }[],
  env?: ServerEnvInfo,
): string {
  const sections = [SERVER_INSTRUCTIONS];
  if (env?.homeDir && env.accessMode !== 'workspace-only') {
    sections.push(`Owner's user profile folder (USERPROFILE): ${env.homeDir}`);
  }
  if (workspaces && workspaces.length > 0) {
    const lines = workspaces.map((w) => (w.description ? `- ${w.name}: ${w.path} (${w.description})` : `- ${w.name}: ${w.path}`));
    sections.push(`Known workspaces on this PC:\n${lines.join('\n')}`);
  }
  if (devSkills && devSkills.length > 0) {
    const lines = devSkills.map((s) => `- ${s.name}: ${s.path}`);
    sections.push(`Key development skills (read SKILL.md with read_text_file, or call list_skills for all):\n${lines.join('\n')}`);
  }
  return sections.join('\n\n');
}
