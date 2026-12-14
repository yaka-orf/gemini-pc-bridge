import { spawn, spawnSync, type ChildProcessByStdio } from 'node:child_process';
import { existsSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import type { Readable, Writable } from 'node:stream';
import type { AccessPolicy } from '../security/access-policy.js';
import { assertLocalAbsolutePath } from '../security/deny.js';
import { truncateTail } from '../util/limits.js';

export const DEFAULT_TIMEOUT_SEC = 55;
export const MAX_TIMEOUT_SEC = 600;
export const DEFAULT_MAX_OUTPUT_CHARS = 50_000;

/** After powershell.exe exits, how long to keep reading pipes that a detached grandchild may still hold. */
const PIPE_GRACE_MS = 1000;

/**
 * Fixed wrapper script. It
 * - silences progress first (otherwise powershell.exe writes CLIXML progress records to stderr),
 * - forces UTF-8 (no BOM) on stdin/stdout/stderr so Japanese text survives the round trip,
 * - reads the command from stdin (avoiding the ~32 KB environment/command-line limit),
 * - parses the command with [ScriptBlock]::Create so syntax errors are catchable,
 * - merges every stream and writes errors/warnings to stderr as plain text instead of CLIXML.
 */
const WRAPPER = String.raw`$ProgressPreference = 'SilentlyContinue'
$__utf8 = [System.Text.UTF8Encoding]::new($false)
[Console]::InputEncoding = $__utf8
[Console]::OutputEncoding = $__utf8
$OutputEncoding = $__utf8
$__code = [Console]::In.ReadToEnd()
try {
  $global:LASTEXITCODE = 0
  $global:__gpbLastOk = $null
  $global:__gpbLastErr = $null
  # The appended line records whether the user's last statement succeeded, like powershell -Command does.
  $__sb = [ScriptBlock]::Create($__code + [char]10 + '$global:__gpbLastOk = $?; $global:__gpbLastErr = $(if ($Error.Count -gt 0) { $Error[0].FullyQualifiedErrorId })')
  $Error.Clear()
  & $__sb *>&1 | ForEach-Object {
    if ($_ -is [System.Management.Automation.ErrorRecord]) {
      if ($_.FullyQualifiedErrorId -like 'NativeCommandError*') { [Console]::Error.WriteLine("$_") }
      else { [Console]::Error.WriteLine(($_ | Out-String).TrimEnd()) }
    } elseif ($_ -is [System.Management.Automation.WarningRecord]) {
      [Console]::Error.WriteLine('WARNING: ' + $_.Message)
    } elseif ($_ -is [System.Management.Automation.VerboseRecord]) {
      [Console]::Error.WriteLine('VERBOSE: ' + $_.Message)
    } elseif ($_ -is [System.Management.Automation.DebugRecord]) {
      [Console]::Error.WriteLine('DEBUG: ' + $_.Message)
    } elseif ($_ -is [System.Management.Automation.InformationRecord]) {
      "$($_.MessageData)"
    } else {
      $_
    }
  }
  # Only the last statement decides the exit code: a native failure reports its own code, any other
  # failure reports 1. Windows PowerShell 5.1 also marks a native command that merely wrote to stderr
  # (and exited 0) as failed; that case is treated as success.
  if ($global:__gpbLastOk -eq $false) {
    if ($null -ne $global:__gpbLastErr -and "$global:__gpbLastErr" -notlike 'NativeCommandError*') { exit 1 }
    if ($null -ne $global:LASTEXITCODE -and $global:LASTEXITCODE -ne 0) { exit $global:LASTEXITCODE }
    if ("$global:__gpbLastErr" -notlike 'NativeCommandError*') { exit 1 }
  }
} catch {
  [Console]::Error.WriteLine(($_ | Out-String).TrimEnd())
  exit 1
}
`;

const PS_ARGS = ['-NoProfile', '-NonInteractive', '-OutputFormat', 'Text', '-EncodedCommand', Buffer.from(WRAPPER, 'utf16le').toString('base64')];

export interface PsResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  durationMs: number;
}

export function clampTimeoutSec(n: number): number {
  if (!Number.isFinite(n)) return DEFAULT_TIMEOUT_SEC;
  return Math.min(MAX_TIMEOUT_SEC, Math.max(1, Math.floor(n)));
}

/** Validates an explicit working directory (or defaults to homedir / workspace) before spawning PowerShell. */
export function resolveValidCwd(cwd?: string, accessPolicy?: AccessPolicy): string {
  if (accessPolicy) return accessPolicy.assertCwdAllowed(cwd);
  if (cwd === undefined) return homedir();
  const full = assertLocalAbsolutePath(cwd);
  if (!existsSync(full) || !statSync(full).isDirectory()) {
    throw new Error(`working directory does not exist: ${full}`);
  }
  return full;
}

/**
 * Starts powershell.exe on the command. The script is streamed via stdin so commands longer than
 * 32 KB succeed without hitting Win32 environment/command-line limits. Once the process exits,
 * the pipes are closed after a short grace period, so a detached grandchild (start /b, Start-Process)
 * that inherited them cannot keep the call (or job) open.
 */
export function spawnPowerShell(
  command: string,
  cwd?: string,
  accessPolicy?: AccessPolicy,
): ChildProcessByStdio<Writable, Readable, Readable> {
  const workDir = resolveValidCwd(cwd, accessPolicy);
  const child = spawn('powershell.exe', PS_ARGS, {
    cwd: workDir,
    windowsHide: true,
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...process.env, PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8' },
  });
  child.stdin.on('error', () => {
    // Ignore EPIPE if powershell.exe exits before reading all input.
  });
  child.stdin.end(command, 'utf8');
  child.once('exit', () => {
    setTimeout(() => {
      child.stdout.destroy();
      child.stderr.destroy();
    }, PIPE_GRACE_MS).unref();
  });
  return child;
}

/** Kills a process and all of its children. */
export function killTree(pid: number): void {
  spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
}

/** Fallback for anything powershell.exe still writes as CLIXML: keeps only the error text. */
export function cleanClixml(text: string): string {
  if (!text.includes('#< CLIXML')) return text;
  return text.replace(/#< CLIXML\r?\n(<Objs[\s\S]*?<\/Objs>|<Objs[\s\S]*$)/g, (_m, objs: string) => {
    const parts: string[] = [];
    for (const m of objs.matchAll(/<S S="Error">([\s\S]*?)<\/S>/g)) parts.push(unescapeClixml(m[1]!));
    return parts.join('');
  });
}

function unescapeClixml(s: string): string {
  return s
    .replace(/_x([0-9A-Fa-f]{4})_/g, (_m, hex: string) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

export function runPowerShell(
  command: string,
  opts: { cwd?: string; timeoutSec?: number; maxOutputChars?: number; accessPolicy?: AccessPolicy } = {},
): Promise<PsResult> {
  const timeoutSec = clampTimeoutSec(opts.timeoutSec ?? DEFAULT_TIMEOUT_SEC);
  const maxChars = opts.maxOutputChars ?? DEFAULT_MAX_OUTPUT_CHARS;
  const started = Date.now();
  return new Promise((resolve, reject) => {
    const child = spawnPowerShell(command, opts.cwd, opts.accessPolicy);
    const out = new TailBuffer(maxChars);
    const err = new TailBuffer(maxChars);
    child.stdout.setEncoding('utf8').on('data', (s: string) => out.push(s));
    child.stderr.setEncoding('utf8').on('data', (s: string) => err.push(s));
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      if (child.pid) killTree(child.pid);
    }, timeoutSec * 1000);
    child.on('error', (e) => {
      clearTimeout(timer);
      reject(e);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({
        exitCode: timedOut ? null : code,
        stdout: out.text(),
        stderr: cleanClixml(err.text()),
        timedOut,
        durationMs: Date.now() - started,
      });
    });
  });
}

/** Keeps memory bounded for huge outputs while preserving the tail. */
class TailBuffer {
  private buf = '';
  private dropped = 0;

  constructor(private readonly max: number) {}

  push(s: string): void {
    this.buf += s;
    const limit = this.max * 2;
    if (this.buf.length > limit) {
      const cut = this.buf.length - this.max;
      this.dropped += cut;
      this.buf = this.buf.slice(cut);
    }
  }

  text(): string {
    const { text, truncated } = truncateTail(this.buf, this.max);
    if (!truncated && this.dropped === 0) return text;
    const total = this.dropped + this.buf.length - this.max;
    return `…[truncated ${total} chars]\n${this.buf.slice(-this.max)}`;
  }
}
