import { execFile } from 'node:child_process';
import { runPowerShell } from './powershell.js';

export interface PortInfo {
  localAddress: string;
  localPort: number;
  pid: number;
  processName: string | null;
}

export interface ListPortsOptions {
  port?: number;
  processFilter?: string;
  limit?: number;
}

export interface RawListeningPort {
  localAddress: string;
  localPort: number;
  pid: number;
}

// Fixed fallback command: user input never reaches PowerShell here.
const FALLBACK_PS_COMMAND = [
  '$procs = @{}',
  'Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $procs[[int]$_.Id] = $_.ProcessName }',
  '$rows = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {',
  '  $owningPid = [int]$_.OwningProcess',
  '  [pscustomobject]@{',
  '    LocalAddress = $_.LocalAddress',
  '    LocalPort = [int]$_.LocalPort',
  '    OwningProcess = $owningPid',
  '    ProcessName = if ($procs.ContainsKey($owningPid)) { $procs[$owningPid] } else { $null }',
  '  }',
  '})',
  'if ($rows.Count -eq 0) { "[]" } else { ConvertTo-Json -InputObject $rows -Compress }',
].join('\n');

function execCmd(file: string, args: string[], timeout = 15_000): Promise<string> {
  return new Promise((resolvePromise, rejectPromise) => {
    execFile(file, args, { windowsHide: true, encoding: 'utf8', maxBuffer: 10 * 1024 * 1024, timeout }, (err, stdout) => {
      if (err) {
        rejectPromise(err);
        return;
      }
      resolvePromise(stdout);
    });
  });
}

/** Parses `netstat -ano` output into TCP LISTENING endpoints (IPv4 and IPv6). */
export function parseNetstatListening(stdout: string): RawListeningPort[] {
  const out: RawListeningPort[] = [];
  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const m = /^TCP\s+(\S+)\s+\S+\s+LISTENING\s+(\d+)$/i.exec(line);
    if (!m) continue;
    const endpoint = m[1]!;
    const pid = Number.parseInt(m[2]!, 10);
    const colon = endpoint.lastIndexOf(':');
    if (colon <= 0 || !Number.isFinite(pid)) continue;
    let addr = endpoint.slice(0, colon);
    if (addr.startsWith('[') && addr.endsWith(']')) {
      addr = addr.slice(1, -1);
    }
    const localPort = Number.parseInt(endpoint.slice(colon + 1), 10);
    if (!Number.isFinite(localPort)) continue;
    out.push({ localAddress: addr, localPort, pid });
  }
  return out;
}

/** Parses `tasklist /FO CSV /NH` output into a PID -> process name (without .exe) map. */
export function parseTasklistCsv(stdout: string): Map<number, string> {
  const map = new Map<number, string>();
  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line.startsWith('"')) continue;
    const m = /^"([^"]+)","(\d+)"/.exec(line);
    if (!m) continue;
    const name = m[1]!.replace(/\.exe$/i, '');
    const pid = Number.parseInt(m[2]!, 10);
    if (Number.isFinite(pid)) map.set(pid, name);
  }
  return map;
}

async function queryViaNetstat(): Promise<PortInfo[]> {
  const [netstatOut, tasklistOut] = await Promise.all([
    execCmd('netstat.exe', ['-ano']),
    execCmd('tasklist.exe', ['/FO', 'CSV', '/NH']).catch(() => ''),
  ]);
  const procs = parseTasklistCsv(tasklistOut);
  return parseNetstatListening(netstatOut).map((r) => ({
    localAddress: r.localAddress,
    localPort: r.localPort,
    pid: r.pid,
    processName: procs.get(r.pid) ?? null,
  }));
}

async function queryViaPowerShell(): Promise<PortInfo[]> {
  const r = await runPowerShell(FALLBACK_PS_COMMAND, { timeoutSec: 60, maxOutputChars: 10_000_000 });
  if (r.exitCode !== 0 && !r.stdout.trim()) throw new Error(`Get-NetTCPConnection failed: ${r.stderr.trim()}`);
  const trimmed = r.stdout.trim();
  if (!trimmed) return [];
  const parsed = JSON.parse(trimmed) as unknown;
  const rows = (Array.isArray(parsed) ? parsed : [parsed]) as Array<{
    LocalAddress: string;
    LocalPort: number;
    OwningProcess: number;
    ProcessName: string | null;
  }>;
  return rows.map((row) => ({
    localAddress: row.LocalAddress,
    localPort: row.LocalPort,
    pid: row.OwningProcess,
    processName: row.ProcessName ?? null,
  }));
}

/** Listening TCP ports sorted by localPort ascending, then localAddress ascending. */
export async function listPorts(opts: ListPortsOptions = {}): Promise<PortInfo[]> {
  const limit = Math.min(500, Math.max(1, Math.floor(opts.limit ?? 200)));
  let rows: PortInfo[];
  try {
    rows = await queryViaNetstat();
  } catch {
    rows = await queryViaPowerShell();
  }

  const needle = opts.processFilter?.trim().toLowerCase();
  const seen = new Set<string>();
  const out: PortInfo[] = [];
  for (const row of rows) {
    const key = `${row.localAddress}|${row.localPort}|${row.pid}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (opts.port !== undefined && row.localPort !== opts.port) continue;
    if (needle && !(row.processName ?? '').toLowerCase().includes(needle)) continue;
    out.push(row);
  }
  out.sort((a, b) => a.localPort - b.localPort || a.localAddress.localeCompare(b.localAddress) || a.pid - b.pid);
  return out.slice(0, limit);
}
