import { runPowerShell } from './powershell.js';

export interface ProcessInfo {
  pid: number;
  name: string;
  memoryMB: number;
  startTime: string | null;
}

// Fixed command: user input never reaches PowerShell here. StartTime of
// protected processes throws, so it is read inside try/catch.
const COMMAND =
  "Get-Process | Select-Object Id, ProcessName, WorkingSet64, @{n='StartTime';e={ try { $_.StartTime.ToString('o') } catch { $null } }} | ConvertTo-Json -Compress";

/** Processes sorted by memory use, largest first. */
export async function listProcesses(filter?: string, limit = 200): Promise<ProcessInfo[]> {
  const r = await runPowerShell(COMMAND, { timeoutSec: 60, maxOutputChars: 10_000_000 });
  if (r.exitCode !== 0 && !r.stdout.trim()) throw new Error(`Get-Process failed: ${r.stderr.trim()}`);
  const parsed = JSON.parse(r.stdout) as unknown;
  const rows = (Array.isArray(parsed) ? parsed : [parsed]) as Array<{
    Id: number;
    ProcessName: string;
    WorkingSet64: number;
    StartTime: string | null;
  }>;
  const needle = filter?.toLowerCase();
  return rows
    .filter((p) => !needle || p.ProcessName.toLowerCase().includes(needle))
    .sort((a, b) => b.WorkingSet64 - a.WorkingSet64)
    .slice(0, limit)
    .map((p) => ({
      pid: p.Id,
      name: p.ProcessName,
      memoryMB: Math.round((p.WorkingSet64 / 1024 / 1024) * 10) / 10,
      startTime: p.StartTime ?? null,
    }));
}
