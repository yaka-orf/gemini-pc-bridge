import { existsSync, statfsSync } from 'node:fs';
import os from 'node:os';
import type { WorkspaceEntry } from '../config.js';

export interface SystemInfo {
  hostname: string;
  os: string;
  uptimeSec: number;
  user: string;
  nodeVersion: string;
  drives: { name: string; totalBytes: number; freeBytes: number }[];
  workspaces?: WorkspaceEntry[];
}

export async function getSystemInfo(workspaces?: WorkspaceEntry[]): Promise<SystemInfo> {
  const drives: SystemInfo['drives'] = [];
  for (let code = 'A'.charCodeAt(0); code <= 'Z'.charCodeAt(0); code++) {
    const root = `${String.fromCharCode(code)}:\\`;
    if (!existsSync(root)) continue;
    try {
      const s = statfsSync(root);
      drives.push({ name: root.slice(0, 2), totalBytes: s.blocks * s.bsize, freeBytes: s.bavail * s.bsize });
    } catch {
      // Not ready (e.g. empty card reader); skip.
    }
  }
  return {
    hostname: os.hostname(),
    os: `${os.version()} ${os.release()} (${os.arch()})`,
    uptimeSec: Math.round(os.uptime()),
    user: os.userInfo().username,
    nodeVersion: process.version,
    drives,
    ...(workspaces?.length ? { workspaces } : {}),
  };
}
