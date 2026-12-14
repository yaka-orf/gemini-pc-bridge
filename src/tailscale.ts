import { execFileSync } from 'node:child_process';

export interface TailscaleSelf {
  dnsName: string;
  loginName: string;
}

/** Extracts this node's MagicDNS name and the owner's login from `tailscale status --json`. */
export function parseTailscaleStatus(json: unknown): TailscaleSelf {
  const status = json as { Self?: { DNSName?: string; UserID?: number }; User?: Record<string, { LoginName?: string }> };
  const dnsName = (status.Self?.DNSName ?? '').replace(/\.$/, '');
  const userId = status.Self?.UserID;
  const loginName = userId === undefined ? '' : (status.User?.[String(userId)]?.LoginName ?? '');
  if (!dnsName) throw new Error('tailscale status has no DNS name for this node (is MagicDNS enabled?)');
  if (!loginName) throw new Error('tailscale status has no login name for this node');
  return { dnsName, loginName };
}

export function readTailscaleSelf(): TailscaleSelf {
  const raw = execFileSync('tailscale', ['status', '--json'], { encoding: 'utf8', windowsHide: true });
  return parseTailscaleStatus(JSON.parse(raw));
}
