import { execFile, execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { promisify } from 'node:util';
import { loadConfigV2, validateStartupConfig, type BridgeConfigV2 } from '../config.js';

const execFileAsync = promisify(execFile);

export type CheckStatus = 'PASS' | 'WARN' | 'FAIL';

export interface DoctorCheckResult {
  name: string;
  status: CheckStatus;
  detail: string;
}

export interface DoctorDeps {
  nodeVersion?: string;
  probePort?: (host: string, port: number) => Promise<boolean>;
  fetchUrl?: (url: string, timeoutMs: number) => Promise<{ status: number; ok: boolean }>;
  checkAcl?: (dir: string) => Promise<{ ok: boolean; detail: string }>;
  checkCommand?: (cmd: string) => boolean;
  readTailscaleFunnelJson?: () => Promise<string | null>;
}

const HTTP_TIMEOUT_MS = 5000;
const FORBIDDEN_SIDS = new Set(['S-1-1-0', 'S-1-5-32-545']);

function parseNodeMajor(ver: string): number {
  const m = /^v?(\d+)/.exec(ver.trim());
  return m ? Number.parseInt(m[1]!, 10) : 0;
}

function defaultCheckCommand(cmd: string): boolean {
  try {
    execFileSync(process.platform === 'win32' ? 'where.exe' : 'which', [cmd], {
      windowsHide: true,
      stdio: 'ignore',
    });
    return true;
  } catch {
    return false;
  }
}

async function defaultFetchUrl(url: string, timeoutMs: number): Promise<{ status: number; ok: boolean }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { method: 'GET', redirect: 'manual', signal: controller.signal });
    return { status: res.status, ok: res.ok };
  } finally {
    clearTimeout(timer);
  }
}

async function defaultCheckAcl(dir: string): Promise<{ ok: boolean; detail: string }> {
  if (process.platform !== 'win32') {
    return { ok: true, detail: 'non-Windows platform (skipped Windows ACL check)' };
  }
  const script =
    "$ErrorActionPreference = 'Stop'; " +
    '$acl = [System.IO.Directory]::GetAccessControl($env:GPB_ACL_TARGET); ' +
    '$sids = foreach ($r in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) { ' +
    'if ($r.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow) { $r.IdentityReference.Value } ' +
    '}; ' +
    '[string]::Join([char]10, @($sids))';
  try {
    const { stdout } = await execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', script],
      { windowsHide: true, timeout: 10_000, env: { ...process.env, GPB_ACL_TARGET: dir } },
    );
    const sids = stdout
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    const bad = sids.filter((s) => FORBIDDEN_SIDS.has(s));
    if (bad.length > 0) {
      return { ok: false, detail: `broad Allow ACE detected: ${[...new Set(bad)].join(', ')}` };
    }
    return { ok: true, detail: `restricted (${sids.length} Allow ACEs)` };
  } catch (e) {
    return { ok: false, detail: `ACL inspection failed: ${e instanceof Error ? e.message : String(e)}` };
  }
}

async function defaultReadTailscaleFunnelJson(): Promise<string | null> {
  try {
    const { stdout } = await execFileAsync('tailscale', ['funnel', 'status', '--json'], {
      windowsHide: true,
      timeout: 5000,
    });
    return stdout;
  } catch {
    return null;
  }
}

function isAdminPortExposedInFunnel(jsonText: string, adminPort: number): boolean {
  const portPattern = new RegExp(`(?::|/)${adminPort}(?:\\b|[^0-9])`);
  try {
    const parsed = JSON.parse(jsonText) as Record<string, unknown>;
    const allowFunnel = parsed.AllowFunnel as Record<string, unknown> | undefined;
    const web = parsed.Web as Record<string, unknown> | undefined;
    if (web && allowFunnel) {
      for (const [hostPort, enabled] of Object.entries(allowFunnel)) {
        if (!enabled) continue;
        const entry = web[hostPort];
        if (entry && portPattern.test(JSON.stringify(entry))) return true;
      }
      return false;
    }
    return portPattern.test(jsonText);
  } catch {
    return portPattern.test(jsonText);
  }
}

export async function runDoctor(
  dataDir: string,
  out: (s: string) => void,
  defaultProbePort: (host: string, port: number) => Promise<boolean>,
  deps: DoctorDeps = {},
): Promise<number> {
  const results: DoctorCheckResult[] = [];
  const checkCmd = deps.checkCommand ?? defaultCheckCommand;
  const probe = deps.probePort ?? defaultProbePort;
  const fetchUrl = deps.fetchUrl ?? defaultFetchUrl;
  const checkAcl = deps.checkAcl ?? defaultCheckAcl;
  const readFunnel = deps.readTailscaleFunnelJson ?? defaultReadTailscaleFunnelJson;

  // 1. Node.js v26+
  const nodeVer = deps.nodeVersion ?? process.versions.node;
  const major = parseNodeMajor(nodeVer);
  results.push({
    name: 'node',
    status: major >= 26 ? 'PASS' : 'FAIL',
    detail: major >= 26 ? `Node.js v${nodeVer.replace(/^v/, '')}` : `Node.js v${nodeVer.replace(/^v/, '')} (< 26)`,
  });

  // 2. Config validation
  let cfg: BridgeConfigV2 | null = null;
  try {
    cfg = loadConfigV2(dataDir);
    validateStartupConfig(cfg);
    results.push({
      name: 'config',
      status: 'PASS',
      detail: `valid (${cfg.exposure.mode}, ${cfg.security.accessMode}, ${cfg.security.toolProfile})`,
    });
  } catch (e) {
    results.push({
      name: 'config',
      status: 'FAIL',
      detail: e instanceof Error ? e.message : String(e),
    });
  }

  // 3. dataDir ACL
  if (!existsSync(dataDir)) {
    results.push({ name: 'acl', status: 'FAIL', detail: `dataDir does not exist: ${dataDir}` });
  } else {
    const acl = await checkAcl(dataDir);
    results.push({ name: 'acl', status: acl.ok ? 'PASS' : 'FAIL', detail: acl.detail });
  }

  if (cfg) {
    // 4. Local loopback ports
    const [pubUp, adminUp] = await Promise.all([
      probe('127.0.0.1', cfg.exposure.publicPort),
      probe('127.0.0.1', cfg.exposure.adminPort),
    ]);
    results.push({
      name: 'ports',
      status: pubUp && adminUp ? 'PASS' : 'WARN',
      detail: `127.0.0.1:${cfg.exposure.publicPort}=${pubUp ? 'up' : 'down'}, 127.0.0.1:${cfg.exposure.adminPort}=${adminUp ? 'up' : 'down'}`,
    });

    // 5. Public OAuth metadata reachability
    const metaUrls = [
      `${cfg.exposure.publicBaseUrl}/.well-known/oauth-protected-resource`,
      `${cfg.exposure.publicBaseUrl}/.well-known/oauth-authorization-server`,
    ];
    try {
      const responses = await Promise.all(metaUrls.map((u) => fetchUrl(u, HTTP_TIMEOUT_MS)));
      const allOk = responses.every((r) => r.status === 200);
      results.push({
        name: 'metadata',
        status: allOk ? 'PASS' : 'FAIL',
        detail: responses.map((r, i) => `${metaUrls[i]} -> ${r.status}`).join(', '),
      });
    } catch (e) {
      results.push({
        name: 'metadata',
        status: 'FAIL',
        detail: e instanceof Error ? e.message : String(e),
      });
    }

    // 6. External mis-exposure check
    if (cfg.exposure.mode === 'tailscale') {
      const funnelJson = await readFunnel();
      if (funnelJson === null) {
        results.push({ name: 'exposure', status: 'WARN', detail: 'could not read tailscale funnel status' });
      } else if (isAdminPortExposedInFunnel(funnelJson, cfg.exposure.adminPort)) {
        results.push({
          name: 'exposure',
          status: 'FAIL',
          detail: `adminPort ${cfg.exposure.adminPort} appears exposed in tailscale funnel`,
        });
      } else {
        results.push({ name: 'exposure', status: 'PASS', detail: 'adminPort is not exposed in tailscale funnel' });
      }
    } else {
      const adminUrl = `${cfg.exposure.publicBaseUrl}/admin`;
      const authUrl = `${cfg.exposure.publicBaseUrl}/authorize`;
      let adminStatus: number | null = null;
      let authStatus: number | null = null;
      let errMsg: string | null = null;
      try {
        const [aRes, authRes] = await Promise.all([fetchUrl(adminUrl, HTTP_TIMEOUT_MS), fetchUrl(authUrl, HTTP_TIMEOUT_MS)]);
        adminStatus = aRes.status;
        authStatus = authRes.status;
      } catch (e) {
        errMsg = e instanceof Error ? e.message : String(e);
      }

      if (errMsg !== null) {
        results.push({ name: 'exposure', status: 'FAIL', detail: errMsg });
      } else if (adminStatus !== 404) {
        results.push({
          name: 'exposure',
          status: 'FAIL',
          detail: `/admin returned ${adminStatus} (expected 404; do not expose adminPort publicly)`,
        });
      } else if (authStatus === 403) {
        results.push({ name: 'exposure', status: 'PASS', detail: `/admin -> 404, /authorize -> 403` });
      } else if (authStatus === 200 || authStatus === 400) {
        results.push({
          name: 'exposure',
          status: 'WARN',
          detail: `/admin -> 404, /authorize -> ${authStatus} (pairing window may currently be open)`,
        });
      } else {
        results.push({
          name: 'exposure',
          status: 'FAIL',
          detail: `/admin -> 404, /authorize -> ${authStatus} (expected 403)`,
        });
      }
    }
  }

  // 7. ripgrep (rg)
  const hasRg = checkCmd('rg');
  results.push({
    name: 'ripgrep',
    status: hasRg ? 'PASS' : 'WARN',
    detail: hasRg ? 'rg found' : 'rg not found (search_files falls back to Node.js traversal)',
  });

  for (const r of results) {
    out(`[${r.status}] ${r.name}: ${r.detail}`);
  }

  return results.some((r) => r.status === 'FAIL') ? 1 : 0;
}
