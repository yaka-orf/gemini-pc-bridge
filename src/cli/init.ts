import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, statSync, writeFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import {
  CONFIG_FILE,
  DEFAULT_AUDIT_RETENTION_DAYS,
  DEFAULT_REFRESH_IDLE_DAYS,
  saveConfigV2,
  validateStartupConfig,
  type AccessMode,
  type BridgeConfigV2,
  type ExposureConfigV2,
  type ToolProfile,
  type WorkspaceEntry,
} from '../config.js';
import { randomToken, sha256Hex } from '../crypto.js';
import { detectCliLocale, type Locale } from '../i18n/index.js';
import { restrictDirAcl } from '../platform/acl.js';
import { openRuntime } from '../runtime.js';
import { CLI_COMMAND } from './command.js';
import { initHelpText, isValidHttpsUrl, parseInitArgs, type InitAnswers } from './init-args.js';

/** Written in the data directory by `init --non-interactive` instead of printing the client secret. */
export const CLIENT_SECRET_FILE = 'client-secret.txt';

const INSTALL_TASK_COMMAND = 'powershell -NoProfile -ExecutionPolicy Bypass -File .\\scripts\\install-task.ps1';

export interface InitIo {
  out: (s: string) => void;
  prompt?: (question: string) => Promise<string>;
  checkCommand?: (cmd: string) => boolean;
  probePort?: (host: string, port: number) => Promise<boolean>;
  restrictAcl?: (dir: string) => void;
}

export interface InitOptions {
  dataDir: string;
  io: InitIo;
  defaultProbePort: (host: string, port: number) => Promise<boolean>;
  env?: NodeJS.ProcessEnv;
  systemLocale?: string;
  nodeVersion?: string;
  /** Arguments after `init`; empty runs the interactive wizard. */
  args?: string[];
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

function parseNodeMajor(ver: string): number {
  const m = /^v?(\d+)/.exec(ver.trim());
  return m ? Number.parseInt(m[1]!, 10) : 0;
}

function uniqueWorkspaceName(wsPath: string, existing: WorkspaceEntry[]): string {
  const rawBase = basename(wsPath).replace(/\s+/g, '-') || 'workspace';
  const taken = new Set(existing.map((w) => w.name.toLowerCase()));
  if (!taken.has(rawBase.toLowerCase())) return rawBase;
  let i = 2;
  while (taken.has(`${rawBase}-${i}`.toLowerCase())) i++;
  return `${rawBase}-${i}`;
}

export async function runInit(opts: InitOptions): Promise<number> {
  const { dataDir, io } = opts;
  const initialLocale = detectCliLocale(opts.env ?? process.env, opts.systemLocale);
  const configPath = join(dataDir, CONFIG_FILE);
  const parsed = parseInitArgs(opts.args ?? [], initialLocale);
  if (parsed.kind === 'help') {
    io.out(initHelpText(parsed.locale));
    return 0;
  }
  // --lang applies from the first line in non-interactive mode; the wizard asks for it later.
  const outLocale: Locale =
    parsed.kind === 'answers' ? parsed.answers.locale : parsed.kind === 'error' ? parsed.locale : initialLocale;

  if (existsSync(configPath)) {
    io.out(
      outLocale === 'ja'
        ? `すでに設定ファイルが存在します: ${configPath}（上書きは行いません）`
        : `Configuration file already exists: ${configPath} (refusing to overwrite)`,
    );
    return 1;
  }

  let rl: ReturnType<typeof createInterface> | undefined;
  const ask = async (question: string): Promise<string> => {
    if (io.prompt) return (await io.prompt(question)).trim();
    if (!rl) rl = createInterface({ input: process.stdin, output: process.stdout });
    return (await rl.question(question)).trim();
  };

  try {
    const checkCmd = io.checkCommand ?? defaultCheckCommand;
    const probe = io.probePort ?? opts.defaultProbePort;

    // 1. Environment detection
    const nodeVer = opts.nodeVersion ?? process.versions.node;
    const nodeOk = parseNodeMajor(nodeVer) >= 26;
    const envTools = ['rg', 'git', 'tailscale', 'cloudflared'].map((c) => `${c}=${checkCmd(c) ? 'ok' : 'missing'}`);
    io.out(
      outLocale === 'ja'
        ? `環境検出: Node.js v${nodeVer.replace(/^v/, '')} (${nodeOk ? 'ok' : '要 v26+'}), ${envTools.join(', ')}`
        : `Environment: Node.js v${nodeVer.replace(/^v/, '')} (${nodeOk ? 'ok' : 'requires v26+'}), ${envTools.join(', ')}`,
    );

    if (parsed.kind === 'error') {
      printInputErrors(io, parsed.locale, parsed.errors);
      return 2;
    }
    if (parsed.kind === 'answers') {
      const answers: InitAnswers = { ...parsed.answers, workspacePaths: parsed.answers.workspacePaths.map((p) => resolve(p)) };
      const errors = await checkLocalResources(answers, probe);
      if (errors.length > 0) {
        printInputErrors(io, answers.locale, errors);
        return 2;
      }
      return finishInit(dataDir, io, answers, true);
    }

    // 2. Language selection
    let locale: Locale = initialLocale;
    while (true) {
      const ans = (
        await ask(
          locale === 'ja'
            ? `言語を選択してください [en/ja] (既定: ${initialLocale}): `
            : `Select language [en/ja] (default: ${initialLocale}): `,
        )
      ).toLowerCase();
      if (!ans) {
        locale = initialLocale;
        break;
      }
      if (ans === 'en' || ans === 'ja') {
        locale = ans;
        break;
      }
      io.out(locale === 'ja' ? 'en または ja を入力してください。' : 'Please enter "en" or "ja".');
    }
    const ja = locale === 'ja';

    // 3. Exposure mode
    let mode: 'public-https' | 'tailscale' = 'public-https';
    while (true) {
      const ans = (
        await ask(
          ja
            ? '公開方式を選択してください [public-https/tailscale] (既定: public-https): '
            : 'Select exposure mode [public-https/tailscale] (default: public-https): ',
        )
      ).toLowerCase();
      if (!ans || ans === 'public-https') {
        mode = 'public-https';
        break;
      }
      if (ans === 'tailscale') {
        mode = 'tailscale';
        break;
      }
      io.out(ja ? 'public-https または tailscale を入力してください。' : 'Please enter "public-https" or "tailscale".');
    }

    // 4. URLs (and Tailscale login if tailscale)
    let publicBaseUrl = '';
    while (true) {
      const ans = await ask(
        ja
          ? '公開 HTTPS URL (例: https://bridge.example.com): '
          : 'Public HTTPS base URL (e.g. https://bridge.example.com): ',
      );
      if (isValidHttpsUrl(ans)) {
        publicBaseUrl = ans.replace(/\/+$/, '');
        break;
      }
      io.out(ja ? '有効な https:// URL を入力してください。' : 'Please enter a valid https:// URL.');
    }

    let adminBaseUrl = '';
    let allowedTailscaleLogin = '';
    if (mode === 'tailscale') {
      while (true) {
        const ans = await ask(
          ja
            ? '管理用 tailnet HTTPS URL (例: https://pc.tailnet.ts.net:9443): '
            : 'Admin tailnet HTTPS base URL (e.g. https://pc.tailnet.ts.net:9443): ',
        );
        if (isValidHttpsUrl(ans)) {
          adminBaseUrl = ans.replace(/\/+$/, '');
          break;
        }
        io.out(ja ? '有効な https:// URL を入力してください。' : 'Please enter a valid https:// URL.');
      }
      while (true) {
        const ans = await ask(
          ja ? '許可する Tailscale ログイン名 (例: owner@example.com): ' : 'Allowed Tailscale login (e.g. owner@example.com): ',
        );
        if (ans) {
          allowedTailscaleLogin = ans;
          break;
        }
        io.out(ja ? '空にできません。' : 'Cannot be empty.');
      }
    }

    // 5. Access mode & workspaces
    let accessMode: AccessMode = 'workspace-only';
    while (true) {
      const ans = (
        await ask(
          ja
            ? 'アクセス範囲を選択してください [workspace-only/full-pc] (既定: workspace-only): '
            : 'Select access mode [workspace-only/full-pc] (default: workspace-only): ',
        )
      ).toLowerCase();
      if (!ans || ans === 'workspace-only') {
        accessMode = 'workspace-only';
        break;
      }
      if (ans === 'full-pc') {
        accessMode = 'full-pc';
        break;
      }
      io.out(ja ? 'workspace-only または full-pc を入力してください。' : 'Please enter "workspace-only" or "full-pc".');
    }

    const workspaces: WorkspaceEntry[] = [];
    if (accessMode === 'workspace-only') {
      while (true) {
        const ans = await ask(
          ja
            ? `ワークスペースフォルダーのパスを入力してください（${workspaces.length === 0 ? '1 件以上必須' : '空行で終了'}）: `
            : `Enter workspace directory path (${workspaces.length === 0 ? 'at least 1 required' : 'empty line to finish'}): `,
        );
        if (!ans) {
          if (workspaces.length === 0) {
            io.out(
              ja
                ? 'workspace-only では 1 件以上のワークスペースが必要です。'
                : 'At least one workspace is required in workspace-only mode.',
            );
            continue;
          }
          break;
        }
        const resolved = resolve(ans);
        if (!existsSync(resolved) || !statSync(resolved).isDirectory()) {
          io.out(ja ? `フォルダーが存在しません: ${resolved}` : `Directory does not exist: ${resolved}`);
          continue;
        }
        const name = uniqueWorkspaceName(resolved, workspaces);
        workspaces.push({ name, path: resolved });
      }
    }

    // 6. Tool profile
    const defaultProfile: ToolProfile = accessMode === 'workspace-only' ? 'files-only' : 'full';
    let toolProfile: ToolProfile = defaultProfile;
    let allowShellInWorkspaceOnly: boolean | undefined;
    while (true) {
      const ans = (
        await ask(
          ja
            ? `ツールプロファイルを選択してください [read-only/files-only/full] (既定: ${defaultProfile}): `
            : `Select tool profile [read-only/files-only/full] (default: ${defaultProfile}): `,
        )
      ).toLowerCase();
      if (!ans) {
        toolProfile = defaultProfile;
        break;
      }
      if (ans === 'read-only' || ans === 'files-only' || ans === 'full') {
        toolProfile = ans;
        break;
      }
      io.out(ja ? 'read-only / files-only / full のいずれかを入力してください。' : 'Please enter read-only, files-only, or full.');
    }

    if (accessMode === 'workspace-only' && toolProfile === 'full') {
      const confirm = (
        await ask(
          ja
            ? '警告: workspace-only で full (PowerShell) を有効にすると、シェルコマンドは OS ユーザー権限でワークスペース外にもアクセスできます。有効にしますか？ [y/N]: '
            : 'Warning: Enabling full (PowerShell) in workspace-only mode allows shell commands to access outside workspaces with your OS user privileges. Continue? [y/N]: ',
        )
      ).toLowerCase();
      if (confirm === 'y' || confirm === 'yes') {
        allowShellInWorkspaceOnly = true;
      } else {
        toolProfile = 'files-only';
        io.out(ja ? 'files-only に切り替えました。' : 'Switched tool profile to files-only.');
      }
    }

    // 7. Ports & availability check
    const askPort = async (labelJa: string, labelEn: string, def: number, disallowPort?: number): Promise<number> => {
      while (true) {
        const ans = await ask(ja ? `${labelJa} (既定: ${def}): ` : `${labelEn} (default: ${def}): `);
        const port = ans ? Number.parseInt(ans, 10) : def;
        if (!Number.isInteger(port) || port < 1 || port > 65535 || (ans && !/^\d+$/.test(ans))) {
          io.out(ja ? '1〜65535 の整数を入力してください。' : 'Please enter an integer between 1 and 65535.');
          continue;
        }
        if (disallowPort !== undefined && port === disallowPort) {
          io.out(ja ? '公開ポートと管理ポートは別の番号にしてください。' : 'Public port and admin port must be different.');
          continue;
        }
        if (await probe('127.0.0.1', port)) {
          io.out(
            ja
              ? `警告: 127.0.0.1:${port} は既に使用中です。別のポートを指定してください。`
              : `Warning: 127.0.0.1:${port} is already in use. Please choose another port.`,
          );
          continue;
        }
        return port;
      }
    };

    const publicPort = await askPort('公開側ローカルポート', 'Public local port', 18443);
    const adminPort = await askPort('管理側ローカルポート', 'Admin local port', 18444, publicPort);

    // 8-9. Save, then print the credentials and next steps
    return finishInit(
      dataDir,
      io,
      {
        locale,
        mode,
        publicBaseUrl,
        adminBaseUrl,
        allowedTailscaleLogin,
        accessMode,
        workspacePaths: workspaces.map((w) => w.path),
        toolProfile,
        allowShellInWorkspaceOnly: allowShellInWorkspaceOnly === true,
        publicPort,
        adminPort,
      },
      false,
    );
  } finally {
    rl?.close();
  }
}

function printInputErrors(io: InitIo, locale: Locale, errors: string[]): void {
  const ja = locale === 'ja';
  io.out(ja ? '入力に問題があるため、設定は作成していません:' : 'Not initialized because of the following problems:');
  for (const e of errors) io.out(`  - ${e}`);
  io.out(ja ? `オプションの一覧: ${CLI_COMMAND} init --help` : `See ${CLI_COMMAND} init --help for the options.`);
}

/** Checks what the flag parser cannot: workspace folders exist and local ports are free. */
async function checkLocalResources(a: InitAnswers, probe: (host: string, port: number) => Promise<boolean>): Promise<string[]> {
  const ja = a.locale === 'ja';
  const errors: string[] = [];
  for (const p of a.workspacePaths) {
    if (!existsSync(p) || !statSync(p).isDirectory()) {
      errors.push(ja ? `--workspace のフォルダーが存在しません: ${p}` : `--workspace directory does not exist: ${p}`);
    }
  }
  for (const [flag, port] of [['--public-port', a.publicPort], ['--admin-port', a.adminPort]] as const) {
    if (await probe('127.0.0.1', port)) {
      errors.push(ja ? `127.0.0.1:${port} は既に使用中です（${flag}）。` : `127.0.0.1:${port} is already in use (${flag}).`);
    }
  }
  return errors;
}

/**
 * Builds, validates, and saves the config, then prints the next steps.
 * With secretToFile the client secret goes to CLIENT_SECRET_FILE instead of the output.
 */
function finishInit(dataDir: string, io: InitIo, a: InitAnswers, secretToFile: boolean): number {
  const ja = a.locale === 'ja';
  const secret = randomToken(32);
  const clientId = `gpb-${randomToken(12)}`;
  const workspaces: WorkspaceEntry[] = [];
  for (const path of a.workspacePaths) workspaces.push({ name: uniqueWorkspaceName(path, workspaces), path });
  const exposure: ExposureConfigV2 =
    a.mode === 'tailscale'
      ? {
          mode: 'tailscale',
          publicBaseUrl: a.publicBaseUrl,
          adminBaseUrl: a.adminBaseUrl,
          publicPort: a.publicPort,
          adminPort: a.adminPort,
          allowedTailscaleLogin: a.allowedTailscaleLogin,
        }
      : { mode: 'public-https', publicBaseUrl: a.publicBaseUrl, publicPort: a.publicPort, adminPort: a.adminPort };

  const cfg: BridgeConfigV2 = {
    schemaVersion: 2,
    dataDir,
    locale: a.locale,
    exposure,
    security: {
      accessMode: a.accessMode,
      toolProfile: a.toolProfile,
      ...(a.allowShellInWorkspaceOnly ? { allowShellInWorkspaceOnly: true } : {}),
      disabledTools: a.accessMode === 'workspace-only' ? ['list_skills'] : [],
      extraDeniedPaths: [],
      extraDeniedPatterns: [],
    },
    features: {},
    clientId,
    clientSecretHash: sha256Hex(secret),
    accessTokenTtlSec: 3600,
    authCodeTtlSec: 300,
    refreshIdleDays: DEFAULT_REFRESH_IDLE_DAYS,
    auditRetentionDays: DEFAULT_AUDIT_RETENTION_DAYS,
    workspaces,
  };

  validateStartupConfig(cfg);
  mkdirSync(dataDir, { recursive: true });
  (io.restrictAcl ?? restrictDirAcl)(dataDir);

  const mcpUrlLine = ja ? `MCP サーバーの URL: ${a.publicBaseUrl}/mcp` : `MCP Server URL: ${a.publicBaseUrl}/mcp`;
  const clientIdLine = ja ? `クライアント ID: ${clientId}` : `Client ID: ${clientId}`;
  const secretLine = ja ? `クライアント シークレット: ${secret}` : `Client Secret: ${secret}`;
  const secretPath = join(dataDir, CLIENT_SECRET_FILE);
  // Written before config.json, so a saved config never lacks a retrievable secret.
  if (secretToFile) writeFileSync(secretPath, `${[mcpUrlLine, clientIdLine, secretLine].join('\r\n')}\r\n`, { encoding: 'utf8', mode: 0o600 });
  saveConfigV2(cfg);
  openRuntime(dataDir).audit.append({
    listener: 'cli',
    event: 'init',
    ok: true,
    detail: `mode=${a.mode} access=${a.accessMode} profile=${a.toolProfile}${secretToFile ? ' non-interactive' : ''}`,
  });

  if (secretToFile) {
    io.out(ja ? '初期設定が完了しました。' : 'Initialization complete.');
    io.out(mcpUrlLine);
    io.out(clientIdLine);
    io.out(
      ja
        ? `クライアント シークレットを ${secretPath} に保存しました（本人のみ読み取り可）。Gemini に貼り付けたら、このファイルを削除してください。`
        : `Client secret saved to ${secretPath} (readable only by you). Paste it into Gemini, then delete the file.`,
    );
  } else {
    io.out(ja ? '初期設定が完了しました。シークレットはこの画面に一度だけ表示されます。' : 'Initialization complete. The client secret is shown only once:');
    io.out(mcpUrlLine);
    io.out(clientIdLine);
    io.out(secretLine);
  }
  const adminUrl = a.mode === 'tailscale' ? `${a.adminBaseUrl}/admin` : `http://127.0.0.1:${a.adminPort}/admin`;
  io.out(ja ? `管理画面: ${adminUrl}` : `Admin UI: ${adminUrl}`);
  io.out(
    ja
      ? `常駐登録: ${INSTALL_TASK_COMMAND}（手動起動: ${CLI_COMMAND} serve）`
      : `Autostart setup: ${INSTALL_TASK_COMMAND} (or run manually: ${CLI_COMMAND} serve)`,
  );
  return 0;
}
