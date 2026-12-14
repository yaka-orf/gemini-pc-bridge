import type { AccessMode, ToolProfile } from '../config.js';
import type { Locale } from '../i18n/index.js';
import { CLI_COMMAND } from './command.js';

/** Everything `init` needs to build a config, from the wizard or from `--non-interactive` flags. */
export interface InitAnswers {
  locale: Locale;
  mode: 'public-https' | 'tailscale';
  publicBaseUrl: string;
  /** `''` in public-https mode. */
  adminBaseUrl: string;
  /** `''` in public-https mode. */
  allowedTailscaleLogin: string;
  accessMode: AccessMode;
  /** As given; `init` resolves them against the current directory. */
  workspacePaths: string[];
  toolProfile: ToolProfile;
  allowShellInWorkspaceOnly: boolean;
  publicPort: number;
  adminPort: number;
}

export type ParsedInitArgs =
  | { kind: 'interactive' }
  | { kind: 'help'; locale: Locale }
  | { kind: 'answers'; answers: InitAnswers }
  | { kind: 'error'; locale: Locale; errors: string[] };

const SWITCHES = new Set(['--non-interactive', '--allow-shell-in-workspace-only']);
const VALUE_FLAGS = new Set([
  '--lang',
  '--mode',
  '--public-url',
  '--admin-url',
  '--tailscale-login',
  '--access',
  '--workspace',
  '--profile',
  '--public-port',
  '--admin-port',
]);
const REPEATABLE = new Set(['--workspace']);

export const DEFAULT_PUBLIC_PORT = 18443;
export const DEFAULT_ADMIN_PORT = 18444;

export function isValidHttpsUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.protocol === 'https:' && Boolean(u.hostname);
  } catch {
    return false;
  }
}

function localeFromArgs(args: string[], detected: Locale): Locale {
  const i = args.indexOf('--lang');
  const v = i >= 0 ? args[i + 1] : undefined;
  return v === 'en' || v === 'ja' ? v : detected;
}

/** Parses `init` arguments. Pure: no file system or network access. */
export function parseInitArgs(args: string[], detectedLocale: Locale): ParsedInitArgs {
  if (args.length === 0) return { kind: 'interactive' };
  const locale = localeFromArgs(args, detectedLocale);
  if (args.includes('--help') || args.includes('-h')) return { kind: 'help', locale };
  const msg = (ja: string, en: string): string => (locale === 'ja' ? ja : en);

  const errors: string[] = [];
  const switches = new Set<string>();
  const seen = new Set<string>();
  const values = new Map<string, string[]>();
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (SWITCHES.has(a)) {
      if (switches.has(a)) errors.push(msg(`${a} が複数回指定されています。`, `${a} was given more than once.`));
      switches.add(a);
      continue;
    }
    if (!VALUE_FLAGS.has(a)) {
      errors.push(msg(`不明なオプションです: ${a}`, `Unknown option: ${a}`));
      continue;
    }
    seen.add(a);
    const raw = args[i + 1];
    const missing = msg(`${a} の値がありません。`, `${a} requires a value.`);
    if (raw === undefined || raw.startsWith('--')) {
      errors.push(missing);
      continue;
    }
    i++;
    // Trim like the wizard does. An empty value must never fall back to a default:
    // resolve('') would register the current folder as a workspace.
    const v = raw.trim();
    if (v === '') {
      errors.push(missing);
      continue;
    }
    const list = values.get(a) ?? [];
    if (list.length > 0 && !REPEATABLE.has(a)) {
      errors.push(msg(`${a} が複数回指定されています。`, `${a} was given more than once.`));
      continue;
    }
    list.push(v);
    values.set(a, list);
  }
  if (!switches.has('--non-interactive')) {
    errors.unshift(
      msg(
        `オプションを指定するときは --non-interactive が必要です（対話式で設定する場合は ${CLI_COMMAND} init をオプションなしで実行してください）。`,
        `Options require --non-interactive (run ${CLI_COMMAND} init without options for the interactive wizard).`,
      ),
    );
  }

  const one = (flag: string): string | undefined => values.get(flag)?.[0];
  const required = (flag: string, why: string, whyEn: string): string | undefined => {
    const v = one(flag);
    if (v === undefined && !seen.has(flag)) errors.push(msg(`${flag} は必須です（${why}）。`, `${flag} is required (${whyEn}).`));
    return v;
  };
  const oneOf = <T extends string>(flag: string, allowed: readonly T[], def: T): T => {
    const v = one(flag);
    if (v === undefined) return def;
    if ((allowed as readonly string[]).includes(v)) return v as T;
    errors.push(msg(`${flag} は ${allowed.join(' / ')} のいずれかを指定してください: ${v}`, `${flag} must be one of ${allowed.join(', ')}: ${v}`));
    return def;
  };
  const httpsUrl = (flag: string, raw: string | undefined, rejectMcp: boolean): string => {
    if (raw === undefined) return '';
    if (!isValidHttpsUrl(raw)) {
      errors.push(msg(`${flag} には有効な https:// の URL を指定してください: ${raw}`, `${flag} must be a valid https:// URL: ${raw}`));
      return '';
    }
    const trimmed = raw.replace(/\/+$/, '');
    if (rejectMcp && /\/mcp$/i.test(new URL(trimmed).pathname)) {
      errors.push(
        msg(
          `${flag} には末尾の /mcp を付けない URL を指定してください（例: https://bridge.example.com）。`,
          `${flag} must be the base URL without /mcp (e.g. https://bridge.example.com).`,
        ),
      );
    }
    return trimmed;
  };
  const port = (flag: string, def: number): number => {
    const v = one(flag);
    if (v === undefined) return def;
    const n = /^\d+$/.test(v) ? Number.parseInt(v, 10) : Number.NaN;
    if (!Number.isInteger(n) || n < 1 || n > 65535) {
      errors.push(msg(`${flag} には 1〜65535 の整数を指定してください: ${v}`, `${flag} must be an integer between 1 and 65535: ${v}`));
      return def;
    }
    return n;
  };

  const lang = oneOf<Locale>('--lang', ['en', 'ja'], detectedLocale);
  const mode = oneOf('--mode', ['public-https', 'tailscale'] as const, 'public-https');
  const publicBaseUrl = httpsUrl('--public-url', required('--public-url', '公開 HTTPS URL', 'public HTTPS base URL'), true);
  let adminBaseUrl = '';
  let allowedTailscaleLogin = '';
  if (mode === 'tailscale') {
    adminBaseUrl = httpsUrl('--admin-url', required('--admin-url', 'tailscale モード', 'tailscale mode'), false);
    allowedTailscaleLogin = required('--tailscale-login', 'tailscale モード', 'tailscale mode') ?? '';
  }
  const accessMode = oneOf<AccessMode>('--access', ['workspace-only', 'full-pc'], 'workspace-only');
  const workspacePaths = values.get('--workspace') ?? [];
  if (accessMode === 'workspace-only' && workspacePaths.length === 0 && !seen.has('--workspace')) {
    errors.push(
      msg('workspace-only では --workspace を 1 件以上指定してください。', 'At least one --workspace is required in workspace-only mode.'),
    );
  }
  const toolProfile = oneOf<ToolProfile>(
    '--profile',
    ['read-only', 'files-only', 'full'],
    accessMode === 'workspace-only' ? 'files-only' : 'full',
  );
  const allowShell = switches.has('--allow-shell-in-workspace-only');
  if (accessMode === 'workspace-only' && toolProfile === 'full' && !allowShell) {
    errors.push(
      msg(
        'workspace-only で --profile full を使うには --allow-shell-in-workspace-only が必要です（シェルコマンドはワークスペース外にもアクセスできます）。',
        'Combining workspace-only with --profile full requires --allow-shell-in-workspace-only (shell commands can access files outside workspaces).',
      ),
    );
  }
  const publicPort = port('--public-port', DEFAULT_PUBLIC_PORT);
  const adminPort = port('--admin-port', DEFAULT_ADMIN_PORT);
  if (publicPort === adminPort) {
    errors.push(msg('--public-port と --admin-port には別の番号を指定してください。', '--public-port and --admin-port must be different.'));
  }

  if (errors.length > 0) return { kind: 'error', locale, errors };
  return {
    kind: 'answers',
    answers: {
      locale: lang,
      mode,
      publicBaseUrl,
      adminBaseUrl,
      allowedTailscaleLogin,
      accessMode,
      workspacePaths,
      toolProfile,
      allowShellInWorkspaceOnly: accessMode === 'workspace-only' && toolProfile === 'full' && allowShell,
      publicPort,
      adminPort,
    },
  };
}

export function initHelpText(locale: Locale): string {
  if (locale === 'ja') {
    return [
      `使い方: ${CLI_COMMAND} init [--non-interactive <オプション>]`,
      '  オプションなしで実行すると対話式のウィザードになります。',
      '',
      '--non-interactive で使うオプション:',
      '  --lang en|ja                         言語（既定: 環境から判定）',
      '  --mode public-https|tailscale        公開方式（既定: public-https）',
      '  --public-url <https-url>             公開 HTTPS URL。末尾に /mcp を付けない（必須）',
      '  --admin-url <https-url>              管理用 tailnet URL（tailscale モードで必須）',
      '  --tailscale-login <login>            許可する Tailscale ログイン名（tailscale モードで必須）',
      '  --access workspace-only|full-pc      アクセス範囲（既定: workspace-only）',
      '  --workspace <dir>                    ワークスペースフォルダー。複数回指定可（workspace-only で必須）',
      '  --profile read-only|files-only|full  ツールプロファイル（既定: files-only、full-pc では full）',
      '  --allow-shell-in-workspace-only      workspace-only と --profile full を組み合わせるときに必須',
      `  --public-port <n>                    公開側ローカルポート（既定: ${DEFAULT_PUBLIC_PORT}）`,
      `  --admin-port <n>                     管理側ローカルポート（既定: ${DEFAULT_ADMIN_PORT}）`,
      '',
      'クライアント シークレットは画面に表示せず、データディレクトリの client-secret.txt に保存します。',
    ].join('\n');
  }
  return [
    `usage: ${CLI_COMMAND} init [--non-interactive <options>]`,
    '  Without options, init runs the interactive wizard.',
    '',
    'Options for --non-interactive:',
    '  --lang en|ja                         Language (default: detected)',
    '  --mode public-https|tailscale        Exposure mode (default: public-https)',
    '  --public-url <https-url>             Public HTTPS base URL, without /mcp (required)',
    '  --admin-url <https-url>              Admin tailnet URL (required in tailscale mode)',
    '  --tailscale-login <login>            Allowed Tailscale login (required in tailscale mode)',
    '  --access workspace-only|full-pc      Access mode (default: workspace-only)',
    '  --workspace <dir>                    Workspace folder; repeat for more (required for workspace-only)',
    '  --profile read-only|files-only|full  Tool profile (default: files-only, or full with full-pc)',
    '  --allow-shell-in-workspace-only      Required to combine workspace-only with --profile full',
    `  --public-port <n>                    Public local port (default: ${DEFAULT_PUBLIC_PORT})`,
    `  --admin-port <n>                     Admin local port (default: ${DEFAULT_ADMIN_PORT})`,
    '',
    'The client secret is saved to client-secret.txt in the data directory instead of being printed.',
  ].join('\n');
}
