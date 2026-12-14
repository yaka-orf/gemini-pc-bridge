import { en } from './en.js';
import { ja } from './ja.js';

export type Locale = 'en' | 'ja';

export interface Messages {
  'error.forbiddenTitle': string;
  'error.invalidHost': string;
  'error.loopbackOnly': string;
  'error.tailscaleOnly': string;
  'error.notFoundTitle': string;
  'error.pageNotFound': string;
  'error.jobNotFound': string;
  'error.backToAdmin': string;
  'error.backToAdminArrow': string;
  'error.csrfTitle': string;
  'error.csrfBody': string;
  'error.genericTitle': string;
  'error.genericBody': string;

  'auth.invalidRequestTitle': string;
  'auth.invalidClientOrRedirect': string;
  'auth.consentTitle': string;
  'auth.consentIntroTailscale': string;
  'auth.consentIntroPublic': string;
  'auth.label.login': string;
  'auth.label.clientId': string;
  'auth.label.requestedScope': string;
  'auth.label.scopeDefault': string;
  'auth.label.resource': string;
  'auth.label.none': string;
  'auth.label.redirectUri': string;
  'auth.label.pairingCode': string;
  'auth.button.approve': string;
  'auth.button.deny': string;
  'auth.expiryNote': string;
  'auth.notFoundTitle': string;
  'auth.notFoundBody': string;
  'auth.pairingClosedTitle': string;
  'auth.pairingClosedBody': string;
  'auth.pairingInvalidatedTitle': string;
  'auth.pairingInvalidatedBody': string;
  'auth.pairingWrongCode': string;

  'admin.title': string;
  'admin.summaryHeading': string;
  'admin.label.version': string;
  'admin.label.accessMode': string;
  'admin.label.toolProfile': string;
  'admin.label.exposureMode': string;
  'admin.label.uptime': string;
  'admin.warn.workspaceShell': string;
  'admin.label.status': string;
  'admin.status.paused': string;
  'admin.status.running': string;
  'admin.label.activeConnections': string;
  'admin.label.runningJobs': string;
  'admin.label.mcpUrl': string;
  'admin.label.login': string;
  'admin.pairing.heading': string;
  'admin.pairing.remaining': string;
  'admin.pairing.closeButton': string;
  'admin.button.resume': string;
  'admin.button.pause': string;
  'admin.button.pauseAndStopJobs': string;
  'admin.button.revokeAll': string;
  'admin.note.revokeAll': string;

  'jobs.heading': string;
  'jobs.headingRecent': string;
  'jobs.empty': string;
  'jobs.col.id': string;
  'jobs.col.status': string;
  'jobs.col.started': string;
  'jobs.col.duration': string;
  'jobs.col.pid': string;
  'jobs.col.exitCode': string;
  'jobs.col.command': string;
  'jobs.col.actions': string;
  'jobs.action.log': string;
  'jobs.action.stop': string;
  'jobs.detail.title': string;
  'jobs.detail.ended': string;
  'jobs.detail.cwd': string;
  'jobs.detail.logSize': string;
  'jobs.detail.stopButton': string;
  'jobs.detail.commandHeading': string;
  'jobs.detail.outputHeading': string;
  'jobs.detail.charsLink': string;
  'jobs.detail.noOutput': string;

  'conn.heading': string;
  'conn.empty': string;
  'conn.col.id': string;
  'conn.col.client': string;
  'conn.col.scope': string;
  'conn.col.resource': string;
  'conn.col.created': string;
  'conn.col.lastUsed': string;
  'conn.col.access': string;
  'conn.col.actions': string;
  'conn.action.revoke': string;

  'audit.heading': string;
  'audit.headingErrorsPrefix': string;
  'audit.headingChangesPrefix': string;
  'audit.filter.targetAria': string;
  'audit.filter.all': string;
  'audit.filter.errorsOnly': string;
  'audit.filter.changesOnly': string;
  'audit.filter.queryPlaceholder': string;
  'audit.filter.limitAria': string;
  'audit.filter.limitOption': string;
  'audit.filter.submit': string;
  'audit.filter.clear': string;
  'audit.empty': string;
  'audit.col.time': string;
  'audit.col.listener': string;
  'audit.col.event': string;
  'audit.col.tool': string;
  'audit.col.ok': string;
  'audit.col.exitCode': string;
  'audit.col.duration': string;
  'audit.col.detail': string;

  'cli.clientSecret': string;
  'cli.paused': string;
  'cli.listenState': string;
  'cli.notRegistered': string;
  'cli.runningParen': string;
  'cli.stoppedParen': string;
  'cli.listenEndpoint': string;
  'cli.usage': string;
  'cli.notConfigured': string;
  'cli.alreadyConfiguredSetup': string;
  'cli.secretRotated': string;
  'cli.credentialsIntro': string;
  'cli.mcpUrl': string;
  'cli.clientId': string;
  'cli.clientSecretLine': string;
  'cli.statusLine': string;
  'cli.running': string;
  'cli.listenLine': string;
  'cli.activeConnections': string;
  'cli.adminUrlTailnet': string;
  'cli.adminUrlLocal': string;
  'cli.modeSummary': string;
  'cli.pairingActive': string;
  'cli.pairingInactive': string;
  'cli.revokedCount': string;
  'cli.noConnections': string;
  'cli.revokedOne': string;
  'cli.connectionNotFound': string;
  'cli.wsEmpty': string;
  'cli.wsNotFoundDir': string;
  'cli.wsDenied': string;
  'cli.wsDuplicate': string;
  'cli.wsAdded': string;
  'cli.wsNotFoundName': string;
  'cli.wsRemoved': string;
  'cli.pairInvalidMinutes': string;
  'cli.pairNotApplicable': string;
  'cli.pairBridgeNotRunning': string;
  'cli.pairOpened': string;
  'cli.pairCodeLine': string;
  'cli.migrateAlreadyV2': string;
  'cli.migrateBackupExists': string;
  'cli.migrateDone': string;
}

export type MessageKey = keyof Messages;

const CATALOGS: Record<Locale, Messages> = { en, ja };

export function t(locale: Locale, key: MessageKey, params?: Record<string, string | number>): string {
  const catalog = CATALOGS[locale] ?? CATALOGS.en;
  const template = catalog[key];
  if (!params) return template;
  return template.replace(/\{(\w+)\}/g, (match, name: string) =>
    Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : match,
  );
}

export function detectCliLocale(
  env: NodeJS.ProcessEnv = process.env,
  systemLocale: string = Intl.DateTimeFormat().resolvedOptions().locale,
): Locale {
  const raw = env.LC_ALL || env.LC_MESSAGES || env.LANG || systemLocale || '';
  return raw.toLowerCase().startsWith('ja') ? 'ja' : 'en';
}

export { en, ja };
