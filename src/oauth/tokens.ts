import { DEFAULT_REFRESH_IDLE_DAYS } from '../config.js';
import { pkceS256, randomToken, safeEqual, sha256Hex } from '../crypto.js';
import type { JsonStore } from '../store.js';
import { OAuthError } from './errors.js';

export interface AuthCodeRecord {
  codeHash: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  scope: string;
  resource?: string;
  expiresAt: number;
}

export interface RefreshRecord {
  idHash: string;
  clientId: string;
  scope: string;
  resource?: string;
  createdAt: number;
  lastUsedAt?: number;
}

export interface ConnectionSummary {
  id: string;
  clientId: string;
  scope: string;
  resource?: string;
  createdAt: number;
  lastUsedAt: number;
  activeAccessTokens: number;
}

export interface AccessRecord {
  idHash: string;
  refreshHash: string;
  clientId: string;
  scope: string;
  expiresAt: number;
}

export interface TokenDb {
  codes: AuthCodeRecord[];
  refresh: RefreshRecord[];
  access: AccessRecord[];
}

export const EMPTY_TOKEN_DB: TokenDb = { codes: [], refresh: [], access: [] };

export interface TokenResponse {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  refresh_token: string;
  scope: string;
}

export interface TokenTtl {
  accessTokenTtlSec: number;
  authCodeTtlSec: number;
  refreshIdleDays?: number;
}

/**
 * Issues and verifies opaque tokens. Only SHA-256 hashes are persisted.
 * Refresh tokens never rotate (Gemini's persistent-linking requirement).
 */
export class TokenService {
  constructor(
    private readonly store: JsonStore<TokenDb>,
    private readonly ttl: TokenTtl,
    private readonly now: () => number = Date.now,
  ) {}

  issueAuthCode(p: { clientId: string; redirectUri: string; codeChallenge: string; scope: string; resource?: string }): string {
    const code = randomToken();
    this.store.update((db) => {
      this.prune(db);
      db.codes.push({
        codeHash: sha256Hex(code),
        clientId: p.clientId,
        redirectUri: p.redirectUri,
        codeChallenge: p.codeChallenge,
        scope: p.scope,
        ...(p.resource ? { resource: p.resource } : {}),
        expiresAt: this.now() + this.ttl.authCodeTtlSec * 1000,
      });
    });
    return code;
  }

  exchangeAuthCode(p: { code: string; clientId: string; redirectUri: string; codeVerifier: string }): TokenResponse {
    let result: TokenResponse | undefined;
    let failure: OAuthError | undefined;
    this.store.update((db) => {
      this.prune(db);
      const hash = sha256Hex(p.code);
      const idx = db.codes.findIndex((c) => c.codeHash === hash);
      if (idx < 0) {
        failure = new OAuthError('invalid_grant', 'unknown or expired code');
        return;
      }
      // A code is single-use: remove it whether or not the rest checks out.
      const [rec] = db.codes.splice(idx, 1);
      if (rec.clientId !== p.clientId || rec.redirectUri !== p.redirectUri) {
        failure = new OAuthError('invalid_grant', 'code was issued to another client or redirect_uri');
        return;
      }
      if (!p.codeVerifier || !safeEqual(pkceS256(p.codeVerifier), rec.codeChallenge)) {
        failure = new OAuthError('invalid_grant', 'PKCE verification failed');
        return;
      }
      const refreshToken = randomToken();
      const refreshHash = sha256Hex(refreshToken);
      const t = this.now();
      db.refresh.push({
        idHash: refreshHash,
        clientId: rec.clientId,
        scope: rec.scope,
        ...(rec.resource ? { resource: rec.resource } : {}),
        createdAt: t,
        lastUsedAt: t,
      });
      result = this.addAccess(db, refreshHash, rec.clientId, rec.scope, refreshToken);
    });
    if (failure) throw failure;
    return result!;
  }

  refresh(p: { refreshToken: string; clientId: string }): TokenResponse {
    let result: TokenResponse | undefined;
    let failure: OAuthError | undefined;
    this.store.update((db) => {
      this.prune(db);
      const hash = sha256Hex(p.refreshToken);
      const rec = db.refresh.find((r) => r.idHash === hash);
      if (!rec || rec.clientId !== p.clientId) {
        failure = new OAuthError('invalid_grant', 'unknown refresh token');
        return;
      }
      rec.lastUsedAt = this.now();
      result = this.addAccess(db, hash, rec.clientId, rec.scope, p.refreshToken);
    });
    if (failure) throw failure;
    return result!;
  }

  verifyAccessToken(token: string): { tokenId: string; clientId: string; scope: string } | null {
    if (!token) return null;
    const hash = sha256Hex(token);
    const db = this.store.read();
    const t = this.now();
    const rec = db.access.find((a) => a.idHash === hash);
    if (!rec || rec.expiresAt <= t) return null;
    const ref = db.refresh.find((r) => r.idHash === rec.refreshHash);
    if (!ref || (ref.lastUsedAt ?? ref.createdAt) + this.refreshIdleMs() <= t) return null;
    return { tokenId: hash.slice(0, 8), clientId: rec.clientId, scope: rec.scope };
  }

  revoke(token: string, clientId: string): void {
    const hash = sha256Hex(token);
    this.store.update((db) => {
      const refresh = db.refresh.find((r) => r.idHash === hash && r.clientId === clientId);
      if (refresh) {
        db.refresh = db.refresh.filter((r) => r !== refresh);
        db.access = db.access.filter((a) => a.refreshHash !== hash);
        return;
      }
      db.access = db.access.filter((a) => !(a.idHash === hash && a.clientId === clientId));
    });
  }

  revokeById(id: string): boolean {
    const norm = id.trim().toLowerCase();
    if (!/^[0-9a-f]{12}$/.test(norm)) return false;
    let revoked = false;
    this.store.update((db) => {
      this.prune(db);
      const matches = db.refresh.filter((r) => r.idHash.startsWith(norm));
      if (matches.length !== 1) return;
      const target = matches[0]!;
      db.refresh = db.refresh.filter((r) => r !== target);
      db.access = db.access.filter((a) => a.refreshHash !== target.idHash);
      revoked = true;
    });
    return revoked;
  }

  revokeAll(): number {
    let count = 0;
    this.store.update((db) => {
      count = db.refresh.length + db.access.length + db.codes.length;
      db.refresh = [];
      db.access = [];
      db.codes = [];
    });
    return count;
  }

  /** Lists non-expired connections with 12-char id prefixes (never full hashes or tokens). */
  listConnections(): ConnectionSummary[] {
    const db = this.store.read();
    const t = this.now();
    const idleMs = this.refreshIdleMs();
    const liveRefresh = db.refresh.filter((r) => (r.lastUsedAt ?? r.createdAt) + idleMs > t);
    const accessCounts = new Map<string, number>();
    for (const a of db.access) {
      if (a.expiresAt > t) accessCounts.set(a.refreshHash, (accessCounts.get(a.refreshHash) ?? 0) + 1);
    }
    return liveRefresh.map((r) => ({
      id: r.idHash.slice(0, 12),
      clientId: r.clientId,
      scope: r.scope,
      ...(r.resource ? { resource: r.resource } : {}),
      createdAt: r.createdAt,
      lastUsedAt: r.lastUsedAt ?? r.createdAt,
      activeAccessTokens: accessCounts.get(r.idHash) ?? 0,
    }));
  }

  /** Number of live grants (refresh tokens). */
  activeCount(): number {
    return this.listConnections().length;
  }

  private refreshIdleMs(): number {
    return (this.ttl.refreshIdleDays ?? DEFAULT_REFRESH_IDLE_DAYS) * 86_400_000;
  }

  private addAccess(db: TokenDb, refreshHash: string, clientId: string, scope: string, refreshToken: string): TokenResponse {
    const accessToken = randomToken();
    db.access.push({
      idHash: sha256Hex(accessToken),
      refreshHash,
      clientId,
      scope,
      expiresAt: this.now() + this.ttl.accessTokenTtlSec * 1000,
    });
    return {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: this.ttl.accessTokenTtlSec,
      refresh_token: refreshToken,
      scope,
    };
  }

  private prune(db: TokenDb): void {
    const t = this.now();
    const idleMs = this.refreshIdleMs();
    db.codes = db.codes.filter((c) => c.expiresAt > t);
    db.refresh = db.refresh.filter((r) => (r.lastUsedAt ?? r.createdAt) + idleMs > t);
    const liveRefresh = new Set(db.refresh.map((r) => r.idHash));
    db.access = db.access.filter((a) => a.expiresAt > t && liveRefresh.has(a.refreshHash));
  }
}
