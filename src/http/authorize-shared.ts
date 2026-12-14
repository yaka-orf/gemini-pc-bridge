import type { Response } from 'express';
import { safeEqual } from '../crypto.js';
import { isAllowedRedirectUri } from '../oauth/redirect.js';

export const PENDING_TTL_MS = 10 * 60_000;
export const MAX_PENDING_REQUESTS = 16;

export interface PendingAuthorizeRequest {
  login?: string;
  csrf?: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  state?: string;
  requestedScope?: string;
  resource?: string;
  createdAt: number;
}

export type AuthorizeQueryValidation =
  | {
      ok: true;
      clientId: string;
      redirectUri: string;
      codeChallenge: string;
      state?: string;
      requestedScope?: string;
      resource?: string;
    }
  | { ok: false; kind: 'bad_request' }
  | {
      ok: false;
      kind: 'redirect_error';
      redirectUri: string;
      error: string;
      state?: string;
      description?: string;
    };

export function validateAuthorizeQuery(
  query: Record<string, unknown>,
  expectedClientId: string,
): AuthorizeQueryValidation {
  const clientId = str(query.client_id);
  const redirectUri = str(query.redirect_uri);
  if (!clientId || !safeEqual(clientId, expectedClientId) || !isAllowedRedirectUri(redirectUri)) {
    return { ok: false, kind: 'bad_request' };
  }
  const state = optStr(query.state);
  if (str(query.response_type) !== 'code') {
    return { ok: false, kind: 'redirect_error', redirectUri, error: 'unsupported_response_type', state };
  }
  const codeChallenge = str(query.code_challenge);
  if (!codeChallenge || str(query.code_challenge_method) !== 'S256') {
    return {
      ok: false,
      kind: 'redirect_error',
      redirectUri,
      error: 'invalid_request',
      state,
      description: 'PKCE with S256 is required',
    };
  }
  return {
    ok: true,
    clientId,
    redirectUri,
    codeChallenge,
    state,
    requestedScope: optStr(query.scope),
    resource: optStr(query.resource),
  };
}

export function redirectError(
  res: Response,
  redirectUri: string,
  issuer: string,
  error: string,
  state?: string,
  description?: string,
): void {
  const u = new URL(redirectUri);
  u.searchParams.set('error', error);
  if (description) u.searchParams.set('error_description', description);
  if (state !== undefined) u.searchParams.set('state', state);
  u.searchParams.set('iss', issuer);
  res.redirect(302, u.toString());
}

export function redirectApproved(
  res: Response,
  redirectUri: string,
  issuer: string,
  code: string,
  state?: string,
): void {
  const u = new URL(redirectUri);
  u.searchParams.set('code', code);
  if (state !== undefined) u.searchParams.set('state', state);
  u.searchParams.set('iss', issuer);
  res.redirect(302, u.toString());
}

export function prunePending(pending: Map<string, PendingAuthorizeRequest>, nowMs: number, ttlMs = PENDING_TTL_MS): void {
  for (const [id, p] of pending) {
    if (nowMs - p.createdAt > ttlMs) pending.delete(id);
  }
}

export function setPendingBounded(
  pending: Map<string, PendingAuthorizeRequest>,
  id: string,
  entry: PendingAuthorizeRequest,
  maxEntries = MAX_PENDING_REQUESTS,
): void {
  while (pending.size >= maxEntries) {
    const oldestKey = pending.keys().next().value;
    if (oldestKey === undefined) break;
    pending.delete(oldestKey);
  }
  pending.set(id, entry);
}

export function str(v: unknown): string {
  return typeof v === 'string' ? v : '';
}

export function optStr(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}
