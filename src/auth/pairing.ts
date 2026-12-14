import { randomBytes } from 'node:crypto';
import { safeEqual, sha256Hex } from '../crypto.js';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const MIN_MINUTES = 1;
const MAX_MINUTES = 30;
const DEFAULT_MINUTES = 10;
const MAX_FAILED_ATTEMPTS = 3;

interface ActivePairing {
  codeHash: string;
  expiresAt: number;
  failedAttempts: number;
}

export type PairingVerifyResult = { ok: true } | { ok: false; invalidated: boolean };

export interface PairingStatus {
  active: boolean;
  expiresAt: number | null;
}

function encodeBase32(buf: Buffer): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32_ALPHABET[(value >>> bits) & 31]!;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31]!;
  }
  return out;
}

function formatCode(raw24: string): string {
  return raw24.match(/.{1,4}/g)!.join('-');
}

function normalizeCodeInput(input: string): string {
  return input.replace(/[\s-]+/g, '').toUpperCase();
}

/**
 * In-memory, single-use, 120-bit pairing code manager for public-https /authorize.
 * Never persisted to disk; cleared automatically on expiry, consumption, or 3 consecutive failures.
 */
export class PairingManager {
  private active: ActivePairing | null = null;

  constructor(private readonly now: () => number = Date.now) {}

  open(minutes = DEFAULT_MINUTES): { code: string; expiresAt: number } {
    if (!Number.isInteger(minutes) || minutes < MIN_MINUTES || minutes > MAX_MINUTES) {
      throw new RangeError(`pairing duration must be an integer between ${MIN_MINUTES} and ${MAX_MINUTES} minutes`);
    }
    const raw = encodeBase32(randomBytes(15));
    const code = formatCode(raw);
    const expiresAt = this.now() + minutes * 60_000;
    this.active = {
      codeHash: sha256Hex(raw),
      expiresAt,
      failedAttempts: 0,
    };
    return { code, expiresAt };
  }

  isActive(): boolean {
    this.pruneExpired();
    return this.active !== null;
  }

  verifyAndConsume(input: string): PairingVerifyResult {
    this.pruneExpired();
    if (!this.active) return { ok: false, invalidated: false };
    const normalized = normalizeCodeInput(input);
    if (normalized.length > 0 && safeEqual(sha256Hex(normalized), this.active.codeHash)) {
      this.active = null;
      return { ok: true };
    }
    this.active.failedAttempts++;
    if (this.active.failedAttempts >= MAX_FAILED_ATTEMPTS) {
      this.active = null;
      return { ok: false, invalidated: true };
    }
    return { ok: false, invalidated: false };
  }

  clear(): boolean {
    this.pruneExpired();
    if (!this.active) return false;
    this.active = null;
    return true;
  }

  status(): PairingStatus {
    this.pruneExpired();
    if (!this.active) return { active: false, expiresAt: null };
    return { active: true, expiresAt: this.active.expiresAt };
  }

  private pruneExpired(): void {
    if (this.active && this.now() >= this.active.expiresAt) {
      this.active = null;
    }
  }
}
