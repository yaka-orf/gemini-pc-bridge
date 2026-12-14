export class BusyError extends Error {
  constructor(what: string) {
    super(`busy: too many ${what} running at once, try again later`);
    this.name = 'BusyError';
  }
}

/** Keeps the end of long output (where errors and results usually are). */
export function truncateTail(s: string, maxChars: number): { text: string; truncated: boolean } {
  if (s.length <= maxChars) return { text: s, truncated: false };
  const dropped = s.length - maxChars;
  return { text: `…[truncated ${dropped} chars]\n${s.slice(dropped)}`, truncated: true };
}

/** Non-blocking counting semaphore: callers are rejected instead of queued. */
export class Semaphore {
  private inUse = 0;

  constructor(private readonly n: number) {}

  tryAcquire(): (() => void) | null {
    if (this.inUse >= this.n) return null;
    this.inUse++;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.inUse--;
    };
  }
}

/** Fixed-window counter for throttling repeated authentication failures without external deps. */
export class FailureRateLimiter {
  private readonly buckets = new Map<string, { count: number; resetAt: number }>();

  constructor(
    private readonly maxFailures = 30,
    private readonly windowMs = 60_000,
    private readonly now: () => number = Date.now,
  ) {}

  isLimited(key: string): boolean {
    const b = this.buckets.get(key);
    if (!b) return false;
    if (this.now() >= b.resetAt) {
      this.buckets.delete(key);
      return false;
    }
    return b.count >= this.maxFailures;
  }

  recordFailure(key: string): { limited: boolean; justTripped: boolean } {
    const t = this.now();
    let b = this.buckets.get(key);
    if (!b || t >= b.resetAt) {
      b = { count: 0, resetAt: t + this.windowMs };
      this.buckets.set(key, b);
    }
    const wasLimited = b.count >= this.maxFailures;
    b.count++;
    const limited = b.count >= this.maxFailures;
    return { limited, justTripped: !wasLimited && limited };
  }

  retryAfterSec(key: string): number {
    const b = this.buckets.get(key);
    if (!b) return 1;
    return Math.max(1, Math.ceil((b.resetAt - this.now()) / 1000));
  }
}
