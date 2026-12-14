import { existsSync, readFileSync, statSync } from 'node:fs';
import { writeFileAtomic } from './util/atomic.js';

/**
 * Tiny JSON-file store for single-process use. Writes go to a temp file and
 * are renamed over the target so a crash never leaves a half-written file.
 */
export class JsonStore<T> {
  private cachedSig: string | null = null;
  private cachedValue: T | undefined;

  constructor(
    private readonly filePath: string,
    private readonly initial: T,
  ) {}

  read(): T {
    if (!existsSync(this.filePath)) {
      this.cachedSig = null;
      this.cachedValue = undefined;
      return structuredClone(this.initial);
    }
    const sig = this.fileSig();
    if (sig !== null && sig === this.cachedSig && this.cachedValue !== undefined) {
      return structuredClone(this.cachedValue);
    }
    const parsed = JSON.parse(readFileSync(this.filePath, 'utf8')) as T;
    this.cachedSig = this.fileSig();
    this.cachedValue = structuredClone(parsed);
    return parsed;
  }

  update(fn: (draft: T) => void): T {
    const draft = this.read();
    fn(draft);
    this.write(draft);
    return draft;
  }

  private write(data: T): void {
    writeFileAtomic(this.filePath, JSON.stringify(data, null, 2));
    this.cachedSig = this.fileSig();
    this.cachedValue = structuredClone(data);
  }

  private fileSig(): string | null {
    try {
      const s = statSync(this.filePath);
      return `${s.ino}:${s.size}:${s.mtimeMs}:${s.ctimeMs}`;
    } catch {
      return null;
    }
  }
}
