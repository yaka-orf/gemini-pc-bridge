import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { loadConfigV2 } from '../config.js';

export interface IpcClientOptions {
  dataDir: string;
  port?: number;
  timeoutMs?: number;
}

export interface IpcPairResult {
  code: string;
  expiresAt: string;
}

export interface IpcStatusResult {
  paused: boolean;
  mode: 'tailscale' | 'public-https';
  accessMode: string;
  toolProfile: string;
  pairingActive: boolean;
  pairingExpiresAt: string | null;
  uptimeSec: number;
}

export class BridgeNotRunningError extends Error {
  constructor(message = 'Bridge is not running') {
    super(message);
    this.name = 'BridgeNotRunningError';
  }
}

export class IpcHttpError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message?: string,
  ) {
    super(message ?? `IPC request failed (${status}): ${code}`);
    this.name = 'IpcHttpError';
  }
}

export class IpcClient {
  private readonly timeoutMs: number;

  constructor(private readonly opts: IpcClientOptions) {
    this.timeoutMs = opts.timeoutMs ?? 3000;
  }

  async pair(minutes = 10): Promise<IpcPairResult> {
    return this.request<IpcPairResult>('POST', '/internal/pair', { minutes });
  }

  async clearPair(): Promise<{ cleared: boolean }> {
    return this.request<{ cleared: boolean }>('DELETE', '/internal/pair');
  }

  async status(): Promise<IpcStatusResult> {
    return this.request<IpcStatusResult>('GET', '/internal/status');
  }

  async pause(): Promise<{ paused: boolean }> {
    return this.request<{ paused: boolean }>('POST', '/internal/pause');
  }

  async resume(): Promise<{ paused: boolean }> {
    return this.request<{ paused: boolean }>('POST', '/internal/resume');
  }

  private resolveToken(): string {
    const tokenPath = join(this.opts.dataDir, 'runtime.token');
    if (!existsSync(tokenPath)) {
      throw new BridgeNotRunningError('runtime.token not found; bridge does not appear to be running');
    }
    const token = readFileSync(tokenPath, 'utf8').trim();
    if (!token) {
      throw new BridgeNotRunningError('runtime.token is empty; bridge does not appear to be running');
    }
    return token;
  }

  private resolvePort(): number {
    if (this.opts.port !== undefined) return this.opts.port;
    return loadConfigV2(this.opts.dataDir).exposure.adminPort;
  }

  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const token = this.resolveToken();
    const port = this.resolvePort();
    const url = `http://127.0.0.1:${port}${path}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const headers: Record<string, string> = {
        Authorization: `Bearer ${token}`,
      };
      let payload: string | undefined;
      if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
        payload = JSON.stringify(body);
      }
      const res = await fetch(url, {
        method,
        headers,
        body: payload,
        signal: controller.signal,
      });
      const text = await res.text();
      let json: Record<string, unknown> = {};
      if (text) {
        try {
          json = JSON.parse(text) as Record<string, unknown>;
        } catch {
          // Non-JSON error body
        }
      }
      if (!res.ok) {
        const errCode = typeof json.error === 'string' ? json.error : `http_${res.status}`;
        throw new IpcHttpError(res.status, errCode);
      }
      return json as T;
    } catch (e) {
      if (e instanceof BridgeNotRunningError || e instanceof IpcHttpError) throw e;
      if (e instanceof Error && (e.name === 'AbortError' || e.name === 'TimeoutError')) {
        throw new Error(`IPC request to ${path} timed out after ${this.timeoutMs}ms`);
      }
      throw new BridgeNotRunningError(`Failed to reach bridge on 127.0.0.1:${port}: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      clearTimeout(timer);
    }
  }
}
