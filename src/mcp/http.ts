import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import express, { type NextFunction, type Request, type Response } from 'express';
import { toBridgeConfigV2, type BridgeConfig, type BridgeConfigV2 } from '../config.js';
import { SCOPE } from '../oauth/metadata.js';
import type { TokenService } from '../oauth/tokens.js';
import { FailureRateLimiter } from '../util/limits.js';
import { createMcpServer, resolveEnabledTools, type ToolContext } from './server.js';

export interface McpRouterDeps {
  cfg: BridgeConfig | BridgeConfigV2;
  tokens: TokenService;
  ctx: ToolContext;
  authFailureLimiter?: FailureRateLimiter;
}

/** POST /mcp with a bearer token; stateless Streamable HTTP (no sessions). */
export function createMcpRouter(deps: McpRouterDeps): express.Router {
  const { cfg, tokens, ctx } = deps;
  const cfgV2 = toBridgeConfigV2(cfg);
  const enabledTools = resolveEnabledTools(cfgV2);
  const limiter = deps.authFailureLimiter ?? new FailureRateLimiter();
  const resourceMetadata = `${cfgV2.exposure.publicBaseUrl}/.well-known/oauth-protected-resource/mcp`;
  const router = express.Router();

  // The bearer token is checked before the body is read, so an anonymous caller cannot make the bridge parse 8 MB.
  // Only failing callers are throttled: a valid token always gets through, so nobody can lock Gemini out.
  const requireBearer = (req: Request, res: Response, next: NextFunction) => {
    const header = req.get('authorization') ?? '';
    const match = /^Bearer\s+(\S+)\s*$/i.exec(header);
    const challenge = `Bearer resource_metadata="${resourceMetadata}", scope="${SCOPE}"`;
    if (!match) {
      res.status(401).set('WWW-Authenticate', challenge).json({ error: 'unauthorized' });
      return;
    }
    const caller = tokens.verifyAccessToken(match[1]);
    if (!caller) {
      if (limiter.isLimited('mcp_auth')) {
        res.status(429).set('Retry-After', String(limiter.retryAfterSec('mcp_auth'))).json({ error: 'too_many_requests' });
        return;
      }
      const { justTripped } = limiter.recordFailure('mcp_auth');
      ctx.audit.append({ listener: 'public', event: 'mcp_auth', ok: false, detail: 'invalid or expired token' });
      if (justTripped) {
        ctx.audit.append({ listener: 'public', event: 'mcp_auth_throttled', ok: false, detail: 'rate limit reached' });
      }
      res.status(401).set('WWW-Authenticate', `${challenge}, error="invalid_token"`).json({ error: 'invalid_token' });
      return;
    }
    res.locals.caller = caller;
    next();
  };

  router.post('/', requireBearer, express.json({ limit: '8mb' }), async (req: Request, res: Response) => {
    const caller = res.locals.caller as { tokenId: string };
    recordRpcLifecycle(ctx, caller.tokenId, req.body, enabledTools);
    const server = createMcpServer(ctx, { tokenId: caller.tokenId });
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    res.on('close', () => {
      void transport.close();
      void server.close();
    });
    try {
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (e) {
      ctx.audit.append({ listener: 'public', event: 'mcp_error', ok: false, detail: String(e) });
      if (!res.headersSent) res.status(500).json({ jsonrpc: '2.0', error: { code: -32603, message: 'internal error' }, id: null });
    }
  });

  const notAllowed = (_req: Request, res: Response) => {
    res.status(405).set('Allow', 'POST').json({ jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed' }, id: null });
  };
  router.get('/', notAllowed);
  router.delete('/', notAllowed);
  return router;
}

/** Records lightweight MCP lifecycle RPCs (`initialize`, `tools/list`, and calls to disabled/unregistered tools) in audit logs. */
function recordRpcLifecycle(ctx: ToolContext, tokenId: string, body: unknown, enabledTools: ReadonlySet<string>): void {
  const items = Array.isArray(body) ? body : [body];
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const msg = item as { method?: unknown; params?: unknown };
    if (msg.method === 'tools/call') {
      const requestedName =
        msg.params && typeof msg.params === 'object' && typeof (msg.params as { name?: unknown }).name === 'string'
          ? (msg.params as { name: string }).name
          : undefined;
      if (requestedName && !enabledTools.has(requestedName)) {
        ctx.audit.append({ listener: 'public', event: 'mcp_rpc', tokenId, tool: requestedName, ok: false, detail: 'tool_disabled' });
      }
      continue;
    }
    if (msg.method !== 'initialize' && msg.method !== 'tools/list') continue;
    let detail: string = msg.method;
    if (msg.method === 'initialize' && msg.params && typeof msg.params === 'object') {
      const ci = (msg.params as { clientInfo?: unknown }).clientInfo;
      if (ci && typeof ci === 'object') {
        const name = typeof (ci as { name?: unknown }).name === 'string' ? (ci as { name: string }).name : '';
        const ver = typeof (ci as { version?: unknown }).version === 'string' ? (ci as { version: string }).version : '';
        if (name) detail = ver ? `initialize client=${name}@${ver}` : `initialize client=${name}`;
      }
    }
    ctx.audit.append({ listener: 'public', event: 'mcp_rpc', tokenId, ok: true, detail });
  }
}
