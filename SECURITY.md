# Security Policy

## Threat Model & Architecture

Gemini PC Bridge is designed for **single-owner personal Windows PCs** connected to Gemini Web/Mobile via OAuth 2.1 + MCP over HTTPS.

### Core Security Invariants

1. **Loopback-only binding**: Both the public listener (default `127.0.0.1:18443`) and the admin/IPC listener (default `127.0.0.1:18444`) bind strictly to `127.0.0.1`.
2. **Route & listener isolation**:
   - `tailscale` mode: the public listener exposes strictly 6 routes (OAuth metadata, `/token`, `/revoke`, `/mcp`). `/authorize`, `/admin`, and icons are never mounted on the public listener.
   - `public-https` mode: the public listener exposes strictly 8 routes (adds `GET/POST /authorize` gated by exact `Host` match, an active ephemeral pairing window, CSRF token, and a 120-bit one-time pairing code that is atomically consumed on success and invalidated after 3 failed attempts). `/admin` and icons are never mounted on the public listener.
3. **Triple-guarded local IPC (`/internal/*`)**: Requires loopback `Host` (`127.0.0.1:<adminPort>` or `localhost:<adminPort>`), absence of proxy forwarding headers (`Tailscale-User-Login`, `X-Forwarded-For`, `X-Forwarded-Host`, `Forwarded`), and `Authorization: Bearer <runtime.token>` verified in constant time. `runtime.token` is ephemeral per process and restricted to the owner and `SYSTEM` via NTFS ACL.
4. **Defense-in-depth file & path restrictions**:
   - Only local drive paths (`C:\...`, `D:\...`) are permitted; UNC/network paths are rejected.
   - `AccessPolicy` enforces `workspace-only` containment via realpath resolution (blocking symlinks, junctions, and parent-repo Git traversal) and blocks reads/writes against sensitive credentials (SSH keys, browser profiles, cloud credentials, `.env`, `*.kdbx`, `*.tfvars`, `*.jks`, `*.keystore`, `*.p8`, `credentials.json`, and sensitive files in `dataDir`).
   - Write tools refuse paths inside a `.git` folder, so Gemini cannot plant Git hooks or Git config that would run commands the next time the owner uses Git.
   - `git_inspect` runs Git with command-running settings turned off: filter drivers (`clean`/`smudge`/`process`), `core.fsmonitor`, the pager, and signature display. Bare repositories that Git finds by searching are refused (`safe.bareRepository=explicit`).
   - `get_job` `filterRegex` runs in a worker thread that is stopped after 5 seconds, so a slow pattern cannot block the bridge.
5. **Authentication throttling**: After 30 failed authentications in a minute, `/mcp`, `/token`, and `/revoke` answer further failing requests with `429`. Requests with a valid access token or client secret are never throttled, so bad requests from a third party cannot lock Gemini out.
6. **Client confirmation (Chat only)**: Mutating tools declare `destructiveHint: true` so Gemini Web Chat prompts the user before execution. **Important:** In Gemini Web **Task mode**, mutating tools execute **without confirmation** (observed 2026-12-14), and MCP requests do not distinguish Chat from Task. Bridge-side controls (`accessMode: "workspace-only"`, `toolProfile`, deny rules, and `/admin` pause) are therefore the primary enforcement boundary when using Tasks.

### Residual Risks (Not Prevented by the Bridge)

- **Prompt injection**: The bridge authenticates the Gemini connection, but it cannot tell whether a tool call reflects the owner's intent or instructions that Gemini picked up from content it read (repository files, logs, documents, web pages, issue text). Every call that passes `AccessPolicy`, `toolProfile`, and the deny rules is executed. In Task mode no human confirmation sits in between. Limit the blast radius with `workspace-only`, the narrowest `toolProfile` that works, dedicated `git worktree`s for Tasks, and review via the audit log and `/admin?only=change`.
- **Files that run later**: Gemini can write files that other programs execute when the owner runs them, such as `package.json` scripts, build files, CI workflows, or editor settings. Review changes made by Gemini (`git_inspect`, `/admin?only=change`) before you build, test, or commit them.
- **Disclosure to the model provider**: Tool results (file contents, command output, Git history, host metadata) are sent to Gemini and handled under the owner's Google account settings. Deny rules cover well-known credential locations and file patterns only; secrets stored inside ordinary files are transmitted if Gemini reads them.
- **Onward transfer through other connected apps**: Data that Gemini has read through the bridge can be passed to other apps connected to the same Gemini account (for example, email), which the bridge neither sees nor controls.
- **Google account compromise**: Anyone who controls the owner's Google account can use the existing connection. Protect the account with 2-Step Verification, and run `node dist\cli.js pause` or `node dist\cli.js revoke-all` immediately if you suspect misuse.

## Prohibited & Discouraged Configurations

- **NEVER expose the admin port (`18444`) to the public internet.** Only forward the public port (`18443`) through your HTTPS tunnel or reverse proxy. Run `node dist\cli.js doctor` to verify.
- **`workspace-only` + `full` (PowerShell enabled)**: Shell commands run with your OS user privileges and can access files outside configured workspaces. This combination requires explicit opt-in (`allowShellInWorkspaceOnly: true`) and displays a persistent warning banner in `/admin`. Prefer `files-only` or `read-only` when strict workspace isolation is required.
- **Gemini Tasks with `full` or `full-pc`**: Because Gemini Web Task mode executes mutating tools (`write_*`, `edit_*`, `run_powershell`, `start_job`) without a confirmation prompt, avoid combining Tasks with `full` or `full-pc` unless you explicitly accept unattended local command execution and isolate active repositories (e.g., via a dedicated `git worktree`).
- **Host information tools in `workspace-only` mode**: `get_system_info`, `list_processes`, and `list_ports` return host metadata. If you do not want these exposed, add them to `security.disabledTools`.
- **Shared or multi-user PCs**: This bridge assumes the OS user running the bridge is the sole authorized owner.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.
Report security issues privately via [GitHub Security Advisories](https://github.com/yaka-orf/gemini-pc-bridge/security/advisories) with reproduction steps and impact assessment.
