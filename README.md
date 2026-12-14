# Gemini PC Bridge

[日本語 README](README.ja.md) | [Security Policy](SECURITY.md)

A local Model Context Protocol (MCP) bridge that lets Gemini (Web & Mobile) safely inspect and operate your personal Windows PC over HTTPS with OAuth 2.1 + PKCE.

## Key Features

- **Loopback-Only Listener Separation**: Always binds exclusively to `127.0.0.1`, separating the public listener (default `:18443`) from the local admin/IPC listener (default `:18444`).
- **Two Exposure Modes**:
  - `public-https`: Works behind Cloudflare Tunnel, Caddy, nginx, or any HTTPS tunnel/reverse proxy. `/admin` stays local-only, and `/authorize` opens only on demand via `gemini-pc-bridge pair` with a 120-bit one-time pairing code.
  - `tailscale`: Uses Tailscale Funnel for the public listener (6 routes) and Tailscale Serve for the tailnet-only `/authorize` and `/admin` UI.
- **Least-Privilege Defaults (v2)**:
  - Defaults to `workspace-only` + `files-only` (file read/write strictly inside registered workspaces; PowerShell disabled).
  - Opt in to `full` (PowerShell & background jobs) or `full-pc` explicitly when needed.
- **Defense in Depth**: Blocks reads and writes to sensitive credentials (SSH keys, browser profiles, cloud credentials, `.env`, `*.kdbx`, `*.tfvars`, `*.jks`, `*.keystore`, `*.p8`, `credentials.json`, and sensitive files in `dataDir`), with full JSONL audit logging.

## Architecture

```text
[public-https mode]
Gemini Web ──HTTPS──▶ Cloudflare Tunnel / Caddy / nginx ──▶ 127.0.0.1:18443 (MCP, OAuth, /authorize [pair only])
Owner Browser / CLI ───────────────────────────────────────▶ 127.0.0.1:18444 (/admin, /internal/*)

[tailscale mode]
Gemini Web ──HTTPS──▶ Tailscale Funnel (:8443) ───────────▶ 127.0.0.1:18443 (MCP & OAuth only, 6 routes)
Owner Device ──tailnet▶ Tailscale Serve (:9443) ──────────▶ 127.0.0.1:18444 (/authorize, /admin)
```

## Requirements

- Windows 10 / 11
- Node.js v26+
- Optional: `ripgrep` (`rg`) for faster `search_files`

## Quick Start

```powershell
git clone https://github.com/yaka-orf/gemini-pc-bridge.git
cd gemini-pc-bridge
npm ci
npm run build
node dist\cli.js init
```

The interactive wizard configures your language (`en`/`ja`), exposure mode, public HTTPS URL, workspaces, tool profile, and local ports, then prints your Client ID and one-time Client Secret.

### 1. `public-https` Setup (Cloudflare Tunnel / Caddy / nginx)

1. Point your HTTPS tunnel or reverse proxy **only to the public port** (default `http://127.0.0.1:18443`) for your public URL (e.g., `https://bridge.example.com`).
   - **Important**: Never expose the admin port (default `18444`) to the public internet.
2. Start the bridge:
   ```powershell
   node dist\cli.js serve
   ```
3. Verify your configuration and exposure:
   ```powershell
   node dist\cli.js doctor
   ```
4. When connecting Gemini, open a temporary pairing window on your PC (default 10 min, max 30 min):
   ```powershell
   node dist\cli.js pair 10
   ```
5. Register `https://bridge.example.com/mcp`, Client ID, and Client Secret in Gemini Web (**Settings → Connected apps / Extensions → Custom MCP**), then enter the 24-character pairing code on the consent screen.
6. Open `http://127.0.0.1:18444/admin` locally to monitor activity, pause/resume, or revoke connections.

### 2. `tailscale` Setup

1. Configure Tailscale Funnel (`:8443` → `127.0.0.1:18443`) and Tailscale Serve (`:9443` → `127.0.0.1:18444`), e.g. with `.\scripts\expose.ps1`.
2. Start the bridge (`node dist\cli.js serve`) and run `node dist\cli.js doctor` to verify the admin port is not exposed via Funnel.
3. Register `https://<node>.<tailnet>.ts.net:8443/mcp` in Gemini Web and approve the consent prompt over your tailnet (`https://<node>.<tailnet>.ts.net:9443/authorize`).

### 3. Background Autostart (Windows Task Scheduler, No Admin Required)

```powershell
.\scripts\install-task.ps1
# Or with a custom data directory:
.\scripts\install-task.ps1 -DataDir "D:\BridgeData"
# To uninstall:
.\scripts\install-task.ps1 -Uninstall
```

## CLI Commands

| Command | Description |
|---|---|
| `init` | Interactive setup wizard (creates v2 `config.json`) |
| `serve [--data-dir <path>]` | Run the bridge in the foreground |
| `doctor` | 7-point diagnostics (Node, config, ACL, ports, metadata, exposure, `rg`) |
| `pair [minutes]` | Open `public-https` `/authorize` with a 120-bit pairing code (1–30 min) |
| `status` / `pause` / `resume` | Inspect status, or pause/resume all tool calls |
| `connections` / `revoke <id>` / `revoke-all` | List or revoke active OAuth connections |
| `workspace list\|add\|remove` | Manage registered workspaces |
| `migrate` | Back up v1 `config.json` to `config.json.v1.bak` and convert to v2 |

## Known Gemini Web Constraints (Observed)

- **60-second tool timeout**: Gemini Web enforces a ~60 s timeout per MCP tool call. Use `start_job` (`waitSec: 50`) and `get_job` for longer commands.
- **Inline images not rendered**: Image content returned by MCP tools may not render inline in Gemini Web; pair visual checks with text summaries.
- **New chat required after tool resync**: After changing `toolProfile` or re-authorizing, start a new Gemini chat for updated tool definitions to take effect.
- **Explicit `@` mention in Gemini Tasks**: Prefix task prompts with `@<your connection name>` to ensure Gemini invokes the bridge reliably.
- **No confirmation prompt in Gemini Tasks (mutating tools)**: While Gemini Web Chat prompts before executing mutating tools (`destructiveHint: true`), Gemini Web **Task mode** executes them **without confirmation** (observed 2026-12-14), and MCP requests do not distinguish Chat from Task. Keep `workspace-only` and `files-only` (or `read-only`) unless you intend unattended execution, and isolate repositories with a dedicated `git worktree` when developing via Tasks.

## Development

```powershell
npm run typecheck
npm run build
npm test
```

## License

[MIT License](LICENSE)
