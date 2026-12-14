# Gemini PC Bridge

[![CI](https://github.com/yaka-orf/gemini-pc-bridge/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/yaka-orf/gemini-pc-bridge/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/yaka-orf/gemini-pc-bridge)](https://github.com/yaka-orf/gemini-pc-bridge/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Node.js >= 26](https://img.shields.io/badge/node-%3E%3D26-339933)
![Platform: Windows 10 | 11](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D4)

[日本語 README](README.ja.md) | [Security Policy](SECURITY.md) | [For AI agents (AGENTS.md)](AGENTS.md)

A local Model Context Protocol (MCP) bridge that lets Gemini (Web & Mobile) safely inspect and operate your personal Windows PC over HTTPS with OAuth 2.1 + PKCE.

> [!NOTE]
> This is an independent open-source project. It is not affiliated with, endorsed by, or sponsored by Google. Gemini is a trademark of Google LLC.

## Key Features

- **Loopback-Only Listener Separation**: Always binds exclusively to `127.0.0.1`, separating the public listener (default `:18443`) from the local admin/IPC listener (default `:18444`).
- **Two Exposure Modes**:
  - `public-https`: Works behind Cloudflare Tunnel, Caddy, nginx, or any HTTPS tunnel/reverse proxy. `/admin` stays local-only, and `/authorize` opens only on demand via `node dist\cli.js pair` with a 120-bit one-time pairing code.
  - `tailscale`: Uses Tailscale Funnel for the public listener (6 routes) and Tailscale Serve for the tailnet-only `/authorize` and `/admin` UI.
- **Least-Privilege Defaults (v2)**:
  - Defaults to `workspace-only` + `files-only` (file read/write strictly inside registered workspaces; PowerShell disabled).
  - Opt in to `full` (PowerShell & background jobs) or `full-pc` explicitly when needed.
- **Defense in Depth**: Blocks reads and writes to sensitive credentials (SSH keys, browser profiles, cloud credentials, `.env`, `*.kdbx`, `*.tfvars`, `*.jks`, `*.keystore`, `*.p8`, `credentials.json`, and sensitive files in `dataDir`), with full JSONL audit logging and a `/admin?only=change` mutating-tool filter.

## Risks & Privacy (Read Before Installing)

- **Data sent to Google**: Everything a tool returns (file contents, command output, process lists, Git history) is sent to Gemini and handled under the Gemini terms and privacy settings of your Google account. Register only workspaces whose contents you would be comfortable pasting into Gemini. The deny list blocks well-known credential stores, but it cannot recognize secrets inside ordinary files.
- **Prompt injection**: Gemini may follow instructions hidden in content it reads through the bridge (repository files, logs, downloaded documents, web pages, issue text). Such instructions could make it edit files, run commands, or pass data to other apps connected to Gemini (for example, email). In Chat, read each confirmation prompt before approving a mutating tool; in Task mode there is no prompt at all (see [Calling from Gemini Tasks](#calling-from-gemini-tasks)).
- **Start with least privilege**: Keep `workspace-only` with `files-only` or `read-only`. Enable `full` (PowerShell) or `full-pc` only on purpose, and review mutating calls at `/admin?only=change`.
- **Emergency stop**: `node dist\cli.js pause` blocks all tool calls immediately (`resume` re-enables them), and `node dist\cli.js revoke-all` revokes every connection.

See [SECURITY.md](SECURITY.md) for the full threat model.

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
- Node.js v26+ and Git
- One of the following to give the bridge a public HTTPS URL:
  - an HTTPS tunnel or reverse proxy (Cloudflare Tunnel, Caddy, nginx, …) for `public-https` mode, or
  - Tailscale with Funnel enabled for `tailscale` mode
- Optional: `ripgrep` (`rg`) for faster `search_files`

## Setup

Setup has four steps: **install and initialize → expose the public port (pick one mode) → start the bridge → connect in Gemini Web**.

> [!TIP]
> Asking an AI coding agent to install this for you? Point it to [AGENTS.md](AGENTS.md). It lists which steps the agent may run and which ones you must do yourself, such as copying the client secret into Gemini and the Gemini Web registration.

### Step 1: Install and Initialize

```powershell
git clone https://github.com/yaka-orf/gemini-pc-bridge.git
cd gemini-pc-bridge
npm ci
npm run build
node dist\cli.js init
```

`init` is an interactive wizard. It asks for the following:

| Prompt | What to enter |
|---|---|
| Language | `en` or `ja` |
| Exposure mode | `public-https` (default) or `tailscale` |
| Public HTTPS base URL | The URL Gemini will reach, **without** `/mcp`: e.g. `https://bridge.example.com`, or `https://<node>.<tailnet>.ts.net:8443` in `tailscale` mode |
| Admin tailnet URL (`tailscale` only) | `https://<node>.<tailnet>.ts.net:9443` |
| Allowed Tailscale login (`tailscale` only) | The Tailscale account allowed to approve connections and open `/admin` (e.g. `owner@example.com`) |
| Access mode | `workspace-only` (default) or `full-pc` |
| Workspace folders (`workspace-only` only) | One or more folders. Each workspace is named after its folder (e.g. `D:\src\my-app` → `my-app`) |
| Tool profile | `read-only`, `files-only` (default for `workspace-only`), or `full` |
| Local ports | Public `18443` and admin `18444` by default |

At the end, `init` prints the **MCP Server URL**, **Client ID**, and **Client Secret** for Step 4.

> [!IMPORTANT]
> The client secret is shown **only once**. Store it in a password manager. If you lose it, run `node dist\cli.js setup --rotate-secret` to issue a new one. This revokes all existing connections, so reconnect Gemini with the new secret afterwards.

**Non-interactive setup** (for scripts and AI agents): pass the answers as options instead. The client secret is then saved to `client-secret.txt` in the data directory instead of being printed. Open it when you reach Step 4, paste the secret into Gemini, and delete the file.

```powershell
node dist\cli.js init --non-interactive --mode public-https --public-url https://bridge.example.com --workspace D:\src\my-app
```

Run `node dist\cli.js init --help` for all options (`tailscale` mode also needs `--admin-url` and `--tailscale-login`). If an option is missing or invalid, `init` lists every problem and exits with code `2` without writing anything.

**Data directory**: Configuration, tokens, and audit logs are stored in `%LOCALAPPDATA%\gemini-pc-bridge`. To use another location, set the `GEMINI_PC_BRIDGE_HOME` user environment variable **before** running `init`. All CLI commands and `install-task.ps1` follow it.

```powershell
[Environment]::SetEnvironmentVariable('GEMINI_PC_BRIDGE_HOME', 'D:\BridgeData', 'User')  # future terminals
$env:GEMINI_PC_BRIDGE_HOME = 'D:\BridgeData'                                              # this terminal
```

### Step 2: Expose the Public Port (Pick One)

#### Option A: `public-https` (Cloudflare Tunnel / Caddy / nginx)

Point your HTTPS tunnel or reverse proxy for your public URL (e.g. `https://bridge.example.com`) **only to the public port** (default `http://127.0.0.1:18443`).

> [!CAUTION]
> Never expose the admin port (default `18444`) to the internet. `doctor` in Step 3 checks this.

Whatever you use, make sure that:

- the original `Host` header is forwarded unchanged: the consent page rejects any other host. Cloudflare Tunnel and Caddy do this by default; nginx needs `proxy_set_header Host $http_host;`.
- the hostname is stable. Cloudflare quick tunnels (`*.trycloudflare.com`) get a new URL on every start, which breaks the registered connection.
- no interactive login (such as Cloudflare Access) sits in front of the hostname, because Gemini's servers must reach `/mcp` and `/token` directly.

<details>
<summary>Example: Cloudflare Tunnel (named tunnel)</summary>

```powershell
winget install --id Cloudflare.cloudflared
cloudflared tunnel login
cloudflared tunnel create gemini-pc-bridge
cloudflared tunnel route dns gemini-pc-bridge bridge.example.com
```

`tunnel create` prints the tunnel ID and writes its credentials file. Then create `%USERPROFILE%\.cloudflared\config.yml`:

```yaml
tunnel: <tunnel-id>
credentials-file: C:\Users\<you>\.cloudflared\<tunnel-id>.json
ingress:
  - hostname: bridge.example.com
    service: http://127.0.0.1:18443
  - service: http_status:404
```

Start it with `cloudflared tunnel run gemini-pc-bridge`. To keep it running in the background, see Cloudflare's documentation on running `cloudflared` as a Windows service.

</details>

<details>
<summary>Example: Caddy</summary>

```text
bridge.example.com {
	reverse_proxy 127.0.0.1:18443
}
```

Caddy obtains the certificate automatically. This requires the domain's DNS record to point to this network and inbound ports 80 and 443 to reach this PC (for example, through router port forwarding).

</details>

<details>
<summary>Example: nginx</summary>

Inside a `server` block that terminates TLS for `bridge.example.com`:

```nginx
location / {
    proxy_pass http://127.0.0.1:18443;
    proxy_set_header Host $http_host;
}
```

</details>

#### Option B: `tailscale`

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\expose.ps1
```

This configures Tailscale Funnel (`:8443` → `127.0.0.1:18443`, reachable from the internet) and Tailscale Serve (`:9443` → `127.0.0.1:18444`, tailnet only). The first time you use Funnel, Tailscale asks you to allow it in the admin console. The script assumes the default local ports; if you changed them in `init`, run the `tailscale funnel` / `tailscale serve` commands with your ports instead. To stop exposing, run the same command with `-Off`.

### Step 3: Start the Bridge

Register it as a background task that starts now and at every logon (no admin rights required):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-task.ps1
```

> [!NOTE]
> Windows blocks running `.ps1` files directly under its default execution policy, so the commands above use `-ExecutionPolicy Bypass`, which applies to that single command only. To remove the task later, run the same command with `-Uninstall`.

To try the bridge without autostart instead, run `node dist\cli.js serve` in a separate terminal and keep that terminal open: `serve` runs in the foreground. Run the remaining commands in another terminal.

Then check the bridge:

```powershell
node dist\cli.js status
node dist\cli.js doctor
```

`status` should show both local ports as running. `doctor` exits with code `1` if any check is `FAIL`; a `WARN` for `ripgrep` is harmless. The `metadata` and `exposure` checks request your public URL, so your tunnel (or Funnel) must already be up.

### Step 4: Connect in Gemini Web

*(Screenshots show the Japanese Gemini Web UI; the layout and field order are identical in English.)*

1. **`public-https` mode only**: right before connecting, open a pairing window on your PC and note the 24-character pairing code. Finish the steps below while the window is open (default 10 minutes, max 30).

   ```powershell
   node dist\cli.js pair 10
   ```

2. Open **Customize → Connected apps** in Gemini Web and click **+ Custom** in the top-right corner.

   <img src="docs/images/gemini-connected-apps.png" alt="Gemini Web Connected apps screen with the + Custom button" width="520">

3. In the **Connect to MCP server** dialog, expand **More settings**, fill in the values printed by `init`, and click **Next**:
   - **MCP server URL**: the `MCP Server URL` (ends with `/mcp`, e.g. `https://bridge.example.com/mcp`)
   - **Client ID**: the `Client ID`
   - **Client Secret**: the `Client Secret` (after `init --non-interactive`, copy it from `client-secret.txt` in the data directory, then delete that file)

   <img src="docs/images/gemini-mcp-connect.png" alt="Gemini Web Connect to MCP server dialog with URL, Client ID, and Client Secret fields" width="420">

4. Approve the consent page:
   - `public-https` mode: enter the pairing code from item 1 and approve.
   - `tailscale` mode: click **Approve** in a browser on your tailnet, signed in to Tailscale as the allowed login.
5. Back in Gemini Web, review the app name and synced tool list in the **Save custom app** dialog, then click **Connect**. The tool count depends on your settings: the default `workspace-only` + `files-only` shows 17 tools; the screenshot shows all 21 (`full-pc` + `full`).

   <img src="docs/images/gemini-save-custom-app.png" alt="Gemini Web Save custom app dialog showing synced tools and the Connect button" width="520">

6. Whenever you change `toolProfile` or upgrade the bridge later, resync the tool list in **Connected apps** and open a **new chat or new task** so Gemini picks up the updated schema.

**Admin UI**: monitor activity, filter mutating calls (`/admin?only=change`), pause/resume, and revoke connections at `http://127.0.0.1:18444/admin` (`public-https`, this PC only) or `https://<node>.<tailnet>.ts.net:9443/admin` (`tailscale`, tailnet only).

## Recommended Gemini Custom Instructions

Optional, but adding a short operating guide to Gemini's custom instructions significantly reduces redundant tool calls, Windows PowerShell 5.1 syntax errors, and unintended Git operations.

1. Open **Personal intelligence → Instructions for Gemini** in Gemini Web settings.

   <img src="docs/images/gemini-custom-instructions.png" alt="Gemini Web Personal intelligence settings showing Instructions for Gemini" width="480">

2. Copy and add the template below (replacing the connection name if you customized it).

<details>
<summary>Copy-paste template for Gemini Custom Instructions (English)</summary>

```text
[Before working]
- When operating a local repository via Gemini PC Bridge, start with inspect_workspace to load git status, recent commits, top-level files, AGENTS.md (and CLAUDE.md if present), and active jobs in one call, and follow repository rules.
- Never delete or overwrite pre-existing uncommitted changes you did not make; report them instead.
- Never guess local code or Git state; verify with tools first. Do not edit files during Q&A, research, design, or review.

[Batching & 60-second timeout discipline]
- Batch multi-file edits with edit_text_files and multi-file creates/overwrites with write_text_files.
- Prefer list_directory (paths / maxDepth) for directory trees, read_text_files (root + namePatterns/excludePatterns) for bulk source reading, read_text_file (tailLines) for large logs, and query_sqlite for read-only SQLite inspection.
- Use Windows PowerShell 5.1 syntax (no `&&`; use `; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }` to fail fast).
- Gemini Web enforces a 60-second per-call MCP timeout: for commands that may exceed ~50 s, use start_job (waitSec up to 50) with list_jobs and get_job (offset, filterRegex, or headChars). Poll get_job at most twice per turn; if still running, report the jobId and partial output and stop the turn.

[Do not]
- Never run git push, reset, clean, force checkout, commit, or global installs without explicit owner approval.
- Never bypass read restrictions via PowerShell or other tools.
- Never restart the bridge itself (it cuts off active calls/jobs); ask the owner to restart it.

[Verification & handoff]
- After editing code, run relevant tests, typecheck, and build, and read the output to confirm results. Stop after 3 failed attempts on the same error and report hypotheses + logs.
- Before finishing, inspect final changes with git_inspect and report a concise summary of changes, verification results (including skipped/failed checks), any remaining jobId, and open items.
```

</details>

## How to Use

### Calling from Gemini Chat

Type `@` in the chat composer and pick your registered connection (e.g., `@Gemini PC Bridge`), or prefix your message with `@<connection name>`. Read-only tools (14) run without prompting; mutating tools (7) show a confirmation prompt in Chat.

```text
@Gemini PC Bridge
Run inspect_workspace on my-app and summarize the branch, uncommitted changes, and last 5 commits (do not edit any files).
```

```text
@Gemini PC Bridge
Use search_files under my-app/src to find all TODO comments and list them by file.
```

### Calling from Gemini Tasks

Always prefix task prompts with `@<your connection name>` so Gemini invokes the bridge instead of falling back to Google Drive.

> [!WARNING]
> In Gemini Web **Task mode**, mutating tools (`destructiveHint: true`) execute **without a confirmation prompt**. When using Tasks for autonomous development, keep `workspace-only` enabled, isolate the target repository in a dedicated `git worktree`, and review mutating activity afterward at `/admin?only=change`.

```text
@Gemini PC Bridge
(Read-only monitoring task example)
Run inspect_workspace on my-app and report active jobs, uncommitted changes, and any recent log errors. Do not edit files or run shell commands.
```

```text
@Gemini PC Bridge
(Isolated autonomous dev task example)
Inspect my-app-task with inspect_workspace, follow AGENTS.md, fix issue XXX, and run tests and typecheck. Report changed files, verification results, and open items without committing or pushing.
```

### Available Tools (21)

| Category | Count | Tools |
|---|---|---|
| Read-only (`readOnlyHint`) | 14 | `inspect_workspace`, `list_directory`, `read_text_file`, `read_text_files`, `read_image_file`, `search_files`, `git_inspect`, `query_sqlite`, `list_jobs`, `get_job`, `list_skills`, `get_system_info`, `list_processes`, `list_ports` |
| Mutating (`destructiveHint`) | 7 | `write_text_file`, `write_text_files`, `edit_text_file`, `edit_text_files`, `run_powershell`, `start_job`, `stop_job` |

## CLI Commands

| Command | Description |
|---|---|
| `init [--non-interactive …]` | Interactive setup wizard, or non-interactive setup with options (`init --help`); creates v2 `config.json` |
| `serve [--data-dir <path>]` | Run the bridge in the foreground |
| `doctor` | 7-point diagnostics (Node, config, ACL, ports, metadata, exposure, `rg`) |
| `pair [minutes]` | Open `public-https` `/authorize` with a 120-bit pairing code (1–30 min) |
| `status` / `pause` / `resume` | Inspect status, or pause/resume all tool calls |
| `connections` / `revoke <id>` / `revoke-all` | List or revoke active OAuth connections |
| `setup --rotate-secret` | Issue a new client secret (revokes all connections) |
| `workspace list` / `workspace add <name> <path> [--description <text>]` / `workspace remove <name>` | Manage registered workspaces |
| `migrate` | Back up v1 `config.json` to `config.json.v1.bak` and convert to v2 |

## Configuration

Settings are stored in `config.json` in the data directory (`%LOCALAPPDATA%\gemini-pc-bridge` by default, or `GEMINI_PC_BRIDGE_HOME`). `init` creates the file. For settings the wizard does not cover, edit it in a text editor, [restart the bridge](#restart), and run `node dist\cli.js doctor`; its `config` check validates the file. Changes made with `workspace add` / `workspace remove` take effect without a restart.

| Key | Description |
|---|---|
| `security.accessMode` | `workspace-only` (file tools limited to registered workspaces) or `full-pc` |
| `security.toolProfile` | `read-only` (14 read-only tools), `files-only` (+ 4 file write/edit tools), or `full` (+ `run_powershell`, `start_job`, `stop_job`) |
| `security.allowShellInWorkspaceOnly` | Must be `true` to combine `workspace-only` with `full` (shell commands can still reach outside workspaces) |
| `security.disabledTools` | Tool names to hide, e.g. `["get_system_info", "list_processes", "list_ports"]`. `init` adds `list_skills` in `workspace-only` mode |
| `security.extraDeniedPaths` | Extra absolute paths to block for reads and writes |
| `security.extraDeniedPatterns` | Extra file-name patterns to block (`*` and `?`, case-insensitive, no path separators, up to 100), e.g. `["*.pem", "secrets.*"]` |
| `features.skillDirs` | Extra folders for `list_skills` (must be inside a workspace in `workspace-only` mode) |
| `auditRetentionDays` | Days to keep audit logs |
| `locale` | `en` or `ja` for CLI output and web pages |
| `exposure.*` | Mode, public/admin URLs, and local ports. If you change these, also update your tunnel or Funnel and reconnect Gemini |

Do not edit `clientId`, `clientSecretHash`, `schemaVersion`, or `dataDir`. Use `setup --rotate-secret` for a new secret. After changing `toolProfile` or `disabledTools`, resync the tool list in Gemini and start a new chat.

## Operations

### Restart

With autostart (Step 3):

```powershell
Stop-ScheduledTask GeminiPcBridge
Start-Sleep -Seconds 5
Start-ScheduledTask GeminiPcBridge
node dist\cli.js status
```

With a foreground `serve`, press `Ctrl+C` in its terminal and run `node dist\cli.js serve` again. Restarting cuts off tool calls and jobs that are running.

### Update

The autostart task also retries every minute, so disable it while updating:

```powershell
Disable-ScheduledTask GeminiPcBridge
Stop-ScheduledTask GeminiPcBridge
git pull
npm ci
npm run build
Enable-ScheduledTask GeminiPcBridge
Start-ScheduledTask GeminiPcBridge
node dist\cli.js doctor
```

Check the [release notes](https://github.com/yaka-orf/gemini-pc-bridge/releases). If tool definitions changed, resync the tool list in Gemini and start a new chat.

### Uninstall

1. Revoke all connections and remove autostart (and, in `tailscale` mode, the Funnel/Serve settings):

   ```powershell
   node dist\cli.js revoke-all
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-task.ps1 -Uninstall
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\expose.ps1 -Off   # tailscale mode only
   ```

2. In `public-https` mode, remove the tunnel or proxy route you created for the bridge.
3. In Gemini Web, remove the custom app under **Customize → Connected apps**.
4. Delete the data directory. This **permanently** deletes the configuration, tokens, and audit logs. Then remove the environment variable if you set it, and delete the cloned folder.

   ```powershell
   Remove-Item -Recurse -Force "$env:LOCALAPPDATA\gemini-pc-bridge"                 # or your GEMINI_PC_BRIDGE_HOME
   [Environment]::SetEnvironmentVariable('GEMINI_PC_BRIDGE_HOME', $null, 'User')   # only if you set it
   ```

## Troubleshooting

Run `node dist\cli.js status` and `node dist\cli.js doctor` first. If the bridge does not start, look for a `failed to start:` line in `bridge.log` in the data directory.

| Symptom | Cause and fix |
|---|---|
| `running scripts is disabled on this system` | Run the script with `powershell -NoProfile -ExecutionPolicy Bypass -File <script>`. |
| `Not configured yet. Run node dist\cli.js init first (<dir>)`, or `install-task.ps1` reports `Configuration not found` | The command reads a different data directory from the one you initialized. Set `GEMINI_PC_BRIDGE_HOME` to the directory that holds `config.json` ([Step 1](#step-1-install-and-initialize)), or run `init`. |
| `status` shows a port as `(stopped)` | The bridge is not running. Check `bridge.log`. To see which process holds a port, run `Get-NetTCPConnection -LocalPort 18443 -State Listen`. |
| `pair`: `Bridge is not running.` | Start the bridge first ([Step 3](#step-3-start-the-bridge)). |
| `pair`: `Pairing is not used in tailscale mode` | Expected: in `tailscale` mode, approve the consent page from your tailnet instead. |
| `doctor` `config` FAIL | `config.json` failed validation; the detail names the field. Fix it and restart. |
| `doctor` `acl` FAIL (`broad Allow ACE detected`) | The data directory is readable by Everyone or Users. Restrict it with the command below. |
| `doctor` `metadata` FAIL | The public URL does not reach the bridge. Check that the tunnel or Funnel is running and forwards to the public port, and that `exposure.publicBaseUrl` is that URL. |
| `doctor` `exposure` FAIL | The admin UI is reachable from the internet. Forward only the public port (`18443`). In `tailscale` mode, run `expose.ps1 -Off` and then `expose.ps1` again. |
| Consent page: `Pairing Window Closed` | No pairing window is open. Run `node dist\cli.js pair 10` and start the connection again from Gemini. |
| Consent page: `Pairing Invalidated` | The code was entered wrong too many times. Run `pair` again for a new code. |
| Consent page: `Request from an unauthorized host.` | Your proxy changes the `Host` header. Forward the original host ([Step 2](#option-a-public-https-cloudflare-tunnel--caddy--nginx)). |
| Consent page: `Invalid client ID or redirect URI.` | The Client ID entered in Gemini does not match. Re-enter it; if you no longer have the credentials, run `setup --rotate-secret`, which prints them again with a new secret. |
| Consent page: `only available over your tailnet` | In `tailscale` mode, open it on a device in your tailnet, signed in as the allowed Tailscale login. |
| Tool calls fail with `The bridge is paused by the PC owner` | Run `node dist\cli.js resume`, or resume from `/admin`. |

To restrict the data directory ACL to your account and `SYSTEM` (what `init` does):

```powershell
$dir = if ($env:GEMINI_PC_BRIDGE_HOME) { $env:GEMINI_PC_BRIDGE_HOME } else { "$env:LOCALAPPDATA\gemini-pc-bridge" }
icacls $dir /inheritance:r /remove '*S-1-1-0' /remove '*S-1-5-32-545' /grant:r "${env:USERNAME}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F'
```

## Known Gemini Web Constraints (Observed)

- **60-second tool timeout**: Gemini Web enforces a ~60 s timeout per MCP tool call. Use `start_job` (`waitSec: 50`) with `list_jobs` and `get_job` for longer commands.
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
