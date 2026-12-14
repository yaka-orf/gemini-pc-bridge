# AGENTS.md

Instructions for AI coding agents working with this repository. There are two parts:

- [Part 1: Installing Gemini PC Bridge for a user](#part-1-installing-gemini-pc-bridge-for-a-user)
- [Part 2: Developing this repository](#part-2-developing-this-repository)

The human you work for is called **the owner** below. Gemini PC Bridge gives Gemini (a remote AI service) access to the owner's Windows PC, so every choice that widens that access is the owner's decision, not yours.

## Part 1: Installing Gemini PC Bridge for a user

Read [README.md](README.md) (Setup, Risks & Privacy, Troubleshooting) before you start. This part tells you which steps you may run and which ones only the owner can do.

### Ground rules

- **Keep secrets out of your transcript.** Never print, read aloud, copy, log, or commit the client secret, a pairing code, or the contents of the data directory (`config.json`, `config.json.v1.bak`, `tokens.json`, `state.json`, `runtime.token`, `client-secret.txt`). Run `init` only with `--non-interactive`, which saves the client secret to `client-secret.txt` instead of printing it, and never open that file. The owner runs `pair` themselves.
- **Never expose the admin port** (default `18444`) to the internet. Forward only the public port (default `18443`).
- **Least privilege by default.** Use `workspace-only` with `files-only` or `read-only`. Choose `full-pc`, the `full` tool profile, or `allowShellInWorkspaceOnly` only if the owner explicitly asks for it after reading the risks.
- **Do not loosen protections to make something work.** Do not edit deny rules, ACLs, or `clientSecretHash` by hand.
- **Ask before changing anything outside this repository**: installing software, creating a tunnel, changing DNS, or changing Tailscale settings.
- **Do not stop `node.exe` by name.** Other Node.js programs may be running. Stop the bridge through its scheduled task (`GeminiPcBridge`), or with `Ctrl+C` for a foreground `serve`.
- Run PowerShell scripts with `powershell -NoProfile -ExecutionPolicy Bypass -File <script>`. The default execution policy blocks them otherwise.

### Decisions to get from the owner first

Ask for all of these before running anything that changes the system. Point the owner to the README's **Risks & Privacy** section.

1. **Exposure mode**: `public-https` (they have a domain plus Cloudflare Tunnel, Caddy, or nginx) or `tailscale` (a Tailscale account with Funnel).
2. **Public HTTPS URL**: e.g. `https://bridge.example.com`. In `tailscale` mode, it is `https://<node>.<tailnet>.ts.net:8443`, the admin URL is `https://<node>.<tailnet>.ts.net:9443`, and you also need the allowed Tailscale login.
3. **Workspace folders** that Gemini may access.
4. **Tool profile**: recommend `files-only` (the default) or `read-only`.
5. **Autostart at logon**: yes or no.
6. **Data directory**: the default `%LOCALAPPDATA%\gemini-pc-bridge`, or a custom one (set through `GEMINI_PC_BRIDGE_HOME`).

### Who does what

| Step | Who | What |
|---|---|---|
| Check prerequisites | Agent | `node --version` (must be v26 or later), `git --version`, `tailscale version` or `cloudflared --version`, optionally `rg --version` |
| Install missing prerequisites | Agent, after the owner approves | `winget install --id OpenJS.NodeJS.LTS` (confirm it is v26+), `Git.Git`, `tailscale.tailscale`, `Cloudflare.cloudflared`, `BurntSushi.ripgrep.MSVC` |
| Clone and build | Agent | See the commands below |
| Set `GEMINI_PC_BRIDGE_HOME` (custom data directory only) | Agent | Before `init`; see README Step 1 |
| Run `node dist\cli.js init --non-interactive …` | Agent | Use the values you agreed on (`init --help` lists the options). Exit code `2` means invalid options and nothing was written. Never run `init` without `--non-interactive`: the wizard prints the secret |
| Copy the client secret into Gemini | **Owner** | Opens `client-secret.txt` in the data directory during Gemini Web registration, then deletes it |
| Expose, `tailscale` mode | Agent runs `scripts\expose.ps1`; **owner** allows Funnel in the Tailscale admin console if asked | README Step 2, Option B |
| Expose, `public-https` mode | **Owner** signs in to Cloudflare or sets up the proxy; agent may write the config files with approval | README Step 2, Option A |
| Start (autostart) | Agent | `scripts\install-task.ps1` |
| Verify | Agent | `status` and `doctor` (see success criteria) |
| Open a pairing window (`public-https` only) | **Owner** | `node dist\cli.js pair 10`, right before registering |
| Register in Gemini Web | **Owner** | README Step 4 |
| Confirm the connection | Agent | `node dist\cli.js connections` lists a connection |

### Commands the agent runs

```powershell
git clone https://github.com/yaka-orf/gemini-pc-bridge.git
cd gemini-pc-bridge
npm ci
npm run build
node dist\cli.js init --non-interactive --mode public-https --public-url https://bridge.example.com --workspace D:\src\my-app   # use the agreed values
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\expose.ps1        # tailscale mode only
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-task.ps1  # if the owner wants autostart
node dist\cli.js status
node dist\cli.js doctor
```

If the owner does not want autostart, `node dist\cli.js serve` runs in the foreground and does not return. Start it in a separate terminal or as a background process, and keep it running.

### Success criteria

- `node dist\cli.js status` shows both local ports as running (`(running)` in English, `(起動中)` in Japanese).
- `node dist\cli.js doctor` exits with code `0`. A `FAIL` line means stop and follow the README's **Troubleshooting** section. A `WARN` for `ripgrep` is harmless, and an `exposure` `WARN` is expected while a pairing window is open.
- After the owner registers in Gemini Web, `node dist\cli.js connections` lists at least one connection.

You cannot check the Gemini Web side yourself. Ask the owner to confirm that the tool list appeared in the **Save custom app** dialog.

### Report to the owner

When you finish, report:

- the exposure mode, access mode, tool profile, and registered workspaces;
- the admin UI URL (`http://127.0.0.1:18444/admin` in `public-https` mode, or the tailnet `:9443/admin` URL in `tailscale` mode);
- whether autostart is registered;
- the `doctor` result, including any `WARN` lines;
- the steps the owner still has to do (`pair` in `public-https` mode, Gemini Web registration with the secret from `client-secret.txt`, then deleting that file);
- how to stop it: `node dist\cli.js pause` (all tool calls), `node dist\cli.js revoke-all` (all connections), and the README's **Uninstall** section.

## Part 2: Developing this repository

- **Stack**: Node.js 26+, TypeScript (ESM), Express 5, `@modelcontextprotocol/sdk`, zod, Vitest. Windows only.
- **Checks**: `npm run typecheck`, `npm run build`, and `npm test` must all pass. CI runs them on `windows-latest`.
- **Tests first**: for a bug fix or a feature, write a failing test before the implementation.
- **No new npm dependencies** without the maintainer's agreement.
- **Security invariants**: listeners bind to `127.0.0.1` only; the public listener's route sets stay fixed (see [SECURITY.md](SECURITY.md)); mutating tools never get `readOnlyHint`. Do not change the expectations in `tests/security/invariants.test.ts` to make a change pass.
- **This is a public repository.** Never commit personal paths, host names, e-mail addresses, real logs, or secrets. Use placeholders such as `D:\src\my-app`, `bridge.example.com`, and `owner@example.com`.
- **User-facing strings** go in both `src/i18n/en.ts` and `src/i18n/ja.ts` (a test checks that the keys match). Keep `README.md` and `README.ja.md` in sync.
- **PowerShell scripts** (`scripts/*.ps1`) are saved as UTF-8 with BOM so that Windows PowerShell 5.1 reads them correctly.
- **Vitest on Windows**: run it from a working directory with an uppercase drive letter (`D:\...`, not `d:\...`); a lowercase drive letter breaks path comparisons in some tests.
- **Tool definition changes** (names, descriptions, schemas) require users to resync the tool list in Gemini. Say so in the release notes.
