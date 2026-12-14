# Gemini PC Bridge

[English README](README.md) | [Security Policy](SECURITY.md)

Windows PC を Gemini（Web 版・スマホ版）のチャットやタスクから安全に操作するためのローカル MCP（Model Context Protocol）ブリッジです。

## 主な特徴

- 常にローカルの `127.0.0.1` のみで待ち受け、公開側（既定 `:18443`）と管理側（既定 `:18444`）のリスナーを分離します。
- 2 つの公開方式
  - `public-https`: Cloudflare Tunnel / Caddy / nginx などの HTTPS トンネル・リバースプロキシ経由。`/admin` はローカル専用で、`gemini-pc-bridge pair` の実行中のみ 120 bit ワンタイムコードで `/authorize` を開放します。
  - `tailscale`: Tailscale Funnel（公開側）＋ Tailscale Serve（tailnet 内専用の管理・同意画面）。
- 最小権限の既定設定（v2）
  - 既定は `workspace-only` + `files-only`（登録ワークスペース配下のファイル操作のみ、シェル無効）。
  - 必要に応じて `full`（PowerShell / バックグラウンドジョブ有効）や `full-pc` を明示的に選択できます。
- 多層防御として、SSH 鍵・ブラウザプロファイル・クラウド資格情報・`.env`・データディレクトリ内の保護対象ファイルへの読み書きを一律に拒否し、全操作を JSONL 監査ログに記録します。

## 構成図

```text
[public-https モード]
Gemini Web ──HTTPS──▶ Cloudflare Tunnel / Caddy / nginx ──▶ 127.0.0.1:18443 (MCP, OAuth, /authorize [pair 時のみ])
持ち主のブラウザ / CLI ────────────────────────────────────▶ 127.0.0.1:18444 (/admin, /internal/*)

[tailscale モード]
Gemini Web ──HTTPS──▶ Tailscale Funnel (:8443) ───────────▶ 127.0.0.1:18443 (MCP, OAuth のみ 6 ルート)
持ち主の端末 ──tailnet▶ Tailscale Serve (:9443) ──────────▶ 127.0.0.1:18444 (/authorize, /admin)
```

## 動作要件

- Windows 10 / 11
- Node.js v26 以上
- 任意: `ripgrep` (`rg`)（`search_files` の高速化に使用）

## 導入手順

```powershell
git clone https://github.com/yaka-orf/gemini-pc-bridge.git
cd gemini-pc-bridge
npm ci
npm run build
node dist\cli.js init
```

対話ウィザードが言語（`en`/`ja`）、公開方式、公開 URL、ワークスペース、ツールプロファイル、ローカルポートを設定し、クライアント ID とシークレット（1 回のみ表示）を発行します。

### 1. `public-https` モードでの導入

1. Cloudflare Tunnel / Caddy / nginx などの HTTPS トンネルまたはリバースプロキシで **公開ポート（既定 `http://127.0.0.1:18443`）のみ** を公開 URL（例: `https://bridge.example.com`）へ転送します。
   - **重要**: 管理ポート（既定 `18444`）は絶対にインターネットへ公開しないでください。
2. ブリッジを起動します。
   ```powershell
   node dist\cli.js serve
   ```
3. 自己診断を実行して公開設定を確認します。
   ```powershell
   node dist\cli.js doctor
   ```
4. Gemini との初回接続時に PC 上でペアリング枠を開きます（既定 10 分、最大 30 分）。
   ```powershell
   node dist\cli.js pair 10
   ```
5. Gemini Web の「カスタマイズ → 連携サービス → ＋カスタム」で MCP URL（`https://bridge.example.com/mcp`）・クライアント ID・クライアント シークレットを登録し、表示された 24 文字のペアリングコードを同意画面で入力して承認します。
6. 管理画面はローカルブラウザから `http://127.0.0.1:18444/admin` を開きます。

### 2. `tailscale` モードでの導入

1. Tailscale Funnel（`:8443` → `127.0.0.1:18443`）と Tailscale Serve（`:9443` → `127.0.0.1:18444`）を構成します（`.\scripts\expose.ps1` 利用可）。
2. `node dist\cli.js serve` で起動し、`node dist\cli.js doctor` で管理ポートが Funnel へ誤公開されていないことを確認します。
3. Gemini Web へ `https://<node>.<tailnet>.ts.net:8443/mcp` を登録し、tailnet 内のブラウザで `https://<node>.<tailnet>.ts.net:9443/authorize` を承認します。

### 3. タスクスケジューラへの常駐登録

管理者権限は不要です。

```powershell
.\scripts\install-task.ps1
# データディレクトリを明示指定する場合:
.\scripts\install-task.ps1 -DataDir "D:\BridgeData"
# 解除する場合:
.\scripts\install-task.ps1 -Uninstall
```

## 主な CLI コマンド

| コマンド | 説明 |
|---|---|
| `init` | 対話式セットアップウィザード（v2 `config.json` 生成） |
| `serve [--data-dir <path>]` | ブリッジをフォアグラウンド起動 |
| `doctor` | Node・設定・ACL・ポート・メタデータ・誤公開・`rg` の 7 項目診断 |
| `pair [minutes]` | `public-https` モードで `/authorize` を一時開放し 120 bit コードを発行（1〜30 分） |
| `status` / `pause` / `resume` | 稼働状態確認・全ツール呼び出しの一時停止 / 再開 |
| `connections` / `revoke <id>` / `revoke-all` | 有効な OAuth 接続の一覧・個別失効・全失効 |
| `workspace list\|add\|remove` | ワークスペースの管理 |
| `migrate` | v1 `config.json` を `config.json.v1.bak` へバックアップして v2 へ変換 |

## Gemini Web 連携時の既知の制約

実測で確認された制約です。

- Gemini Web の 1 回の MCP ツール呼び出しには約 60 秒のタイムアウト上限があります。長時間コマンドは `start_job`（`waitSec: 50`）と `get_job` で分割実行してください。
- ツール結果の画像はチャット画面に直接描画されない場合があるため、テキスト要約やログ出力を併用してください。
- ツールプロファイル変更・再接続・ツール再同期のあとは、既存チャットではなく新しいチャットから接続し直してください。
- Gemini タスクから確実に呼び出すには、プロンプト先頭で `@<登録した接続名>` を明示してください。
- Gemini Web のチャットでは変更系ツール（`destructiveHint: true`）の実行前に確認画面が出ますが、タスク（Task）モードでは確認なしで自動実行されます（2026-12-14 実測）。MCP プロトコル上でブリッジ側からチャットとタスクを区別できないため、タスク利用時は `workspace-only` や `files-only`（または `read-only`）を基本とし、開発用途では専用の `git worktree` で作業対象を分離してください。

## 開発・テスト

```powershell
npm run typecheck
npm run build
npm test
```

## ライセンス

[MIT License](LICENSE)
