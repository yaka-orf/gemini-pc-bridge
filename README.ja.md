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

### 1. `public-https` モードでの公開と起動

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
4. Gemini との初回接続前に、PC 上でペアリング枠を開きます（既定 10 分、最大 30 分）。表示された 24 文字のペアリングコードを控えておきます。
   ```powershell
   node dist\cli.js pair 10
   ```
5. 下記の「3. Gemini Web での MCP サーバー登録」を実行します。
6. 管理画面はローカルブラウザから `http://127.0.0.1:18444/admin` を開きます。

### 2. `tailscale` モードでの公開と起動

1. Tailscale Funnel（`:8443` → `127.0.0.1:18443`）と Tailscale Serve（`:9443` → `127.0.0.1:18444`）を構成します（`.\scripts\expose.ps1` 利用可）。
2. `node dist\cli.js serve` で起動し、`node dist\cli.js doctor` で管理ポートが Funnel へ誤公開されていないことを確認します。
3. 下記の「3. Gemini Web での MCP サーバー登録」で `https://<node>.<tailnet>.ts.net:8443/mcp` を登録し、tailnet 内のブラウザで同意画面（`https://<node>.<tailnet>.ts.net:9443/authorize`）を承認します。

### 3. Gemini Web での MCP サーバー登録

1. Gemini Web のメニューから **「カスタマイズ → 連携サービス」** を開き、右上の **「＋ カスタム」** をクリックします。

   <img src="docs/images/gemini-connected-apps.png" alt="Gemini Web の連携サービス画面と「＋ カスタム」ボタン" width="520">

2. **「MCP サーバーに接続」** ダイアログで **「その他の設定」** を展開し、以下を入力して **「次へ」** をクリックします。
   - **MCP サーバーの URL**: `https://bridge.example.com/mcp`（`tailscale` モードは `https://<node>.<tailnet>.ts.net:8443/mcp`）
   - **クライアント ID**: `node dist\cli.js init` で発行されたクライアント ID
   - **クライアント シークレット**: `node dist\cli.js init` で発行されたクライアント シークレット

   <img src="docs/images/gemini-mcp-connect.png" alt="Gemini Web の「MCP サーバーに接続」入力ダイアログ" width="420">

3. 同意画面が開きます。
   - `public-https` モード: `node dist\cli.js pair` で表示された 24 文字のペアリングコードを同意画面で入力して承認します。
   - `tailscale` モード: tailnet 内のブラウザで「許可する」をクリックします。
4. 戻った先の **「カスタムアプリの保存」** ダイアログでアプリ名と同期されたツール一覧を確認し、右下の **「接続」** をクリックします（`toolProfile` により表示されるツール数は変わります）。

   <img src="docs/images/gemini-save-custom-app.png" alt="Gemini Web の「カスタムアプリの保存」画面（同期されたツール一覧と接続ボタン）" width="520">

5. 登録完了後、`toolProfile` の変更やブリッジ更新を行ったときは、連携サービス画面からツール一覧を再同期し、新しいチャットまたは新しいタスクから利用してください。

### 4. タスクスケジューラへの常駐登録

管理者権限は不要です。

```powershell
.\scripts\install-task.ps1
# データディレクトリを明示指定する場合:
.\scripts\install-task.ps1 -DataDir "D:\BridgeData"
# 解除する場合:
.\scripts\install-task.ps1 -Uninstall
```

## Gemini へのカスタム指示の設定

必須ではありませんが、Gemini のカスタム指示へ運用ルールを登録しておくと、無駄なツール呼び出しや PowerShell 構文ミス、意図しない Git 操作を防ぎやすくなります。

1. Gemini Web の設定から **「パーソナル インテリジェンス → Gemini へのカスタム指示」** を開きます。

   <img src="docs/images/gemini-custom-instructions.png" alt="Gemini Web のパーソナル インテリジェンス設定画面" width="480">

2. 下のテンプレートをコピーし、接続名（例: `Gemini PC Bridge`）を自分の登録名に合わせて追加してください。

<details>
<summary>Gemini へのカスタム指示テンプレート（コピー用・日本語）</summary>

```text
[作業の前]
- Gemini PC Bridge でローカルリポジトリを操作するときは、最初に inspect_workspace でブランチ・未コミット変更・構成・AGENTS.md（あれば CLAUDE.md も）・関連ジョブを 1 回で確認し、リポジトリのルールに従う。
- 自分が作っていない未コミットの変更は消さず、触らずに報告する。
- ローカルのコードや Git の状態は推測せず、ツールで確かめてから答える。質問・調査・設計・レビューの段階ではファイルを編集しない。

[効率と 60 秒制限への配慮]
- 複数ファイルの編集は edit_text_files、作成・上書きは write_text_files にまとめる。
- 読み取り系は、複数フォルダ探索に list_directory（paths / maxDepth）、ソース一式の読込に read_text_files（root + namePatterns / excludePatterns）、巨大ログ末尾に read_text_file（tailLines）、SQLite 調査に query_sqlite を使う。
- コマンドは Windows PowerShell 5.1 構文で書く（&& は使えないため `; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }` 等で途中失敗時に止める）。
- Web 版の MCP タイムアウトは 60 秒のため、50 秒を超えそうなビルドやテストは start_job（waitSec 最大 50）と list_jobs / get_job（offset・filterRegex・headChars）を使う。get_job の完了待ちは 1 ターン最大 2 回までとし、未完了なら jobId と途中ログを報告してターンを終える。

[してはいけないこと]
- 持ち主の許可なく、git push・reset・clean・強制 checkout・コミット・グローバルインストールを行わない。
- 読み取り制限で拒否されたファイルを PowerShell 等で迂回して読まない。
- ブリッジ自身の再起動は実行中の呼び出しが切れるため実行せず、持ち主へ依頼する。

[検証と報告]
- コードを編集したら関連テスト・型チェック・ビルドを実行して出力を確かめる。同じエラーが 3 回直らなければ止め、原因の仮説とログを整理して報告する。
- 完了時は git_inspect で最終差分を確かめ、変更の概要・検証結果（未実行や失敗も明記）・残存 jobId・残課題を簡潔に報告する。
```

</details>

## 利用方法

### チャットでの呼び出し方

入力欄で `@` を入力して登録した接続名を選ぶか、メッセージの先頭に `@<登録した接続名>` を付けて依頼します。チャットでは読み取り系ツールが確認なしで動き、変更系ツールは毎回確認ダイアログが表示されます。

```text
@Gemini PC Bridge
登録ワークスペース my-app を inspect_workspace で確認し、未コミット変更と直近 5 件のコミットを要約してください（ファイル編集はしないでください）。
```

```text
@Gemini PC Bridge
my-app の src 配下で TODO コメントを search_files で検索し、一覧をまとめてください。
```

### タスクでの呼び出し方

Gemini タスクで確実にブリッジを呼ばせるには、プロンプト先頭で `@<登録した接続名>` を明示します。

タスクモードでは変更系ツールも確認画面なしで自動実行されます。タスクに編集やコマンド実行を任せる場合は、`workspace-only` 設定に加えて専用の `git worktree` を用意し、作業対象をメインブランチから分離して運用してください。完了後は管理画面の `/admin?only=change` で変更履歴を確認できます。

```text
@Gemini PC Bridge
（読み取り専用の定期チェック例）
my-app を inspect_workspace で確認し、実行中ジョブの有無・未コミット変更・直近ログのエラー有無だけを簡潔に報告してください。ファイル編集やコマンド実行はしないでください。
```

```text
@Gemini PC Bridge
（隔離ワークスペースでの自律開発例）
my-app-task ワークスペースを inspect_workspace で確認し、AGENTS.md に従って XXX の不具合を修正してください。テスト・型チェックまで実行し、完了後に変更ファイル・検証結果・残課題を報告してください（git commit / push は行わないこと）。
```

### 利用できるツール一覧

| 分類 | ツール数 | 主なツール |
|---|---|---|
| 読み取り系（`readOnlyHint`） | 14 | `inspect_workspace` / `list_directory` / `read_text_file` / `read_text_files` / `read_image_file` / `search_files` / `git_inspect` / `query_sqlite` / `list_jobs` / `get_job` / `list_skills` / `get_system_info` / `list_processes` / `list_ports` |
| 変更系（`destructiveHint`） | 7 | `write_text_file` / `write_text_files` / `edit_text_file` / `edit_text_files` / `run_powershell` / `start_job` / `stop_job` |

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

- Gemini Web の 1 回の MCP ツール呼び出しには約 60 秒のタイムアウト上限があります。長時間コマンドは `start_job`（`waitSec: 50`）と `list_jobs` / `get_job` で分割実行してください。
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
