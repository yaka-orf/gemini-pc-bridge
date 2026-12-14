# Gemini PC Bridge

[English README](README.md) | [Security Policy](SECURITY.md)

Windows PC を Gemini（Web 版・スマホ版）のチャットやタスクから安全に操作するためのローカル MCP（Model Context Protocol）ブリッジです。

> [!NOTE]
> 本プロジェクトは個人による独立したオープンソースプロジェクトであり、Google とは提携・承認・後援の関係にありません。Gemini は Google LLC の商標です。

## 主な特徴

- 常にローカルの `127.0.0.1` のみで待ち受け、公開側（既定 `:18443`）と管理側（既定 `:18444`）のリスナーを分離します。
- 2 つの公開方式
  - `public-https`: Cloudflare Tunnel / Caddy / nginx などの HTTPS トンネル・リバースプロキシ経由。`/admin` はローカル専用で、`node dist\cli.js pair` で開いたペアリング枠の間だけ 120 bit ワンタイムコードで `/authorize` を開放します。
  - `tailscale`: Tailscale Funnel（公開側）＋ Tailscale Serve（tailnet 内専用の管理・同意画面）。
- 最小権限の既定設定（v2）
  - 既定は `workspace-only` + `files-only`（登録ワークスペース配下のファイル操作のみ、シェル無効）。
  - 必要に応じて `full`（PowerShell / バックグラウンドジョブ有効）や `full-pc` を明示的に選択できます。
- 多層防御として、SSH 鍵・ブラウザプロファイル・クラウド資格情報・`.env`・`*.kdbx`・`*.tfvars`・`*.jks`・`*.keystore`・`*.p8`・`credentials.json`・データディレクトリ内の保護対象ファイルへの読み書きを一律に拒否し、全操作を JSONL 監査ログに記録します（管理画面の `/admin?only=change` で変更系の呼び出しだけを絞り込めます）。

## リスクとプライバシー（導入前にお読みください）

- **Google へ送られるデータ**: ツールが返す内容（ファイルの中身、コマンド出力、プロセス一覧、Git 履歴など）はすべて Gemini へ送られ、お使いの Google アカウントの Gemini 利用規約とプライバシー設定に従って扱われます。Gemini に貼り付けてもよい内容のフォルダーだけをワークスペースに登録してください。拒否リストは既知の資格情報の保存場所を防ぎますが、通常のファイルの中に書かれた秘密情報までは判別できません。
- **プロンプトインジェクション**: Gemini は、ブリッジ経由で読んだ内容（リポジトリのファイル、ログ、ダウンロードした文書、Web ページ、Issue の本文など）に紛れ込んだ指示に従ってしまうことがあります。その結果、ファイルの編集やコマンドの実行、Gemini に接続した他のアプリ（メールなど）へのデータ受け渡しが起こり得ます。チャットでは変更系ツールの確認画面を毎回読んでから承認してください。タスクモードには確認画面そのものがありません（[タスクでの呼び出し方](#タスクでの呼び出し方)を参照）。
- **最小権限から始める**: `workspace-only` と `files-only` または `read-only` の組み合わせを基本とし、`full`（PowerShell）や `full-pc` は必要なときだけ意図して有効にしてください。変更系の呼び出しは `/admin?only=change` で確認できます。
- **緊急停止**: `node dist\cli.js pause` で全ツール呼び出しを即座に止められます（`resume` で再開）。`node dist\cli.js revoke-all` ですべての接続を失効させます。

脅威モデルの詳細は [SECURITY.md](SECURITY.md) を参照してください。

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
- Node.js v26 以上と Git
- ブリッジに公開 HTTPS URL を与える手段として、次のどちらか
  - `public-https` モード: HTTPS トンネルまたはリバースプロキシ（Cloudflare Tunnel / Caddy / nginx など）
  - `tailscale` モード: Funnel を有効にした Tailscale
- 任意: `ripgrep` (`rg`)（`search_files` の高速化に使用）

## 導入手順

導入は **インストールと初期設定 → 公開ポートの公開（方式を 1 つ選択）→ ブリッジの起動 → Gemini Web での登録** の 4 段階です。

### 手順 1: インストールと初期設定

```powershell
git clone https://github.com/yaka-orf/gemini-pc-bridge.git
cd gemini-pc-bridge
npm ci
npm run build
node dist\cli.js init
```

`init` は対話式のウィザードで、次の項目を順に尋ねます。

| 質問 | 入力する内容 |
|---|---|
| 言語 | `en` または `ja` |
| 公開方式 | `public-https`（既定）または `tailscale` |
| 公開 HTTPS URL | Gemini から届く URL。**末尾に `/mcp` を付けない**（例: `https://bridge.example.com`、`tailscale` モードは `https://<node>.<tailnet>.ts.net:8443`） |
| 管理用 tailnet URL（`tailscale` のみ） | `https://<node>.<tailnet>.ts.net:9443` |
| 許可する Tailscale ログイン名（`tailscale` のみ） | 接続の承認と `/admin` の利用を許可する Tailscale アカウント（例: `owner@example.com`） |
| アクセス範囲 | `workspace-only`（既定）または `full-pc` |
| ワークスペースフォルダー（`workspace-only` のみ） | 1 件以上のフォルダー。ワークスペース名はフォルダー名になります（例: `D:\src\my-app` → `my-app`） |
| ツールプロファイル | `read-only`、`files-only`（`workspace-only` の既定）、`full` |
| ローカルポート | 既定は公開側 `18443`、管理側 `18444` |

最後に、手順 4 で使う **MCP サーバーの URL**・**クライアント ID**・**クライアント シークレット** が表示されます。

> [!IMPORTANT]
> クライアント シークレットは **1 回しか表示されません**。パスワードマネージャーなどに保管してください。紛失した場合は `node dist\cli.js setup --rotate-secret` で再発行できます。再発行すると既存の接続はすべて失効するため、新しいシークレットで Gemini 側の接続をやり直してください。

**データディレクトリ**: 設定・トークン・監査ログは `%LOCALAPPDATA%\gemini-pc-bridge` に保存されます。別の場所を使う場合は、`init` を実行する **前に** ユーザー環境変数 `GEMINI_PC_BRIDGE_HOME` を設定してください。CLI の全コマンドと `install-task.ps1` がこの変数に従います。

```powershell
[Environment]::SetEnvironmentVariable('GEMINI_PC_BRIDGE_HOME', 'D:\BridgeData', 'User')  # 今後開くターミナル用
$env:GEMINI_PC_BRIDGE_HOME = 'D:\BridgeData'                                              # 今のターミナル用
```

### 手順 2: 公開ポートの公開（どちらか 1 つ）

#### 方式 A: `public-https`（Cloudflare Tunnel / Caddy / nginx）

HTTPS トンネルまたはリバースプロキシで、公開 URL（例: `https://bridge.example.com`）を **公開ポート（既定 `http://127.0.0.1:18443`）だけ** に転送します。

> [!CAUTION]
> 管理ポート（既定 `18444`）は絶対にインターネットへ公開しないでください。手順 3 の `doctor` でこの点を確認します。

#### 方式 B: `tailscale`

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\expose.ps1
```

Tailscale Funnel（`:8443` → `127.0.0.1:18443`、インターネットから到達可能）と Tailscale Serve（`:9443` → `127.0.0.1:18444`、tailnet 内のみ）を構成します。初めて Funnel を使うときは、Tailscale の管理画面で許可を求められます。このスクリプトは既定のローカルポートを前提としているため、`init` でポートを変えた場合は自分のポートで `tailscale funnel` / `tailscale serve` を実行してください。公開をやめるときは同じコマンドに `-Off` を付けます。

### 手順 3: ブリッジの起動

ログオン時に自動起動するタスクとして登録し、その場で起動します（管理者権限は不要です）。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-task.ps1
```

> [!NOTE]
> Windows の既定の実行ポリシーでは `.ps1` ファイルを直接実行できないため、上のコマンドでは `-ExecutionPolicy Bypass` を付けています（そのコマンドだけに適用されます）。登録を解除するときは同じコマンドに `-Uninstall` を付けます。

自動起動を使わずに試す場合は、別のターミナルで `node dist\cli.js serve` を実行し、そのターミナルは開いたままにしてください（`serve` はフォアグラウンドで動き続けます）。以降のコマンドはもう 1 つのターミナルで実行します。

起動したら状態を確認します。

```powershell
node dist\cli.js status
node dist\cli.js doctor
```

`status` で公開側・管理側の両ポートが起動中と表示されることを確認します。`doctor` は `FAIL` が 1 つでもあると終了コード `1` を返します（`ripgrep` の `WARN` は問題ありません）。`metadata` と `exposure` の確認は公開 URL へアクセスするため、トンネル（または Funnel）が動いている必要があります。

### 手順 4: Gemini Web での MCP サーバー登録

1. **`public-https` モードのみ**: 登録の直前に PC 上でペアリング枠を開き、表示された 24 文字のペアリングコードを控えます。以降の手順は枠が開いている間（既定 10 分、最大 30 分）に済ませてください。

   ```powershell
   node dist\cli.js pair 10
   ```

2. Gemini Web のメニューから **「カスタマイズ → 連携サービス」** を開き、右上の **「＋ カスタム」** をクリックします。

   <img src="docs/images/gemini-connected-apps.png" alt="Gemini Web の連携サービス画面と「＋ カスタム」ボタン" width="520">

3. **「MCP サーバーに接続」** ダイアログで **「その他の設定」** を展開し、`init` が表示した値を入力して **「次へ」** をクリックします。
   - **MCP サーバーの URL**: 表示された「MCP サーバーの URL」（末尾が `/mcp`。例: `https://bridge.example.com/mcp`）
   - **クライアント ID**: 表示された「クライアント ID」
   - **クライアント シークレット**: 表示された「クライアント シークレット」

   <img src="docs/images/gemini-mcp-connect.png" alt="Gemini Web の「MCP サーバーに接続」入力ダイアログ" width="420">

4. 同意画面で承認します。
   - `public-https` モード: 1 で控えたペアリングコードを入力して承認します。
   - `tailscale` モード: 許可したログイン名で Tailscale にサインインしている tailnet 内のブラウザで「許可する」をクリックします。
5. 戻った先の **「カスタムアプリの保存」** ダイアログでアプリ名と同期されたツール一覧を確認し、右下の **「接続」** をクリックします。表示されるツール数は設定によって変わります。既定の `workspace-only` + `files-only` では 17 個、スクリーンショットは全 21 個（`full-pc` + `full`）の例です。

   <img src="docs/images/gemini-save-custom-app.png" alt="Gemini Web の「カスタムアプリの保存」画面（同期されたツール一覧と接続ボタン）" width="520">

6. 登録完了後、`toolProfile` の変更やブリッジ更新を行ったときは、連携サービス画面からツール一覧を再同期し、新しいチャットまたは新しいタスクから利用してください。

**管理画面**: 操作履歴の確認、変更系の呼び出しの絞り込み（`/admin?only=change`）、一時停止・再開、接続の失効ができます。`public-https` モードはこの PC のブラウザで `http://127.0.0.1:18444/admin`、`tailscale` モードは tailnet 内から `https://<node>.<tailnet>.ts.net:9443/admin` を開きます。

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

> [!WARNING]
> タスクモードでは変更系ツール（`destructiveHint: true`）も **確認画面なしで自動実行されます**。タスクに編集やコマンド実行を任せる場合は、`workspace-only` 設定に加えて専用の `git worktree` を用意し、作業対象をメインブランチから分離して運用してください。完了後は管理画面の `/admin?only=change` で変更履歴を確認できます。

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
| `setup --rotate-secret` | クライアント シークレットを再発行（既存の接続はすべて失効） |
| `workspace list` / `workspace add <name> <path> [--description <text>]` / `workspace remove <name>` | ワークスペースの管理 |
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
