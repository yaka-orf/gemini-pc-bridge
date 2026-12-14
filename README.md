# Gemini PC Bridge

Gemini（Web 版・スマホ版）の「タスク」やチャットから、この Windows PC を操作するための MCP サーバーです。

- できること: PowerShell の実行、時間のかかるコマンドのバックグラウンド実行、ファイルの読み書き・検索、ローカル SQLite の読み取り専用クエリ、プロセス・ポート・Git の確認。
- 変更を伴う操作では、Gemini 側で毎回確認画面が出ます。
- 認証情報の置き場所（SSH 鍵、トークン、ブラウザのプロファイル、`.env` など）は、読み取りツールでは読めません。
  - 読み取りツールで開けるのは `C:\…` のようなローカルドライブのパスだけです（`\\server\share` などの共有パスは開けません）。
- 通信はすべて Tailscale を通ります。
  - Gemini のサーバーからの通信は、Funnel で 8443 番に届きます。
  - 人が接続を許可する画面と管理画面は、tailnet 内だけの 9443 番にあります。
- ブリッジ自身は `127.0.0.1` でだけ待ち受けます。

設計の詳細は [docs/superpowers/specs/2026-12-06-gemini-pc-bridge-design.md](docs/superpowers/specs/2026-12-06-gemini-pc-bridge-design.md) を参照してください。

## 準備

1. ビルドする。

   ```powershell
   npm ci
   npm run build
   ```

2. **ご自身で**初期設定を実行する。クライアント ID とシークレットはこの画面に一度だけ表示されるので、控えてください。

   ```powershell
   npm run cli -- setup
   ```

   設定は `C:\GeminiPcBridgeData` に保存されます。このフォルダーは本人と SYSTEM だけが読めるように権限を絞ります。

3. ブリッジを起動する（動作確認用。常駐させる場合は手順 5）。

   ```powershell
   npm start
   ```

4. Tailscale で公開する。初めてのときは、Funnel の許可を求める案内が出るので、Tailscale の管理画面で許可します。

   ```powershell
   .\scripts\expose.ps1
   ```

5. ログオン時に自動で起動するよう登録する（管理者権限は不要）。

   ```powershell
   .\scripts\install-task.ps1
   ```

6. Gemini Web 版で、カスタマイズ → 連携サービス → ＋カスタム を開き、次を入力して登録する。
   - MCP サーバーの URL: `https://<この PC の名前>.<tailnet>.ts.net:8443/mcp`
   - その他の設定 → クライアント ID / クライアント シークレット: 手順 2 で控えた値

7. 同意画面（`https://<この PC>:9443/authorize`）が開いたら「許可する」を押す。tailnet に参加している端末のブラウザでしか開けません。スマホの場合は、Tailscale アプリをオンにしておいてください。

## 止め方

- 管理画面 `https://<この PC>:9443/admin`（tailnet 内）で「一時停止」「すべての接続を失効させる」を押す。
- コマンドでも同じ操作ができる。

  ```powershell
  npm run cli -- pause
  npm run cli -- resume
  npm run cli -- revoke-all
  npm run cli -- status
  ```

- 公開そのものをやめる場合: `.\scripts\expose.ps1 -Off`
- 自動起動をやめる場合: `.\scripts\install-task.ps1 -Uninstall`
- 一時的に止める場合: `Disable-ScheduledTask GeminiPcBridge` のあと `Stop-ScheduledTask GeminiPcBridge`（再開は `Enable-ScheduledTask GeminiPcBridge`）。自動起動は 1 分ごとに起動を試みるので、`Stop-ScheduledTask` だけでは 1 分以内に再び起動します。
- シークレットを作り直す場合（全接続が失効します）: `npm run cli -- setup --rotate-secret`

## 記録

- 操作の記録: `C:\GeminiPcBridgeData\audit\YYYY-MM-DD.jsonl`。すべてのツール呼び出し・トークン発行・同意を残します。トークンやシークレットの値は記録しません。
- 起動ログ: `C:\GeminiPcBridgeData\bridge.log`
- バックグラウンドジョブの出力: `C:\GeminiPcBridgeData\jobs\<id>.log`。7 日で削除します。

## 開発

```powershell
npm test
npm run typecheck
npm run build
```
