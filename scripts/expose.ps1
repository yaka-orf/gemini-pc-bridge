<#
.SYNOPSIS
  Gemini PC Bridge を Tailscale で公開する（または公開をやめる）。

.DESCRIPTION
  - 8443 番: Funnel（インターネットから届く）→ 127.0.0.1:18443（MCP 本体とトークン発行）
  - 9443 番: tailnet 内だけの serve → 127.0.0.1:18444（同意画面と管理画面）
  既存の 443 番・80 番の設定には触れない。
  初めて Funnel を使うときは、Tailscale から管理画面での許可を求められる。

.PARAMETER Off
  8443 番と 9443 番の公開をやめる。
#>
param([switch]$Off)

$ErrorActionPreference = 'Stop'

if ($Off) {
  tailscale funnel --https=8443 off
  tailscale serve --https=9443 off
} else {
  tailscale funnel --bg --https=8443 http://127.0.0.1:18443
  tailscale serve --bg --https=9443 http://127.0.0.1:18444
}

Write-Host ''
Write-Host '--- tailscale serve status ---'
tailscale serve status
