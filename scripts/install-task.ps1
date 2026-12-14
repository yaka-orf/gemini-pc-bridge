<#
.SYNOPSIS
  ログオン時に Gemini PC Bridge を自動起動するよう登録する（管理者権限は使わない）。
  Registers Gemini PC Bridge to start automatically at logon (no admin rights required).

.DESCRIPTION
  タスクスケジューラに「GeminiPcBridge」を登録し、ウィンドウを出さずに
  conhost.exe --headless node.exe dist\cli.js serve --data-dir <データディレクトリ> を実行する。
  異常終了から戻れるよう、1 分ごとにも起動を試みる（動いている間は何もしない）。
  タスク スケジューラの「失敗時の再起動」は、プロセスが落ちた場合には働かないため。
  一時的に止めたいときは Disable-ScheduledTask GeminiPcBridge（再開は Enable-ScheduledTask）。
  タスクを登録できない環境では、スタートアップフォルダーのショートカットで代替する。

  データディレクトリは CLI と同じ規則で決める: -DataDir > 環境変数 GEMINI_PC_BRIDGE_HOME >
  %LOCALAPPDATA%\gemini-pc-bridge。そこに config.json が無ければ登録しない。

.PARAMETER Uninstall
  登録（とショートカット）を削除する。

.PARAMETER DataDir
  データディレクトリを明示指定する（省略時は GEMINI_PC_BRIDGE_HOME、未設定なら %LOCALAPPDATA%\gemini-pc-bridge）。
  init / doctor / pair / status などの CLI は GEMINI_PC_BRIDGE_HOME しか見ないため、
  既定以外の場所を使うときは -DataDir ではなく GEMINI_PC_BRIDGE_HOME を設定するのが基本。
#>
param(
  [switch]$Uninstall,
  [string]$DataDir
)

$ErrorActionPreference = 'Stop'
$TaskName = 'GeminiPcBridge'
$StartupLink = Join-Path ([Environment]::GetFolderPath('Startup')) 'GeminiPcBridge.lnk'
$IsJa = (Get-UICulture).TwoLetterISOLanguageName -eq 'ja'

function Get-LocalizedText([string]$Ja, [string]$En) {
  if ($IsJa) { $Ja } else { $En }
}

function ConvertTo-FullDirPath([string]$Path) {
  $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
  # 末尾の \ は "...\" という引数で閉じ引用符をエスケープしてしまうため外す（ドライブ直下は除く）。
  if ($full.Length -gt 3) { $full = $full.TrimEnd('\') }
  $full
}

if ($Uninstall) {
  if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host (Get-LocalizedText "タスク $TaskName を削除しました。" "Removed scheduled task $TaskName.")
  }
  if (Test-Path $StartupLink) {
    Remove-Item $StartupLink
    Write-Host (Get-LocalizedText 'スタートアップのショートカットを削除しました。' 'Removed the Startup folder shortcut.')
  }
  return
}

$repo = Split-Path -Parent $PSScriptRoot
$cli = Join-Path $repo 'dist\cli.js'
if (-not (Test-Path $cli)) {
  throw (Get-LocalizedText 'dist\cli.js がありません。先に npm run build を実行してください。' 'dist\cli.js not found. Run npm run build first.')
}

# CLI（src/config.ts の defaultDataDir）と同じ規則で、CLI が読むデータディレクトリを求める。
if ($env:GEMINI_PC_BRIDGE_HOME -and $env:GEMINI_PC_BRIDGE_HOME.Trim()) {
  $cliDataDir = ConvertTo-FullDirPath $env:GEMINI_PC_BRIDGE_HOME.Trim()
} else {
  $cliDataDir = ConvertTo-FullDirPath (Join-Path $env:LOCALAPPDATA 'gemini-pc-bridge')
}
if ($DataDir) { $resolvedDataDir = ConvertTo-FullDirPath $DataDir } else { $resolvedDataDir = $cliDataDir }

$configPath = Join-Path $resolvedDataDir 'config.json'
if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
  throw (Get-LocalizedText `
    "設定ファイルがありません: $configPath`n先に node dist\cli.js init を実行してください。既定以外の場所を使う場合は、init の前にユーザー環境変数 GEMINI_PC_BRIDGE_HOME を設定してください。" `
    "Configuration not found: $configPath`nRun node dist\cli.js init first. To use a non-default location, set the GEMINI_PC_BRIDGE_HOME user environment variable before running init.")
}

if ($resolvedDataDir -ine $cliDataDir) {
  Write-Warning (Get-LocalizedText `
    "常駐プロセスは $resolvedDataDir を使いますが、doctor / pair / status などの CLI は $cliDataDir を読みます。CLI も同じ場所を使うよう、次を実行してから新しいターミナルを開いてください:`n  [Environment]::SetEnvironmentVariable('GEMINI_PC_BRIDGE_HOME', '$resolvedDataDir', 'User')" `
    "The background bridge will use $resolvedDataDir, but CLI commands such as doctor / pair / status read $cliDataDir. To point the CLI at the same place, run the following and open a new terminal:`n  [Environment]::SetEnvironmentVariable('GEMINI_PC_BRIDGE_HOME', '$resolvedDataDir', 'User')")
}

$node = (Get-Command node.exe).Source
$conhost = Join-Path $env:WINDIR 'System32\conhost.exe'
$arguments = "--headless `"$node`" `"$cli`" serve --data-dir `"$resolvedDataDir`""

try {
  $action = New-ScheduledTaskAction -Execute $conhost -Argument $arguments -WorkingDirectory $repo
  $logon = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
  # 1 分ごとの見回り。終了日時を指定しないので、無期限に繰り返す。
  $watch = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
  $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
  $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
  Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger @($logon, $watch) -Settings $settings -Principal $principal -Force | Out-Null
  if ((Get-ScheduledTask -TaskName $TaskName).State -ne 'Running') { Start-ScheduledTask -TaskName $TaskName }
  Write-Host (Get-LocalizedText "タスク $TaskName を登録して起動しました（データディレクトリ: $resolvedDataDir）。" "Registered and started scheduled task $TaskName (data directory: $resolvedDataDir).")
} catch {
  Write-Warning (Get-LocalizedText "タスクを登録できませんでした（$($_.Exception.Message)）。スタートアップのショートカットで代替します。" "Could not register the scheduled task ($($_.Exception.Message)). Falling back to a Startup folder shortcut.")
  $shell = New-Object -ComObject WScript.Shell
  $link = $shell.CreateShortcut($StartupLink)
  $link.TargetPath = $conhost
  $link.Arguments = $arguments
  $link.WorkingDirectory = $repo
  $link.WindowStyle = 7
  $link.Save()
  Start-Process -FilePath $conhost -ArgumentList $arguments -WorkingDirectory $repo -WindowStyle Hidden
  Write-Host (Get-LocalizedText "ショートカットを作成して起動しました: $StartupLink" "Created the shortcut and started the bridge: $StartupLink")
}
Write-Host (Get-LocalizedText 'node dist\cli.js status と node dist\cli.js doctor で起動を確認してください。' 'Verify with node dist\cli.js status and node dist\cli.js doctor.')
