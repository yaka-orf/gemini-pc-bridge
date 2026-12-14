<#
.SYNOPSIS
  ログオン時に Gemini PC Bridge を自動起動するよう登録する（管理者権限は使わない）。

.DESCRIPTION
  タスクスケジューラに「GeminiPcBridge」を登録し、ウィンドウを出さずに
  conhost.exe --headless node.exe dist\cli.js serve を実行する。
  異常終了から戻れるよう、1 分ごとにも起動を試みる（動いている間は何もしない）。
  タスク スケジューラの「失敗時の再起動」は、プロセスが落ちた場合には働かないため。
  一時的に止めたいときは Disable-ScheduledTask GeminiPcBridge（再開は Enable-ScheduledTask）。
  タスクを登録できない環境では、スタートアップフォルダーのショートカットで代替する。

.PARAMETER Uninstall
  登録（とショートカット）を削除する。

.PARAMETER DataDir
  データディレクトリを明示指定する（省略時は既定のディレクトリを使用）。
#>
param(
  [switch]$Uninstall,
  [string]$DataDir
)

$ErrorActionPreference = 'Stop'
$TaskName = 'GeminiPcBridge'
$StartupLink = Join-Path ([Environment]::GetFolderPath('Startup')) 'GeminiPcBridge.lnk'

if ($Uninstall) {
  if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "タスク $TaskName を削除しました。"
  }
  if (Test-Path $StartupLink) {
    Remove-Item $StartupLink
    Write-Host 'スタートアップのショートカットを削除しました。'
  }
  return
}

$repo = Split-Path -Parent $PSScriptRoot
$cli = Join-Path $repo 'dist\cli.js'
if (-not (Test-Path $cli)) { throw 'dist\cli.js がありません。先に npm run build を実行してください。' }
$node = (Get-Command node.exe).Source
$conhost = Join-Path $env:WINDIR 'System32\conhost.exe'
if ($DataDir) {
  $arguments = "--headless `"$node`" `"$cli`" serve --data-dir `"$DataDir`""
} else {
  $arguments = "--headless `"$node`" `"$cli`" serve"
}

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
  Write-Host "タスク $TaskName を登録して起動しました。"
} catch {
  Write-Warning "タスクを登録できませんでした（$($_.Exception.Message)）。スタートアップのショートカットで代替します。"
  $shell = New-Object -ComObject WScript.Shell
  $link = $shell.CreateShortcut($StartupLink)
  $link.TargetPath = $conhost
  $link.Arguments = $arguments
  $link.WorkingDirectory = $repo
  $link.WindowStyle = 7
  $link.Save()
  Start-Process -FilePath $conhost -ArgumentList $arguments -WorkingDirectory $repo -WindowStyle Hidden
  Write-Host "ショートカットを作成して起動しました: $StartupLink"
}
