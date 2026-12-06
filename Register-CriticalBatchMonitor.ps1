#Requires -Version 5.1
<#
.SYNOPSIS
Register (or remove) Windows notifications for failures of the scheduled Critical Watch collection.
.DESCRIPTION
Run as the user who should receive the notifications. Registers, for this user only: a
monitor task that runs at sign-in and every five minutes, a notification sender and the
Start menu item "Critical Watch 運用状況". Running it again for the same collector task
and output directory updates the same registration.
.PARAMETER TaskPath
The collector task to watch, for example \CriticalWatch.
.PARAMETER OutputDirectory
The collector's output directory. Defaults to data next to this script.
.PARAMETER TeamsRequired
Treat a missing Teams webhook in a scheduled run as a failure.
.PARAMETER Remove
Remove this user's monitor for the task and output directory. The collector task, the
collected data and the saved Teams webhook are kept.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidatePattern('^\\?[^"\\/:*?<>|]+(?:\\[^"\\/:*?<>|]+)*$')][string]$TaskPath = '\CriticalWatch',
    [string]$OutputDirectory,
    [switch]$TeamsRequired,
    [switch]$Remove
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
# Windows PowerShell 5.1 leaves $PSScriptRoot empty in parameter defaults under -File.
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $PSScriptRoot 'data' }
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'The batch monitor must be registered on Windows.' }
foreach ($file in @('Core.ps1', 'Environment.ps1', 'BatchMonitor.ps1', 'WindowsNotification.ps1', 'MonitorSetup.ps1')) { . (Join-Path (Join-Path $PSScriptRoot 'src') $file) }

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$plan = New-CWMonitorRegistrationPlan -TaskPath $TaskPath -OutputDirectory (Resolve-CWEnvironmentOutputPath -Path $OutputDirectory) -TeamsRequired ([bool]$TeamsRequired) `
    -ScriptRoot $PSScriptRoot -ReceiverSid $identity.User.Value -ReceiverName $identity.Name
$operations = New-CWMonitorSetupOperations

if ($Remove) {
    $result = Invoke-CWMonitorUnregistration -Plan $plan -Operations $operations -WhatIf:$WhatIfPreference
    foreach ($note in $result.Notes) { Write-Warning $note }
    if ($result.Status -eq 'Removed') {
        Write-Host ('監視を解除しました：' + $plan.MonitorTaskName)
        Write-Host '収集タスク、収集データ、保存したTeamsのWebhookはそのまま残しています。'
    }
    # The scheduler could not be asked: nothing was removed, and the same command can finish it.
    if ($result.Status -eq 'Incomplete') { exit 1 }
    return
}

$result = Invoke-CWMonitorRegistration -Plan $plan -Operations $operations -WhatIf:$WhatIfPreference
foreach ($note in $result.Notes) { Write-Warning $note }
if ($result.Status -ne 'Registered') { return }
Write-Host ('監視を登録しました：' + $plan.MonitorTaskName + '（サインイン時と5分ごと）')
Write-Host ('一覧：スタートメニューの「' + [IO.Path]::GetFileNameWithoutExtension($plan.ShortcutPath) + '」')
Write-Host ('テスト通知：.\Watch-CriticalBatch.ps1 -SettingId ' + $plan.SettingId + ' -TestNotification')
Write-Host 'PCの電源が切れている間は判定も通知もできません。サインアウト中の障害と復旧は、次のサインイン時にまとめて知らせます。'
