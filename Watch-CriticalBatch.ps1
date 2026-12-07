#Requires -Version 5.1
<#
.SYNOPSIS
Show Windows notifications for watched vulnerabilities, collection failures and recoveries.
.DESCRIPTION
Run by the monitor task that Register-CriticalBatchMonitor.ps1 creates for the receiving
user (at sign-in and every five minutes). Reads the collector task, the scheduler's
records and <output>\operations; never starts a collection or posts to Teams.
.PARAMETER SettingId
The monitor setting created at registration.
.PARAMETER TestNotification
Show one test notification through the registered sender and exit.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-f]{16}$')][string]$SettingId,
    [switch]$TestNotification
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
foreach ($file in @('Core.ps1', 'Environment.ps1', 'BatchMonitor.ps1', 'WindowsNotification.ps1')) { . (Join-Path (Join-Path $PSScriptRoot 'src') $file) }
$monitorDirectory = Join-Path (Get-CWMonitorRoot) $SettingId
try {
    $monitorConfig = Read-CWMonitorConfig -Directory $monitorDirectory
    $monitorAppId = [string]$monitorConfig.AppId
    # Callbacks stay plain script blocks so they resolve the dot-sourced helpers.
    $deliver = { param($Alert) Send-CWWindowsAlert -Alert $Alert -AppId $monitorAppId }
    if ($TestNotification) {
        $alert = @{
            NotificationId = 'test-' + [guid]::NewGuid().ToString('N').Substring(0, 8); Title = 'Critical Watch — テスト通知'
            Lines = @('監視製品の脆弱性情報、定期収集やTeams送信の障害をWindows通知で受け取れます。', (Get-CWMonitorFooter))
        }
        & $deliver $alert
        Write-Host 'テスト通知を送りました。表示されない場合は、Windowsの通知設定で「Critical Watch 運用状況」が許可されているか確認してください。'
        exit 0
    }
    $gather = { param($Config, $State) Get-CWMonitorObservation -Config $Config -State $State }
    $result = Invoke-CWBatchMonitor -Directory $monitorDirectory -Config $monitorConfig -Gather $gather -Deliver $deliver
    # A completed check clears the previous failure, so the list shows only current ones.
    $errorPath = Join-Path $monitorDirectory 'last-error.json'
    if ($result.Status -eq 'Checked') { [IO.File]::Delete($errorPath) }
    Write-Host ('Monitor: {0}; notifications delivered: {1}' -f $result.Status, $result.Delivered)
    if ($result.Status -in @('DeliveryFailed', 'LedgerCorrupt')) { exit 1 }
    exit 0
}
catch {
    # Only the error type is kept; messages can contain paths or account names.
    try {
        [void][IO.Directory]::CreateDirectory($monitorDirectory)
        $record = @{ Utc = [DateTimeOffset]::UtcNow.ToString('o'); ErrorType = $_.Exception.GetBaseException().GetType().Name }
        Write-CWAtomicText (Join-Path $monitorDirectory 'last-error.json') (ConvertTo-Json -InputObject $record)
    }
    catch { Write-Verbose 'The monitor error could not be recorded.' }
    Write-Error -Message $_.Exception.Message -ErrorAction Continue
    exit 1
}
