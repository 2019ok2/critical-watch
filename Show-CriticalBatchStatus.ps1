#Requires -Version 5.1
<#
.SYNOPSIS
Open the Critical Watch operations status list ("Critical Watch 運用状況").
.DESCRIPTION
Reads the monitor ledger, the monitor task and the last check again every time, writes
an HTML page to the monitor folder and opens it. Started from the Start menu item that
Register-CriticalBatchMonitor.ps1 creates.
.PARAMETER SettingId
Show one monitor setting. By default every setting of this user is shown.
.PARAMETER NoOpen
Write the page without opening it.
.PARAMETER PassThru
Also return the status objects.
#>
[CmdletBinding()]
param(
    [ValidatePattern('^[0-9a-f]{16}$')][string]$SettingId,
    [switch]$NoOpen,
    [switch]$PassThru
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
foreach ($file in @('Core.ps1', 'Environment.ps1', 'BatchMonitor.ps1', 'WindowsNotification.ps1', 'MonitorSetup.ps1')) { . (Join-Path (Join-Path $PSScriptRoot 'src') $file) }
$root = Get-CWMonitorRoot
$now = [DateTimeOffset]::UtcNow
$directories = @()
if ($SettingId) { $directories = @(Join-Path $root $SettingId) }
elseif (Test-Path -LiteralPath $root -PathType Container) {
    $directories = @(Get-ChildItem -LiteralPath $root -Directory | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'config.json') -PathType Leaf } | ForEach-Object { $_.FullName })
}
$statuses = @(foreach ($directory in $directories) {
    $config = Read-CWMonitorConfig -Directory $directory
    $snapshot = Get-CWScheduledTaskSnapshot -TaskPath ('\' + [string]$config.MonitorTaskName)
    Get-CWBatchStatus -Directory $directory -Config $config -MonitorTaskSnapshot $snapshot -NowUtc $now
})
[void][IO.Directory]::CreateDirectory($root)
$page = Join-Path $root 'status.html'
Write-CWAtomicText $page (ConvertTo-CWBatchStatusHtml -Statuses $statuses -NowUtc $now)
if (-not $NoOpen) { Start-Process -FilePath $page }
if ($PassThru) { $statuses }
