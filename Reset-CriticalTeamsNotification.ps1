#Requires -Version 5.1
<#
.SYNOPSIS
Resume Teams notifications after losing notify-state.json when its backup is unavailable.
.DESCRIPTION
Abandons the old Teams backlog, including unsent vulnerabilities and source alerts.
Restore the original notify-state.json from backup to retain that history instead.
Uses the collector lock and a durable recovery marker. Collections dated before the
reset and previously archived runs are skipped. Later collections can alert about
new vulnerabilities and currently observed source failures and warnings.
This command only writes Teams notification metadata. It does not contact Teams.
If interrupted, rerun it with the same directory to finish the original reset.
.PARAMETER OutputDirectory
Existing output directory used by Collect-Critical.ps1.
.EXAMPLE
.\Reset-CriticalTeamsNotification.ps1 -OutputDirectory .\data -WhatIf
.EXAMPLE
.\Reset-CriticalTeamsNotification.ps1 -OutputDirectory .\data
#>
[CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='High')]
param([Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
try {
    . (Join-Path $PSScriptRoot 'src/Core.ps1')
    . (Join-Path $PSScriptRoot 'src/Notify.ps1')
    $target = Get-Item -LiteralPath $OutputDirectory -Force -ErrorAction Stop
    if ($target -isnot [IO.DirectoryInfo] -or $target.PSProvider.Name -ne 'FileSystem') { throw 'OutputDirectory must be an existing filesystem directory.' }
    $directory = $target.FullName
    $marker = Get-CWLostNotifyMarker $directory
    $action = 'Abandon old unsent Teams vulnerabilities, warnings and failures and start a new notification history'
    if ($null -ne $marker -and $marker.Phase -eq 'Resetting') { $action = 'Complete the previously authorized Teams recovery at ' + $marker.StartRunId }
    if ($PSCmdlet.ShouldProcess($directory, $action)) {
        $boundary = Reset-CWLostNotifyLedger -Directory $directory -ExpectedMarker $marker
        Write-Output ('Teams notification history resumed at ' + $boundary + ' in ' + $directory + '. The old Teams backlog was abandoned.')
    }
    exit 0
}
catch { Write-Error -Message $_.Exception.Message -ErrorAction Continue; exit 1 }
