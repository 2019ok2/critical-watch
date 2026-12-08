#Requires -Version 5.1
<#
.SYNOPSIS
Save a human review status and optional note without editing generated CSV files.
.PARAMETER Id
Id column from review-queue.csv or review-all.csv.
.PARAMETER ExpectedRevision
Use the row's Revision to reject a stale edit after evidence or a human decision changes.
#>
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [string]$OutputDirectory,
    [Parameter(Mandatory=$true)][string]$Id,
    [Parameter(Mandatory=$true)][ValidateSet('未確認','確認中','確認済み')][string]$Status,
    [AllowEmptyString()][string]$Note,
    [int]$ExpectedRevision=-1
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
# Windows PowerShell 5.1 leaves $PSScriptRoot empty in parameter defaults under -File.
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $PSScriptRoot 'data' }
try {
    . (Join-Path (Join-Path $PSScriptRoot 'src') 'Paths.ps1')
    . (Join-Path (Join-Path $PSScriptRoot 'src') 'Core.ps1')
    $arguments=@{Directory=(Resolve-CWEnvironmentOutputPath -Path $OutputDirectory);Id=$Id;Status=$Status;ExpectedRevision=$ExpectedRevision}
    if ($PSBoundParameters.ContainsKey('Note')) { $arguments.Note=$Note }
    if ($PSCmdlet.ShouldProcess($Id,'Save review status and refresh the review queue')) {
        $result=Set-CWReview @arguments
        $result | Select-Object Id,Status,Revision,Note | Format-List | Out-Host
        foreach ($message in $result.ProjectionNotes) { Write-Warning $message }
        foreach ($message in $result.ViewErrors) { Write-Warning ('Decision saved, but generated view refresh failed: '+$message) }
        if ($result.ViewErrors.Count -gt 0) { exit 2 }
    }
    exit 0
}
catch { Write-Error -Message $_.Exception.Message -ErrorAction Continue;exit 1 }
