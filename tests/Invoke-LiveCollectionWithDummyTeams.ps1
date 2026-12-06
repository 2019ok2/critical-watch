#Requires -Version 5.1
# Manual check: fetch real source data and capture only the outgoing Teams POST.
[CmdletBinding()]
param([switch]$TestCard)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dummyDir = Join-Path $root 'data\teams-dummy'
[void][IO.Directory]::CreateDirectory($dummyDir)
$dummyUrl = 'https://teams.invalid/test'

function Invoke-WebRequest {
    [CmdletBinding()]
    param([uri]$Uri, $Method, $Body, $ContentType, $Headers, $UserAgent,
          [switch]$UseBasicParsing, [int]$TimeoutSec)

    if ($Uri.AbsoluteUri -eq $dummyUrl -and $Method -eq 'Post') {
        $path = Join-Path $dummyDir ('card-' + [guid]::NewGuid() + '.json')
        [IO.File]::WriteAllBytes($path, $Body)
        Write-Host "Dummy Teams POST saved to $path"
        return [pscustomobject]@{ StatusCode = 202 }
    }
    if ($Method -and $Method -ne 'Get') { throw "Unexpected HTTP method: $Method" }
    Microsoft.PowerShell.Utility\Invoke-WebRequest @PSBoundParameters
}

$previousUrl = $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL
try {
    $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL = $dummyUrl
    if ($TestCard) {
        & (Join-Path $root 'Set-CriticalTeamsWebhook.ps1') -Test
    }
    else {
        & (Join-Path $root 'Collect-Critical.ps1') -OutputDirectory $dummyDir
    }
    $result = $LASTEXITCODE
}
finally { $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL = $previousUrl }
exit $result
