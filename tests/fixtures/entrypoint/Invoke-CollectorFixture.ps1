#Requires -Version 5.1
[CmdletBinding()]
param([string]$CollectorPath, [string]$OutputRoot, [string]$FixtureDirectory)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$env:POWERSHELL_TELEMETRY_OPTOUT = '1'
$env:NVD_API_KEY = $null
# The environment variable takes precedence over any webhook saved for this
# Windows account, so the fixture can never post to a real Teams channel.
$env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL = 'https://teams.example.invalid/workflows/fixture?sig=fixture-signature'
$teamsPosts = New-Object 'Collections.Generic.List[string]'

# Mock only the network boundary. The entry point, transport wrapper, all source
# adapters, normalization and file/review commits are the production code.
# This mock is script-local, just like a caller's ordinary helper function.
function Invoke-WebRequest {
    [CmdletBinding()]
    param(
        [uri]$Uri, [hashtable]$Headers, [string]$UserAgent,
        [switch]$UseBasicParsing, [int]$TimeoutSec, [int]$MaximumRedirection,
        [string]$Method, [object]$Body, [string]$ContentType
    )
    $fixture = $null
    $contentType = 'application/json; charset=utf-8'
    switch ($Uri.Host) {
        'raw.githubusercontent.com' {
            if ($Uri.AbsolutePath -cne '/cisagov/kev-data/develop/known_exploited_vulnerabilities.json') { throw 'Unexpected KEV URL.' }
            $fixture = 'cisa-kev.json'
        }
        'teams.example.invalid' {
            if ($Method -ne 'Post' -or $Body -isnot [byte[]]) { throw 'Teams fixture expects a UTF-8 POST body.' }
            $teamsPosts.Add([Text.Encoding]::UTF8.GetString($Body))
            return [pscustomobject]@{ StatusCode = 202 }
        }
        'services.nvd.nist.gov' {
            if ($Uri.AbsolutePath -ne '/rest/json/cves/2.0' -or $Uri.Query -notmatch '(?:\?|&)startIndex=0(?:&|$)') { throw ('Unexpected NVD fixture request: ' + $Uri) }
            $fixture = 'nvd.json'
        }
        'access.redhat.com' {
            if ($Uri.AbsolutePath -ne '/hydra/rest/securitydata/cve.json' -or $Uri.Query -notmatch '(?:\?|&)page=([12])(?:&|$)') { throw ('Unexpected Red Hat fixture request: ' + $Uri) }
            if ($Matches[1] -eq '2') { return [pscustomobject]@{StatusCode=200;Headers=@{'Content-Type'=$contentType};Content='[]'} }
            $fixture = 'redhat.json'
        }
        'alas.aws.amazon.com' {
            if ($Uri.AbsolutePath -ne '/alas2023.html') { throw ('Unexpected ALAS fixture request: ' + $Uri) }
            $fixture = 'alas.html'
            $contentType = 'text/html; charset=utf-8'
        }
        'www.oracle.com' {
            switch ($Uri.AbsolutePath) {
                '/docs/tech/security-alerts/oracle-cpu-csaf-rss.xml' { $fixture = 'oracle-rss.xml'; $contentType = 'application/xml; charset=utf-8' }
                '/docs/tech/security-alerts/cpu-entrypoint.json' { $fixture = 'oracle-csaf.json' }
                default { throw ('Unexpected Oracle fixture request: ' + $Uri) }
            }
        }
        default { throw ('Network access is disabled in this fixture: ' + $Uri) }
    }
    [pscustomobject]@{
        StatusCode = 200
        Headers = @{'Content-Type' = $contentType}
        Content = Get-Content -Encoding UTF8 -Raw -LiteralPath (Join-Path $FixtureDirectory $fixture)
    }
}

[IO.Directory]::CreateDirectory($OutputRoot) | Out-Null
$installation = Split-Path -Parent $CollectorPath
$processDirectory = Join-Path $OutputRoot 'native working directory'
[void][IO.Directory]::CreateDirectory($processDirectory)
Set-Location -LiteralPath $OutputRoot
[Environment]::CurrentDirectory = $processDirectory
$results = @()
$collectorFunctions = @('Invoke-CriticalWatch','Invoke-CWHttpText','ConvertFrom-CWJsonText','Get-NvdCandidates','Get-RedHatCandidates','Get-AlasCandidates','Get-OracleMySqlCandidates','Invoke-CWNotification','Send-CWTeamsMessage')
$cases = @(
    @{ Arguments = @{ OutputDirectory = '.\first run' }; Expected = (Join-Path $OutputRoot 'first run') }
    @{ Arguments = @{ OutputDirectory = ('FileSystem::' + (Join-Path $OutputRoot 'second run')) }; Expected = (Join-Path $OutputRoot 'second run') }
    @{ Arguments = @{}; Expected = (Join-Path $installation 'data') }
)
foreach ($case in $cases) {
    $arguments = $case.Arguments
    # Deliberately use normal invocation, never dot-source the collector or its
    # helpers. A second invocation must work without leaking definitions/state.
    $postsBefore = $teamsPosts.Count
    & $CollectorPath @arguments -NowUtc ([DateTimeOffset]'2026-12-03T00:00:00Z') -InitialLookbackDays 1 -RequestTimeoutSeconds 10
    $collectorExitCode = $LASTEXITCODE
    $leaked = @(Get-Command -Name $collectorFunctions -CommandType Function -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
    $posts = @(for ($index = $postsBefore; $index -lt $teamsPosts.Count; $index++) { $teamsPosts[$index] })
    & (Join-Path $installation 'Set-CriticalReview.ps1') @arguments -Id 'CVE-2026-91002' -Status '確認済み' -Note 'Relative path test'
    $results += [pscustomobject]@{OutputDirectory=$case.Expected;ExitCode=$collectorExitCode;ReviewExitCode=$LASTEXITCODE;LeakedFunctions=$leaked;TeamsPosts=$posts}
}
[IO.File]::WriteAllText((Join-Path $OutputRoot 'fixture-invocations.json'), (ConvertTo-Json -InputObject $results -Depth 5), (New-Object Text.UTF8Encoding($false)))
if (@($results | Where-Object ExitCode -ne 0).Count -gt 0) { exit 2 }
exit 0
