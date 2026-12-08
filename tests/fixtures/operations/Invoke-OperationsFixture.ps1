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
$teams = @{ Mode = 'Accept'; Posts = 0; RemoveOnRequest = $null }

# Only the network boundary is replaced; the entry point and its files are production code.
function Invoke-WebRequest {
    [CmdletBinding()]
    param(
        [uri]$Uri, [hashtable]$Headers, [string]$UserAgent,
        [switch]$UseBasicParsing, [int]$TimeoutSec, [int]$MaximumRedirection,
        [string]$Method, [object]$Body, [string]$ContentType
    )
    # The first request of a run can clear what blocked its start record.
    if ($teams.RemoveOnRequest) { [IO.File]::Delete($teams.RemoveOnRequest); $teams.RemoveOnRequest = $null }
    $fixture = $null
    $contentType = 'application/json; charset=utf-8'
    switch ($Uri.Host) {
        'raw.githubusercontent.com' { $fixture = 'cisa-kev.json' }
        'teams.example.invalid' {
            $teams.Posts++
            if ($teams.Mode -eq 'Reject') {
                # The message carries the signed URL, as a real client error can.
                $exception = New-Object InvalidOperationException ('Response status code does not indicate success: 400 for ' + $Uri)
                $exception | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = 400 })
                throw $exception
            }
            return [pscustomobject]@{ StatusCode = 202 }
        }
        'services.nvd.nist.gov' { $fixture = 'nvd.json' }
        'access.redhat.com' {
            if ($Uri.Query -notmatch '(?:\?|&)page=([12])(?:&|$)') { throw ('Unexpected Red Hat fixture request: ' + $Uri) }
            if ($Matches[1] -eq '2') { return [pscustomobject]@{StatusCode=200;Headers=@{'Content-Type'=$contentType};Content='[]'} }
            $fixture = 'redhat.json'
        }
        'alas.aws.amazon.com' { $fixture = 'alas.html'; $contentType = 'text/html; charset=utf-8' }
        'www.oracle.com' {
            if ($Uri.AbsolutePath -like '*rss.xml') { $fixture = 'oracle-rss.xml'; $contentType = 'application/xml; charset=utf-8' }
            else { $fixture = 'oracle-csaf.json' }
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
$scheduled = @{ ScheduledTaskPath = '\CriticalWatch' }
$now = [DateTimeOffset]'2026-12-03T00:00:00Z'
$scenarios = @(
    @{ Name = 'TeamsFailed'; Teams = 'Reject'; Arguments = $scheduled }
    @{ Name = 'NothingToSend'; Teams = 'Accept'; Arguments = $scheduled + @{ Sources = @('NVD') } }
    @{ Name = 'ConfigError'; Teams = 'Accept'; Arguments = $scheduled + @{ NotifyConfigPath = (Join-Path $OutputRoot 'invalid-notify.json') } }
    @{ Name = 'Aborted'; Teams = 'Accept'; Arguments = $scheduled }
    @{ Name = 'Manual'; Teams = 'Accept'; Arguments = @{ NoNotify = $true } }
    @{ Name = 'ManualRecordFailure'; Teams = 'Accept'; Arguments = @{ NoNotify = $true } }
    @{ Name = 'TeamsStartFailure'; Teams = 'Accept'; Arguments = @{ NoNotify = $true } }
    @{ Name = 'EmptyInvalidConfig'; Teams = 'Accept'; Arguments = @{ NoNotify = $true; Sources = @('NVD'); NotifyConfigPath = (Join-Path $OutputRoot 'invalid-notify.json') } }
    @{ Name = 'DamagedRunFile'; Teams = 'Accept'; Arguments = $scheduled + @{ Sources = @('NVD') } }
    @{ Name = 'RecordFailure'; Teams = 'Accept'; Arguments = $scheduled + @{ NoNotify = $true } }
    @{ Name = 'StartRecordFailure'; Teams = 'Accept'; Arguments = $scheduled }
)
[IO.File]::WriteAllText((Join-Path $OutputRoot 'invalid-notify.json'), '{ not json')
$results = @()
foreach ($scenario in $scenarios) {
    $output = Join-Path $OutputRoot $scenario.Name
    [IO.Directory]::CreateDirectory($output) | Out-Null
    if ($scenario.Name -eq 'Aborted') { [IO.File]::WriteAllText((Join-Path $output 'state.json'), '{"SchemaVersion":99}') }
    # A file where the history folder belongs: the start of Teams delivery cannot be saved.
    if ($scenario.Name -eq 'TeamsStartFailure') { [IO.File]::WriteAllText((Join-Path $output 'history'), 'not a folder') }
    # A file where the folder belongs makes every operations write fail.
    if ($scenario.Name -in @('RecordFailure', 'StartRecordFailure','ManualRecordFailure')) { [IO.File]::WriteAllText((Join-Path $output 'operations'), 'not a folder') }
    # Only the start record fails: the file is gone once collecting begins.
    if ($scenario.Name -eq 'StartRecordFailure') { $teams.RemoveOnRequest = Join-Path $output 'operations' }
    $teams.Mode = $scenario.Teams
    $teams.Posts = 0
    $arguments = $scenario.Arguments
    if ($scenario.Name -in @('EmptyInvalidConfig','DamagedRunFile')) {
        # A second pass over the same fixture produces a genuinely empty change set.
        & $CollectorPath -OutputDirectory $output -NowUtc $now.AddHours(-1) -Sources NVD -NoNotify | Out-Null
        if ($scenario.Name -eq 'DamagedRunFile') {
            # The earlier run's source results no longer match the file its Commit entry names.
            $previous = Get-ChildItem -LiteralPath (Join-Path $output 'runs') -Directory | Select-Object -First 1
            [IO.File]::AppendAllText((Join-Path $previous.FullName 'observations.json'), ' ')
        }
    }
    $warnings = @(& $CollectorPath -OutputDirectory $output -NowUtc $now -RequestTimeoutSeconds 10 @arguments 3>&1 2>$null | Where-Object { $_ -is [Management.Automation.WarningRecord] } | ForEach-Object { $_.Message })
    $results += [pscustomobject]@{ Name = $scenario.Name; OutputDirectory = $output; ExitCode = $LASTEXITCODE; TeamsPosts = $teams.Posts; Warnings = $warnings }
}
[IO.File]::WriteAllText((Join-Path $OutputRoot 'fixture-results.json'), (ConvertTo-Json -InputObject $results -Depth 5), (New-Object Text.UTF8Encoding($false)))
exit 0
