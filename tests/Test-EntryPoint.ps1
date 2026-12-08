#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

function Assert-EntryPoint {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw ('FAIL: ' + $Message) }
}

# Rebinding the entry-point callbacks to new modules used to hide every
# script-local adapter. Exercise the actual file invocation in a clean process;
# dot-sourcing helpers into this test would hide that production failure.
$projectRoot = Split-Path -Parent $PSScriptRoot
$fixtureDirectory = Join-Path $PSScriptRoot 'fixtures/entrypoint'
$engineName = if ($PSVersionTable.PSEdition -eq 'Desktop') { 'powershell.exe' }
    elseif ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) { 'pwsh.exe' }
    else { 'pwsh' }
$engine = Join-Path $PSHOME $engineName
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('cw entrypoint ' + [guid]::NewGuid().ToString('N'))
$previousTelemetry = $env:POWERSHELL_TELEMETRY_OPTOUT
try {
    $installation = Join-Path $temporary 'installation with spaces'
    [IO.Directory]::CreateDirectory($installation) | Out-Null
    Copy-Item -LiteralPath (Join-Path $projectRoot 'Collect-Critical.ps1') -Destination $installation
    Copy-Item -LiteralPath (Join-Path $projectRoot 'Set-CriticalReview.ps1') -Destination $installation
    Copy-Item -LiteralPath (Join-Path $projectRoot 'src') -Destination $installation -Recurse
    Copy-Item -LiteralPath (Join-Path $projectRoot 'config') -Destination $installation -Recurse
    $collector = Join-Path $installation 'Collect-Critical.ps1'
    $outputRoot = Join-Path $temporary 'output with spaces'
    $wrapper = Join-Path $fixtureDirectory 'Invoke-CollectorFixture.ps1'
    $env:POWERSHELL_TELEMETRY_OPTOUT = '1'
    $childOutput = (& $engine -NoLogo -NoProfile -NonInteractive -File $wrapper -CollectorPath $collector -OutputRoot $outputRoot -FixtureDirectory $fixtureDirectory 2>&1 | Out-String)
    $childExitCode = $LASTEXITCODE
    $summaryPath = Join-Path $outputRoot 'fixture-invocations.json'
    Assert-EntryPoint (Test-Path -LiteralPath $summaryPath) ('The child process must finish the direct invocations. Exit=' + $childExitCode + '; output=' + $childOutput)
    $parsedInvocations = Get-Content -Encoding UTF8 -Raw -LiteralPath $summaryPath | ConvertFrom-Json
    $invocations = @($parsedInvocations)
    Assert-EntryPoint ($invocations.Count -eq 3) 'Relative, explicit FileSystem, and default paths must all run in the same disposable child process.'
    Assert-EntryPoint (@(Get-ChildItem -Force -LiteralPath (Join-Path $outputRoot 'native working directory')).Count -eq 0) 'Collection, notification and human review must never write to the unrelated process working directory.'

    $expected = [ordered]@{
        NVD = 'CVE-2026-91001'
        RedHat = 'CVE-2026-91002'
        AmazonLinux2023 = 'ALAS2023-2026-91003'
        OracleMySQL = 'cpu-entrypoint/CVE-2026-91004'
        CISAKEV = 'CVE-2026-91005'
    }
    foreach ($invocation in $invocations) {
        Assert-EntryPoint ($invocation.ReviewExitCode -eq 0) 'Set-CriticalReview must accept the same path form used by the collector.'
        $decision = Import-Csv -LiteralPath (Join-Path $invocation.OutputDirectory 'review-all.csv') | Where-Object Id -eq 'CVE-2026-91002'
        Assert-EntryPoint ($decision.Note -eq 'Relative path test') 'The human decision must reach the requested collection ledger.'
        $operations = @(Get-ChildItem -LiteralPath (Join-Path $invocation.OutputDirectory 'operations') -Filter '*.json' -File | ForEach-Object { $_.Name -replace '^[^.]+', '<attempt>' } | Sort-Object)
        Assert-EntryPoint (($operations -join ',') -ceq '<attempt>.finished.json,<attempt>.started.json') 'The collector must record the start and the result of the operation, each in a file of its own, in the same output directory.'
        $report = Get-Content -Encoding UTF8 -Raw -LiteralPath (Join-Path $invocation.OutputDirectory 'status.json') | ConvertFrom-Json
        $sourceErrors = $report.Sources | Select-Object Source, Status, Error | ConvertTo-Json -Depth 5 -Compress
        Assert-EntryPoint ($invocation.ExitCode -eq 0 -and $report.Status -eq 'Success') ('Normally invoking Collect-Critical.ps1 must succeed for every source. ' + $sourceErrors)
        Assert-EntryPoint (@($invocation.LeakedFunctions).Count -eq 0) 'Collection must not export its helper functions into the caller or global scope.'
        Assert-EntryPoint (@($report.Sources).Count -eq 5 -and $report.CandidateCount -eq 5) 'All five adapters must produce one candidate each.'

        $payload = Get-Content -Encoding UTF8 -Raw -LiteralPath (Join-Path $invocation.OutputDirectory 'latest.json') | ConvertFrom-Json
        $runPayload = Get-Content -Encoding UTF8 -Raw -LiteralPath (Join-Path $report.RunDirectory 'candidates.json') | ConvertFrom-Json
        $state = Get-Content -Encoding UTF8 -Raw -LiteralPath (Join-Path $invocation.OutputDirectory 'state.json') | ConvertFrom-Json
        Assert-EntryPoint (@($payload.Items).Count -eq 5 -and @($runPayload.Items).Count -eq 5) 'Latest and immutable run output must contain all five parsed candidates.'
        foreach ($source in $expected.Keys) {
            $status = @($report.Sources | Where-Object Source -eq $source)
            $item = @($payload.Items | Where-Object Source -eq $source)
            $runItem = @($runPayload.Items | Where-Object Source -eq $source)
            Assert-EntryPoint ($status.Count -eq 1 -and $status[0].Status -eq 'Success' -and $status[0].MatchingRecords -eq 1 -and $status[0].NewOrUpdated -eq 1) ($source + ' must report its successfully parsed record.')
            Assert-EntryPoint ($item.Count -eq 1 -and $item[0].RecordId -ceq $expected[$source] -and $item[0].ChangeType -eq 'New') ($source + ' must save the hand-checked fixture identity as a new candidate.')
            Assert-EntryPoint ($runItem.Count -eq 1 -and $runItem[0].RecordId -ceq $expected[$source]) ($source + ' must also appear in immutable run output.')
            $checkpoint = $state.Sources.PSObject.Properties[$source].Value
            Assert-EntryPoint ([DateTimeOffset]$checkpoint.LastSuccessUtc -eq [DateTimeOffset]'2026-12-03T00:00:00Z') ($source + ' checkpoint must advance after success.')
        }
        $nvd = @($payload.Items | Where-Object Source -eq 'NVD')[0]
        $redHat = @($payload.Items | Where-Object Source -eq 'RedHat')[0]
        $alas = @($payload.Items | Where-Object Source -eq 'AmazonLinux2023')[0]
        $oracle = @($payload.Items | Where-Object Source -eq 'OracleMySQL')[0]
        Assert-EntryPoint ($nvd.MaxCvss -eq 9.8 -and $nvd.Title -ceq 'NVD entry-point fixture') 'NVD JSON must reach its real score and description parser.'
        Assert-EntryPoint ($redHat.MaxCvss -eq 9.1 -and $redHat.Title -ceq 'Red Hat entry-point fixture') 'Red Hat JSON must reach its real score and description parser.'
        Assert-EntryPoint ($alas.Severity -eq 'Critical' -and $alas.CveIds -contains 'CVE-2026-91003') 'ALAS HTML must reach its real severity and CVE parser.'
        Assert-EntryPoint ($oracle.MaxCvss -eq 9.7 -and $oracle.Products -contains 'MySQL Server 8.4.0') 'Oracle RSS and CSAF JSON must reach the real MySQL-scoped parser.'
        Assert-EntryPoint ($report.ReviewTotalCount -eq 5 -and $report.ReviewPendingCount -eq 5) 'Each isolated invocation must build its own five-record review queue.'
        $review = Import-Csv -LiteralPath (Join-Path $invocation.OutputDirectory 'review-queue.csv') | Where-Object Id -eq 'CVE-2026-91005'
        Assert-EntryPoint ($review.MeetsThreshold -eq 'True' -and !$review.MaxCvss -and $review.CurrentMatchState -match '悪用') 'The unscored KEV item must show why it qualifies.'

        # Notification runs through the same normal invocation after the commit.
        $posts = @($invocation.TeamsPosts)
        Assert-EntryPoint ($posts.Count -eq 1) ('Each collection must post exactly one Teams message. Posts=' + $posts.Count)
        foreach ($watched in @('CVE-2026-91002', 'ALAS2023-2026-91003', 'CVE-2026-91004', 'CVE-2026-91005', 'CISA KEV', '悪用', 'RHEL', 'Amazon Linux', 'MySQL')) {
            Assert-EntryPoint ($posts[0].Contains($watched)) ('The Teams message must include the watched item ' + $watched)
        }
        Assert-EntryPoint (-not $posts[0].Contains('CVE-2026-91001')) 'An NVD candidate without watched products must not be posted.'
        $records = @(Get-ChildItem -LiteralPath (Join-Path (Join-Path $invocation.OutputDirectory 'delivery') 'teams') -File)
        $record = $null
        if ($records.Count -eq 1) { $record = Get-Content -Encoding UTF8 -Raw -LiteralPath $records[0].FullName | ConvertFrom-Json }
        Assert-EntryPoint ($null -ne $record -and $record.Status -eq 'Sent' -and $record.Items -eq 4 -and (@($record.Runs) -join ',') -ceq $report.RunId) 'One delivery record must name the sent run and its four items.'
        $leaks = @(Get-ChildItem -LiteralPath $invocation.OutputDirectory -Recurse -File | Where-Object { [IO.File]::ReadAllText($_.FullName).Contains('fixture-signature') })
        Assert-EntryPoint ($leaks.Count -eq 0) ('The webhook URL must not be written to the output directory: ' + (@($leaks | ForEach-Object { $_.Name }) -join ', '))
    }
    Assert-EntryPoint ($childExitCode -eq 0) ('The fixture wrapper must exit successfully. Output=' + $childOutput)
    Write-Host 'PASS: collector and review commands use relative, FileSystem and default paths, with five adapters and isolated calls'
}
finally {
    $env:POWERSHELL_TELEMETRY_OPTOUT = $previousTelemetry
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Recurse -Force }
}
