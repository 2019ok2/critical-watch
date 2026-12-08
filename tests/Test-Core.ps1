$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot '../src/Core.ps1')
# Every collection saves its notification decision; these tests use the shipped defaults.
$PSDefaultParameterValues = @{ 'Invoke-CriticalWatch:NoticeConfig' = (Get-CWNotifyDefaultConfig) }

function Assert-True($Condition, [string]$Message) {
    if (-not $Condition) { throw "FAIL: $Message" }
}
function New-FixtureItem([string]$Id, [double]$Score, [string]$Published, [string]$Title = 'Candidate') {
    [pscustomobject][ordered]@{
        Source = 'Fixture'; RecordId = $Id; RecordType = 'CVE'; CveIds = @($Id)
        Title = $Title; Severity = 'CRITICAL'; SeverityScope = 'CVE'
        CvssScores = @([pscustomobject]@{Version='3.1';Source='fixture-vendor';Score=$Score})
        PublishedAt = $Published; UpdatedAt = $Published
        Url = ('https://example.invalid/' + $Id); Products = @()
        MatchReasons = @('CvssAtLeast9'); ContentFingerprintData = ''
    }
}
$temp = Join-Path ([IO.Path]::GetTempPath()) ('critical-watch-test-' + [guid]::NewGuid().ToString('N'))
$now = [DateTimeOffset]::Parse('2026-12-03T00:00:00Z')
try {
    $items = @(
        (New-FixtureItem 'CVE-2026-0001' 9.0 '2026-12-02T12:00:00Z' '=IMPORTXML("bad")'),
        (New-FixtureItem 'CVE-2010-0002' 9.8 '2010-01-01T00:00:00Z')
    )
    $snapshot = { param($Since,$Until) [pscustomobject]@{Source='Fixture';Mode='Snapshot';Items=$items;Warnings=@()} }.GetNewClosure()
    $fetchers = [ordered]@{Fixture=$snapshot}
    $r1 = Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers $fetchers -NowUtc $now -InitialLookbackDays 1
    Assert-True ($null -ne $r1) 'run must return a result'
    $warningDir = Join-Path $temp 'source-warnings'
    $warningData = @{ Messages=@('message B','message A'); Fail=$false }
    $warningSource = { if ($warningData.Fail) { throw 'missing response' }; [pscustomobject]@{ Mode='Delta'; Items=@(); Warnings=$warningData.Messages; CoverageNotes=@('coverage limit') } }.GetNewClosure()
    $warningFetchers = @{ Fixture=$warningSource }
    $warned = Invoke-CriticalWatch $warningDir $warningFetchers -NowUtc $now
    Assert-True ($warned.ExitCode -eq 0 -and $warned.Sources[0].WarningRunId -eq $warned.RunId -and $warned.Sources[0].CoverageNotes -contains 'coverage limit') 'A warning from a successful source must have an episode ID and preserve distinct coverage notes.'
    $warningData.Fail = $true
    $failedWarning = Invoke-CriticalWatch $warningDir $warningFetchers -NowUtc $now.AddHours(1)
    Assert-True ($failedWarning.ExitCode -eq 2) 'A source failure must remain observable during a warning episode.'
    $warningData.Fail = $false
    $warningData.Messages = @('message A','message B')
    $repeated = Invoke-CriticalWatch $warningDir $warningFetchers -NowUtc $now.AddHours(2)
    Assert-True ($repeated.Sources[0].WarningRunId -eq $warned.RunId) 'Reordered, continuing warnings must keep the same ID even after a source failure.'
    $warningData.Messages = @('message C')
    $changedWarning = Invoke-CriticalWatch $warningDir $warningFetchers -NowUtc $now.AddHours(3)
    Assert-True ($changedWarning.Sources[0].WarningRunId -eq $changedWarning.RunId) 'A changed warning must get a new ID.'
    $warningData.Messages = @()
    $cleared = Invoke-CriticalWatch $warningDir $warningFetchers -NowUtc $now.AddHours(4)
    Assert-True ($null -eq $cleared.Sources[0].WarningRunId -and $cleared.Sources[0].Warnings.Count -eq 0) 'Coverage notes alone must not trigger a warning.'
    $warningData.Messages = @('message C')
    $recurred = Invoke-CriticalWatch $warningDir $warningFetchers -NowUtc $now.AddHours(5)
    Assert-True ($recurred.Sources[0].WarningRunId -eq $recurred.RunId) 'A warning observed again after clearance must be delivered again.'
    Assert-True ($r1.ExitCode -eq 0 -and $r1.CandidateCount -eq 1) 'bootstrap must emit recent record only'
    $csv = @(Import-Csv -LiteralPath (Join-Path $temp 'latest.csv'))
    Assert-True ($csv.Count -eq 1 -and $csv[0].Title.StartsWith("'=")) 'CSV must neutralize spreadsheet formulas'
    $state = Get-Content -Raw -LiteralPath (Join-Path $temp 'state.json') | ConvertFrom-Json
    Assert-True (@($state.Sources.Fixture.Seen.PSObject.Properties).Count -eq 2) 'bootstrap must remember older records for later changes'

    # The initial cutoff is Dec 2 21:00 UTC, already Dec 3 in the caller's timezone.
    $precisionTime = [DateTimeOffset]'2026-12-04T06:00:00+09:00'
    $dateDirectory = Join-Path $temp 'date-precision'
    $kevItem = @{ RecordId='CVE-2020-91001'; RecordType='CVE'; CveIds=@('CVE-2020-91001'); Title='KEV fixture'
        PublishedAt='2026-12-02T00:00:00Z'; UpdatedAt=$null; Severity=$null; SeverityScope=$null
        CvssScores=@(); Products=@('Example'); Url='https://example.invalid/kev'; ContentFingerprintData=@{ShortDescription='Synthetic';KnownRansomwareCampaignUse=$null} }
    $advisory = @{ RecordId='ALAS2023-2026-91002'; RecordType='Advisory'; CveIds=@(); Title='ALAS fixture'; Severity='Critical'
        PublishedAt='2026-11-30T00:00:00Z'; UpdatedAt='2026-12-02T00:00:00Z'; SeverityScope='Advisory'
        CvssScores=@(); Products=@('Amazon Linux 2023'); Url='https://example.invalid/alas'; ContentFingerprintData='kernel' }
    $older = $advisory.Clone()
    $older.RecordId='ALAS2023-2026-91003'; $older.UpdatedAt='2026-12-01T00:00:00Z'
    $timed = @(
        (New-FixtureItem 'CVE-2026-91004' 9.5 '2026-12-02T20:59:59Z')
        (New-FixtureItem 'CVE-2026-91005' 9.5 '2026-12-02T21:00:00Z')
    )
    $precisionSources = [ordered]@{
        CISAKEV={ [pscustomobject]@{Mode='Snapshot';Items=@($kevItem)} }
        AmazonLinux2023={ [pscustomobject]@{Mode='Snapshot';Items=@($advisory,$older)} }
        RedHat={ [pscustomobject]@{Mode='Snapshot';Items=$timed} }
    }
    $precision = Invoke-CriticalWatch $dateDirectory $precisionSources -NowUtc $precisionTime
    $published = (ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $dateDirectory 'latest.json')))).Items
    Assert-True ($precision.ExitCode -eq 0) ('All bootstrap fixtures must be valid: ' + ($precision.Sources.Error -join ','))
    Assert-True ((@($published.RecordId | Sort-Object) -join ',') -eq 'ALAS2023-2026-91002,CVE-2020-91001,CVE-2026-91005') 'Initial KEV additions and ALAS updates must include the UTC cutoff day, while earlier days and timestamped records before the exact cutoff stay excluded.'
    $precisionState = ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $dateDirectory 'state.json')))
    foreach ($sourceStatus in $precision.Sources) {
        $savedSource = $precisionState.Sources.($sourceStatus.Source)
        Assert-True ([DateTimeOffset]$sourceStatus.CheckedFrom -eq $precisionTime.AddDays(-1) -and [DateTimeOffset]$savedSource.BootstrapSinceUtc -eq $precisionTime.AddDays(-1) -and [DateTimeOffset]$savedSource.LastSuccessUtc -eq $precisionTime) 'Day-precision emission must preserve the exact query start, bootstrap bound and checkpoint.'
    }
    $unchanged = Invoke-CriticalWatch $dateDirectory $precisionSources -NowUtc $precisionTime.AddHours(1)
    Assert-True ($unchanged.ExitCode -eq 0 -and $unchanged.CandidateCount -eq 0) 'Unchanged cutoff-day records are emitted only on the first run.'

    $responses = @(
        [pscustomobject]@{Mode='Unrecognized';Items=@()}
        [pscustomobject]@{Mode='Snapshot';Items=$items[0]}
        [pscustomobject]@{Mode='Snapshot';Items=@($items[0],$items[0])}
    )
    foreach ($invalidResponse in $responses) {
        $invalidFetcher = { $invalidResponse }.GetNewClosure()
        $invalid = Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers ([ordered]@{Fixture=$invalidFetcher}) -NowUtc $now.AddHours(1)
        Assert-True ($invalid.ExitCode -eq 2 -and $invalid.Sources[0].Status -eq 'Failed' -and $invalid.CandidateCount -eq 0) 'An invalid source result must fail without emitting changes.'
        $after = Get-Content -Raw -LiteralPath (Join-Path $temp 'state.json') | ConvertFrom-Json
        Assert-True ($after.Sources.Fixture.LastSuccessUtc -eq $state.Sources.Fixture.LastSuccessUtc -and $after.Sources.Fixture.Seen.'CVE-2026-0001'.Present) 'A malformed source result must preserve its last success and existing members.'
    }

    $r2 = Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers $fetchers -NowUtc $now.AddHours(12) -InitialLookbackDays 1
    Assert-True ($r2.CandidateCount -eq 0) 'same candidates must not be emitted twice'
    $items[1].Title = 'Old CVE changed after bootstrap'
    $items[1].CvssScores[0].Score = 10.0
    $r3 = Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers $fetchers -NowUtc $now.AddHours(24) -InitialLookbackDays 1
    Assert-True ($r3.CandidateCount -eq 1) 'updated old CVE must be emitted without publication-date exclusion'
    $json = Get-Content -Raw -LiteralPath (Join-Path $temp 'latest.json') | ConvertFrom-Json
    Assert-True ($json.Items[0].RecordId -eq 'CVE-2010-0002' -and $json.Items[0].ChangeType -eq 'Updated') 'updated record identity must be retained'

    $contextDirectory = Join-Path $temp 'context'
    $contextItem = New-FixtureItem 'CVE-2026-0010' 9.8 '2026-12-02T12:00:00Z'
    $contextItem.ContentFingerprintData = @{Advisories=@('RHSA-2026:1');Packages=@('old-package')}
    $contextFetcher = {param($Since,$Until) [pscustomobject]@{Source='Context';Mode='Snapshot';Items=@($contextItem);Warnings=@()}}.GetNewClosure()
    $contextSources = [ordered]@{Context=$contextFetcher}
    Invoke-CriticalWatch -OutputDirectory $contextDirectory -SourceFetchers $contextSources -NowUtc $now | Out-Null
    $contextItem.ContentFingerprintData.Packages = @('new-package')
    $contextChange = Invoke-CriticalWatch -OutputDirectory $contextDirectory -SourceFetchers $contextSources -NowUtc $now.AddHours(12)
    Assert-True ($contextChange.CandidateCount -eq 1) 'advisory/package context changes must be detected'
    $contextItem.ContentFingerprintData = [ordered]@{Packages=@('new-package');Advisories=@('RHSA-2026:1')}
    $contextReorder = Invoke-CriticalWatch -OutputDirectory $contextDirectory -SourceFetchers $contextSources -NowUtc $now.AddHours(24)
    Assert-True ($contextReorder.CandidateCount -eq 0) 'object key ordering must not create duplicate updates'

    $membershipDirectory = Join-Path $temp 'membership'
    $membership = @{Items=@((New-FixtureItem 'CVE-2026-0020' 9.8 '2026-12-02T12:00:00Z'))}
    $membershipFetcher = {param($Since,$Until) [pscustomobject]@{Source='Membership';Mode='Snapshot';Items=$membership.Items;Warnings=@()}}.GetNewClosure()
    $membershipSources = [ordered]@{Membership=$membershipFetcher}
    Invoke-CriticalWatch -OutputDirectory $membershipDirectory -SourceFetchers $membershipSources -NowUtc $now | Out-Null
    $returningItem = $membership.Items[0]
    $membership.Items = @()
    Invoke-CriticalWatch -OutputDirectory $membershipDirectory -SourceFetchers $membershipSources -NowUtc $now.AddHours(12) | Out-Null
    $membership.Items = @($returningItem)
    $reappeared = Invoke-CriticalWatch -OutputDirectory $membershipDirectory -SourceFetchers $membershipSources -NowUtc $now.AddHours(24)
    Assert-True ($reappeared.CandidateCount -eq 1) 'candidate returning to a successful snapshot must be emitted again'

    # A complete revision of one advisory can explicitly retire a tracked row in a delta.
    $deltaDirectory=Join-Path $temp 'delta-retirement'
    $delta=@{Items=$items;Missing=@()}
    $deltaFetch={ [pscustomobject]@{Mode='Delta';Items=$delta.Items;MissingRecordIds=$delta.Missing} }.GetNewClosure()
    $deltaSources=[ordered]@{Fixture=$deltaFetch}
    Invoke-CriticalWatch -OutputDirectory $deltaDirectory -SourceFetchers $deltaSources -NowUtc $now | Out-Null
    $delta.Items=@()
    $delta.Missing=@($items[0].RecordId)
    $delisted=Invoke-CriticalWatch -OutputDirectory $deltaDirectory -SourceFetchers $deltaSources -NowUtc $now.AddHours(1)
    $rows=(Get-Content (Join-Path $delisted.RunDirectory 'candidates.json') -Raw -Encoding utf8 | ConvertFrom-Json).Items
    Assert-True ($rows.Count -eq 1 -and $rows[0].ChangeType -eq 'NoLongerListed' -and $rows[0].RecordId -eq $items[0].RecordId) 'An explicit retirement in a delta must remove only the identified observation.'
    $again=Invoke-CriticalWatch -OutputDirectory $deltaDirectory -SourceFetchers $deltaSources -NowUtc $now.AddHours(2)
    Assert-True ($again.CandidateCount -eq 0) 'Repeated confirmation of the same retirement must not reopen review.'
    $delta.Items=@($items[0])
    $contradiction=Invoke-CriticalWatch -OutputDirectory $deltaDirectory -SourceFetchers $deltaSources -NowUtc $now.AddHours(3)
    Assert-True ($contradiction.ExitCode -eq 2 -and $contradiction.CandidateCount -eq 0) 'An adapter reporting a row as both present and missing must fail atomically.'
    $delta.Missing=@()
    $back=Invoke-CriticalWatch -OutputDirectory $deltaDirectory -SourceFetchers $deltaSources -NowUtc $now.AddHours(4)
    $rows=(Get-Content (Join-Path $back.RunDirectory 'candidates.json') -Raw -Encoding utf8 | ConvertFrom-Json).Items
    Assert-True ($rows.Count -eq 1 -and $rows[0].ChangeType -eq 'Reappeared') 'A retracted row reappearing unchanged in a delta must produce a return event.'
    $clockFailed=$false
    try { Invoke-CriticalWatch -OutputDirectory $deltaDirectory -SourceFetchers $deltaSources -NowUtc $now.AddHours(3.5) | Out-Null }
    catch { $clockFailed=$_.Exception.Message -match 'clock' }
    Assert-True $clockFailed 'A clock reversal inside the HTTP overlap must not publish or backdate updates.'

    $bootstrapDirectory = Join-Path $temp 'bootstrap-failure'
    Invoke-CriticalWatch -OutputDirectory $bootstrapDirectory -SourceFetchers ([ordered]@{Recovery={param($Since,$Until) throw 'Initial connection failed'}}) -NowUtc $now | Out-Null
    $recovery = @{Since=$null;Item=(New-FixtureItem 'CVE-2026-0030' 9.8 '2026-12-03T08:00:00Z')}
    $recoveryFetcher = {param($Since,$Until) $recovery.Since=$Since;[pscustomobject]@{Source='Recovery';Mode='Delta';Items=@($recovery.Item);Warnings=@()}}.GetNewClosure()
    $recovered = Invoke-CriticalWatch -OutputDirectory $bootstrapDirectory -SourceFetchers ([ordered]@{Recovery=$recoveryFetcher}) -NowUtc $now.AddHours(48)
    Assert-True ($recovery.Since -eq $now.AddDays(-1)) 'first successful retry must retain the initial lower time bound'
    Assert-True ($recovered.CandidateCount -eq 1) 'bootstrap outage must not discard candidates published during the outage'

    $publicationDirectory = Join-Path $temp 'publication-failure'
    $realWriter = ${function:Write-CWAtomicText}
    $publicationThrew = $false
    try {
        function Write-CWAtomicText {
            param([string]$Path,[AllowEmptyString()][string]$Text,[switch]$Bom)
            if ((Split-Path -Leaf $Path) -eq 'latest.csv') { throw [IO.IOException]::new('Simulated Excel sharing violation') }
            & $realWriter -Path $Path -Text $Text -Bom:$Bom
        }
        try { $publicationResult=Invoke-CriticalWatch -OutputDirectory $publicationDirectory -SourceFetchers $fetchers -NowUtc $now } catch { $publicationThrew=$true }
    }
    finally { Set-Item Function:Write-CWAtomicText -Value $realWriter }
    Assert-True (-not $publicationThrew) 'locked latest.csv must not abort committed collection'
    Assert-True ($publicationResult.ExitCode -eq 2 -and $publicationResult.LatestRefreshErrors.Count -eq 1) 'locked latest.csv must be reported explicitly'
    $publicationState=Get-Content -Raw -LiteralPath (Join-Path $publicationDirectory 'state.json') | ConvertFrom-Json
    Assert-True ($publicationState.Sources.Fixture.LastSuccessUtc -eq $now.ToString('o')) 'immutable output must permit checkpoint progress when latest.csv is locked'
    Assert-True (Test-Path -LiteralPath (Join-Path $publicationResult.RunDirectory 'candidates.csv')) 'collected records must remain available in the immutable run'

    # Real NVD and Red Hat adapters behind the collector's parser. An error body or
    # a null page must fail its source: the checkpoint stays, and no known Red Hat
    # CVE is marked as delisted (then reappeared) because of a bad response.
    . (Join-Path $PSScriptRoot '../src/Nvd.ps1')
    . (Join-Path $PSScriptRoot '../src/RedHat.ps1')
    $cwTestResponses = @{ Healthy = $true }
    $cwTestNvdPage = '{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-0041","published":"2026-12-02T12:00:00.000","lastModified":"2026-12-02T12:00:00.000","metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","cvssData":{"version":"3.1","baseScore":9.8,"baseSeverity":"CRITICAL"}}]}}}]}'
    $cwTestRedHatPage = '[{"CVE":"CVE-2026-0040","severity":"critical","public_date":"2026-12-02T12:00:00Z","cvss3_score":"9.8","cvss3_scoring_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","cvss_score":null,"cvss_scoring_vector":null,"advisories":[],"affected_packages":[],"bugzilla_description":"core fixture"}]'
    # Plain script blocks, like Collect-Critical.ps1, so they resolve the dot-sourced adapters.
    $cwTestFetchJson = {
        param($Url)
        $text = if ($Url -like 'https://services.nvd.nist.gov/*') {
            if ($cwTestResponses.Healthy) { $cwTestNvdPage } else { '{"error":"temporary"}' }
        } elseif (-not $cwTestResponses.Healthy) { 'null' } elseif ($Url -match '[?&]page=1&') { $cwTestRedHatPage } else { '[]' }
        return ,(ConvertFrom-CWJsonText $text)
    }
    $cwTestSources = [ordered]@{
        NVD = { param($Since,$Until,$TrackedRecordIds) Get-NvdCandidates -Since $Since -Until $Until -FetchJson $cwTestFetchJson -TrackedRecordIds $TrackedRecordIds }
        RedHat = { param($Since,$Until) Get-RedHatCandidates -FetchJson $cwTestFetchJson }
    }
    $responseDirectory = Join-Path $temp 'invalid-responses'
    $healthy = Invoke-CriticalWatch -OutputDirectory $responseDirectory -SourceFetchers $cwTestSources -NowUtc $now
    Assert-True ($healthy.ExitCode -eq 0 -and $healthy.CandidateCount -eq 2) ('real adapters must collect the fixture: ' + ($healthy.Sources | Out-String))
    $cwTestResponses.Healthy = $false
    $invalid = Invoke-CriticalWatch -OutputDirectory $responseDirectory -SourceFetchers $cwTestSources -NowUtc $now.AddHours(12)
    Assert-True ($invalid.ExitCode -eq 2 -and $invalid.Status -eq 'Failed' -and $invalid.CandidateCount -eq 0 -and @($invalid.Sources | Where-Object Status -eq 'Failed').Count -eq 2) ('invalid responses must fail both sources without events: ' + ($invalid.Sources | Out-String))
    $responseState = Get-Content -Raw -LiteralPath (Join-Path $responseDirectory 'state.json') | ConvertFrom-Json
    Assert-True ($responseState.Sources.NVD.LastSuccessUtc -eq $now.ToString('o') -and $responseState.Sources.RedHat.LastSuccessUtc -eq $now.ToString('o')) 'an invalid response must not advance a checkpoint'
    Assert-True ($responseState.Sources.RedHat.Seen.'CVE-2026-0040'.Present -eq $true) 'a null Red Hat page must not mark known CVEs as delisted'
    $cwTestResponses.Healthy = $true
    $restored = Invoke-CriticalWatch -OutputDirectory $responseDirectory -SourceFetchers $cwTestSources -NowUtc $now.AddHours(24)
    Assert-True ($restored.ExitCode -eq 0 -and $restored.CandidateCount -eq 0) 'the next healthy run must not report a reappearance or update'

    $before = Get-Content -Raw -LiteralPath (Join-Path $temp 'state.json') | ConvertFrom-Json
    $failureFetchers = [ordered]@{Fixture={param($Since,$Until) throw 'Simulated HTTP failure'}}
    $r4 = Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers $failureFetchers -NowUtc $now.AddHours(36)
    Assert-True ($r4.ExitCode -eq 2 -and $r4.Status -eq 'Failed') 'failed source must be explicit, not success with zero records'
    $after = Get-Content -Raw -LiteralPath (Join-Path $temp 'state.json') | ConvertFrom-Json
    Assert-True ($after.Sources.Fixture.LastSuccessUtc -eq $before.Sources.Fixture.LastSuccessUtc) 'failure must not advance source checkpoint'

    $goodItem = New-FixtureItem 'CVE-2026-0003' 9.8 '2026-12-04T01:00:00Z'
    $good = {param($Since,$Until) [pscustomobject]@{Source='Good';Mode='Delta';Items=@($goodItem);Warnings=@()}}.GetNewClosure()
    $mixed = [ordered]@{Fixture={param($Since,$Until) throw 'Simulated outage'};Good=$good}
    $r5 = Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers $mixed -NowUtc $now.AddHours(48)
    Assert-True ($r5.ExitCode -eq 2 -and $r5.Status -eq 'Partial' -and $r5.CandidateCount -eq 1) 'partial outage must preserve successful results and show partial status'
    $after = Get-Content -Raw -LiteralPath (Join-Path $temp 'state.json') | ConvertFrom-Json
    Assert-True ($after.Sources.Good.LastSuccessUtc -eq $now.AddHours(48).ToString('o')) 'successful source must advance its own checkpoint'

    $lock = [IO.File]::Open((Join-Path $temp '.collector.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $blocked = $false
    try { Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers $fetchers -NowUtc $now.AddHours(60) | Out-Null } catch { $blocked = $true } finally { $lock.Dispose() }
    Assert-True $blocked 'concurrent invocation must not corrupt state'

    # state.json is the projection of the history: a damaged one is rebuilt from it, so
    # deduplication survives, and the run reports the rebuild.
    [IO.File]::WriteAllText((Join-Path $temp 'state.json'), '{broken json', [Text.UTF8Encoding]::new($false))
    $rebuilt = Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers $fetchers -NowUtc $now.AddHours(72)
    Assert-True ($rebuilt.ExitCode -eq 0 -and $rebuilt.CandidateCount -eq 0 -and @($rebuilt.ProjectionNotes | Where-Object { $_ -like 'state.json could not be read*' }).Count -eq 1) 'a damaged state.json must be rebuilt from the history without resetting deduplication, and reported'
    Write-Host 'PASS: core bootstrap, old-CVE update, deduplication, CSV safety, failure checkpoint, invalid NVD and Red Hat responses, partial failure, locking, damaged state.json rebuilt from the history'
}
finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
