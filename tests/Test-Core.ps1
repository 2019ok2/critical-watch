$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot '../src/Core.ps1')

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
    Assert-True ($r1.ExitCode -eq 0 -and $r1.CandidateCount -eq 1) 'bootstrap must emit recent record only'
    $csv = @(Import-Csv -LiteralPath (Join-Path $temp 'latest.csv'))
    Assert-True ($csv.Count -eq 1 -and $csv[0].Title.StartsWith("'=")) 'CSV must neutralize spreadsheet formulas'
    $state = Get-Content -Raw -LiteralPath (Join-Path $temp 'state.json') | ConvertFrom-Json
    Assert-True (@($state.Sources.Fixture.Seen.PSObject.Properties).Count -eq 2) 'bootstrap must remember older records for later changes'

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

    [IO.File]::WriteAllText((Join-Path $temp 'state.json'), '{broken json', [Text.UTF8Encoding]::new($false))
    $blocked = $false
    try { Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers $fetchers -NowUtc $now.AddHours(72) | Out-Null } catch { $blocked = $true }
    Assert-True $blocked 'corrupt state must not silently reset deduplication'
    Write-Host 'PASS: core bootstrap, old-CVE update, deduplication, CSV safety, failure checkpoint, partial failure, locking, corrupt-state handling'
}
finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
