#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot '../src/Core.ps1')
$PSDefaultParameterValues = @{ 'Invoke-CriticalWatch:NoticeConfig' = (Get-CWNotifyDefaultConfig) }

function Assert-History([bool]$Condition, [string]$Message) { if (-not $Condition) { throw ('FAIL: ' + $Message) } }

function New-HistoryItem([string]$Id, [double]$Score, [string]$Published) {
    [pscustomobject][ordered]@{
        Source = 'Fixture'; RecordId = $Id; RecordType = 'CVE'; CveIds = @($Id)
        Title = 'Candidate'; Severity = 'CRITICAL'; SeverityScope = 'CVE'
        CvssScores = @([pscustomobject]@{ Version = '3.1'; Source = 'fixture-vendor'; Score = $Score })
        PublishedAt = $Published; UpdatedAt = $Published
        Url = ('https://example.invalid/' + $Id); Products = @()
        MatchReasons = @('CvssAtLeast9'); ContentFingerprintData = ''
    }
}

function Read-SavedState([string]$Directory) { ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $Directory 'state.json')))) }

function Get-RebuiltState([string]$Directory) {
    $notes = New-Object 'Collections.Generic.List[string]'
    return (Get-CWCheckpointProjection -Directory $Directory -History (Read-CWHistory -Directory $Directory) -Notes $notes)
}

function Get-Failure([scriptblock]$Action) {
    try { & $Action | Out-Null } catch { return $_.Exception.Message }
    return $null
}

$temp = Join-Path ([IO.Path]::GetTempPath()) ('cw-history-' + [guid]::NewGuid().ToString('N'))
$now = [DateTimeOffset]'2026-12-03T00:00:00Z'
try {
    # 1. A sequence that exercises every kind of observation: a baseline record outside
    #    the initial window, a current candidate, a change of the baseline record, its
    #    disappearance and reappearance, a source failure, a warning, and a source added
    #    later whose first request fails.
    $directory = Join-Path $temp 'output'
    $data = @{ Items = @((New-HistoryItem 'CVE-2026-0001' 9.0 '2026-12-02T12:00:00Z'), (New-HistoryItem 'CVE-2010-0002' 9.8 '2010-01-01T00:00:00Z')); Fail = $false; Warnings = @() }
    $snapshot = { param($Since, $Until) if ($data.Fail) { throw 'Simulated outage' }; [pscustomobject]@{ Source = 'Fixture'; Mode = 'Snapshot'; Items = @($data.Items); Warnings = @($data.Warnings) } }.GetNewClosure()
    $fetchers = [ordered]@{ Fixture = $snapshot }
    $baseline = Invoke-CriticalWatch $directory $fetchers -NowUtc $now
    Assert-History ($baseline.ExitCode -eq 0 -and $baseline.CandidateCount -eq 1) 'The first run publishes the current candidate and keeps the older record as a baseline.'
    $observations = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $baseline.RunDirectory 'observations.json'))))
    Assert-History (@($observations.Sources.Fixture.Seen.Keys).Count -eq 2 -and $observations.Sources.Fixture.BootstrapSinceUtc) 'The observations of the first run keep the baseline record outside the window and the start of the source.'
    $data.Items[1].CvssScores[0].Score = 10.0
    [void](Invoke-CriticalWatch $directory $fetchers -NowUtc $now.AddHours(12))
    $unchanged = Invoke-CriticalWatch $directory $fetchers -NowUtc $now.AddHours(18)
    $observations = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $unchanged.RunDirectory 'observations.json'))))
    Assert-History ($unchanged.CandidateCount -eq 0 -and @($observations.Sources.Fixture.Seen.Keys).Count -eq 0) 'A run that sees nothing new keeps no record in its observations.'
    $middleState = [IO.File]::ReadAllText((Join-Path $directory 'state.json'))
    $old = $data.Items[1]
    $data.Items = @($data.Items[0])
    $gone = Invoke-CriticalWatch $directory $fetchers -NowUtc $now.AddHours(24)
    Assert-History (@(ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $gone.RunDirectory 'candidates.json')))).Items | Where-Object { $_.ChangeType -eq 'NoLongerListed' }).Count -eq 1) 'The disappearance is a change of the run.'
    $data.Items = @($data.Items[0], $old)
    [void](Invoke-CriticalWatch $directory $fetchers -NowUtc $now.AddHours(36))
    $data.Fail = $true
    $failed = Invoke-CriticalWatch $directory $fetchers -NowUtc $now.AddHours(48)
    Assert-History ($failed.ExitCode -eq 2) 'A failed source is a failed run.'
    $data.Fail = $false
    $data.Warnings = @('Coverage changed')
    $fetchers['Later'] = { param($Since, $Until) throw 'First request of a new source failed' }
    [void](Invoke-CriticalWatch $directory $fetchers -NowUtc $now.AddHours(60))

    # 2. The history: one Created entry, then one Commit per run, each following the last.
    $history = Read-CWHistory -Directory $directory
    $commits = @($history.Entries | Where-Object { $_.Entry.Type -eq 'Commit' })
    Assert-History ($history.LastSeq -eq 8 -and $history.Entries[0].Entry.Type -eq 'Created' -and $commits.Count -eq 7 -and $history.StoreId -match '^[a-f0-9]{32}$') 'The history starts once and saves every run.'
    foreach ($commit in $commits) {
        foreach ($name in Get-CWRunFileNames) {
            $fact = Get-CWFileFact (Join-Path (Join-Path (Join-Path $directory 'runs') $commit.Entry.RunId) $name)
            Assert-History ($fact.Hash -eq $commit.Entry.Files[$name].Hash -and $fact.Length -eq $commit.Entry.Files[$name].Length) ('The Commit entry names ' + $name + ' as written.')
        }
    }
    $saved = Read-SavedState $directory
    Assert-History ($saved.LedgerSeq -eq 8 -and $saved.LedgerHash -eq $history.LastHash) 'state.json names the last history entry it includes.'
    Assert-History ($saved.Sources.Contains('Later') -and $null -eq $saved.Sources.Later.LastSuccessUtc -and $saved.Sources.Later.BootstrapSinceUtc) 'A source whose first request failed keeps its start.'

    # 3. state.json is a projection: rebuilt from the history or caught up from an older
    #    copy, it is the state the collector saved.
    $expected = Get-CWValueHash $saved
    Remove-Item -LiteralPath (Join-Path $directory 'state.json')
    Assert-History ((Get-CWValueHash (Get-RebuiltState $directory)) -eq $expected) 'state.json rebuilt from the history equals the one the collector saved.'
    [IO.File]::WriteAllText((Join-Path $directory 'state.json'), $middleState)
    Assert-History ((Get-CWValueHash (Get-RebuiltState $directory)) -eq $expected) 'An older state.json is caught up to the same state.'
    Remove-Item -LiteralPath (Join-Path $directory 'state.json')
    $rebuiltRun = Invoke-CriticalWatch $directory $fetchers -NowUtc $now.AddHours(72)
    Assert-History ($rebuiltRun.CandidateCount -eq 0 -and @($rebuiltRun.ProjectionNotes | Where-Object { $_ -like 'state.json was missing*' }).Count -eq 1) 'A collection without state.json rebuilds it, keeps deduplication and reports the rebuild.'

    # 4. Lost or changed facts stop the collector instead of being rebuilt around. A lost
    #    last entry leaves its run unpublished, which is found without state.json; when
    #    the run is lost too, state.json still names the entry.
    $folder = Join-Path $directory 'history'
    $current = Read-CWHistory -Directory $directory
    $last = Join-Path $folder ($current.LastSeq.ToString('D8') + '.json')
    $lastBytes = [IO.File]::ReadAllBytes($last)
    $lastRunId = [string]$current.Entries[-1].Entry.RunId
    $statePath = Join-Path $directory 'state.json'
    $stateBytes = [IO.File]::ReadAllBytes($statePath)
    Remove-Item -LiteralPath $last, $statePath
    $message = Get-Failure { Invoke-CriticalWatch $directory $fetchers -NowUtc $now.AddHours(84) }
    Assert-History ($message -like ('*runs/' + $lastRunId + ' was saved, but no history entry publishes it*') -and -not [IO.File]::Exists($statePath)) ('A saved run that no entry publishes is a loss of facts. Got: ' + $message)
    [IO.File]::WriteAllBytes($statePath, $stateBytes)
    $lastRun = Join-Path (Join-Path $directory 'runs') $lastRunId
    [IO.Directory]::Move($lastRun, (Join-Path $temp 'held-run'))
    $message = Get-Failure { Invoke-CriticalWatch $directory $fetchers -NowUtc $now.AddHours(84) }
    Assert-History ($message -like '*Later history was lost*') ('A history shorter than state.json is a loss of facts. Got: ' + $message)
    [IO.Directory]::Move((Join-Path $temp 'held-run'), $lastRun)
    [IO.File]::WriteAllBytes($last, $lastBytes)
    $third = Join-Path $folder '00000003.json'
    $thirdBytes = [IO.File]::ReadAllBytes($third)
    Remove-Item -LiteralPath $third
    $message = Get-Failure { Read-CWHistory -Directory $directory }
    Assert-History ($message -like '*00000003 is missing*') ('A gap in the history is found. Got: ' + $message)
    $changed = [Text.Encoding]::UTF8.GetString($thirdBytes).Replace('"At":', '"At" :')
    [IO.File]::WriteAllText($third, $changed, (New-Object Text.UTF8Encoding($false)))
    $message = Get-Failure { Read-CWHistory -Directory $directory }
    Assert-History ($message -like '*00000004 does not follow*') ('A changed entry breaks the chain at the next one. Got: ' + $message)
    [IO.File]::WriteAllBytes($third, $thirdBytes)
    $observationsPath = Join-Path (Join-Path (Join-Path $directory 'runs') $baseline.RunId) 'observations.json'
    $observationsText = [IO.File]::ReadAllText($observationsPath)
    [IO.File]::WriteAllText($observationsPath, $observationsText.Replace('"Status":', '"Status" :'), (New-Object Text.UTF8Encoding($false)))
    Remove-Item -LiteralPath (Join-Path $directory 'state.json')
    $message = Get-Failure { Get-RebuiltState $directory }
    Assert-History ($message -like '*observations.json differs from the file the history saved*') ('A changed run file is not used to rebuild. Got: ' + $message)
    [IO.File]::WriteAllText($observationsPath, $observationsText, (New-Object Text.UTF8Encoding($false)))
    [void](Get-RebuiltState $directory)

    # 5. An entry is never replaced: an append from a stale history fails, and leaves
    #    the entry and no temporary file behind. A leftover temporary file is not an entry.
    $current = Read-CWHistory -Directory $directory
    $stale = @{ Entries = @(); LastSeq = $current.LastSeq - 1; LastHash = $current.Entries[$current.LastSeq - 2].Hash; RunIds = @{}; StoreId = $current.StoreId }
    $before = [IO.File]::ReadAllBytes((Join-Path $folder ($current.LastSeq.ToString('D8') + '.json')))
    $message = Get-Failure { Add-CWHistoryEntry -Directory $directory -History $stale -Type 'Commit' -Data ([ordered]@{ RunId = '20261203T000000000Z-0000abcd'; Files = $current.Entries[-1].Entry.Files }) }
    $after = [IO.File]::ReadAllBytes((Join-Path $folder ($current.LastSeq.ToString('D8') + '.json')))
    Assert-History ($null -ne $message -and [Convert]::ToBase64String($before) -eq [Convert]::ToBase64String($after) -and @(Get-ChildItem -LiteralPath $folder -Filter '*.tmp').Count -eq 0) 'An append never replaces an existing entry.'
    [IO.File]::WriteAllText((Join-Path $folder '00000099.json.0123.tmp'), 'partial')
    Assert-History ((Read-CWHistory -Directory $directory).LastSeq -eq $current.LastSeq) 'A temporary file of an unfinished append is not an entry.'

    # 6. A directory saved by an earlier version, without a history, is not continued.
    $earlier = Join-Path $temp 'earlier'
    [void][IO.Directory]::CreateDirectory($earlier)
    $earlierState = '{"SchemaVersion":2,"Sources":{}}'
    [IO.File]::WriteAllText((Join-Path $earlier 'state.json'), $earlierState)
    $message = Get-Failure { Invoke-CriticalWatch $earlier $fetchers -NowUtc $now }
    Assert-History ($message -like '*no history folder*' -and [IO.File]::ReadAllText((Join-Path $earlier 'state.json')) -eq $earlierState -and -not (Test-Path -LiteralPath (Join-Path $earlier 'history')) -and -not (Test-Path -LiteralPath (Join-Path $earlier 'runs'))) ('An output directory without history is refused unchanged. Got: ' + $message)

    Write-Host 'PASS: history chain, run files named by hash, state.json rebuilt and caught up from the history, lost and changed history and run files stop the collector, entries never replaced, earlier output directories refused'
}
finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
