$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot '../src/Core.ps1')
# Every collection saves its notification decision; these tests use the shipped defaults.
$PSDefaultParameterValues = @{ 'Invoke-CriticalWatch:NoticeConfig' = (Get-CWNotifyDefaultConfig) }

function Assert-Review($Condition,[string]$Message) { if (-not $Condition) { throw ('FAIL: '+$Message) } }
function New-ReviewFixture([string]$Source,[string]$Id,[double]$Score=9.0) {
    [pscustomobject]@{
        Source=$Source;RecordId=$Id;RecordType='CVE';CveIds=@($Id);Title='Vulnerability'
        Severity='HIGH';SeverityScope='CVE';CvssScores=@([pscustomobject]@{Version='3.1';Source=$Source;Score=$Score})
        PublishedAt='2026-12-02T12:00:00Z';UpdatedAt='2026-12-02T12:00:00Z'
        Url=('https://example.invalid/'+$Source+'/'+$Id);Products=@('product 1')
        ContentFingerprintData=@{Remediations=@('patch 1')}
    }
}
function Read-ReviewJson([string]$Directory,[string]$Name) { Get-Content -Encoding UTF8 -Raw -LiteralPath (Join-Path $Directory $Name) | ConvertFrom-Json }
$temp=Join-Path ([IO.Path]::GetTempPath()) ('critical-review-test-'+[guid]::NewGuid().ToString('N'))
$now=[DateTimeOffset]::Parse('2026-12-03T00:00:00Z')
try {
    # A missing queue or per-run-only queue loses pending work after the next no-op run.
    $a=New-ReviewFixture 'A' 'CVE-2026-10001' 9.0
    $b=New-ReviewFixture 'B' 'CVE-2026-10001' 7.1
    $b.Severity='CRITICAL'
    $aFetch={param($Since,$Until) [pscustomobject]@{Source='A';Mode='Delta';Items=@($a);Warnings=@()}}.GetNewClosure()
    $bFetch={param($Since,$Until) [pscustomobject]@{Source='B';Mode='Delta';Items=@($b);Warnings=@()}}.GetNewClosure()
    $sources=[ordered]@{A=$aFetch;B=$bFetch}
    $r1=Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers $sources -NowUtc $now
    Assert-Review (Test-Path -LiteralPath (Join-Path $temp 'review-queue.json')) 'collector must publish a durable review queue'
    $queue=Read-ReviewJson $temp 'review-queue.json'
    Assert-Review ($queue.Items.Count -eq 1 -and $queue.Items[0].Id -eq 'CVE-2026-10001') 'one CVE across sources must have one review entry'
    Assert-Review ($queue.Items[0].Evidence.Count -eq 2 -and $queue.Items[0].MaxCvss -eq 9.0) 'both conflicting source ratings must remain available'
    Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers $sources -NowUtc $now.AddHours(12) | Out-Null
    $queue=Read-ReviewJson $temp 'review-queue.json'
    Assert-Review ($queue.Items.Count -eq 1) 'unreviewed work must survive a no-op run'

    Set-CWReview -Directory $temp -Id 'CVE-2026-10001' -Status '確認済み' -Note '対象の調査記録を保存' -ExpectedRevision 2 | Out-Null
    $queue=Read-ReviewJson $temp 'review-queue.json'
    Assert-Review ($queue.Items.Count -eq 0) 'completed review must leave pending queue'
    # Timestamp-only changes must remain in run history without reopening the decision.
    $a.UpdatedAt='2026-12-04T00:00:00Z'
    $metadata=Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers $sources -NowUtc $now.AddHours(24)
    $events=Read-ReviewJson $temp 'latest.json'
    Assert-Review ($events.Items.Count -eq 1 -and $events.Items[0].ChangeKind -eq 'MetadataOnly' -and -not $events.Items[0].NeedsReview) 'timestamp update must be recorded as metadata only'
    $all=Read-ReviewJson $temp 'review-all.json'
    Assert-Review ($all.Items[0].Status -eq '確認済み' -and $all.Items[0].Note -eq '対象の調査記録を保存' -and -not $all.Items[0].NeedsReview) 'timestamp update must preserve completed status and note'
    Assert-Review ((Read-ReviewJson $temp 'review-queue.json').Items.Count -eq 0) 'timestamp-only change must not reopen queue'

    # A changed score must reopen the work without destroying the prior human decision.
    $a.CvssScores[0].Score=9.8
    Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers $sources -NowUtc $now.AddHours(36) | Out-Null
    $queue=Read-ReviewJson $temp 'review-queue.json'
    Assert-Review ($queue.Items.Count -eq 1 -and $queue.Items[0].NeedsReview -and $queue.Items[0].Status -eq '確認済み') 'score change must set recheck while retaining prior status'
    Assert-Review ($queue.Items[0].ChangeReasons -contains 'ScoreChanged') 'reason must identify a changed score'
    $stale=$false
    try { Set-CWReview -Directory $temp -Id 'CVE-2026-10001' -Status '確認済み' -ExpectedRevision 2 | Out-Null } catch { $stale=$true }
    Assert-Review $stale 'stale revision must not complete an unseen update'
    Set-CWReview -Directory $temp -Id 'CVE-2026-10001' -Status '確認中' | Out-Null
    $all=Read-ReviewJson $temp 'review-all.json'
    Assert-Review ($all.Items[0].Note -eq '対象の調査記録を保存') 'omitting Note must retain the note'
    Set-CWReview -Directory $temp -Id 'CVE-2026-10001' -Status '確認済み' -ExpectedRevision $all.Items[0].Revision | Out-Null
    $a.ContentFingerprintData.Remediations=@('patch 2')
    Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers $sources -NowUtc $now.AddHours(48) | Out-Null
    Assert-Review ((Read-ReviewJson $temp 'review-queue.json').Items[0].ChangeReasons -contains 'RemediationChanged') 'changed repair information must require recheck'
    $b.Severity='High'
    $b.CvssScores[0].Score=7.0
    $a.Title='Changed wording with unknown significance'
    Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers $sources -NowUtc $now.AddHours(60) | Out-Null
    Assert-Review ((Read-ReviewJson $temp 'latest.json').Items[0].ChangeKind -eq 'UnclassifiedChange') 'unknown change must be explicit, not discarded'
    $pendingReasons=(Read-ReviewJson $temp 'review-queue.json').Items[0].ChangeReasons
    foreach ($reason in @('RemediationChanged','ChangeContentUnconfirmed','NoLongerMeetsThreshold')) {
        Assert-Review ($pendingReasons -contains $reason) ('A later update must preserve every outstanding reason for reviewing this CVE: '+$reason)
    }

    # The review ledger is rebuilt from the history with the human decisions, and the
    # replay neither regresses evidence nor reopens completed identical work.
    $all=Read-ReviewJson $temp 'review-all.json'
    Set-CWReview -Directory $temp -Id 'CVE-2026-10001' -Status '確認済み' -ExpectedRevision $all.Items[0].Revision | Out-Null
    Remove-Item -LiteralPath (Join-Path $temp 'review-state.json')
    $rebuilt=Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers $sources -NowUtc $now.AddHours(72)
    $all=Read-ReviewJson $temp 'review-all.json'
    Assert-Review (@($rebuilt.ProjectionNotes | Where-Object { $_ -like 'review-state.json was missing*' }).Count -eq 1 -and
        $all.Items[0].Status -eq '確認済み' -and $all.Items[0].Note -eq '対象の調査記録を保存' -and -not $all.Items[0].NeedsReview -and $all.Items[0].MaxCvss -eq 9.8) 'the ledger rebuilt from the history must keep decisions and notes, and must not regress evidence or reopen completed identical work'

    # Critical advisory scope must never become a fabricated Critical CVE rating.
    $advisory=New-ReviewFixture 'ALAS' 'ALAS-1' 7.0
    $advisory.RecordType='Advisory';$advisory.CveIds=@('CVE-2026-20001','CVE-2026-20002')
    $advisory.Severity='Critical';$advisory.SeverityScope='Advisory';$advisory.CvssScores=@()
    $advisory2=New-ReviewFixture 'ALAS' 'ALAS-NOCVE' 7.0
    $advisory2.RecordType='Advisory';$advisory2.CveIds=@();$advisory2.Severity='Critical';$advisory2.SeverityScope='Advisory';$advisory2.CvssScores=@()
    $advisoryFetch={param($Since,$Until) [pscustomobject]@{Source='ALAS';Mode='Snapshot';Items=@($advisory,$advisory2);Warnings=@()}}.GetNewClosure()
    Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers ([ordered]@{ALAS=$advisoryFetch}) -NowUtc $now.AddHours(84) -InitialLookbackDays 7 | Out-Null
    $all=Read-ReviewJson $temp 'review-all.json'
    $scope=@($all.Items | Where-Object {$_.Id -eq 'CVE-2026-20001'})[0]
    Assert-Review (-not $scope.HasCveLevelCritical -and $scope.HasAdvisoryLevelCritical -and $null -eq $scope.MaxCvss) 'advisory Critical must remain advisory-scoped'
    Assert-Review (@($all.Items | Where-Object {$_.Id -eq 'Advisory:ALAS:ALAS-NOCVE'}).Count -eq 1) 'no-CVE advisory needs a durable source/advisory key'
    $failure={param($Since,$Until) throw 'offline'}
    Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers ([ordered]@{ALAS=$failure}) -NowUtc $now.AddHours(96) | Out-Null
    Assert-Review ((Read-ReviewJson $temp 'review-queue.json').Items.Count -eq 3) 'pending work must survive source failure and days without review'

    # Output saved without a history is refused and left untouched, never converted.
    $legacy=Join-Path $temp 'legacy'
    [IO.Directory]::CreateDirectory($legacy) | Out-Null
    $legacyText=ConvertTo-Json -Depth 100 -InputObject @{SchemaVersion=1;Sources=@{Old=@{Seen=@{};LastSuccessUtc=$now.ToString('o')}}}
    Write-CWAtomicText (Join-Path $legacy 'state.json') $legacyText
    $refused=$false
    try { Invoke-CriticalWatch -OutputDirectory $legacy -SourceFetchers ([ordered]@{Old=$failure}) -NowUtc $now.AddHours(12) | Out-Null } catch { $refused=$_.Exception.Message -like '*(state.json)*no history folder*' }
    Assert-Review ($refused -and [IO.File]::ReadAllText((Join-Path $legacy 'state.json')) -ceq $legacyText -and -not (Test-Path -LiteralPath (Join-Path $legacy 'runs'))) 'an unsupported state.json must be refused without changes'
    $legacyRuns=Join-Path $temp 'legacy-runs'
    $legacyRun=Join-Path $legacyRuns 'runs/20261203T000000000Z-old'
    [IO.Directory]::CreateDirectory($legacyRun) | Out-Null
    Write-CWAtomicText (Join-Path $legacyRun 'candidates.json') (ConvertTo-Json -Depth 100 -InputObject @{SchemaVersion=1;RunId='20261203T000000000Z-old';Items=@()})
    $refused=$false
    try { Invoke-CriticalWatch -OutputDirectory $legacyRuns -SourceFetchers ([ordered]@{Old=$failure}) -NowUtc $now.AddHours(12) | Out-Null } catch { $refused=$_.Exception.Message -like '*(runs)*no history folder*' }
    Assert-Review ($refused -and -not (Test-Path -LiteralPath (Join-Path $legacyRuns 'review-state.json')) -and -not (Test-Path -LiteralPath (Join-Path $legacyRuns 'history'))) 'runs saved without a history must be refused, not imported'

    # A returning snapshot entry is new evidence even when its text is identical.
    $returnDir=Join-Path $temp 'returning'
    $snapshotState=@{Items=@($advisory2)}
    $returnFetch={param($Since,$Until) [pscustomobject]@{Source='ALAS';Mode='Snapshot';Items=$snapshotState.Items;Warnings=@()}}.GetNewClosure()
    Invoke-CriticalWatch -OutputDirectory $returnDir -SourceFetchers ([ordered]@{ALAS=$returnFetch}) -NowUtc $now | Out-Null
    Set-CWReview -Directory $returnDir -Id 'Advisory:ALAS:ALAS-NOCVE' -Status '確認済み' | Out-Null
    $snapshotState.Items=@()
    Invoke-CriticalWatch -OutputDirectory $returnDir -SourceFetchers ([ordered]@{ALAS=$returnFetch}) -NowUtc $now.AddHours(12) | Out-Null
    $snapshotState.Items=@($advisory2)
    Invoke-CriticalWatch -OutputDirectory $returnDir -SourceFetchers ([ordered]@{ALAS=$returnFetch}) -NowUtc $now.AddHours(24) | Out-Null
    Assert-Review ((Read-ReviewJson $returnDir 'review-queue.json').Items.Count -eq 1) 'identical record reappearing must require recheck'

    # An unchanged record seen again moves only the time it was last observed; the
    # decision, its revision and the time of the last content change stay.
    $observedDir=Join-Path $temp 'observed'
    $steady=New-ReviewFixture 'A' 'CVE-2026-30001' 9.1
    $steadyFetch={param($Since,$Until) [pscustomobject]@{Source='A';Mode='Delta';Items=@($steady);Warnings=@()}}.GetNewClosure()
    Invoke-CriticalWatch -OutputDirectory $observedDir -SourceFetchers ([ordered]@{A=$steadyFetch}) -NowUtc $now | Out-Null
    Set-CWReview -Directory $observedDir -Id 'CVE-2026-30001' -Status '確認済み' -Note '影響なしを確認' | Out-Null
    $before=@((Read-ReviewJson $observedDir 'review-all.json').Items)[0]
    Invoke-CriticalWatch -OutputDirectory $observedDir -SourceFetchers ([ordered]@{A=$steadyFetch}) -NowUtc $now.AddHours(12) | Out-Null
    $after=@((Read-ReviewJson $observedDir 'review-all.json').Items)[0]
    Assert-Review (([DateTimeOffset]$after.LastObservedUtc) -eq $now.AddHours(12)) ('an unchanged re-observation must advance the last observation time: '+$after.LastObservedUtc)
    Assert-Review ($after.Note -eq '影響なしを確認' -and $after.Status -eq '確認済み' -and $after.Revision -eq $before.Revision -and $after.LastContentChangeUtc -eq $before.LastContentChangeUtc -and -not $after.NeedsReview) 'an unchanged re-observation must keep the note, revision and content change time'
    $failingFetch={param($Since,$Until) throw 'offline'}
    Invoke-CriticalWatch -OutputDirectory $observedDir -SourceFetchers ([ordered]@{A=$failingFetch}) -NowUtc $now.AddHours(24) | Out-Null
    Assert-Review (([DateTimeOffset]@((Read-ReviewJson $observedDir 'review-all.json').Items)[0].LastObservedUtc) -eq $now.AddHours(12)) 'a failed source must not count as an observation'

    # Current KEV records preserve genuine changes.
    $kevDir=Join-Path $temp 'kev-evidence'
    $kev=New-ReviewFixture 'CISAKEV' 'CVE-2026-40001'
    $kev.Severity=$null
    $kev.CvssScores=@()
    $kev.ContentFingerprintData=@{RequiredAction='update';ShortDescription='description';KnownRansomwareCampaignUse='Unknown'}
    $kevSources=[ordered]@{CISAKEV={ [pscustomobject]@{Mode='Snapshot';Items=@($kev)} }.GetNewClosure()}
    Invoke-CriticalWatch $kevDir $kevSources -NowUtc $now | Out-Null
    Set-CWReview -Directory $kevDir -Id $kev.RecordId -Status '確認済み' -Note '保存' | Out-Null
    $kev.ContentFingerprintData.KnownRansomwareCampaignUse='Known'
    Invoke-CriticalWatch $kevDir $kevSources -NowUtc $now.AddHours(2) | Out-Null
    $row=(Read-ReviewJson $kevDir 'review-queue.json').Items[0]
    Assert-Review ($row.ChangeReasons -contains 'RansomwareUseChanged' -and $row.Note -eq '保存') 'An observed change of ransomware use must reopen review with the specific reason.'
    $kev.ContentFingerprintData.ShortDescription='revised description'
    Invoke-CriticalWatch $kevDir $kevSources -NowUtc $now.AddHours(3) | Out-Null
    Assert-Review ((Read-ReviewJson $kevDir 'latest.json').Items[0].ChangeReasons -contains 'ChangeContentUnconfirmed') 'KEV description edits must enter the run history.'

    # A ledger whose KEV evidence lacks a required field is not used: the review command
    # rebuilds it from the history, with the evidence the runs saved and the decisions.
    $statePath=Join-Path $kevDir 'review-state.json'
    $oldKev=ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText($statePath)))
    $oldKev.Records['CISAKEV:CVE-2026-40001'].Record.SourceDetails.Remove('KnownRansomwareCampaignUse')
    Write-CWAtomicText $statePath (ConvertTo-Json $oldKev -Depth 100)
    $result=Set-CWReview $kevDir $kev.RecordId '確認済み'
    $rebuiltKev=ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText($statePath)))
    Assert-Review (@($result.ProjectionNotes | Where-Object { $_ -like 'review-state.json could not be read*' }).Count -eq 1 -and
        $rebuiltKev.Records['CISAKEV:CVE-2026-40001'].Record.SourceDetails.KnownRansomwareCampaignUse -eq 'Known' -and
        $rebuiltKev.Items['CVE-2026-40001'].Note -eq '保存' -and $rebuiltKev.Items['CVE-2026-40001'].Status -eq '確認済み') 'An incompatible ledger must be rebuilt from the history with the saved evidence and decisions.'

    $archive=@{SchemaVersion=2;RunId='R01';ObservedAt=$now.ToString('o');Status='Success';Items=@();ObservedRecords=@()}
    $refused=$false
    try { Assert-CWRunPayload $archive 'R01' } catch { $refused=$_.Exception.Message -like '*unsupported archived run*' }
    Assert-Review $refused 'A run without EvidenceVersion must be refused.'
    $badKevDir=Join-Path $temp 'malformed-kev-source'
    $kev.ContentFingerprintData.Remove('ShortDescription')
    $invalid=Invoke-CriticalWatch $badKevDir $kevSources -NowUtc $now
    Assert-Review ($invalid.Status -eq 'Failed' -and $invalid.Sources[0].Error -like '*KEV evidence*' -and
        -not (Test-Path -LiteralPath (Join-Path $badKevDir 'pending-commit.json'))) 'Incompatible incoming KEV evidence must fail at the source before publication, leaving recovery usable.'

    # Review commands and collectors must share the same exclusion lock.
    $lock=[IO.File]::Open((Join-Path $temp '.collector.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $blocked=$false
    try { Set-CWReview -Directory $temp -Id 'CVE-2026-10001' -Status '未確認' | Out-Null } catch { $blocked=$true } finally { $lock.Dispose() }
    Assert-Review $blocked 'concurrent review must not race the collector'
    Write-Host 'PASS: review queue retention, source merging, timestamp classification, recheck, notes, revisions, replay, advisory scope, unsupported data formats, last observation of unchanged records and locking'
}
finally { if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force } }
