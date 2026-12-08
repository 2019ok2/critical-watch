#Requires -Version 5.1
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
foreach ($name in @('Core','Alas','Notify','Operations')) { . (Join-Path $PSScriptRoot ("../src/$name.ps1")) }
# Every collection saves its notification decision; these tests use the shipped defaults,
# with Teams delivery started as by a collection with a webhook set.
$PSDefaultParameterValues = @{ 'Invoke-CriticalWatch:NoticeConfig' = (Get-CWNotifyDefaultConfig); 'Invoke-CriticalWatch:StartTeams' = $true }

function Assert-Rating($Condition,[string]$Message) { if (-not $Condition) { throw $Message } }

$directory=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('cw-rating-'+[guid]::NewGuid().ToString('N')))).FullName
$base=[DateTimeOffset]'2026-12-03T00:00:00Z'
$recordId='ALAS2023-2026-3540'
$cve='CVE-2026-99362'
$config=Get-CWNotifyDefaultConfig
$wire=@{Calls=0;Reject=$false;Severity='Important';Updated='2026-12-02';Package='kernel';Title=$null}
$send={ param($Json) $wire.Calls++; if ($wire.Reject) { throw 'simulated receiver failure' } }
$fetch={ param($Since,$Until,$TrackedRecordIds)
    $batch = Get-AlasCandidates -TrackedRecordIds $TrackedRecordIds -FetchText {
        if ($wire.Severity -eq 'Broken') { return '<table><tr><td>incomplete' }
        return ("<table><tbody><tr><td>2026-12-02</td><td>{0}</td><td><a href='/AL2023/{1}.html'>{1}</a></td><td>{2}</td><td>{4}</td><td>{3}</td></tr></tbody></table>" -f $wire.Updated,$recordId,$wire.Severity,$cve,$wire.Package)
    }
    if ($wire.Title) { $batch.Items[0].Title = $wire.Title }
    return $batch
}
function Invoke-RatingRun([int]$Hour) {
    Invoke-CriticalWatch -OutputDirectory $directory -SourceFetchers ([ordered]@{AmazonLinux2023=$fetch}) -NowUtc $base.AddHours($Hour)
}
function Read-RatingFile([string]$Name) { ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $directory $Name))) }
try {
    $low=Invoke-RatingRun 0
    Assert-Rating ($low.ExitCode -eq 0 -and $low.CandidateCount -eq 0) 'An initially Important advisory must stay outside the queue.'
    $wire.Severity='Critical'
    $high=Invoke-RatingRun 1
    $delivery=Invoke-CWNotification $directory $high $config $send
    Assert-Rating ($high.CandidateCount -eq 1 -and $delivery.Status -eq 'Sent' -and $delivery.Items -eq 1) 'An advisory that becomes Critical must be collected and notified.'
    Set-CWReview -Directory $directory -Id $cve -Status '確認済み' -Note 'checked' | Out-Null

    $wire.Severity='Important'
    $drop=Invoke-RatingRun 2
    $entry=(Read-RatingFile 'review-queue.json').Items[0]
    $delivery=Invoke-CWNotification $directory $drop $config $send
    Assert-Rating ($drop.CandidateCount -eq 1 -and $entry.ChangeReasons -contains 'NoLongerMeetsThreshold' -and -not $entry.MeetsThreshold -and $entry.Note -eq 'checked') 'The downgrade must reopen review with the current assessment and original note.'
    Assert-Rating ($delivery.Status -eq 'NothingToSend' -and $wire.Calls -eq 1) 'A recorded downgrade must not send an urgent candidate.'

    $wire.Severity='Broken'
    $failed=Invoke-RatingRun 3
    $entry=(Read-RatingFile 'review-queue.json').Items[0]
    $checkpoint=(Read-RatingFile 'state.json').Sources.AmazonLinux2023.LastSuccessUtc
    Assert-Rating ($failed.ExitCode -eq 2 -and [DateTimeOffset]$checkpoint -eq $base.AddHours(2) -and -not $entry.MeetsThreshold) 'A truncated update must not change the last confirmed assessment or success time.'

    $wire.Severity='Critical'
    $rise=Invoke-RatingRun 4
    $entry=(Read-RatingFile 'review-queue.json').Items[0]
    Assert-Rating ($rise.CandidateCount -eq 1 -and $entry.HasAdvisoryLevelCritical -and -not $entry.HasCveLevelCritical -and $entry.ChangeReasons -contains 'BecameCritical') 'A return to Critical must restore only the advisory-level rating and reopen review.'
    $wire.Reject=$true
    $delivery=Invoke-CWNotification $directory $rise $config $send
    Assert-Rating ($delivery.Status -eq 'Failed' -and $delivery.Items -eq 1) 'A failed receiver must retain the unsent escalation.'
    $wire.Reject=$false
    $wire.Updated='2026-12-03'
    $metadata=Invoke-RatingRun 5
    Assert-Rating ((Read-RatingFile 'latest.json').Items[0].ChangeKind -eq 'MetadataOnly') 'A date-only edit must be recorded separately.'
    $delivery=Invoke-CWNotification $directory $metadata $config $send
    Assert-Rating ($delivery.Status -eq 'Sent' -and $delivery.Items -eq 1) 'A later date-only edit must not cancel the pending escalation.'
    $again=Invoke-CWNotification $directory $metadata $config $send
    Assert-Rating ($again.Status -eq 'NothingToSend' -and $wire.Calls -eq 3) 'An acknowledged escalation must not be posted again.'

    $wire.Package='kernel-tools'
    $packageUpdate=Invoke-RatingRun 6
    $event=(Read-RatingFile 'latest.json').Items[0]
    $delivery=Invoke-CWNotification $directory $packageUpdate $config $send
    $desktop=(ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $packageUpdate.RunDirectory 'notices.json')))).Summary
    Assert-Rating (($event.ChangeReasons -join ',') -eq 'AffectedProductsChanged' -and $event.ChangeKind -eq 'SubstantiveChange' -and $event.SourceDetails -ceq 'kernel-tools' -and $desktop.Count -eq 1 -and $delivery.Items -eq 1 -and $delivery.Status -eq 'Sent') 'A real ALAS package edit and its generated title must trigger product-change notices in Windows and Teams.'
    Set-CWReview -Directory $directory -Id $cve -Status '確認済み' -Note 'checked packages' | Out-Null
    $samePackage=Invoke-RatingRun 7
    $delivery=Invoke-CWNotification $directory $samePackage $config $send
    $review=(Read-RatingFile 'review-all.json').Items[0]
    Assert-Rating ($samePackage.CandidateCount -eq 0 -and -not $review.NeedsReview -and $delivery.Status -eq 'NothingToSend') 'Existing string evidence must not reopen review or duplicate delivery on an unchanged run.'
    $wire.Title='Reworded advisory title'
    $titleUpdate=Invoke-RatingRun 8
    $event=(Read-RatingFile 'latest.json').Items[0]
    $delivery=Invoke-CWNotification $directory $titleUpdate $config $send
    $desktop=(ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $titleUpdate.RunDirectory 'notices.json')))).Summary
    Assert-Rating (($event.ChangeReasons -join ',') -eq 'ChangeContentUnconfirmed' -and $desktop.Count -eq 0 -and $delivery.Status -eq 'NothingToSend') 'A title edit without a package change must remain review-only.'

    $scoreDirectory=Join-Path $directory 'scores'
    $metric=@{Version='3.1';Source='fixture';Score=8.9}
    $item=@{RecordId=$cve;RecordType='CVE';CveIds=@($cve);Title='fixture';Severity='High';SeverityScope='CVE'
        CvssScores=@($metric);Products=@('MySQL Server');Url='https://example.invalid/advisory'
        PublishedAt='2026-12-02T12:00:00Z';UpdatedAt=$null;ContentFingerprintData=@{}}
    $scoreSources=[ordered]@{NVD={ [pscustomobject]@{Items=@($item);Mode='Delta'} }}
    $cases=@(
        @{Score=8.9;Severity='High';Changes=0;Notify=0}
        @{Score=9.0;Severity='High';Changes=1;Notify=1}
        @{Score=8.9;Severity='Critical';Changes=1;Notify=1}
        @{Score=8.9;Severity='High';Changes=1;Notify=0}
        @{Score=9.0;Severity='Critical';Changes=1;Notify=1}
        @{Score=9.0;Severity='High';Changes=1;Notify=1}
        @{Score=9.0;Severity='High';Changes=0;Notify=0}
    )
    for ($i=0;$i -lt $cases.Count;$i++) {
        $case=$cases[$i]
        $metric.Score=$case.Score
        $item.Severity=$case.Severity
        $report=Invoke-CriticalWatch $scoreDirectory $scoreSources -NowUtc $base.AddHours($i)
        $alerts=@((ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $report.RunDirectory 'notices.json')))).Items)
        Assert-Rating ($report.ExitCode -eq 0 -and $report.CandidateCount -eq $case.Changes -and $alerts.Count -eq $case.Notify) ("Unexpected change or notification at step $i, score "+$case.Score+', rating '+$case.Severity)
    }
    Write-Host 'PASS: advisory upgrades, tracked downgrades, malformed revision, re-escalation, failed send and metadata-only retry'
}
finally {
    $resolved=(Resolve-Path -LiteralPath $directory).ProviderPath
    if ([IO.Path]::GetDirectoryName($resolved) -eq [IO.Path]::GetTempPath().TrimEnd('\','/') -and [IO.Path]::GetFileName($resolved) -match '^cw-rating-[0-9a-f]{32}$') {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
