#Requires -Version 5.1
param([string]$Directory,[int]$Step)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot '../src/Core.ps1')
. (Join-Path $PSScriptRoot '../src/Alas.ps1')
function Assert-Fingerprint($Condition,[string]$Message) { if (-not $Condition) { throw $Message } }

if ($Directory) {
    $id='CVE-2026-12345'
    $title="日本語 → <RHEL> & vendor's advisory"
    $packages=@('libpng-2','libpng10-0','JBossAS','jbossas')
    if ($Step % 2) { [array]::Reverse($packages) }
    $item=@{RecordId=$id;RecordType='CVE';CveIds=@($id);Title=$title;Severity='critical';SeverityScope='CVE'
        PublishedAt='2026-12-02T12:00:00Z';UpdatedAt=$null;Url='https://example.invalid/';Products=@('Red Hat Enterprise Linux')
        CvssScores=@(@{Version='3.1';Source='RedHat';Score=10.0});ContentFingerprintData=@{AffectedPackages=$packages}}
    if ($Step -eq 3) {
        $item.CvssScores[0].Score=9.8
        $item.ContentFingerprintData.AffectedPackages+=@('new-package')
    }
    $fetch={ [pscustomobject]@{Mode='Snapshot';Items=@($item);Warnings=@()} }
    # The real ALAS adapter joins package names into its title and evidence text.
    # Culture order swaps 'libpng-2' and 'libpng10-0' between engines.
    $alasId='ALAS2023-2026-0001'
    $alasCve='CVE-2026-12346'
    $alasRows=@(foreach ($package in @('libpng-2','libpng10-0')) {
        "<tr><td>2026-12-02</td><td>2026-12-02</td><td><a href=`"/AL2023/$alasId.html`">$alasId</a></td><td>Critical</td><td>$package</td><td>$alasCve</td></tr>"
    })
    if ($Step % 2) { [array]::Reverse($alasRows) }
    $alasHtml='<table><tbody>'+($alasRows -join '')+'</tbody></table>'
    # Plain script blocks resolve the dot-sourced adapter, as in Collect-Critical.ps1.
    $alasFetch={ param($Since,$Until,$TrackedRecordIds) Get-AlasCandidates -FetchText { param($Url) $alasHtml } -TrackedRecordIds $TrackedRecordIds }
    $report=Invoke-CriticalWatch $Directory ([ordered]@{RedHat=$fetch;AmazonLinux2023=$alasFetch}) -NowUtc ([DateTimeOffset]'2026-12-03T00:00:00Z').AddHours($Step)
    Assert-Fingerprint ($report.ExitCode -eq 0) ($report.Sources | Out-String)
    if ($Step -eq 0) {
        Assert-Fingerprint ($report.CandidateCount -eq 2) 'Bootstrap must publish both fixtures.'
        Set-CWReview $Directory $id '確認済み' -Note 'keep' | Out-Null
        Set-CWReview $Directory $alasCve '確認済み' -Note 'keep' | Out-Null
        # Older writers had unversioned hashes, Latin-1 decoded titles and
        # case-insensitive package deduplication. Model both persisted records.
        $state=ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $Directory 'state.json'))))
        $review=Read-CWReviewState $Directory
        $seen=$state.Sources.RedHat.Seen[$id]
        $stored=$review.Records["RedHat:$id"]
        foreach ($record in @($seen.Record,$stored.Record)) {
            $record.Title=[Text.Encoding]::GetEncoding(28591).GetString([Text.Encoding]::UTF8.GetBytes($title))
            $record.CvssScores[0].Score=10
        }
        $oldPackages=@('libpng10-0','jbossas','libpng-2')
        $seen.Record.ContentFingerprintData.AffectedPackages=$oldPackages
        $stored.Record.SourceDetails.AffectedPackages=$oldPackages
        $seen.Hash='a'*64
        $stored.Fingerprint='b'*64
        # Windows PowerShell 5.1 wrote the ALAS package text in culture order.
        $cultureText='libpng10-0, libpng-2'
        $alasSeen=$state.Sources.AmazonLinux2023.Seen[$alasId]
        $alasStored=$review.Records["AmazonLinux2023:$alasId"]
        foreach ($record in @($alasSeen.Record,$alasStored.Record)) { $record.Title="$alasId - $cultureText" }
        $alasSeen.Record.ContentFingerprintData=$cultureText
        $alasStored.Record.SourceDetails=$cultureText
        $alasSeen.Hash='c'*64
        $alasStored.Fingerprint='d'*64
        # An interrupted legacy commit can still need archive import before
        # the first upgraded fetch. The replayed text has the old encoding.
        $archivePath=Join-Path $report.RunDirectory 'candidates.json'
        $archive=ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText($archivePath)))
        $archive.Remove('EvidenceVersion')
        $redHatEvent=@($archive.Items | Where-Object { $_.Source -eq 'RedHat' })[0]
        $redHatEvent.Title=$stored.Record.Title
        $redHatEvent.SourceDetails.AffectedPackages=$oldPackages
        $alasEvent=@($archive.Items | Where-Object { $_.Source -eq 'AmazonLinux2023' })[0]
        $alasEvent.Title="$alasId - $cultureText"
        $alasEvent.SourceDetails=$cultureText
        Write-CWAtomicText $archivePath (ConvertTo-Json $archive -Depth 100)
        $review.AppliedRuns=@{}
        Write-CWAtomicText (Join-Path $Directory 'state.json') (ConvertTo-Json $state -Depth 100)
        Write-CWAtomicText (Join-Path $Directory 'review-state.json') (ConvertTo-Json $review -Depth 100)
    } elseif ($Step -lt 3) {
        Assert-Fingerprint ($report.CandidateCount -eq 0 -and $report.ReviewPendingCount -eq 0) 'Changing engines or upgrading legacy state must not emit an event or reopen review.'
        $rows=@((ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $Directory 'review-all.json')))).Items)
        $row=@($rows | Where-Object { $_.Id -eq $id })[0]
        Assert-Fingerprint ($row.Revision -eq 2 -and $row.Note -ceq 'keep' -and $row.Status -ceq '確認済み' -and $row.Evidence[0].Title -ceq $title) 'A no-op migration must retain the decision and display the corrected evidence.'
        $alasRow=@($rows | Where-Object { $_.Id -eq $alasCve })[0]
        Assert-Fingerprint ($alasRow.Revision -eq 2 -and $alasRow.Status -ceq '確認済み' -and $alasRow.Evidence[0].Title -ceq "$alasId - libpng-2, libpng10-0") 'ALAS package order must not depend on the engine, and the legacy culture order must migrate silently.'
    } else {
        $events=(ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $Directory 'latest.json')))).Items
        Assert-Fingerprint ($events.Count -eq 1 -and $events[0].ChangeReasons -contains 'ScoreChanged' -and $events[0].ChangeReasons -contains 'AffectedProductsChanged' -and $report.ReviewPendingCount -eq 1) 'Real score and package changes must still reopen review.'
    }
    return
}

$first=(Get-Process -Id $PID).Path
$otherName=if ($PSVersionTable.PSEdition -eq 'Desktop') { 'pwsh' } else { 'powershell.exe' }
$other=Get-Command $otherName -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$second=$first
if ($other) { $second=$other.Source }
$engines=@($first,$second,$first,$second)
$trial=Join-Path ([IO.Path]::GetTempPath()) ('cw-fingerprint-'+[guid]::NewGuid().ToString('N'))
$shared=Join-Path $trial 'shared'
$upgrade=Join-Path $trial 'upgrade-with-changes'
try {
    for ($index=0;$index -lt $engines.Count;$index++) {
        & $engines[$index] -NoProfile -NonInteractive -File $PSCommandPath -Directory $shared -Step $index
        Assert-Fingerprint ($LASTEXITCODE -eq 0) ("Fingerprint fixture failed at step $index in "+$engines[$index])
        if ($index -eq 0) { Copy-Item -LiteralPath $shared -Destination $upgrade -Recurse }
    }
    & $second -NoProfile -NonInteractive -File $PSCommandPath -Directory $upgrade -Step 3
    Assert-Fingerprint ($LASTEXITCODE -eq 0) 'A real change on the first upgraded collection must reach review.'
    Write-Host 'PASS: legacy fingerprint migration, engine switches (including ALAS package order), preserved decisions and real changes'
} finally {
    if (Test-Path -LiteralPath $trial) { Remove-Item -LiteralPath $trial -Recurse -Force }
}
