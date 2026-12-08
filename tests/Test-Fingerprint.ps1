#Requires -Version 5.1
param([string]$Directory,[int]$Step)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot '../src/Core.ps1')
. (Join-Path $PSScriptRoot '../src/Alas.ps1')
# Every collection saves its notification decision; these tests use the shipped defaults.
$PSDefaultParameterValues = @{ 'Invoke-CriticalWatch:NoticeConfig' = (Get-CWNotifyDefaultConfig) }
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
    } elseif ($Step -lt 3) {
        Assert-Fingerprint ($report.CandidateCount -eq 0 -and $report.ReviewPendingCount -eq 0) 'Changing engines must not emit an event or reopen review.'
        $rows=@((ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $Directory 'review-all.json')))).Items)
        $row=@($rows | Where-Object { $_.Id -eq $id })[0]
        Assert-Fingerprint ($row.Revision -eq 2 -and $row.Note -ceq 'keep' -and $row.Status -ceq '確認済み' -and $row.Evidence[0].Title -ceq $title) 'Changing engines must preserve the reviewed decision and Unicode evidence.'
        $alasRow=@($rows | Where-Object { $_.Id -eq $alasCve })[0]
        Assert-Fingerprint ($alasRow.Revision -eq 2 -and $alasRow.Status -ceq '確認済み' -and $alasRow.Evidence[0].Title -ceq "$alasId - libpng-2, libpng10-0") 'ALAS package order must not depend on the engine.'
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
try {
    for ($index=0;$index -lt $engines.Count;$index++) {
        & $engines[$index] -NoProfile -NonInteractive -File $PSCommandPath -Directory $shared -Step $index
        Assert-Fingerprint ($LASTEXITCODE -eq 0) ("Fingerprint fixture failed at step $index in "+$engines[$index])
    }
    # state.json is rebuilt from the history, so a fingerprint it cannot support is never compared.
    $statePath=Join-Path $shared 'state.json'
    $state=ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText($statePath)))
    $saved=$state.Sources.RedHat.Seen['CVE-2026-12345'].Hash
    $state.Sources.RedHat.Seen['CVE-2026-12345'].Hash='a'*64
    Write-CWAtomicText $statePath (ConvertTo-Json $state -Depth 100)
    $rebuilt=Invoke-CriticalWatch $shared ([ordered]@{RedHat={ throw 'fixture failure' }}) -NowUtc ([DateTimeOffset]'2026-12-04T00:00:00Z')
    $state=ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText($statePath)))
    Assert-Fingerprint (@($rebuilt.ProjectionNotes | Where-Object { $_ -like 'state.json could not be read*' }).Count -eq 1 -and
        $state.Sources.RedHat.Seen['CVE-2026-12345'].Hash -ceq $saved) 'An unversioned fingerprint in state.json must be replaced by the one the history saved.'
    Write-Host 'PASS: engine-independent fingerprints, preserved decisions, real changes and rebuilt checkpoints'
} finally {
    if (Test-Path -LiteralPath $trial) { Remove-Item -LiteralPath $trial -Recurse -Force }
}
