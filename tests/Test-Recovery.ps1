param([string]$RecoverDirectory)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot '../src/Core.ps1')
# Every collection saves its notification decision; these tests use the shipped defaults.
$PSDefaultParameterValues = @{ 'Invoke-CriticalWatch:NoticeConfig' = (Get-CWNotifyDefaultConfig) }
function Assert-Recovery($Condition,[string]$Message) { if (-not $Condition) {throw ('FAIL: '+$Message)} }
if ($RecoverDirectory) {
    Assert-Recovery (Repair-CWPendingCommit $RecoverDirectory) 'The journal from the other engine must recover.'
    return
}
function New-RecoveryItem {
    [pscustomobject]@{Source='Fixture';RecordId='record1';RecordType='CVE';CveIds=@('CVE-2026-40001');Title='A'
        Severity='CRITICAL';SeverityScope='CVE';CvssScores=@([pscustomobject]@{Version='3.1';Source='Fixture';Score=9.0})
        PublishedAt='2026-12-02T21:00:00.1234567+09:00';UpdatedAt='2026-12-02T12:00:00.234Z';Url='https://example.invalid/a'
        Products=@('MySQL Shell 26.10.0' | Sort-Object);ContentFingerprintData=@{ProductIds=@('P-8478' | Sort-Object)}}
}
function Read-RecoveryJson([string]$Path) { Get-Content -Encoding UTF8 -Raw -LiteralPath $Path | ConvertFrom-Json }
$now=[DateTimeOffset]::Parse('2026-12-03T00:00:00Z')
$temp=Join-Path ([IO.Path]::GetTempPath()) ('cw-recovery-'+[guid]::NewGuid().ToString('N'))
try {
    # Sort-Object decorates primitive strings; normalizing them as property bags loses the text.
    $item=New-RecoveryItem
    $normal=ConvertTo-CWCandidate -Item $item -Source 'Fixture'
    Assert-Recovery ($normal.Products[0] -is [string] -and $normal.Products[0] -eq 'MySQL Shell 26.10.0') 'wrapped product strings must survive normalization'
    Assert-Recovery ($normal.ContentFingerprintData.ProductIds[0] -is [string]) 'wrapped product IDs must remain strings'
    Assert-Recovery ((Get-CWValueHash $normal.Products[0]) -eq (Get-CWValueHash 'MySQL Shell 26.10.0')) 'stable hashing must retain primitive values'

    $context=@{Items=@($item)}
    $fetch={param($Since,$Until,$TrackedRecordIds) [pscustomobject]@{Mode='Snapshot';Items=$context.Items;Warnings=@()}}.GetNewClosure()
    $sources=[ordered]@{Fixture=$fetch}
    Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers $sources -NowUtc $now | Out-Null
    Set-CWReview -Directory $temp -Id 'CVE-2026-40001' -Status '確認済み' | Out-Null
    $item.Severity='HIGH';$item.CvssScores[0].Score=8.8
    $untracked=New-RecoveryItem;$untracked.RecordId='untracked';$untracked.CveIds=@('CVE-2026-49999');$untracked.Severity='HIGH';$untracked.CvssScores[0].Score=8.8
    $context.Items=@($item,$untracked)
    $lower=Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers $sources -NowUtc $now.AddHours(12)
    Assert-Recovery ($lower.CandidateCount -eq 1) 'tracked downgrade must emit, new below-threshold record must not enter'
    $queue=Read-RecoveryJson (Join-Path $temp 'review-queue.json')
    Assert-Recovery ($queue.Items.Count -eq 1 -and $queue.Items[0].MaxCvss -eq 8.8 -and $queue.Items[0].NeedsReview) 'confirmed downgrade must replace the old rating and reopen review'

    # Human edits and evidence changes share an optimistic revision, preventing silent note loss.
    $revision=$queue.Items[0].Revision
    Set-CWReview -Directory $temp -Id 'CVE-2026-40001' -Status '確認中' -Note 'editor one' -ExpectedRevision $revision | Out-Null
    $conflict=$false
    try { Set-CWReview -Directory $temp -Id 'CVE-2026-40001' -Status '確認済み' -Note 'editor two' -ExpectedRevision $revision | Out-Null } catch {
        $conflict=$_.Exception.Message -like ('*Revision '+($revision+1)+'*') -and $_.Exception.Message -notmatch 'Evidence changed'
    }
    Assert-Recovery $conflict 'same stale revision must reject a second human edit'

    # Moving an advisory to another CVE must not lend its new rating/products to the old CVE.
    $item.CveIds=@('CVE-2026-40002');$item.Products=@('Different product');$item.CvssScores[0].Score=10.0;$item.Severity='CRITICAL'
    $context.Items=@($item)
    Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers $sources -NowUtc $now.AddHours(24) | Out-Null
    $all=Read-RecoveryJson (Join-Path $temp 'review-all.json')
    $old=@($all.Items | Where-Object Id -eq 'CVE-2026-40001')[0]
    $association=(Read-RecoveryJson (Join-Path $temp 'latest.json')).Items[0].PreviousAssociation
    Assert-Recovery ($association.CveIds -contains 'CVE-2026-40001' -and $association.Products -contains 'MySQL Shell 26.10.0' -and $association.ObservationStatus -eq 'Observed') 'Keep the previous association so delayed notifications can distinguish newly affected watched products.'
    Assert-Recovery ($null -eq $old.MaxCvss -and -not $old.HasCveLevelCritical -and $old.Products -notcontains 'Different product') 'old CVE must not receive unrelated current rating or product'
    Assert-Recovery ($old.Evidence[0].CvssScores[0].Score -eq 8.8 -and -not $old.Evidence[0].CurrentAssociation) 'old CVE must retain its own last associated evidence'

    # Simulate a real interruption while the run files are saved, before the history publishes the run.
    $crashDir=Join-Path $temp 'crash'
    $item=New-RecoveryItem;$context.Items=@($item)
    Invoke-CriticalWatch -OutputDirectory $crashDir -SourceFetchers $sources -NowUtc $now | Out-Null
    $item.CvssScores[0].Score=9.8
    $writer=${function:Write-CWAtomicText}
    $failed=$false
    try {
        function Write-CWAtomicText {param([string]$Path,[AllowEmptyString()][string]$Text,[switch]$Bom)
            if ((Split-Path -Leaf $Path) -eq 'candidates.csv') {throw [IO.IOException]::new('Simulated failed run file write')}
            & $writer -Path $Path -Text $Text -Bom:$Bom
        }
        $partialSources=[ordered]@{Fixture=$fetch;Outage={param($Since,$Until,$TrackedRecordIds) throw 'Source B outage detail'}}
        try {Invoke-CriticalWatch -OutputDirectory $crashDir -SourceFetchers $partialSources -NowUtc $now.AddHours(12) | Out-Null} catch {$failed=$true}
    } finally {Set-Item Function:Write-CWAtomicText -Value $writer}
    Assert-Recovery $failed 'fault injection must actually interrupt the run files'
    $journalPath=Join-Path $crashDir 'pending-commit.json'
    Assert-Recovery (Test-Path -LiteralPath $journalPath) 'an interrupted commit must have a recoverable journal'
    $interrupted=Read-RecoveryJson $journalPath
    $interruptedRun=Join-Path (Join-Path $crashDir 'runs') $interrupted.RunId
    $published={ (Read-CWHistory -Directory $crashDir).RunIds.ContainsKey($interrupted.RunId) }
    Assert-Recovery (-not (& $published)) 'a run whose files were not all saved must not be published'
    $archivePath=Join-Path $interruptedRun 'candidates.json'
    $archiveHash=(Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash
    $intactArchive=[IO.File]::ReadAllText($archivePath)
    $journalText=[IO.File]::ReadAllText($journalPath)
    foreach ($field in @('ObservationsText','JsonText','CsvText','NoticesText','Report')) {
        $oldJournal=ConvertTo-CWHashtable (ConvertFrom-CWJsonText $journalText)
        $oldJournal.Remove($field)
        Write-CWAtomicText $journalPath (ConvertTo-Json $oldJournal -Depth 100)
        $refused=$false
        try { Repair-CWPendingCommit $crashDir | Out-Null } catch { $refused=$_.Exception.Message -like '*pending-commit.json*' }
        Assert-Recovery ($refused -and [IO.File]::Exists($journalPath) -and -not (& $published) -and -not [IO.File]::Exists((Join-Path $interruptedRun 'candidates.csv'))) "Missing journal field $field must stop recovery before the run is published."
    }
    Write-CWAtomicText $journalPath $journalText
    Write-CWAtomicText $archivePath ($intactArchive.Replace('9.8','8.7'))
    $conflictDetected=$false
    try { Repair-CWPendingCommit -Directory $crashDir | Out-Null } catch { $conflictDetected=$true }
    Assert-Recovery ($conflictDetected -and (Test-Path -LiteralPath $journalPath) -and -not (& $published)) 'Conflicting existing evidence must stop recovery, preserve the journal and publish nothing.'
    Write-CWAtomicText $archivePath $intactArchive
    $statusPath=Join-Path $interruptedRun 'status.json'
    [IO.File]::WriteAllText($statusPath,'{"RunId":"different","Status":"Success","Sources":[]}')
    $conflictDetected=$false
    try { Repair-CWPendingCommit -Directory $crashDir | Out-Null } catch { $conflictDetected=$true }
    Assert-Recovery ($conflictDetected -and (Test-Path -LiteralPath $journalPath) -and -not (& $published)) 'A conflicting status report must not survive recovery as the authoritative record.'
    [IO.File]::Delete($statusPath)
    $otherEngine = if ($PSVersionTable.PSEdition -eq 'Desktop') { 'pwsh' } else { 'powershell.exe' }
    $otherHost = Get-Command $otherEngine -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($otherHost) {
        & $otherHost.Source -NoProfile -NonInteractive -File $PSCommandPath -RecoverDirectory $crashDir
        Assert-Recovery ($LASTEXITCODE -eq 0) 'Recovery must retain the exact JSON and CSV originally produced by the other engine.'
    }
    # A review command completes a stopped commit first, so the decision follows the run.
    Set-CWReview -Directory $crashDir -Id 'CVE-2026-40001' -Status '確認済み' -Note 'reviewed 9.8' | Out-Null
    Assert-Recovery ((& $published) -and [IO.File]::ReadAllText((Join-Path $interruptedRun 'candidates.csv')) -ceq $interrupted.CsvText) 'The recovered run is published with the CSV its collector produced.'
    $item.CvssScores[0].Score=9.0
    Invoke-CriticalWatch -OutputDirectory $crashDir -SourceFetchers $sources -NowUtc $now.AddHours(24) | Out-Null
    $queue=Read-RecoveryJson (Join-Path $crashDir 'review-queue.json')
    Assert-Recovery ($queue.Items.Count -eq 1 -and $queue.Items[0].MaxCvss -eq 9.0 -and $queue.Items[0].Note -eq 'reviewed 9.8') 'the checkpoint caught up from the recovered run must detect the reversal'
    Assert-Recovery (-not (Test-Path -LiteralPath $journalPath)) 'completed recovery must clear the journal'
    Assert-Recovery ((Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash -eq $archiveHash) 'recovery must preserve immutable archive bytes'
    $recoveredReport=Read-RecoveryJson (Join-Path $interruptedRun 'status.json')
    Assert-Recovery (@($recoveredReport.Sources | Where-Object {$_.Source -eq 'Outage' -and $_.Status -eq 'Failed' -and $_.Error -eq 'Source B outage detail'}).Count -eq 1) 'recovered run must retain source-specific outage details'

    # An interrupted return transition must not reopen it twice after a reviewer completes it.
    $returnDir=Join-Path $temp 'return-crash'
    $item=New-RecoveryItem;$context.Items=@($item)
    Invoke-CriticalWatch -OutputDirectory $returnDir -SourceFetchers $sources -NowUtc $now | Out-Null
    $context.Items=@()
    Invoke-CriticalWatch -OutputDirectory $returnDir -SourceFetchers $sources -NowUtc $now.AddHours(12) | Out-Null
    $context.Items=@($item)
    try {
        function Write-CWAtomicText {param([string]$Path,[AllowEmptyString()][string]$Text,[switch]$Bom)
            if ((Split-Path -Leaf $Path) -eq 'state.json') {throw [IO.IOException]::new('Simulated checkpoint failure on return')}
            & $writer -Path $Path -Text $Text -Bom:$Bom
        }
        try {Invoke-CriticalWatch -OutputDirectory $returnDir -SourceFetchers $sources -NowUtc $now.AddHours(24) | Out-Null} catch {}
    } finally {Set-Item Function:Write-CWAtomicText -Value $writer}
    Assert-Recovery (Test-Path -LiteralPath (Join-Path $returnDir 'pending-commit.json')) 'the checkpoint failure must leave the committed run with its journal'
    Set-CWReview -Directory $returnDir -Id 'CVE-2026-40001' -Status '確認済み' | Out-Null
    Assert-Recovery (-not (Test-Path -LiteralPath (Join-Path $returnDir 'pending-commit.json'))) 'a review command must complete a stopped commit before recording the decision'
    Invoke-CriticalWatch -OutputDirectory $returnDir -SourceFetchers $sources -NowUtc $now.AddHours(36) | Out-Null
    Assert-Recovery ((Read-RecoveryJson (Join-Path $returnDir 'review-queue.json')).Items.Count -eq 0) 'recovery must not reopen the same return transition twice'
    $context.Items=@()
    Invoke-CriticalWatch -OutputDirectory $returnDir -SourceFetchers $sources -NowUtc $now.AddHours(48) | Out-Null
    $context.Items=@($item)
    Invoke-CriticalWatch -OutputDirectory $returnDir -SourceFetchers $sources -NowUtc $now.AddHours(60) | Out-Null
    Assert-Recovery ((Read-RecoveryJson (Join-Path $returnDir 'review-queue.json')).Items.Count -eq 1) 'a later genuine return must still require review'

    $baselineDir=Join-Path $temp 'excluded-baseline'
    $oldBaseline=New-RecoveryItem;$oldBaseline.PublishedAt='2001-01-01T00:00:00Z';$oldBaseline.UpdatedAt=$oldBaseline.PublishedAt
    $context.Items=@($oldBaseline)
    Invoke-CriticalWatch -OutputDirectory $baselineDir -SourceFetchers $sources -NowUtc $now | Out-Null
    $context.Items=@()
    $removed=Invoke-CriticalWatch -OutputDirectory $baselineDir -SourceFetchers $sources -NowUtc $now.AddHours(12)
    Assert-Recovery ($removed.CandidateCount -eq 0) 'absence alone must not admit an old baseline-excluded item'
    # The human decisions in review-state.json are kept nowhere else: a missing one stops collection.
    $ledger=Join-Path $temp 'review-state.json'
    $backup=$ledger+'.held'
    [IO.File]::Move($ledger,$backup)
    try {
        $stopped=$false
        try { Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers $sources -NowUtc $now.AddDays(4) | Out-Null } catch { $stopped=$_.Exception.Message -like '*review-state.json*' }
        Assert-Recovery ($stopped -and -not [IO.File]::Exists($ledger)) 'A missing review-state.json in a previously committed directory must stop collection before rebuilding from scratch.'
    }
    finally { if (-not [IO.File]::Exists($ledger)) { [IO.File]::Move($backup,$ledger) } }
    Write-Host 'PASS: scalar normalization, tracked downgrades, human edit conflicts, CVE associations and interrupted commit recovery'
}
finally { if (Test-Path -LiteralPath $temp) {Remove-Item -LiteralPath $temp -Recurse -Force} }
