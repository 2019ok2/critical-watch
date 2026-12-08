#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$projectRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $projectRoot 'src/Core.ps1')
. (Join-Path $projectRoot 'src/Notify.ps1')
. (Join-Path $projectRoot 'src/Operations.ps1')

function Assert-Notify {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw ('FAIL: ' + $Message) }
}

function New-NotifyEvent {
    param(
        [string]$Source, [string]$RecordId, [string[]]$CveIds = @(), [object]$MaxCvss = $null, [string]$Severity = '',
        [string[]]$Products = @(), [string]$ChangeType = 'New', [string[]]$Reasons = @('NewCandidate'),
        [bool]$NeedsReview = $true, [bool]$MeetsThreshold = $true, [string]$RecordType = 'CVE', [string]$Title = 'fixture title',
        [string]$Url = 'https://example.invalid/item'
    )
    return [ordered]@{
        ChangeType = $ChangeType; ChangeKind = 'Fixture'; ChangeReasons = $Reasons; NeedsReview = $NeedsReview
        ObservedAt = '2026-12-04T00:00:00Z'; Source = $Source; RecordId = $RecordId; RecordType = $RecordType
        CveIds = $CveIds; Title = $Title; Severity = $Severity; SeverityScope = $RecordType; MaxCvss = $MaxCvss; Products = $Products
        ObservationStatus = 'Observed'
        MeetsThreshold = $MeetsThreshold; Url = $Url
    }
}

function Write-NotifyCheckpoint {
    param([string]$Directory, [object[]]$Events)
    [void][IO.Directory]::CreateDirectory($Directory)
    $path = Join-Path $Directory 'state.json'
    $state = @{SchemaVersion=3; LedgerSeq=0; LedgerHash=$null; Sources=@{}}
    if ([IO.File]::Exists($path)) { $state = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText($path))) }
    foreach ($event in $Events) {
        if (-not $state.Sources.ContainsKey($event.Source)) { $state.Sources[$event.Source] = @{BootstrapSinceUtc=$event.ObservedAt; LastSuccessUtc=$event.ObservedAt; Seen=@{}} }
        $stored = ConvertTo-CWHashtable $event
        $stored.ContentFingerprintData = @{}
        if ($event.Source -eq 'CISAKEV') { $stored.ContentFingerprintData = @{ ShortDescription=$null; KnownRansomwareCampaignUse=$null } }
        $state.Sources[$event.Source].Seen[$event.RecordId] = @{ Present=($event.ChangeType -ne 'NoLongerListed'); Record=$stored; Hash=(Get-CWValueHash $stored) }
    }
    Write-CWAtomicText $path (ConvertTo-Json $state -Depth 20)
}

function Write-NotifyRun {
    # Saves a run as the collector commits it: candidates, the checkpoint, the
    # notification decision made from both (notices.json) and, last, status.json.
    param([string]$Directory, [string]$RunId, [object[]]$Events, $Report, $Config = $script:config)
    $runDirectory = Join-Path (Join-Path $Directory 'runs') $RunId
    [IO.Directory]::CreateDirectory($runDirectory) | Out-Null
    Write-NotifyCheckpoint $Directory $Events
    $payload = [ordered]@{ SchemaVersion = 2; EvidenceVersion = 2; RunId = $RunId; Items = @($Events) }
    $payloadText = ConvertTo-Json -InputObject $payload -Depth 20
    Write-CWAtomicText (Join-Path $runDirectory 'candidates.json') $payloadText
    if ($null -eq $Report) { $Report = New-NotifyReport $RunId }
    $stateText = [IO.File]::ReadAllText((Join-Path $Directory 'state.json'))
    $notices = New-CWRunNotices -RunId $RunId -StartedAt ([DateTimeOffset]$Report.StartedAt) -Config $Config -PayloadText $payloadText -StateText $stateText
    Write-CWAtomicText (Join-Path $runDirectory 'notices.json') (ConvertTo-Json -InputObject $notices -Depth 10)
    Write-CWAtomicText (Join-Path $runDirectory 'status.json') (ConvertTo-Json -InputObject $Report -Depth 20)
}

function Select-NotifyItems {
    # The selection rule applied to a fixture run and the fixture's checkpoint as it is now.
    param([string]$Directory, [string]$RunId, $Config)
    $payload = ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path $Directory 'runs') $RunId) 'candidates.json')))
    $state = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $Directory 'state.json'))))
    return @(Get-CWNotificationItems -RunId $RunId -Payload $payload -State $state -Config $Config)
}

function Get-SavedNotices {
    param([string]$Directory, [string]$RunId)
    return @((Read-CWRunNotices -Directory $Directory -RunId $RunId).Items)
}

function Merge-SavedNotices {
    # What a retry delivers for these unsent runs, oldest first.
    param([string]$Directory, [string[]]$RunIds)
    $batches = @(foreach ($runId in $RunIds) { ,@(Get-SavedNotices $Directory $runId) })
    return @(Merge-CWNoticeItems $batches)
}

function New-NotifyReport {
    param([string]$RunId, [hashtable]$SourceStatus = @{ NVD = 'Success'; RedHat = 'Success'; AmazonLinux2023 = 'Success'; OracleMySQL = 'Success' }, [string]$StartedAt = '2026-12-04T00:00:00Z')
    $sources = @(foreach ($name in ($SourceStatus.Keys | Sort-Object)) {
        $errorText = $null
        if ($SourceStatus[$name] -eq 'Failed') { $errorText = 'synthetic ' + $name + ' failure' }
        [pscustomobject]@{ Source = $name; Status = $SourceStatus[$name]; Error = $errorText; Warnings = @(); WarningRunId = $null; CoverageNotes = @() }
    })
    $status = 'Success'
    if (@($sources | Where-Object Status -eq 'Failed').Count -gt 0) { $status = 'Partial' }
    return [pscustomobject]@{ RunId = $RunId; StartedAt = $StartedAt; Status = $status; CandidateCount = 7; Sources = $sources }
}

$sent = New-Object 'Collections.Generic.List[string]'
$fixture = @{ FailSend = $false }
$send = {
    param($Json)
    if ($fixture.FailSend) { throw 'synthetic Teams outage' }
    $sent.Add($Json)
}
$config = Read-CWNotifyConfig -Path (Join-Path $projectRoot 'config/notify.json')
$temp = Join-Path ([IO.Path]::GetTempPath()) ('cw-notify-' + [guid]::NewGuid().ToString('N'))
$previousWebhook = $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL
try {
    [IO.Directory]::CreateDirectory($temp) | Out-Null

    # Genuine fresh snapshots: baseline records are checkpointed without
    # creating review entries or candidate notifications.
    & {
        $out = Join-Path $temp 'fresh-snapshots'
        $now = [DateTimeOffset]'2026-12-04T00:00:00Z'
        function New-SourceRecord($source, $id, $product, $score) {
            $scores = @()
            if ($null -ne $score) { $scores = @(@{Score=$score; Version='3.1'; Source=$source}) }
            $details = @{}
            if ($source -eq 'CISAKEV') { $details = @{ KnownRansomwareCampaignUse=$null; ShortDescription=$null } }
            [pscustomobject]@{ Source=$source; RecordId=$id; RecordType='CVE'; CveIds=@($id); Products=@($product); CvssScores=$scores
                Severity=''; SeverityScope='CVE'; Title=$id; Url=('https://example.invalid/' + $source + '/' + $id)
                PublishedAt='2026-01-01T00:00:00Z'; UpdatedAt=$null; ContentFingerprintData=$details }
        }
        $a = 'CVE-2026-81001'; $b = 'CVE-2026-81002'; $c = 'CVE-2026-81003'
        $kevA = New-SourceRecord CISAKEV $a Component $null
        $kevB = New-SourceRecord CISAKEV $b Component $null
        $kevC = New-SourceRecord CISAKEV $c Component $null
        $unchangedKev = New-SourceRecord CISAKEV 'CVE-2026-81004' Component $null
        $rhel = 'Red Hat Enterprise Linux 9'
        $vendorA = New-SourceRecord RedHat $a $rhel 9.8
        $vendorB = New-SourceRecord RedHat $b $rhel 9.8
        $vendorC = New-SourceRecord RedHat $c 'Other Linux' 9.8
        $rows = @{ CISAKEV=@($kevA,$kevC,$unchangedKev); RedHat=@($vendorB,$vendorC) }
        $fetch = [ordered]@{
            CISAKEV={ [pscustomobject]@{Source='CISAKEV'; Mode='Snapshot'; Items=$rows.CISAKEV} }.GetNewClosure()
            RedHat={ [pscustomobject]@{Source='RedHat'; Mode='Snapshot'; Items=$rows.RedHat} }.GetNewClosure()
        }
        $initial = Invoke-CriticalWatch $out $fetch $now -NoticeConfig $config
        Assert-Notify ($initial.ExitCode -eq 0 -and $initial.CandidateCount -eq 0 -and (Get-CWReviewProjection -Directory $out -History (Read-CWHistory -Directory $out)).Records.Count -eq 0 -and @(Get-SavedNotices $out $initial.RunId).Count -eq 0) 'A fresh backlog creates no initial alerts.'
        $rows.CISAKEV = @($kevA,$kevB,$kevC,$unchangedKev)
        $rows.RedHat = @($vendorA,$vendorB,(New-SourceRecord RedHat $c $rhel 7.5))
        $update = Invoke-CriticalWatch $out $fetch $now.AddHours(12) -NoticeConfig $config
        $items = @(Get-SavedNotices $out $update.RunId)
        Assert-Notify ($update.ExitCode -eq 0 -and @($items | Where-Object { $_.Sources -contains 'CISAKEV' -and $_.Targets -contains 'RHEL' }).Count -eq 3) ('A fresh baseline supplies KEV and vendor evidence for three updates. Selected: ' + (@($items.Key) -join ', ') + '. Source errors: ' + (@($update.Sources.Error) -join '; '))
        $rows.CISAKEV = @($unchangedKev)
        $withdrawal = Invoke-CriticalWatch $out $fetch $now.AddDays(1) -NoticeConfig $config
        $saved = @(Get-SavedNotices $out $update.RunId)
        Assert-Notify ($withdrawal.ExitCode -eq 0 -and @(Get-SavedNotices $out $withdrawal.RunId).Count -eq 0 -and $saved.Count -eq 3 -and @($saved | Where-Object { $_.Sources -contains 'CISAKEV' }).Count -eq 3) 'A later KEV withdrawal neither notifies nor rewrites the decision an earlier run saved.'
    }

    # KEV can list an upstream component after a monitored vendor has reported the CVE.
    $kevDirectory = Join-Path $temp 'upstream-component'
    $cve = 'CVE-2026-90001'
    $prior = New-NotifyEvent -Source RedHat -RecordId $cve -CveIds $cve -Products 'Red Hat Enterprise Linux 9'
    $prior.CvssScores = @(@{Score=8.1;Version='3.1';Source='Red Hat'})
    $upstream = New-NotifyEvent -Source CISAKEV -RecordId $cve -CveIds $cve -Products 'Component X'
    Write-NotifyRun $kevDirectory 'R02' @($upstream)
    Write-NotifyCheckpoint $kevDirectory @($prior)
    $matched = @(Select-NotifyItems $kevDirectory 'R02' $config)
    Assert-Notify ($matched.Count -eq 1 -and $matched[0].Targets -contains 'RHEL') 'Current evidence for this CVE must match a KEV addition to the watched vendor.'
    $prior.ChangeType = 'NoLongerListed'
    Write-NotifyCheckpoint $kevDirectory @($prior)
    Assert-Notify (@(Select-NotifyItems $kevDirectory 'R02' $config).Count -eq 0) 'Withdrawn vendor evidence must not match an upstream KEV entry.'

    $prior.ChangeType = 'Reappeared'
    $directKev = New-NotifyEvent -Source CISAKEV -RecordId $cve -CveIds $cve -Products 'MySQL Server'
    Write-NotifyCheckpoint $kevDirectory @($prior)
    Write-NotifyRun $kevDirectory 'R03' @($directKev)
    $matched = @(Select-NotifyItems $kevDirectory 'R03' $config)
    Assert-Notify ($matched.Count -eq 1 -and $matched[0].Targets -contains 'MySQL' -and $matched[0].Targets -contains 'RHEL') 'A direct KEV product match must not hide a second currently affected vendor target.'
    $vendorChange = New-NotifyEvent -Source RedHat -RecordId $cve -CveIds $cve -MaxCvss 9.8 -Products 'Red Hat Enterprise Linux' -ChangeType Updated -Reasons 'ScoreChanged'
    Write-NotifyRun $kevDirectory 'R04' @($vendorChange)
    $matched = @(Select-NotifyItems $kevDirectory 'R04' $config)
    Assert-Notify ($matched.Count -eq 1 -and $matched[0].Sources -contains 'CISAKEV' -and $matched[0].Sources -contains 'RedHat') 'An actionable watched vendor revision of a previously listed KEV CVE retains its active exploitation evidence.'
    $kevRemoved = New-NotifyEvent -Source CISAKEV -RecordId $cve -CveIds $cve -ChangeType NoLongerListed -Reasons 'CandidateNoLongerListed'
    $kevRemoved.ObservationStatus = 'NotInLatestCandidateSnapshot'
    $multi = New-NotifyEvent -Source AmazonLinux2023 -RecordId 'ALAS-2026-MULTI' -CveIds @($cve,'CVE-2026-99888') -RecordType Advisory -Severity Critical
    $metadata = New-NotifyEvent -Source RedHat -RecordId $cve -CveIds $cve -Products 'Red Hat Enterprise Linux' -ChangeType Updated -Reasons 'TimestampOnly' -NeedsReview $false
    Write-NotifyRun $kevDirectory 'R05' @($multi, $metadata)
    $matched = @(Select-NotifyItems $kevDirectory 'R05' $config)
    Assert-Notify ($matched.Count -eq 1 -and $matched[0].Label -eq 'ALAS-2026-MULTI' -and $matched[0].Sources -notcontains 'CISAKEV') 'An active KEV neither promotes metadata to an alert nor labels every CVE in a multi-CVE advisory.'
    Write-NotifyRun $kevDirectory 'R06' @($kevRemoved)
    $matched = @(Merge-SavedNotices $kevDirectory @('R04','R06'))
    Assert-Notify ($matched.Count -eq 1 -and $matched[0].Sources -contains 'CISAKEV') 'A retry delivers the decision R04 saved; a later KEV delisting does not withdraw it.'
    $matched = @(Select-NotifyItems $kevDirectory 'R04' $config)
    Assert-Notify ($matched[0].Sources -notcontains 'CISAKEV') 'A previously withdrawn KEV membership is not an active exploitation label on later vendor changes.'
    $prior.ChangeType = 'NoLongerListed'
    $multi.ChangeType = 'NoLongerListed'
    $oracleWithdrawal = New-NotifyEvent -Source OracleMySQL -RecordId ('cpu/' + $cve) -CveIds $cve -ChangeType Updated -Reasons 'AffectedProductsChanged' -MeetsThreshold $false
    $oracleWithdrawal.CvssScores = @()
    Write-NotifyCheckpoint $kevDirectory @($upstream,$prior,$multi,$oracleWithdrawal)
    Assert-Notify (@(Select-NotifyItems $kevDirectory 'R02' $config).Count -eq 0) 'An upstream KEV must not gain MySQL scope from a revised Oracle record with no remaining affected MySQL products.'

    # A failed post is retried with the decision its run saved, whatever later runs observe.
    $revisionDirectory = Join-Path $temp 'revisions'
    $kevRevision = New-NotifyEvent -Source CISAKEV -RecordId $cve -CveIds $cve -Products 'MySQL Server' -ChangeType Updated -Reasons 'RansomwareUseChanged'
    $criticalId = 'CVE-2026-90002'
    $critical = New-NotifyEvent -Source RedHat -RecordId $criticalId -CveIds $criticalId -Products 'Red Hat Enterprise Linux' -ChangeType Updated -Reasons 'BecameCritical' -Severity Critical -MaxCvss 8.5
    $reappeared = New-NotifyEvent -Source AmazonLinux2023 -RecordId 'ALAS2023-2026-9001' -RecordType Advisory -ChangeType Reappeared -Reasons 'Reappeared' -Severity Critical
    Write-NotifyRun $revisionDirectory 'R01' @($kevRevision, $critical, $reappeared)
    Assert-Notify (@(Select-NotifyItems $revisionDirectory 'R01' $config).Count -eq 3) 'A changed KEV ransomware assessment, newly Critical low-score CVE, and reappearing advisory all qualify.'
    $fixture.FailSend = $true
    $failedRevision = Invoke-CWNotification $revisionDirectory (New-NotifyReport 'R01') $config $send
    $fixture.FailSend = $false
    Assert-Notify ($failedRevision.Status -eq 'Failed') 'The three eligible revisions remain pending after a transport failure.'
    $kevMetadata = New-NotifyEvent -Source CISAKEV -RecordId $cve -CveIds $cve -Products 'MySQL Server' -ChangeType Updated -Reasons 'ChangeContentUnconfirmed' -Title 'latest KEV description'
    $retired = New-NotifyEvent -Source AmazonLinux2023 -RecordId 'ALAS2023-2026-9001' -RecordType Advisory -ChangeType NoLongerListed -Reasons 'CandidateNoLongerListed' -Severity Critical
    Write-NotifyRun $revisionDirectory 'R02' @($kevMetadata, $retired)
    $retried = Invoke-CWNotification $revisionDirectory (New-NotifyReport 'R02') $config $send
    $revisionCard = $sent[$sent.Count - 1]
    Assert-Notify ($retried.Status -eq 'Sent' -and $retried.Items -eq 3 -and $revisionCard.Contains((Get-CWReasonText @('RansomwareUseChanged'))) -and $revisionCard.Contains($criticalId) -and $revisionCard.Contains('ALAS2023-2026-9001') -and $revisionCard.Contains('2回分')) 'A retry delivers the three revisions R01 saved, including an advisory delisted after the failed post, and says it spans two collections.'
    Assert-Notify ((Invoke-CWNotification $revisionDirectory (New-NotifyReport 'R02') $config $send).Status -eq 'NothingToSend') 'Re-reading successfully delivered revisions cannot duplicate them.'
    $sent.Clear()

    $associationDirectory = Join-Path $temp 'new-kev-association'
    Write-NotifyCheckpoint $associationDirectory @($upstream)
    $lowUpdate = New-NotifyEvent -Source RedHat -RecordId $cve -CveIds $cve -Products 'Red Hat Enterprise Linux 9' -MaxCvss 7.5 -MeetsThreshold $false -ChangeType Updated -Reasons 'AffectedProductsChanged'
    $lowUpdate.PreviousAssociation = @{ CveIds = @($cve); Products = @('Other Linux'); ObservationStatus = 'Observed' }
    Write-NotifyRun $associationDirectory 'A01' @($lowUpdate)
    $matched = @(Select-NotifyItems $associationDirectory 'A01' $config)
    Assert-Notify ($matched.Count -eq 1 -and $matched[0].Targets -contains 'RHEL' -and $matched[0].Sources -contains 'CISAKEV' -and $matched[0].MaxCvss -eq 7.5) 'A proven new watched association of an active KEV qualifies at the actual vendor score.'
    $fixture.FailSend = $true
    $attempt = Invoke-CWNotification $associationDirectory (New-NotifyReport 'A01') $config $send
    $fixture.FailSend = $false
    Assert-Notify ($attempt.Status -eq 'Failed') 'The association is initially undelivered.'
    $laterMetadata = New-NotifyEvent -Source RedHat -RecordId $cve -CveIds $cve -Products 'Red Hat Enterprise Linux 9' -MaxCvss 7.5 -MeetsThreshold $false -ChangeType Updated -NeedsReview $false -Reasons 'TimestampOnly'
    Write-NotifyRun $associationDirectory 'A02' @($laterMetadata)
    $attempt = Invoke-CWNotification $associationDirectory (New-NotifyReport 'A02') $config $send
    Assert-Notify ($attempt.Status -eq 'Sent' -and $attempt.Items -eq 1 -and $sent[$sent.Count-1].Contains('悪用確認（CISA KEV）')) 'A subsequent metadata update retains the pending new association for retry.'
    Assert-Notify ((Invoke-CWNotification $associationDirectory (New-NotifyReport 'A02') $config $send).Status -eq 'NothingToSend') 'An already delivered association is not posted twice.'
    $sent.Clear()
    $lowUpdate.PreviousAssociation.Products = @('Red Hat Enterprise Linux 8')
    Write-NotifyRun $associationDirectory 'A03' @($lowUpdate)
    Assert-Notify (@(Select-NotifyItems $associationDirectory 'A03' $config).Count -eq 0) 'A change between versions of the same watched product is not a newly watched association.'
    $lowUpdate.PreviousAssociation.CveIds = @('CVE-2026-99999')
    Write-NotifyRun $associationDirectory 'A04' @($lowUpdate)
    Assert-Notify (@(Select-NotifyItems $associationDirectory 'A04' $config).Count -eq 1) 'An explicitly added CVE association qualifies even if the named product stays the same.'
    $lowUpdate.Remove('PreviousAssociation')
    Write-NotifyRun $associationDirectory 'A05' @($lowUpdate)
    Assert-Notify (@(Select-NotifyItems $associationDirectory 'A05' $config).Count -eq 0) 'An event without evidence of a new association must not trigger a low-score notification.'
    $lowUpdate.Products = @('Other Linux')
    Write-NotifyRun $associationDirectory 'A06' @($lowUpdate)
    Assert-Notify (@(Merge-SavedNotices $associationDirectory @('A01','A06')).Count -eq 1) 'A later withdrawn product association does not cancel the decision A01 saved.'
    Write-NotifyRun $associationDirectory 'A07' @($kevRemoved)
    Assert-Notify (@(Get-SavedNotices $associationDirectory 'A07').Count -eq 0) 'A KEV delisting is kept for review, not notified.'
    $allScope = Get-CWNotifyDefaultConfig
    $allScope.Scope = 'All'
    $allScope.Targets = @()
    Assert-Notify (@(Select-NotifyItems $associationDirectory 'A01' $allScope).Count -eq 0) 'All scope must not elevate low-score vendor changes without a newly matched configured target.'
    $otherVendor = New-NotifyEvent -Source NVD -RecordId $cve -CveIds $cve -Products 'cpe:2.3:o:redhat:enterprise_linux:9:*' -MeetsThreshold $false -ChangeType Updated -Reasons 'AffectedProductsChanged'
    $otherVendor.CvssScores = @()
    $otherVendor.PreviousAssociation = @{ CveIds = @($cve); Products = @(); ObservationStatus = 'Observed' }
    Write-NotifyCheckpoint $associationDirectory @($upstream,$laterMetadata,$otherVendor)
    Assert-Notify (@(Select-NotifyItems $associationDirectory 'A01' $config).Count -eq 0) 'A target already known from another vendor is not a newly watched association.'
    $bothVendors = New-NotifyEvent -Source RedHat -RecordId $cve -CveIds $cve -Products 'Red Hat Enterprise Linux 9' -MaxCvss 7.5 -MeetsThreshold $false -ChangeType Updated -Reasons 'AffectedProductsChanged'
    $bothVendors.PreviousAssociation = @{ CveIds = @($cve); Products = @('Other Linux'); ObservationStatus = 'Observed' }
    Write-NotifyRun $associationDirectory 'A08' @($bothVendors, $otherVendor)
    $matched = @(Get-SavedNotices $associationDirectory 'A08')
    Assert-Notify ($matched.Count -eq 1 -and $matched[0].Sources -contains 'RedHat' -and $matched[0].Sources -contains 'NVD') 'First associations from two sources in one run coalesce and do not suppress each other.'
    $otherVendor.ChangeType = 'NoLongerListed'
    $withdrawnVendor = New-NotifyEvent -Source RedHat -RecordId $cve -CveIds $cve -Products 'Other Linux' -MeetsThreshold $false -ChangeType Updated -Reasons 'AffectedProductsChanged'
    $withdrawnVendor.ObservedAt = '2026-12-05T00:00:00Z'
    $withdrawnVendor.CvssScores = @()
    Write-NotifyCheckpoint $associationDirectory @($otherVendor,$withdrawnVendor)
    Assert-Notify (@(Select-NotifyItems $associationDirectory 'A01' $config).Count -eq 0) 'An association that is no longer in the checkpoint does not qualify.'
    $directRhelKev = New-NotifyEvent -Source CISAKEV -RecordId $cve -CveIds $cve -Products 'Red Hat Enterprise Linux'
    Write-NotifyCheckpoint $associationDirectory @($directRhelKev,$laterMetadata)
    Assert-Notify (@(Select-NotifyItems $associationDirectory 'A01' $config).Count -eq 0) 'A product already named by KEV is not a newly watched association.'

    # The report time reads the same whether it is ISO text (collector) or a DateTime
    # (PowerShell 7 ConvertFrom-Json of status.json); it must not shift by the UTC offset.
    $moment = [DateTimeOffset]'2026-12-03T14:44:35Z'
    $expectedTime = Format-CWLocalTime $moment
    Assert-Notify ($expectedTime -eq ($moment.ToLocalTime().ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + ' (UTC' + $moment.ToLocalTime().ToString('zzz', [Globalization.CultureInfo]::InvariantCulture) + ')')) 'A DateTimeOffset is shown in local time with its offset.'
    Assert-Notify ((Format-CWLocalTime '2026-12-03T14:44:35.0000000+00:00') -eq $expectedTime) 'ISO text with an offset is shown at the same local time.'
    Assert-Notify ((Format-CWLocalTime $moment.UtcDateTime) -eq $expectedTime -and (Format-CWLocalTime $moment.LocalDateTime) -eq $expectedTime) 'UTC and local DateTime values are shown at the same local time.'

    # Shipped config equals the built-in defaults.
    $defaults = Get-CWNotifyDefaultConfig
    $sourceConfigPath = Join-Path $temp 'kev-target.json'
    Write-CWAtomicText $sourceConfigPath '{"Targets":[{"Name":"KEV","Sources":["CISAKEV"]}]}'
    $kevConfig = Read-CWNotifyConfig -Path $sourceConfigPath
    Assert-Notify (@(Get-CWWatchTargetNames $upstream $kevConfig) -contains 'KEV') 'CISAKEV must be accepted as an explicit source in local notification configuration.'
    Assert-Notify ((@($config.Targets | ForEach-Object Name) -join ',') -eq (@($defaults.Targets | ForEach-Object Name) -join ',') -and $config.Scope -eq 'WatchedProducts') 'The shipped notify.json must match the built-in defaults.'
    Assert-Notify ((Read-CWNotifyConfig).Scope -eq 'WatchedProducts') 'Omitting the config path uses the built-in defaults.'
    $failed = $false
    try { Read-CWNotifyConfig -Path (Join-Path $temp 'missing.json') | Out-Null } catch { $failed = $true }
    Assert-Notify $failed 'An explicitly selected missing config must fail.'
    Push-Location -LiteralPath $temp
    try { Assert-Notify ((Read-CWNotifyConfig -Path '.\kev-target.json').Targets[0].Name -eq 'KEV') 'Relative config paths use the calling PowerShell location.' }
    finally { Pop-Location }

    # A local override (not tracked by Git) replaces the shipped file; omitted fields take the defaults.
    $install = Join-Path $temp 'install'
    $installConfig = Join-Path $install 'config'
    [IO.Directory]::CreateDirectory($installConfig) | Out-Null
    Copy-Item -LiteralPath (Join-Path $projectRoot 'config/notify.json') -Destination $installConfig
    Assert-Notify ((Get-CWDefaultNotifyConfigPath -Root $install) -eq (Join-Path $installConfig 'notify.json')) 'Without a local override the shipped notify.json is used.'
    [IO.File]::WriteAllText((Join-Path $installConfig 'notify.local.json'), '{"Scope":"All","MaxItemsPerMessage":5}')
    $localPath = Get-CWDefaultNotifyConfigPath -Root $install
    $localConfig = Read-CWNotifyConfig -Path $localPath
    Assert-Notify ($localPath -eq (Join-Path $installConfig 'notify.local.json') -and $localConfig.Scope -eq 'All' -and $localConfig.MaxItemsPerMessage -eq 5 -and $localConfig.NotifySourceFailures -eq $true -and @($localConfig.Targets).Count -eq @($defaults.Targets).Count) 'notify.local.json replaces notify.json, and omitted fields take the defaults.'
    foreach ($bad in @(
        '{"Targets":[{"Name":"X","Sources":[],"ProductPatterns":["("]}]}',
        '{"Targets":[{"Name":"X","Sources":["Unknown"],"ProductPatterns":[]}]}',
        '{"Scope":"Some"}',
        '{"MaxItemsPerMessage":0}',
        'null', '[]', '[{"Scope":"All"}]', 'true', '{"Scpoe":"All"}', '{"Scope":null}',
        '{"Targets":[]}', '{"Targets":[{"Name":"typo","ProductPaterns":["MySQL"]}]}',
        '{"Targets":[{"Name":"typo","ProductPatterns":[{}]}]}'
    )) {
        $badPath = Join-Path $temp 'bad.json'
        [IO.File]::WriteAllText($badPath, $bad)
        $failed = $false
        try { Read-CWNotifyConfig -Path $badPath | Out-Null } catch { $failed = $true }
        Assert-Notify $failed ('An invalid config must be rejected: ' + $bad)
    }

    # A run that existed before notifications were enabled is history, not news.
    $directory = Join-Path $temp 'data'
    Write-NotifyRun $directory 'R00' @(New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-90000' -CveIds 'CVE-2026-90000' -MaxCvss 9.9 -Products 'Red Hat Enterprise Linux')
    Write-NotifyRun $directory 'R01' @(
        New-NotifyEvent -Source NVD -RecordId 'CVE-2026-91001' -CveIds 'CVE-2026-91001' -MaxCvss 9.8 -Severity CRITICAL
        New-NotifyEvent -Source NVD -RecordId 'CVE-2026-91002' -CveIds 'CVE-2026-91002' -MaxCvss 9.1 -Products 'cpe:2.3:o:redhat:enterprise_linux:9.0:*:*:*:*:*:*:*' -Url 'https://nvd.nist.gov/vuln/detail/CVE-2026-91002'
        New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-91002' -CveIds 'CVE-2026-91002' -MaxCvss 9.8 -Severity critical -Products 'Red Hat Enterprise Linux' -Url 'https://access.redhat.com/security/cve/CVE-2026-91002'
        New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-91003' -CveIds 'CVE-2026-91003' -MaxCvss 9.1 -Severity critical -Title 'spring-boot fixture'
        New-NotifyEvent -Source AmazonLinux2023 -RecordId 'ALAS2023-2026-0001' -RecordType Advisory -CveIds 'CVE-2026-91004','CVE-2026-91005' -Severity Critical -Products 'Amazon Linux 2023' -Title 'ALAS2023-2026-0001 - php8.5'
        New-NotifyEvent -Source OracleMySQL -RecordId 'cpu/CVE-2026-91006' -CveIds 'CVE-2026-91006' -MaxCvss 9.4 -Severity CRITICAL -Products 'MySQL Server Version 8.4.0-8.4.13'
        New-NotifyEvent -Source OracleMySQL -RecordId 'cpu/CVE-2026-91007' -CveIds 'CVE-2026-91007' -MaxCvss 9.4 -ChangeType Updated -Reasons 'ChangeContentUnconfirmed' -Products 'MySQL Server'
        New-NotifyEvent -Source OracleMySQL -RecordId 'cpu/CVE-2026-91008' -CveIds 'CVE-2026-91008' -MaxCvss 9.0 -ChangeType Updated -Reasons 'ScoreChanged' -Products 'MySQL Server'
        New-NotifyEvent -Source OracleMySQL -RecordId 'cpu/CVE-2026-91009' -CveIds 'CVE-2026-91009' -MaxCvss 9.4 -ChangeType Updated -Reasons 'TimestampOnly' -NeedsReview $false -Products 'MySQL Server'
        New-NotifyEvent -Source OracleMySQL -RecordId 'cpu/CVE-2026-91010' -CveIds 'CVE-2026-91010' -MaxCvss 8.8 -ChangeType Updated -Reasons 'ScoreChanged','NoLongerMeetsThreshold' -MeetsThreshold $false -Products 'MySQL Server'
    )
    $result = Invoke-CWNotification -Directory $directory -Report (New-NotifyReport 'R01') -Config $config -Send $send
    Assert-Notify ($result.Status -eq 'Sent' -and $result.Items -eq 4 -and $sent.Count -eq 1) ('Four watched items must be sent in one message. ' + ($result | ConvertTo-Json -Compress))
    $json = $sent[0]
    $message = ConvertFrom-Json -InputObject $json
    Assert-Notify ($message.type -eq 'message' -and $message.attachments[0].contentType -eq 'application/vnd.microsoft.card.adaptive' -and $message.attachments[0].content.type -eq 'AdaptiveCard') 'The payload must be a Teams Workflows Adaptive Card message.'
    foreach ($expected in @('CVE-2026-91002', 'ALAS2023-2026-0001', 'CVE-2026-91006', 'CVE-2026-91008', 'RHEL', 'Amazon Linux', 'MySQL', 'CVE-2026-91004')) {
        Assert-Notify ($json.Contains($expected)) ('Message must mention ' + $expected)
    }
    foreach ($unexpected in @('CVE-2026-90000', 'CVE-2026-91001', 'CVE-2026-91003', 'CVE-2026-91007', 'CVE-2026-91009', 'CVE-2026-91010')) {
        Assert-Notify (-not $json.Contains($unexpected)) ('Message must not mention ' + $unexpected)
    }
    $texts = @($message.attachments[0].content.body | Where-Object { $_.type -eq 'TextBlock' } | ForEach-Object { $_.text })
    $headings = @($texts | Where-Object { $_ -match '^(CVE-|ALAS)' })
    Assert-Notify ($headings[0] -like 'CVE-2026-91002*CVSS 9.8*Critical*') 'Items are sorted by score and one CVE from two sources is one line with the highest score.'
    Assert-Notify (@($texts | Where-Object { $_.Contains('[Red Hat](https://access.redhat.com/security/cve/CVE-2026-91002)') -and $_.Contains('[NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-91002)') }).Count -eq 1) 'A merged CVE keeps a link per source.'
    Assert-Notify (@($texts | Where-Object { $_ -like '*更新（CVSS変更）*' }).Count -eq 1) 'A substantive update says what changed.'
    Assert-Notify (@($texts | Where-Object { $_ -like 'ALAS2023-2026-0001*Critical（勧告単位）*' }).Count -eq 1) 'Advisory-level Critical is labelled as such.'
    $state = Get-Content -Encoding UTF8 -Raw -LiteralPath (Join-Path $directory 'notify-state.json') | ConvertFrom-Json
    Assert-Notify ($state.HandledRuns.R00.Mode -eq 'Baseline' -and $state.HandledRuns.R01.Mode -eq 'Sent') 'Earlier runs are baselined and the current run is marked as sent.'

    # Nothing new: no message.
    $result = Invoke-CWNotification -Directory $directory -Report (New-NotifyReport 'R01') -Config $config -Send $send
    Assert-Notify ($result.Status -eq 'NothingToSend' -and $sent.Count -eq 1) 'Without new runs nothing is sent.'

    # A failed send keeps the run pending; the next run sends both.
    Write-NotifyRun $directory 'R02' @(New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-92001' -CveIds 'CVE-2026-92001' -MaxCvss 9.8 -Products 'Red Hat Enterprise Linux')
    $fixture.FailSend = $true
    $result = Invoke-CWNotification -Directory $directory -Report (New-NotifyReport 'R02') -Config $config -Send $send
    Assert-Notify ($result.Status -eq 'Failed' -and $result.Error -like '*synthetic Teams outage*') 'A send failure is reported.'
    $fixture.FailSend = $false
    Write-NotifyRun $directory 'R03' @(New-NotifyEvent -Source AmazonLinux2023 -RecordId 'ALAS2023-2026-0002' -RecordType Advisory -CveIds 'CVE-2026-92002' -Severity Critical -Products 'Amazon Linux 2023')
    $result = Invoke-CWNotification -Directory $directory -Report (New-NotifyReport 'R03') -Config $config -Send $send
    Assert-Notify ($result.Status -eq 'Sent' -and $result.Items -eq 2 -and $result.PendingRuns -eq 2 -and $sent[$sent.Count - 1].Contains('CVE-2026-92001')) 'The retried message includes the run whose send failed.'

    # Source failures are sent when they start and when they recover, not on every run.
    $sentBefore = $sent.Count
    Write-NotifyRun $directory 'R04' @()
    $result = Invoke-CWNotification -Directory $directory -Report (New-NotifyReport 'R04' @{ NVD = 'Success'; RedHat = 'Failed' }) -Config $config -Send $send
    Assert-Notify ($result.Status -eq 'Sent' -and $sent.Count -eq $sentBefore + 1 -and $sent[$sent.Count - 1].Contains('取得失敗') -and $sent[$sent.Count - 1].Contains('synthetic RedHat failure')) 'A new source failure is sent.'
    Write-NotifyRun $directory 'R05' @()
    $result = Invoke-CWNotification -Directory $directory -Report (New-NotifyReport 'R05' @{ NVD = 'Success'; RedHat = 'Failed' }) -Config $config -Send $send
    Assert-Notify ($result.Status -eq 'NothingToSend' -and $sent.Count -eq $sentBefore + 1) 'An unchanged failure is not repeated.'
    Write-NotifyRun $directory 'R06' @()
    $result = Invoke-CWNotification -Directory $directory -Report (New-NotifyReport 'R06' @{ NVD = 'Success' }) -Config $config -Send $send
    Assert-Notify ($result.Status -eq 'NothingToSend') 'A run that leaves out the failed source keeps its failure state.'
    Write-NotifyRun $directory 'R07' @(New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-92003' -CveIds 'CVE-2026-92003' -MaxCvss 9.8 -Products 'Red Hat Enterprise Linux')
    $result = Invoke-CWNotification -Directory $directory -Report (New-NotifyReport 'R07' @{ NVD = 'Success'; RedHat = 'Success' }) -Config $config -Send $send
    Assert-Notify ($result.Status -eq 'Sent' -and $sent[$sent.Count - 1].Contains('取得が復旧') -and $sent[$sent.Count - 1].Contains('CVE-2026-92003') -and @($result.RecoveredSources) -contains 'RedHat') 'Recovery is sent together with new items.'
    Assert-Notify ($sent[$sent.Count - 1].Contains('復旧時点') -and $sent[$sent.Count - 1].Contains('停止中だけ')) 'The recovery card must explain the limits of the recovered observation.'

    # Missing required fields must not invent a cursor or rewrite the old ledger.
    $oldDirectory = Join-Path $temp 'incompatible-notify'
    Write-NotifyRun $oldDirectory 'M01' @()
    $oldPath = Join-Path $oldDirectory 'notify-state.json'
    $oldText = '{"SchemaVersion":1,"CreatedAtUtc":"2026-12-04T00:00:00Z","HandledRuns":{},"LastFailedSources":[]}'
    [IO.File]::WriteAllText($oldPath, $oldText)
    $sentBefore = $sent.Count
    $failed = $false
    try { Invoke-CWNotification $oldDirectory (New-NotifyReport 'M01') $config $send | Out-Null } catch { $failed = $_.Exception.Message -like '*notify-state.json*' }
    Assert-Notify ($failed -and $sentBefore -eq $sent.Count -and [IO.File]::ReadAllText($oldPath) -ceq $oldText) 'An incompatible notification ledger must stop the run before posting and remain intact.'
    $failed = $false
    try { Initialize-CWNotifyStart $oldDirectory 'M02' | Out-Null } catch { $failed = $true }
    Assert-Notify $failed 'Startup must reject an incompatible existing marker before collection.'

    $incomplete = Join-Path $temp 'missing-checkpoint'
    Write-NotifyRun $incomplete 'M02' @($upstream)
    $payload = ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $incomplete 'runs/M02/candidates.json')))
    $failed = $false
    try { Get-CWNotificationItems -RunId 'M02' -Payload $payload -State $null -Config $config | Out-Null } catch { $failed = $true }
    Assert-Notify $failed 'A KEV candidate cannot be judged without the checkpoint saved with it.'

    # A source failure whose Teams post failed is still told when the next run leaves
    # that source out, and only once.
    $sourceResend = Join-Path $temp 'source-resend'
    $first = New-NotifyReport 'U01' @{ NVD = 'Success'; RedHat = 'Success' }
    Write-NotifyRun $sourceResend 'U01' @() $first
    [void](Invoke-CWNotification -Directory $sourceResend -Report $first -Config $config -Send $send)
    $nvdDown = New-NotifyReport 'U02' @{ NVD = 'Failed'; RedHat = 'Success' } '2026-12-04T09:00:00Z'
    Write-NotifyRun $sourceResend 'U02' @() $nvdDown
    $fixture.FailSend = $true
    $result = Invoke-CWNotification -Directory $sourceResend -Report $nvdDown -Config $config -Send $send
    $fixture.FailSend = $false
    Assert-Notify ($result.Status -eq 'Failed') 'The post about the NVD failure fails.'
    $sentBefore = $sent.Count
    $redHatOnly = New-NotifyReport 'U03' @{ RedHat = 'Success' } '2026-12-04T21:00:00Z'
    Write-NotifyRun $sourceResend 'U03' @() $redHatOnly
    $result = Invoke-CWNotification -Directory $sourceResend -Report $redHatOnly -Config $config -Send $send
    $told = $sent[$sent.Count - 1]
    Assert-Notify ($result.Status -eq 'Sent' -and $sent.Count -eq $sentBefore + 1 -and $told.Contains('synthetic NVD failure') -and $told.Contains((Format-CWLocalTime '2026-12-04T09:00:00Z') + ' の収集から') -and @($result.FailedSources) -contains 'NVD') ('A run of Red Hat only must still tell the unsent NVD failure, from the run where it began. ' + ($result | ConvertTo-Json -Compress))
    $redHatAgain = New-NotifyReport 'U04' @{ RedHat = 'Success' } '2026-12-05T09:00:00Z'
    Write-NotifyRun $sourceResend 'U04' @() $redHatAgain
    $result = Invoke-CWNotification -Directory $sourceResend -Report $redHatAgain -Config $config -Send $send
    Assert-Notify ($result.Status -eq 'NothingToSend' -and $sent.Count -eq $sentBefore + 1) 'The told NVD failure is not repeated by the next normal run.'

    # Warning episodes use the originating run in source status, including on a later retry.
    $warningDirectory = Join-Path $temp 'source-warnings'
    $writeWarningRun = {
        param([string]$Id, $Origin, [string[]]$Texts)
        $warningReport = New-NotifyReport $Id @{ NVD='Success' }
        $warningReport.CandidateCount = 0
        $warningReport.Sources[0].Warnings = @($Texts)
        $warningReport.Sources[0].WarningRunId = $Origin
        Write-NotifyRun $warningDirectory $Id @() $warningReport
        return $warningReport
    }
    $report = & $writeWarningRun 'W01' 'W01' @('first warning')
    $fixture.FailSend = $true
    $result = Invoke-CWNotification $warningDirectory $report $config $send
    $fixture.FailSend = $false
    Assert-Notify ($result.Status -eq 'Failed' -and $result.Items -eq 0) 'Warnings alone must trigger a delivery attempt.'
    $report = & $writeWarningRun 'W02' $null @()
    $result = Invoke-CWNotification $warningDirectory $report $config $send
    $card = $sent[$sent.Count-1]
    Assert-Notify ($result.Status -eq 'Sent' -and $card.Contains('取得元の警告') -and $card.Contains('first warning') -and $card.Contains('runs/W01/status.json') -and -not $card.Contains('取得失敗')) 'A warning cleared before the retry still identifies the original archived warning, separately from failures.'
    $result = Invoke-CWNotification $warningDirectory $report $config $send
    Assert-Notify ($result.Status -eq 'NothingToSend') 'Retrying the delivered archive must not repeat the warning.'

    $report = & $writeWarningRun 'W03' 'W03' @('first warning')
    $result = Invoke-CWNotification $warningDirectory $report $config $send
    Assert-Notify ($result.Status -eq 'Sent') 'The same text after a clear is a new warning episode.'
    $report = & $writeWarningRun 'W04' 'W03' @('first warning')
    $result = Invoke-CWNotification $warningDirectory $report $config $send
    Assert-Notify ($result.Status -eq 'NothingToSend') 'A repeated active episode must not notify twice.'

    $disabledWarnings = Get-CWNotifyDefaultConfig
    $disabledWarnings.NotifySourceFailures = $false
    $report = & $writeWarningRun 'W06' 'W06' @('new ongoing warning')
    $result = Invoke-CWNotification $warningDirectory $report $disabledWarnings $send
    Assert-Notify ($result.Status -eq 'NothingToSend') 'Turning off source notifications suppresses a warning-only card.'
    $report = & $writeWarningRun 'W07' 'W06' @('new ongoing warning')
    $result = Invoke-CWNotification $warningDirectory $report $config $send
    Assert-Notify ($result.Status -eq 'Sent' -and $sent[$sent.Count-1].Contains('runs/W06/status.json')) 'Re-enabling includes active warnings first seen while disabled with their original run.'
    $report = & $writeWarningRun 'W08' 'W08' @('quiet warning')
    $null = Invoke-CWNotification $warningDirectory $report $disabledWarnings $send
    $report = & $writeWarningRun 'W09' $null @()
    $result = Invoke-CWNotification $warningDirectory $report $config $send
    Assert-Notify ($result.Status -eq 'NothingToSend') 'A warning confined to intentionally disabled delivery stays suppressed.'

    $longWarning = '長い警告' * 3000
    foreach ($n in 10..21) {
        $id = 'W' + $n
        $report = & $writeWarningRun $id $id @($longWarning, 'other detail')
    }
    $report = & $writeWarningRun 'W22' 'W21' @($longWarning, 'other detail')
    $result = Invoke-CWNotification $warningDirectory $report $config $send
    $card = $sent[$sent.Count-1]
    Assert-Notify ($result.Status -eq 'Sent' -and $card.Contains('12回') -and $card.Contains('runs/W10/status.json') -and $card.Contains('runs/W21/status.json') -and [Text.Encoding]::UTF8.GetByteCount($card) -le 24000) 'Warnings from unattended runs must be grouped by source, deduplicated by episode, capped in bytes, and refer to the correct first and last episodes.'
    $ledger = Read-CWNotifyLedgerFile $warningDirectory
    Assert-Notify ($ledger.WarningRuns.NVD -eq 'W21') 'Only successful delivery advances the warning episode receipt.'
    $report = New-NotifyReport 'W23' @{ NVD='Success'; RedHat='Success' }
    foreach ($source in $report.Sources) {
        $source.Warnings = @(('observed by ' + $source.Source))
        $source.WarningRunId = 'W23'
    }
    Write-NotifyRun $warningDirectory 'W23' @() $report
    $result = Invoke-CWNotification $warningDirectory $report $config $send
    $card = $sent[$sent.Count-1]
    Assert-Notify ($result.Status -eq 'Sent' -and $card.Contains('observed by NVD') -and $card.Contains('observed by RedHat')) 'Separate sources can begin warning episodes in the same run.'
    $report = & $writeWarningRun 'W24' 'W24' @('disabled warning alongside CVE')
    $event = New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-92341' -CveIds @('CVE-2026-92341') -Products @('Red Hat Enterprise Linux 9') -MaxCvss 9.8
    Write-NotifyRun $warningDirectory 'W24' @($event) $report
    $result = Invoke-CWNotification $warningDirectory $report $disabledWarnings $send
    $ledger = Read-CWNotifyLedgerFile $warningDirectory
    Assert-Notify ($result.Status -eq 'Sent' -and $sent[$sent.Count-1].Contains('CVE-2026-92341') -and -not $sent[$sent.Count-1].Contains('取得元の警告') -and $ledger.WarningRuns.NVD -eq 'W23') 'Sending CVEs with source notifications disabled must neither include nor acknowledge warnings.'
    $report = & $writeWarningRun 'W25' $null @('warning missing its episode id')
    $result = Invoke-CWNotification $warningDirectory $report $config $send
    Assert-Notify ($result.Status -eq 'Failed' -and $result.SourceHeldRunId -eq 'W25') 'Malformed warning metadata must hold the source cursor for repair.'
    $report.Sources[0].PSObject.Properties.Remove('WarningRunId')
    Write-NotifyRun $warningDirectory 'W25' @() $report
    $report = & $writeWarningRun 'W26' $null @()
    $result = Invoke-CWNotification $warningDirectory $report $config $send
    $afterReplay = Read-CWNotifyLedgerFile $warningDirectory
    Assert-Notify ($result.Status -eq 'Failed' -and $result.SourceHeldRunId -eq 'W25' -and -not $afterReplay.SourceRuns.ContainsKey('W25')) 'A source result without WarningRunId must hold replay at the damaged run.'
    $ledger.WarningRuns.NVD = '../invalid'
    Write-CWAtomicText (Join-Path $warningDirectory 'notify-state.json') (ConvertTo-Json $ledger -Depth 20)
    $failed = $false
    try { $null = Read-CWNotifyLedgerFile $warningDirectory } catch { $failed = $_.Exception.Message -match 'WarningRuns' }
    Assert-Notify $failed 'An invalid warning ledger position must be rejected.'

    # A failure that recovered before Teams heard of it is told once with both times.
    $transientDirectory = Join-Path $temp 'transient'
    $first = New-NotifyReport 'V01' @{ NVD = 'Success'; RedHat = 'Success' }
    Write-NotifyRun $transientDirectory 'V01' @() $first
    [void](Invoke-CWNotification -Directory $transientDirectory -Report $first -Config $config -Send $send)
    $nvdDown = New-NotifyReport 'V02' @{ NVD = 'Failed'; RedHat = 'Success' } '2026-12-04T09:00:00Z'
    Write-NotifyRun $transientDirectory 'V02' @() $nvdDown
    $fixture.FailSend = $true
    [void](Invoke-CWNotification -Directory $transientDirectory -Report $nvdDown -Config $config -Send $send)
    $fixture.FailSend = $false
    $sentBefore = $sent.Count
    $allBack = New-NotifyReport 'V03' @{ NVD = 'Success'; RedHat = 'Success' } '2026-12-04T21:00:00Z'
    Write-NotifyRun $transientDirectory 'V03' @() $allBack
    $result = Invoke-CWNotification -Directory $transientDirectory -Report $allBack -Config $config -Send $send
    $told = $sent[$sent.Count - 1]
    $expectedLine = 'NVD：' + (Format-CWLocalTime '2026-12-04T09:00:00Z') + ' の収集で失敗、' + (Format-CWLocalTime '2026-12-04T21:00:00Z') + ' の収集で復旧。synthetic NVD failure'
    Assert-Notify ($result.Status -eq 'Sent' -and $sent.Count -eq $sentBefore + 1 -and $told.Contains('一時的な取得失敗') -and $told.Contains($expectedLine)) ('A failure and its recovery before any post are told in one message. ' + $told)
    Assert-Notify ($told.Contains('復旧時点') -and $told.Contains('停止中だけ')) 'A transient failure must not promise replay of withdrawn publications or intermediate ratings.'
    Assert-Notify (-not $told.Contains('取得失敗（この取得元') -and -not $told.Contains('取得が復旧') -and @($result.FailedSources).Count -eq 0 -and @($result.TransientFailures) -contains 'NVD') 'A recovered failure is neither a current failure nor the recovery of a told one.'
    $allAgain = New-NotifyReport 'V04' @{ NVD = 'Success'; RedHat = 'Success' } '2026-12-05T09:00:00Z'
    Write-NotifyRun $transientDirectory 'V04' @() $allAgain
    $result = Invoke-CWNotification -Directory $transientDirectory -Report $allAgain -Config $config -Send $send
    Assert-Notify ($result.Status -eq 'NothingToSend' -and $sent.Count -eq $sentBefore + 1) 'The told failure and recovery are not repeated.'

    # NotifySourceFailures=false keeps source failures out of the decision and the card.
    $quiet = Read-CWNotifyConfig
    $quiet.NotifySourceFailures = $false
    foreach ($case in @(@{ Name = 'quiet'; Config = $quiet; Shown = $false }, @{ Name = 'loud'; Config = $config; Shown = $true })) {
        $caseDirectory = Join-Path $temp ('failures-' + $case.Name)
        $first = New-NotifyReport 'W01' @{ NVD = 'Success'; RedHat = 'Success' }
        Write-NotifyRun $caseDirectory 'W01' @() $first
        [void](Invoke-CWNotification -Directory $caseDirectory -Report $first -Config $case.Config -Send $send)
        $both = New-NotifyReport 'W02' @{ NVD = 'Failed'; RedHat = 'Success' }
        Write-NotifyRun $caseDirectory 'W02' @(New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-97101' -CveIds 'CVE-2026-97101' -MaxCvss 9.8 -Products 'Red Hat Enterprise Linux') $both
        $result = Invoke-CWNotification -Directory $caseDirectory -Report $both -Config $case.Config -Send $send
        $card = $sent[$sent.Count - 1]
        Assert-Notify ($result.Status -eq 'Sent' -and $card.Contains('CVE-2026-97101')) ('A new CVE is sent whatever the failure setting (' + $case.Name + ').')
        Assert-Notify ($card.Contains('synthetic NVD failure') -eq $case.Shown -and $card.Contains('取得失敗') -eq $case.Shown) ('The failure section follows NotifySourceFailures (' + $case.Name + ').')
        Assert-Notify ($card.Contains('復旧時点') -eq $case.Shown) 'Explain recovery coverage on a failure card when source alerts are enabled.'
        $sentBefore = $sent.Count
        $again = New-NotifyReport 'W03' @{ NVD = 'Failed'; RedHat = 'Success' }
        Write-NotifyRun $caseDirectory 'W03' @() $again
        $result = Invoke-CWNotification -Directory $caseDirectory -Report $again -Config $case.Config -Send $send
        Assert-Notify ($result.Status -eq 'NothingToSend' -and $sent.Count -eq $sentBefore) ('A continuing failure alone is not posted (' + $case.Name + ').')
    }
    $quietDirectory = Join-Path $temp 'failures-quiet-only'
    $first = New-NotifyReport 'X01' @{ NVD = 'Success' }
    Write-NotifyRun $quietDirectory 'X01' @() $first
    [void](Invoke-CWNotification -Directory $quietDirectory -Report $first -Config $quiet -Send $send)
    $sentBefore = $sent.Count
    $down = New-NotifyReport 'X02' @{ NVD = 'Failed' }
    Write-NotifyRun $quietDirectory 'X02' @() $down
    $result = Invoke-CWNotification -Directory $quietDirectory -Report $down -Config $quiet -Send $send
    Assert-Notify ($result.Status -eq 'NothingToSend' -and $sent.Count -eq $sentBefore) 'With source failures turned off, a failure alone is never posted.'

    # The first run with a webhook sends its CVE once; the run from before the webhook
    # stays history.
    $firstUse = Join-Path $temp 'first-use'
    $runA = '20261201T000000000Z-aaaaaaaa'; $runB = '20261202T000000000Z-bbbbbbbb'; $runC = '20261203T000000000Z-cccccccc'
    Write-NotifyRun $firstUse $runA @(New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-97001' -CveIds 'CVE-2026-97001' -MaxCvss 9.8 -Products 'Red Hat Enterprise Linux')
    $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL = 'https://example.invalid/workflows/first?sig=first-signature'
    Write-NotifyRun $firstUse $runB @(New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-97002' -CveIds 'CVE-2026-97002' -MaxCvss 9.8 -Products 'Red Hat Enterprise Linux')
    & {
        function Send-CWTeamsMessage { param($WebhookUrl, $Json, $TimeoutSeconds) $sent.Add($Json); return 202 }
        $sentBefore = $sent.Count
        $result = Invoke-CWConfiguredNotification -Directory $firstUse -Report (New-NotifyReport $runB) -Config $config
        $told = $sent[$sent.Count - 1]
        $startState = Get-Content -Encoding UTF8 -Raw -LiteralPath (Join-Path $firstUse 'notify-state.json') | ConvertFrom-Json
        Assert-Notify ($result.Status -eq 'Sent' -and $result.Items -eq 1 -and $sent.Count -eq $sentBefore + 1 -and $told.Contains('CVE-2026-97002') -and -not $told.Contains('CVE-2026-97001') -and [string]$result.SettingId -match '^sha256:' -and $startState.StartRunId -eq $runB) ('The first run''s CVE is sent once and older history is not. ' + ($result | ConvertTo-Json -Compress))
        Write-NotifyRun $firstUse $runC @()
        $result = Invoke-CWConfiguredNotification -Directory $firstUse -Report (New-NotifyReport $runC) -Config $config
        Assert-Notify ($result.Status -eq 'NothingToSend' -and $sent.Count -eq $sentBefore + 1) 'The next collection does not post it again.'
    }

    # The collector saves where notifications begin before collecting. A run that started
    # later and reaches Teams first still sends the earlier run.
    $race = Join-Path $temp 'race'
    Write-NotifyRun $race '20261201T000000000Z-00000000' @(New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-98001' -CveIds 'CVE-2026-98001' -MaxCvss 9.8 -Products 'Red Hat Enterprise Linux')
    Assert-Notify (Initialize-CWNotifyStart -Directory $race -StartRunId (Get-CWRunIdPrefix ([DateTimeOffset]'2026-12-02T00:00:00Z'))) 'The start is saved once.'
    Assert-Notify (-not (Initialize-CWNotifyStart -Directory $race -StartRunId 'later')) 'An existing start is never moved.'
    Write-NotifyRun $race '20261202T000000000Z-11111111' @(New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-98002' -CveIds 'CVE-2026-98002' -MaxCvss 9.8 -Products 'Red Hat Enterprise Linux')
    Write-NotifyRun $race '20261202T060000000Z-22222222' @(New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-98003' -CveIds 'CVE-2026-98003' -MaxCvss 9.8 -Products 'Red Hat Enterprise Linux')
    $result = Invoke-CWNotification -Directory $race -Report (New-NotifyReport '20261202T060000000Z-22222222') -Config $config -Send $send
    $told = $sent[$sent.Count - 1]
    Assert-Notify ($result.Status -eq 'Sent' -and $result.Items -eq 2 -and $told.Contains('CVE-2026-98002') -and $told.Contains('CVE-2026-98003') -and -not $told.Contains('CVE-2026-98001')) 'The later run sends the earlier unsent run too, but not history.'
    $result = Invoke-CWNotification -Directory $race -Report (New-NotifyReport '20261202T000000000Z-11111111') -Config $config -Send $send
    Assert-Notify ($result.Status -eq 'NothingToSend') 'The earlier run then finds its CVE already sent.'
    $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL = $previousWebhook

    & {
        $base = Join-Path $temp 'durable-start'
        $first = New-NotifyReport 'T01'
        $second = New-NotifyReport 'T02'
        $event = New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-7777' -Products 'Red Hat Enterprise Linux' -MaxCvss 9.7
        Write-NotifyRun $base 'T00' @($event)
        $ops = [IO.Directory]::CreateDirectory((Join-Path $base 'operations')).FullName
        $op = New-CWOperationRecord
        $op.RunId = 'T00'; $op.Phase = 'Finished'; $op.TeamsStatus = 'NotConfigured'
        Write-CWOperation $base $op
        Assert-Notify (Initialize-CWNotifyStart $base 'T01') 'First enablement after genuinely unconfigured runs must work.'
        $markerPath = Join-Path $base 'notify-start.json'
        $ledgerPath = Join-Path $base 'notify-state.json'
        Assert-Notify ([IO.File]::Exists($markerPath)) 'First enablement must leave independent durable evidence of the ledger.'
        $marker = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText($markerPath)))
        Assert-Notify ($marker.Phase -eq 'Active' -and $marker.StartRunId -ceq 'T01') 'The start fence is active before the first notification.'
        Write-NotifyRun $base 'T01' @($event) $first
        $fixture.FailSend = $true
        $attempt = Invoke-CWNotification $base $first $config $send
        $fixture.FailSend = $false
        Assert-Notify ($attempt.Status -eq 'Failed') 'The test ledger has genuine pending delivery.'
        $originalLedger = [IO.File]::ReadAllText($ledgerPath)
        [IO.File]::Delete($ledgerPath)
        Write-NotifyRun $base 'T02' @() $second
        $posted = $sent.Count
        foreach ($action in @({ Initialize-CWNotifyStart $base 'T02' }, { Invoke-CWNotification $base $second $config $send }, { Read-CWNotifyState $base })) {
            $failed = $false
            try { & $action | Out-Null } catch { $failed = $_.Exception.Message -like '*notify-state.json*' }
            Assert-Notify ($failed -and -not [IO.File]::Exists($ledgerPath) -and $sent.Count -eq $posted) 'Loss of the active ledger must neither create a fresh cursor nor send a message.'
        }
        Write-CWAtomicText $ledgerPath $originalLedger
        Assert-Notify ((Invoke-CWNotification $base $second $config $send).Status -eq 'Sent' -and $sent.Count -eq ($posted + 1)) 'Restoring the original ledger delivers the original pending run.'
        $originalMarker = [IO.File]::ReadAllText($markerPath)
        [IO.File]::Delete($markerPath)
        $expected = [IO.File]::ReadAllText($ledgerPath)
        $posted = $sent.Count
        foreach ($action in @({ Initialize-CWNotifyStart $base 'T99' }, { Invoke-CWNotification $base $second $config $send }, { Read-CWNotifyState $base })) {
            $failed = $false
            try { & $action | Out-Null } catch { $failed = $_.Exception.Message -like '*notify-start.json*' }
            Assert-Notify ($failed -and -not [IO.File]::Exists($markerPath) -and [IO.File]::ReadAllText($ledgerPath) -ceq $expected -and $sent.Count -eq $posted) 'A ledger without its start marker is reported as a lost marker, never re-enrolled or sent from.'
        }
        Write-CWAtomicText $markerPath $originalMarker
        Assert-Notify ((Read-CWNotifyState $base).StartRunId -ceq 'T01') 'Restoring the start marker resumes the same ledger.'

        # A crash can leave just the intent, or the intent plus the pristine ledger.
        $marker.Phase = 'Initializing'
        foreach ($hasLedger in @($false,$true)) {
            $interrupted = [IO.Directory]::CreateDirectory((Join-Path $temp ('intent-' + $hasLedger))).FullName
            Write-CWAtomicText (Join-Path $interrupted 'notify-start.json') (ConvertTo-Json $marker)
            if ($hasLedger) {
                $initialState = New-CWNotifyState $marker.StartRunId ([DateTimeOffset]$marker.CreatedAtUtc)
                Write-CWAtomicText (Join-Path $interrupted 'notify-state.json') (ConvertTo-Json $initialState -Depth 10)
            }
            [void](Initialize-CWNotifyStart $interrupted 'T99')
            Assert-Notify ((Read-CWNotifyState $interrupted).StartRunId -ceq 'T01' -and (ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $interrupted 'notify-start.json')))).Phase -ceq 'Active') 'An interrupted setup resumes from its first intent and activates it.'
        }

        $previous = [IO.Directory]::CreateDirectory((Join-Path $temp 'pre-marker-evidence')).FullName
        $op.TeamsStatus = 'NothingToSend'
        Write-CWOperation $previous $op
        $failed = $false
        try { Initialize-CWNotifyStart $previous 'T99' | Out-Null } catch { $failed = $_.Exception.Message -like '*notify-state.json*' }
        Assert-Notify ($failed -and -not [IO.File]::Exists((Join-Path $previous 'notify-state.json'))) 'Prior proof of configured collection prevents a false fresh start when both metadata files are missing.'
        Write-CWAtomicText (Join-Path $previous 'notify-start.json') (ConvertTo-Json $marker)
        $failed = $false
        try { Initialize-CWNotifyStart $previous 'T99' | Out-Null } catch { $failed = $true }
        Assert-Notify ($failed -and -not [IO.File]::Exists((Join-Path $previous 'notify-state.json'))) 'Contradictory historical delivery evidence must also block recreation from an interrupted intent.'

        $op.RunId = $null
        foreach ($case in @(
            @{ Collection='Success'; Output='NotReached'; Teams='Sent' }
            @{ Collection='Partial'; Output='NotReached'; Teams='Failed' }
            @{ Collection='Failed'; Output='NotReached'; Teams='Failed' }
            @{ Collection=$null; Output='Success'; Teams='Sent' }
            @{ Collection=$null; Output='Partial'; Teams='Failed' }
        )) {
            $withoutId = Join-Path $temp ('no-run-id-' + $case.Collection + '-' + $case.Output)
            $op.CollectionStatus=$case.Collection; $op.OutputStatus=$case.Output; $op.TeamsStatus=$case.Teams
            Write-CWOperation $withoutId $op
            $failed = $false
            try { Initialize-CWNotifyStart $withoutId 'T99' | Out-Null } catch { $failed = $_.Exception.Message -like '*RunId*' }
            Assert-Notify ($failed -and -not [IO.File]::Exists((Join-Path $withoutId 'notify-start.json'))) 'An operation claiming a collection/output result without its run ID must block a false fresh start.'
        }
        $aborted = Join-Path $temp 'pre-collection-error-post'
        $op.CollectionStatus=$null; $op.OutputStatus='NotReached'; $op.TeamsStatus='Sent'
        Write-CWOperation $aborted $op
        Assert-Notify (Initialize-CWNotifyStart $aborted 'T99') 'A standalone error message from a genuine pre-collection abort does not establish a prior candidate notification ledger.'
        $warned = [IO.Directory]::CreateDirectory((Join-Path $temp 'intent-after-warning')).FullName
        Write-CWAtomicText (Join-Path $warned 'notify-start.json') (ConvertTo-Json $marker)
        $stateWithWarning = New-CWNotifyState $marker.StartRunId ([DateTimeOffset]$marker.CreatedAtUtc)
        $stateWithWarning.WarningRuns = @{NVD='T01'}
        Write-CWAtomicText (Join-Path $warned 'notify-state.json') (ConvertTo-Json $stateWithWarning -Depth 10)
        $failed = $false
        try { Initialize-CWNotifyStart $warned 'T99' | Out-Null } catch { $failed = $_.Exception.Message -like '*already records activity*' }
        Assert-Notify $failed 'An announced warning episode also contradicts an initializing marker.'

        $marker.Phase='Active'; $marker.StartRunId='Other'
        Write-CWAtomicText $markerPath (ConvertTo-Json $marker)
        $failed = $false
        try { Invoke-CWNotification $base $second $config $send | Out-Null } catch { $failed = $_.Exception.Message -like '*does not match*' }
        Assert-Notify ($failed -and [IO.File]::ReadAllText($ledgerPath) -ceq $expected) 'A mismatched start marker and ledger are preserved for recovery.'
        $lockedDir = [IO.Directory]::CreateDirectory((Join-Path $temp 'locked-initialization')).FullName
        $held = [IO.File]::Open((Join-Path $lockedDir '.collector.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        try {
            $failed = $false
            try { Initialize-CWNotifyStart $lockedDir 'T01' | Out-Null } catch { $failed = $true }
            Assert-Notify ($failed -and -not [IO.File]::Exists((Join-Path $lockedDir 'notify-start.json'))) 'Competing initialization cannot publish either file without the collector lock.'
        }
        finally { $held.Dispose() }
    }

    # First verify the actual entry point stops before collecting on ledger loss.
    & {
        $entryOutput = Join-Path $temp 'entry-ledger-loss'
        $collector = Join-Path $projectRoot 'Collect-Critical.ps1'
        $diagnostic = Join-Path $projectRoot 'Test-CriticalEnvironment.ps1'
        $argsForCollector = @{ OutputDirectory=$entryOutput; Sources=@('CISAKEV'); NowUtc=[DateTimeOffset]'2026-12-02T12:00:00Z' }
        $http = @{ CatalogRequests=0; Reject=$true; Posts=(New-Object 'Collections.Generic.List[string]') }
        $responseBody = [IO.File]::ReadAllText((Join-Path $projectRoot 'tests/fixtures/entrypoint/cisa-kev.json'))
        function Invoke-WebRequest {
            [CmdletBinding()] param([uri]$Uri,$Headers,$UserAgent,[switch]$UseBasicParsing,$TimeoutSec,$MaximumRedirection,$Method,$Body,$ContentType)
            if ($Uri.Host -eq 'raw.githubusercontent.com') {
                $http.CatalogRequests++
                return [pscustomobject]@{StatusCode=200; Content=$responseBody; Headers=@{'Content-Type'='application/json; charset=utf-8'}}
            }
            if ($Uri.Host -ne 'fixture.invalid' -or $Method -ne 'Post') { throw 'Unexpected HTTP request in ledger-loss fixture.' }
            $http.Posts.Add([Text.Encoding]::UTF8.GetString($Body))
            if ($http.Reject) { throw 'Fixture webhook rejected this message.' }
            return [pscustomobject]@{StatusCode=202}
        }
        $beforeWebhook = $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL
        try {
            $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL = 'https://fixture.invalid/workflows/test'
            $log = & $collector @argsForCollector *>&1
            $ledger = Read-CWNotifyState $entryOutput
            Assert-Notify ($LASTEXITCODE -eq 2 -and $ledger.PendingRunIds.Count -eq 1 -and $ledger.HandledRuns.Count -eq 0 -and
                $http.Posts.Count -eq 1 -and $http.Posts[0].Contains('CVE-2026-91005')) 'A rejected real collector post must leave the committed CVE pending.'
            $checkpoint = Join-Path $entryOutput 'state.json'
            $startPath = Join-Path $entryOutput 'notify-start.json'
            $checkpointHash = (Get-FileHash -LiteralPath $checkpoint).Hash
            $startHash = (Get-FileHash -LiteralPath $startPath).Hash
            $runCount = @(Get-ChildItem -LiteralPath (Join-Path $entryOutput 'runs') -Directory).Count
            $ledgerPath = Join-Path $entryOutput 'notify-state.json'
            [IO.File]::Delete($ledgerPath)
            $argsForCollector.NowUtc = $argsForCollector.NowUtc.AddHours(12)
            $http.Reject = $false
            $log = & $collector @argsForCollector *>&1
            $secondExit = $LASTEXITCODE
            Assert-Notify ($secondExit -eq 1 -and ($log | Out-String) -like '*Missing notify-state.json*' -and $http.CatalogRequests -eq 1 -and
                -not [IO.File]::Exists($ledgerPath) -and (Get-FileHash -LiteralPath $checkpoint).Hash -ceq $checkpointHash -and
                (Get-FileHash -LiteralPath $startPath).Hash -ceq $startHash -and @(Get-ChildItem -LiteralPath (Join-Path $entryOutput 'runs') -Directory).Count -eq $runCount) 'A later configured collector reports loss and stops before fetching, adding a run, changing checkpoints or re-baselining.'
            Assert-Notify ($http.Posts.Count -eq 2 -and $http.Posts[1].Contains('収集処理が中断') -and $http.Posts[1].Contains('notify-state.json') -and -not $http.Posts[1].Contains('CVE-2026-91005')) 'The accepted second post identifies the operational error and never presents it as delivery of the pending CVE.'
            $probe = & $diagnostic -OutputDirectory $entryOutput -SkipNetwork | ConvertFrom-Json
            Assert-Notify ($probe.ExitCode -eq 1 -and $probe.Notification.StateError -like '*Missing notify-state.json*' -and -not [IO.File]::Exists($ledgerPath)) 'Diagnostics identify the same missing ledger without resetting the baseline.'
        }
        finally { $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL = $beforeWebhook }
    }

    # Unsent runs are delivered as each run decided. A CVE delisted or downgraded in a
    # later run is still delivered as first decided; a later decision about the same
    # CVE updates its score and adds its change.
    $resend = Join-Path $temp 'resend'
    Write-NotifyRun $resend 'S01' @(foreach ($number in 1..4) {
        New-NotifyEvent -Source RedHat -RecordId ('CVE-2026-9400' + $number) -CveIds ('CVE-2026-9400' + $number) -MaxCvss 9.1 -Severity critical -Products 'Red Hat Enterprise Linux'
    })
    $fixture.FailSend = $true
    $result = Invoke-CWNotification -Directory $resend -Report (New-NotifyReport 'S01') -Config $config -Send $send
    Assert-Notify ($result.Status -eq 'Failed') 'The first send fails and leaves its run pending.'
    $fixture.FailSend = $false
    $delisted = New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-94001' -CveIds 'CVE-2026-94001' -MaxCvss 9.1 -Severity critical -Products 'Red Hat Enterprise Linux' -ChangeType NoLongerListed -Reasons 'CandidateNoLongerListed'
    $delisted.ObservationStatus = 'NotInLatestCandidateSnapshot'
    Write-NotifyRun $resend 'S02' @(
        $delisted
        New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-94002' -CveIds 'CVE-2026-94002' -MaxCvss 8.8 -ChangeType Updated -Reasons 'ScoreChanged','NoLongerMeetsThreshold' -MeetsThreshold $false -Products 'Red Hat Enterprise Linux'
        New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-94003' -CveIds 'CVE-2026-94003' -MaxCvss 9.1 -Severity critical -ChangeType Updated -Reasons 'TimestampOnly' -NeedsReview $false -Products 'Red Hat Enterprise Linux'
        New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-94004' -CveIds 'CVE-2026-94004' -MaxCvss 9.8 -Severity critical -ChangeType Updated -Reasons 'ScoreChanged' -Products 'Red Hat Enterprise Linux'
    )
    $result = Invoke-CWNotification -Directory $resend -Report (New-NotifyReport 'S02') -Config $config -Send $send
    $resent = $sent[$sent.Count - 1]
    Assert-Notify ($result.Status -eq 'Sent' -and $result.Items -eq 4 -and $result.PendingRuns -eq 2) ('All four CVEs S01 decided are delivered. ' + ($result | ConvertTo-Json -Compress))
    $resentTexts = @((ConvertFrom-Json -InputObject $resent).attachments[0].content.body | Where-Object { $_.type -eq 'TextBlock' } | ForEach-Object { $_.text })
    Assert-Notify (@($resentTexts | Where-Object { $_ -like 'CVE-2026-94001*CVSS 9.1*' }).Count -eq 1 -and @($resentTexts | Where-Object { $_ -like 'CVE-2026-94002*CVSS 9.1*' }).Count -eq 1) 'A CVE delisted or downgraded in a later run is still delivered as S01 decided.'
    Assert-Notify (@($resentTexts | Where-Object { $_ -like 'CVE-2026-94004*CVSS 9.8*' }).Count -eq 1 -and @($resentTexts | Where-Object { $_ -like '*新規 / 更新（CVSS変更）*' }).Count -eq 1) 'A later decision about the same CVE updates its score and adds its change.'
    Assert-Notify (@($resentTexts | Where-Object { $_ -like 'CVE-2026-94003*CVSS 9.1*' }).Count -eq 1 -and @($resentTexts | Where-Object { $_ -like '*2回分*' }).Count -eq 1) 'A later date-only change keeps the new CVE, and the card says it spans two collections.'

    # The card uses the same severity scope as the review ledger: an advisory-level
    # Critical (Oracle aggregate severity) on a CVE record is not a CVE rating.
    $scopeDirectory = Join-Path $temp 'scope'
    $advisoryScope = New-NotifyEvent -Source OracleMySQL -RecordId 'cpu/CVE-2026-95001' -CveIds 'CVE-2026-95001' -MaxCvss 7.5 -Severity CRITICAL -Products 'MySQL Server'
    $advisoryScope.SeverityScope = 'Advisory'
    $cveScope = New-NotifyEvent -Source OracleMySQL -RecordId 'cpu/CVE-2026-95002' -CveIds 'CVE-2026-95002' -MaxCvss 7.5 -Severity CRITICAL -Products 'MySQL Server'
    $cveScope.SeverityScope = 'CVE'
    Write-NotifyRun $scopeDirectory 'T01' @($advisoryScope, $cveScope)
    $scopeMessage = New-CWTeamsMessage -Items @(Get-SavedNotices $scopeDirectory 'T01') -Report (New-NotifyReport 'T01') -Config $config
    $scopeTexts = @((ConvertFrom-Json -InputObject $scopeMessage.Json).attachments[0].content.body | Where-Object { $_.type -eq 'TextBlock' } | ForEach-Object { $_.text })
    Assert-Notify (@($scopeTexts | Where-Object { $_ -ceq 'CVE-2026-95001　CVSS 7.5・Critical（勧告単位）' }).Count -eq 1) 'An advisory-level Critical on a CVE record is labelled as advisory-level.'
    Assert-Notify (@($scopeTexts | Where-Object { $_ -ceq 'CVE-2026-95002　CVSS 7.5・Critical' }).Count -eq 1) 'A CVE-level Critical keeps the plain label.'

    # A Red Hat CVSS vector change with the same score is a CVSS context change,
    # so a watched CVE is notified instead of being left as an unconfirmed change.
    $vectorBefore = @{
        Source = 'RedHat'; RecordId = 'CVE-2026-96001'; RecordType = 'CVE'; CveIds = @('CVE-2026-96001'); Title = 'vector fixture'
        Severity = 'critical'; SeverityScope = 'CVE'; CvssScores = @(@{ Version = '3.1'; Source = 'RedHat'; Score = 9.8 })
        Url = 'https://access.redhat.com/security/cve/CVE-2026-96001'; Products = @('Red Hat Enterprise Linux')
        ContentFingerprintData = @{ Advisories = @(); AffectedPackages = @(); Cvss2Vector = ''; Cvss3Vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }
    }
    $vectorAfter = ConvertTo-CWHashtable $vectorBefore
    $vectorAfter.ContentFingerprintData.Cvss3Vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H'
    $vectorChange = Get-CWChangeAssessment -Previous $vectorBefore -Current $vectorAfter
    Assert-Notify ($vectorChange.Kind -eq 'SubstantiveChange' -and (@($vectorChange.Reasons) -join ',') -eq 'ScoreContextChanged') ('A Red Hat vector change must be classified as a CVSS context change: ' + (@($vectorChange.Reasons) -join ','))
    $vectorEvent = New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-96001' -CveIds 'CVE-2026-96001' -MaxCvss 9.8 -Severity critical -Products 'Red Hat Enterprise Linux' -ChangeType Updated -Reasons $vectorChange.Reasons
    Assert-Notify (Test-CWNotifiableEvent $vectorEvent) 'A CVSS vector change of a watched CVE must be notifiable.'

    # Large batches are truncated and kept below the Teams size limit.
    $many = @(foreach ($index in 1..60) {
        New-NotifyEvent -Source RedHat -RecordId ('CVE-2026-93{0:000}' -f $index) -CveIds ('CVE-2026-93{0:000}' -f $index) -MaxCvss 9.5 -Products 'Red Hat Enterprise Linux' -Title ('リモートコード実行の脆弱性' * 200) -Url ('https://access.redhat.com/security/cve/CVE-2026-93{0:000}' -f $index)
    })
    Write-NotifyRun $directory 'R08' $many
    $result = Invoke-CWNotification -Directory $directory -Report (New-NotifyReport 'R08') -Config $config -Send $send
    $last = $sent[$sent.Count - 1]
    Assert-Notify ($result.Items -eq 60 -and $result.Shown -eq 20 -and $last.Contains('ほか 40件')) 'Only MaxItemsPerMessage items are shown and the rest are counted.'
    $wide = Read-CWNotifyConfig
    $wide.MaxItemsPerMessage = 50
    $large = New-CWTeamsMessage -Items @(Select-NotifyItems $directory 'R08' $wide) -Report (New-NotifyReport 'R08') -Config $wide
    Assert-Notify ([Text.Encoding]::UTF8.GetByteCount($large.Json) -le 24000 -and $large.Shown -lt 50 -and $large.Shown -ge 1) 'A message that would exceed the Teams size limit shows fewer items.'

    # Scope All includes candidates outside the watched products.
    $all = Read-CWNotifyConfig
    $all.Scope = 'All'
    $everything = @(Select-NotifyItems $directory 'R01' $all)
    Assert-Notify (@($everything | Where-Object Key -eq 'CVE-2026-91001').Count -eq 1 -and @($everything | Where-Object Key -eq 'CVE-2026-91003').Count -eq 1) 'Scope All includes unwatched products.'

    # A damaged state file is preserved, not silently reset.
    $damaged = Join-Path $temp 'damaged'
    Write-NotifyRun $damaged 'R01' @()
    [IO.File]::WriteAllText((Join-Path $damaged 'notify-state.json'), '{"SchemaVersion":9}')
    $failed = $false
    try { Invoke-CWNotification -Directory $damaged -Report (New-NotifyReport 'R01') -Config $config -Send $send | Out-Null } catch { $failed = $_.Exception.Message -like '*notify-state.json*' }
    Assert-Notify ($failed -and ([IO.File]::ReadAllText((Join-Path $damaged 'notify-state.json')) -eq '{"SchemaVersion":9}')) 'A damaged notify-state.json stops notification and is preserved.'

    foreach ($field in @('CreatedAtUtc','StartRunId','PendingRunIds','HandledRuns','SourceRuns','SourceFailures','LastFailedSources','LastResult')) {
        $invalid = New-CWNotifyState -StartRunId 'R01'
        $invalid.Remove($field)
        Write-CWAtomicText (Join-Path $damaged 'notify-state.json') (ConvertTo-Json $invalid -Depth 10)
        $failed = $false
        try { Read-CWNotifyState $damaged | Out-Null } catch { $failed = $true }
        Assert-Notify $failed ("A missing required $field must stop notification.")
    }
    foreach ($field in @('SourceRuns', 'SourceFailures', 'HandledRuns', 'LastFailedSources', 'PendingRunIds', 'StartRunId','LastResult')) {
        $invalid = New-CWNotifyState -StartRunId 'R01'
        $invalid[$field] = 12
        Write-CWAtomicText (Join-Path $damaged 'notify-state.json') (ConvertTo-Json $invalid -Depth 10)
        $failed = $false
        try { Read-CWNotifyState $damaged | Out-Null } catch { $failed = $true }
        Assert-Notify $failed ("Invalid $field must stop notification.")
    }
    $invalid = New-CWNotifyState -StartRunId 'R01'
    $invalid.HandledRuns['R01'] = @{ Mode = 'Failed' }
    Write-CWAtomicText (Join-Path $damaged 'notify-state.json') (ConvertTo-Json $invalid -Depth 10)
    $failed = $false
    try { Read-CWNotifyState $damaged | Out-Null } catch { $failed = $true }
    Assert-Notify $failed 'A failed delivery cannot be accepted as a handled run.'
    $invalid = New-CWNotifyState -StartRunId 'R01'
    $invalid.LastResult = @{RunId='R01'; Status='Sent'}
    Write-CWAtomicText (Join-Path $damaged 'notify-state.json') (ConvertTo-Json $invalid -Depth 10)
    $failed = $false
    try { Read-CWNotifyState $damaged | Out-Null } catch { $failed = $true }
    Assert-Notify $failed 'A purportedly sent result missing its attempt time and delivery counters is incomplete.'

    $archive = Join-Path $temp 'archive'
    $current = New-NotifyReport 'R03'
    [void](Initialize-CWNotifyStart -Directory $archive -StartRunId 'R01')
    Write-NotifyRun $archive 'R01' @()
    [void][IO.Directory]::CreateDirectory((Join-Path $archive 'runs/R02'))
    Write-NotifyRun $archive 'R03' @() $current
    # A saved decision that is missing or damaged is reported, never decided again.
    $noticesPath = Join-Path $archive 'runs/R01/notices.json'
    [IO.File]::Delete($noticesPath)
    $item = '{"Key":"CVE-2026-5555","Label":"CVE-2026-5555","RecordType":"CVE","Title":"t","MaxCvss":9.8,"Critical":false,"CveLevelCritical":false,"Targets":["RHEL"],"Sources":["RedHat"],"Changes":["新規"],"CveIds":["CVE-2026-5555"],"Links":[]}'
    foreach ($case in @(
        @{ Name='missing decision'; Content=$null; Error='Missing runs/R01/notices.json*' }
        @{ Name='empty object'; Content='{}'; Error='Invalid notices.json for R01: unsupported version' }
        @{ Name='wrong RunId'; Content='{"SchemaVersion":1,"RunId":"other","StartedAt":"2026-12-04T00:00:00Z","Summary":{"Count":0},"Items":[]}'; Error='Invalid notices.json for R01: run id' }
        @{ Name='invalid Items'; Content='{"SchemaVersion":1,"RunId":"R01","StartedAt":"2026-12-04T00:00:00Z","Summary":{"Count":0},"Items":{}}'; Error='Invalid notices.json for R01: items' }
        @{ Name='invalid item'; Content='{"SchemaVersion":1,"RunId":"R01","StartedAt":"2026-12-04T00:00:00Z","Summary":{"Count":1,"Example":"x"},"Items":[{}]}'; Error='Invalid notices.json for R01: item fields' }
        @{ Name='wrong count'; Content=('{"SchemaVersion":1,"RunId":"R01","StartedAt":"2026-12-04T00:00:00Z","Summary":{"Count":0},"Items":[' + $item + ']}'); Error='Invalid notices.json for R01: summary count' }
    )) {
        if ($null -ne $case.Content) { [IO.File]::WriteAllText($noticesPath, $case.Content) }
        $errorText = ''
        try { Invoke-CWNotification $archive $current $config $send | Out-Null } catch { $errorText = $_.Exception.Message }
        $saved = Read-CWNotifyState $archive
        Assert-Notify ($errorText -like $case.Error -and -not $saved.HandledRuns.ContainsKey('R01') -and $saved.PendingRunIds -contains 'R01') ("A decision with " + $case.Name + " must fail its own check and remain pending. Actual error: " + $errorText)
    }
    # The candidates are checked when the decision is made, while the run is committed.
    $noProducts = New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-5555'
    $noProducts.Remove('Products')
    $missingProductField = ConvertTo-Json @{SchemaVersion=2; EvidenceVersion=2; RunId='R01'; Items=@($noProducts)} -Depth 10
    $archiveState = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $archive 'state.json'))))
    foreach ($case in @(
        @{ Name='empty object'; Content='{}'; Error='Invalid candidate archive:*' }
        @{ Name='unsupported evidence version'; Content='{"SchemaVersion":2,"EvidenceVersion":1,"RunId":"R01","Items":[]}'; Error='Invalid candidate archive:*' }
        @{ Name='invalid Items'; Content='{"SchemaVersion":2,"EvidenceVersion":2,"RunId":"R01","Items":{}}'; Error='Invalid candidate archive:*' }
        @{ Name='wrong RunId'; Content='{"SchemaVersion":2,"EvidenceVersion":2,"RunId":"other","Items":[]}'; Error='Invalid candidate archive:*' }
        @{ Name='invalid event'; Content='{"SchemaVersion":2,"EvidenceVersion":2,"RunId":"R01","Items":[{}]}'; Error='Invalid candidate in archive:*' }
        @{ Name='missing Products'; Content=$missingProductField; Error='Invalid candidate Products in archive:*' }
    )) {
        $errorText = ''
        try { Get-CWNotificationItems -RunId 'R01' -Payload (ConvertFrom-CWJsonText $case.Content) -State $archiveState -Config $config | Out-Null } catch { $errorText = $_.Exception.Message }
        Assert-Notify ($errorText -like $case.Error) ("Candidates with " + $case.Name + " must fail the decision. Actual error: " + $errorText)
    }
    Write-NotifyRun $archive 'R01' @(New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-5555' -Products 'Red Hat Enterprise Linux')
    $sourcePath = Join-Path $archive 'runs/R01/status.json'
    [IO.File]::Delete($sourcePath)
    $posted = $sent.Count
    foreach ($content in @($null, '{"RunId":"R01"}', '{"RunId":"R01","StartedAt":"2026-12-04T00:00:00Z","Sources":[{"Source":"NVD","Status":"Bad"}]}', '{"RunId":"other","Sources":[{"Source":"NVD","Status":"Success"}]}')) {
        if ($null -ne $content) { [IO.File]::WriteAllText($sourcePath, $content) }
        $result = Invoke-CWNotification $archive $current $config $send
        $saved = Read-CWNotifyState $archive
        Assert-Notify ($result.Status -eq 'Failed' -and $result.ErrorStage -eq 'NotifyState' -and $result.SourceHeldRunId -eq 'R01' -and -not $saved.SourceRuns.ContainsKey('R01') -and $saved.HandledRuns.ContainsKey('R01') -and $sent.Count -eq ($posted + 1)) 'Unread source status stays pending while readable CVEs are delivered once.'
    }
    Write-CWAtomicText $sourcePath (ConvertTo-Json (New-NotifyReport 'R01') -Depth 10)
    $result = Invoke-CWNotification $archive $current $config $send
    $saved = Read-CWNotifyState $archive
    Assert-Notify ($result.Status -eq 'NothingToSend' -and $saved.SourceRuns.ContainsKey('R01') -and -not $saved.HandledRuns.ContainsKey('R02') -and $sent.Count -eq ($posted + 1)) 'After repair replay resumes; a pre-commit orphan directory is never marked handled.'

    & {
        $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL = $null
        function Get-CWTeamsWebhookStorePath { return $archive }
        Assert-Notify (Test-CWTeamsWebhookConfigured) 'A directory where the webhook file belongs is an unusable existing setting.'
        $failed = $false
        try { Get-CWTeamsWebhook | Out-Null } catch { $failed = $true }
        Assert-Notify $failed 'An unreadable webhook path must fail instead of disabling Teams.'
    }

    # Transport: UTF-8 body, 2xx accepted, errors never echo the webhook URL.
    $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL = 'https://example.invalid/workflows/abc?sig=secret-signature'
    $webhook = Get-CWTeamsWebhook
    Assert-Notify ($webhook.Origin -eq 'Environment' -and $webhook.Url -like '*secret-signature') 'The environment variable takes precedence.'
    $transport = @{ Status = 202; Body = $null; Calls = 0 }
    & {
        function Invoke-WebRequest {
            param($Uri, $Method, $Body, $ContentType, [switch]$UseBasicParsing, $TimeoutSec, $ErrorAction)
            $transport.Calls++
            $transport.Body = $Body
            if ($transport.Status -ge 400) {
                $exception = New-Object InvalidOperationException ('Response status code does not indicate success: ' + $transport.Status + ' for ' + $Uri)
                $exception | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = $transport.Status })
                throw $exception
            }
            [pscustomobject]@{ StatusCode = $transport.Status }
        }
        function Start-Sleep { param($Seconds) }
        $text = '{"text":"日本語"}'
        $code = Send-CWTeamsMessage -WebhookUrl $webhook.Url -Json $text
        Assert-Notify ($code -eq 202 -and [Text.Encoding]::UTF8.GetString([byte[]]$transport.Body) -ceq $text) 'The message is posted as UTF-8 bytes.'
        $transport.Status = 400
        $transport.Calls = 0
        $errorText = ''
        try { Send-CWTeamsMessage -WebhookUrl $webhook.Url -Json $text | Out-Null } catch { $errorText = $_.Exception.Message }
        Assert-Notify ($errorText -like '*HTTP 400*' -and $errorText -notlike '*secret-signature*' -and $transport.Calls -eq 1) ('A client error is not retried and does not reveal the URL: ' + $errorText)
        $transport.Status = 503
        $transport.Calls = 0
        try { Send-CWTeamsMessage -WebhookUrl $webhook.Url -Json $text | Out-Null } catch { $errorText = $_.Exception.Message }
        Assert-Notify ($transport.Calls -eq 3 -and $errorText -like '*HTTP 503*') 'A server error is retried a bounded number of times.'
    }
    $badUrl = $false
    try { Test-CWTeamsWebhookUrl -Url 'http://example.invalid/hook' | Out-Null } catch { $badUrl = $true }
    Assert-Notify $badUrl 'A non-HTTPS webhook URL is rejected.'
}
finally {
    $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL = $previousWebhook
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
Write-Host 'PASS: Teams notification selection, saved decisions and their damage, grouping, retry of unsent runs as decided, severity scope, Red Hat vector changes, failure/recovery, unsent source failures and recoveries, failures turned off, first run with a webhook, start saved before collecting, size limit, config, local config override and transport'
