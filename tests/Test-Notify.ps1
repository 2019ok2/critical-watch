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
        CveIds = $CveIds; Title = $Title; Severity = $Severity; MaxCvss = $MaxCvss; Products = $Products
        MeetsThreshold = $MeetsThreshold; Url = $Url
    }
}

function Write-NotifyRun {
    # With a report, the run's status.json is saved as the collector saves it.
    param([string]$Directory, [string]$RunId, [object[]]$Events, $Report)
    $runDirectory = Join-Path (Join-Path $Directory 'runs') $RunId
    [IO.Directory]::CreateDirectory($runDirectory) | Out-Null
    $payload = [ordered]@{ SchemaVersion = 2; RunId = $RunId; Items = @($Events) }
    Write-CWAtomicText (Join-Path $runDirectory 'candidates.json') (ConvertTo-Json -InputObject $payload -Depth 20)
    if ($null -ne $Report) { Write-CWAtomicText (Join-Path $runDirectory 'status.json') (ConvertTo-Json -InputObject $Report -Depth 20) }
}

function New-NotifyReport {
    param([string]$RunId, [hashtable]$SourceStatus = @{ NVD = 'Success'; RedHat = 'Success'; AmazonLinux2023 = 'Success'; OracleMySQL = 'Success' }, [string]$StartedAt = '2026-12-04T00:00:00Z')
    $sources = @(foreach ($name in ($SourceStatus.Keys | Sort-Object)) {
        $errorText = $null
        if ($SourceStatus[$name] -eq 'Failed') { $errorText = 'synthetic ' + $name + ' failure' }
        [pscustomobject]@{ Source = $name; Status = $SourceStatus[$name]; Error = $errorText }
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

    # The report time reads the same whether it is ISO text (collector) or a DateTime
    # (PowerShell 7 ConvertFrom-Json of status.json); it must not shift by the UTC offset.
    $moment = [DateTimeOffset]'2026-12-03T14:44:35Z'
    $expectedTime = Format-CWLocalTime $moment
    Assert-Notify ($expectedTime -eq ($moment.ToLocalTime().ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + ' (UTC' + $moment.ToLocalTime().ToString('zzz', [Globalization.CultureInfo]::InvariantCulture) + ')')) 'A DateTimeOffset is shown in local time with its offset.'
    Assert-Notify ((Format-CWLocalTime '2026-12-03T14:44:35.0000000+00:00') -eq $expectedTime) 'ISO text with an offset is shown at the same local time.'
    Assert-Notify ((Format-CWLocalTime $moment.UtcDateTime) -eq $expectedTime -and (Format-CWLocalTime $moment.LocalDateTime) -eq $expectedTime) 'UTC and local DateTime values are shown at the same local time.'

    # Shipped config equals the built-in defaults.
    $defaults = Get-CWNotifyDefaultConfig
    Assert-Notify ((@($config.Targets | ForEach-Object Name) -join ',') -eq (@($defaults.Targets | ForEach-Object Name) -join ',') -and $config.Scope -eq 'WatchedProducts') 'The shipped notify.json must match the built-in defaults.'
    Assert-Notify ((Read-CWNotifyConfig -Path (Join-Path $temp 'missing.json')).Scope -eq 'WatchedProducts') 'A missing config uses the defaults.'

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
        '{"MaxItemsPerMessage":0}'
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

    # Upgrade a real schema-1 shape: the old format tracked handled runs and told
    # failures, but had no independent record of source processing.
    $legacyDir = Join-Path $temp 'legacy-state'
    $legacyPath = Join-Path $legacyDir 'notify-state.json'
    $oldCve = 'CVE-2026-98101'
    $newCve = 'CVE-2026-98102'
    $oldFailure = New-NotifyReport 'M01' @{ NVD = 'Failed' }
    Write-NotifyRun $legacyDir 'M01' @(New-NotifyEvent -Source RedHat -RecordId $oldCve -CveIds $oldCve -Products 'Red Hat Enterprise Linux' -MaxCvss 9.8) $oldFailure
    # A handled source report must never be read again, even if its archive is damaged.
    [IO.File]::WriteAllText((Join-Path $legacyDir 'runs/M01/status.json'), '{')
    $legacyJson = '{"SchemaVersion":1,"CreatedAtUtc":"2026-12-04T00:00:00Z","HandledRuns":{"M01":{"Mode":"Sent","HandledAtUtc":"2026-12-04T00:00:00Z"}},"LastFailedSources":["NVD"]}'
    [IO.File]::WriteAllText($legacyPath, $legacyJson)
    $pendingReport = New-NotifyReport 'M02' @{ NVD = 'Failed' }
    Write-NotifyRun $legacyDir 'M02' @(New-NotifyEvent -Source RedHat -RecordId $newCve -CveIds $newCve -Products 'Red Hat Enterprise Linux' -MaxCvss 9.8) $pendingReport
    $partial = New-NotifyReport 'M03' @{ RedHat = 'Success' }
    Write-NotifyRun $legacyDir 'M03' @() $partial
    $sentBefore = $sent.Count
    $result = Invoke-CWNotification -Directory $legacyDir -Report $partial -Config $config -Send $send
    $saved = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText($legacyPath)))
    $card = $sent[$sent.Count - 1]
    Assert-Notify ($result.Status -eq 'Sent' -and $result.Items -eq 1 -and $sent.Count -eq $sentBefore + 1 -and $card.Contains($newCve) -and -not $card.Contains($oldCve)) 'Only the pending CVE may be sent when a legacy file is first upgraded.'
    Assert-Notify (-not $result.SourceHeldRunId -and $saved.SourceRuns.ContainsKey('M01') -and $saved.SourceRuns.ContainsKey('M02') -and $saved.SourceRuns.ContainsKey('M03') -and $saved.HandledRuns.M01.Mode -eq 'Sent') 'Both the migrated and new source positions must be persisted without rereading the handled archive.'
    Assert-Notify ($saved.SourceFailures.ContainsKey('NVD') -and $null -eq $saved.SourceFailures.NVD.Since -and @($saved.LastFailedSources) -contains 'NVD') 'An omitted source keeps its migrated failure without inventing a start time.'

    $sentBefore = $sent.Count
    $result = Invoke-CWNotification -Directory $legacyDir -Report $partial -Config $config -Send $send
    Assert-Notify ($result.Status -eq 'NothingToSend' -and $sent.Count -eq $sentBefore) 'Reloading the migrated file must not repeat the CVE or the ongoing failure.'
    $recovery = New-NotifyReport 'M04' @{ NVD = 'Success' }
    Write-NotifyRun $legacyDir 'M04' @() $recovery
    $result = Invoke-CWNotification -Directory $legacyDir -Report $recovery -Config $config -Send $send
    Assert-Notify ($result.Status -eq 'Sent' -and $result.Items -eq 0 -and @($result.RecoveredSources) -contains 'NVD' -and $sent.Count -eq $sentBefore + 1) 'The recovery of the migrated NVD failure must be sent once.'
    $card = $sent[$sent.Count - 1]
    Assert-Notify (-not $card.Contains($newCve) -and -not $card.Contains($oldCve) -and $card.Contains('取得が復旧')) 'The recovery card must not repeat already handled CVEs.'
    $saved = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText($legacyPath)))
    Assert-Notify ($saved.SourceRuns.ContainsKey('M03') -and $saved.SourceRuns.ContainsKey('M04') -and $saved.SourceFailures.Count -eq 0 -and @($saved.LastFailedSources).Count -eq 0) 'Persist both source positions and clear the recovered failure.'
    $result = Invoke-CWNotification -Directory $legacyDir -Report $recovery -Config $config -Send $send
    Assert-Notify ($result.Status -eq 'NothingToSend' -and $sent.Count -eq $sentBefore + 1) 'Reloading the migrated state must not send either event twice.'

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
    Assert-Notify (-not $told.Contains('取得失敗（この取得元') -and -not $told.Contains('取得が復旧') -and @($result.FailedSources).Count -eq 0 -and @($result.TransientFailures) -contains 'NVD') 'A recovered failure is neither a current failure nor the recovery of a told one.'
    $allAgain = New-NotifyReport 'V04' @{ NVD = 'Success'; RedHat = 'Success' } '2026-12-05T09:00:00Z'
    Write-NotifyRun $transientDirectory 'V04' @() $allAgain
    $result = Invoke-CWNotification -Directory $transientDirectory -Report $allAgain -Config $config -Send $send
    Assert-Notify ($result.Status -eq 'NothingToSend' -and $sent.Count -eq $sentBefore + 1) 'The told failure and recovery are not repeated.'

    # NotifySourceFailures=false keeps source failures out of the decision and the card.
    $quiet = Read-CWNotifyConfig -Path (Join-Path $temp 'missing.json')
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

    # The first run with a webhook fails on an invalid notify config. Its CVE is sent once
    # with the run after the fix; the run from before the webhook stays history.
    $firstUse = Join-Path $temp 'first-use'
    $runA = '20261201T000000000Z-aaaaaaaa'; $runB = '20261202T000000000Z-bbbbbbbb'; $runC = '20261203T000000000Z-cccccccc'; $runD = '20261204T000000000Z-dddddddd'
    Write-NotifyRun $firstUse $runA @(New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-97001' -CveIds 'CVE-2026-97001' -MaxCvss 9.8 -Products 'Red Hat Enterprise Linux')
    $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL = 'https://example.invalid/workflows/first?sig=first-signature'
    Write-NotifyRun $firstUse $runB @(New-NotifyEvent -Source RedHat -RecordId 'CVE-2026-97002' -CveIds 'CVE-2026-97002' -MaxCvss 9.8 -Products 'Red Hat Enterprise Linux')
    $badConfig = Join-Path $temp 'bad-notify.json'
    [IO.File]::WriteAllText($badConfig, '{ not json')
    $goodConfig = Join-Path $projectRoot 'config/notify.json'
    & {
        function Send-CWTeamsMessage { param($WebhookUrl, $Json, $TimeoutSeconds) $sent.Add($Json); return 202 }
        $stage = $null; $setting = $null
        try { [void](Invoke-CWConfiguredNotification -Directory $firstUse -Report (New-NotifyReport $runB) -ConfigPath $badConfig) }
        catch { $stage = $_.Exception.Data['CriticalWatchStage']; $setting = $_.Exception.Data['CriticalWatchSettingId'] }
        Assert-Notify ($stage -eq 'NotifyConfig' -and [string]$setting -match '^sha256:') 'An invalid config fails at its stage and still names the webhook setting.'
        $startPath = Join-Path $firstUse 'notify-state.json'
        $startState = $null
        if (Test-Path -LiteralPath $startPath) { $startState = Get-Content -Encoding UTF8 -Raw -LiteralPath $startPath | ConvertFrom-Json }
        Assert-Notify ($null -ne $startState -and $startState.StartRunId -eq $runB) 'Where notifications begin is saved before the config is read.'
        $sentBefore = $sent.Count
        Write-NotifyRun $firstUse $runC @()
        $result = Invoke-CWConfiguredNotification -Directory $firstUse -Report (New-NotifyReport $runC) -ConfigPath $goodConfig
        $told = $sent[$sent.Count - 1]
        Assert-Notify ($result.Status -eq 'Sent' -and $result.Items -eq 1 -and $sent.Count -eq $sentBefore + 1 -and $told.Contains('CVE-2026-97002') -and -not $told.Contains('CVE-2026-97001')) ('After the fix, the first run''s CVE is sent once and older history is not. ' + ($result | ConvertTo-Json -Compress))
        Write-NotifyRun $firstUse $runD @()
        $result = Invoke-CWConfiguredNotification -Directory $firstUse -Report (New-NotifyReport $runD) -ConfigPath $goodConfig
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

    # Unsent runs are judged by each record's latest state. A CVE delisted or
    # downgraded in a later run is withdrawn; a later date-only change keeps the
    # earlier news; the latest score is shown with every unsent change.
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
    Assert-Notify ($result.Status -eq 'Sent' -and $result.Items -eq 2 -and $result.PendingRuns -eq 2) ('Only the two records still listed at 9.0 or above are resent. ' + ($result | ConvertTo-Json -Compress))
    Assert-Notify (-not $resent.Contains('CVE-2026-94001') -and -not $resent.Contains('CVE-2026-94002')) 'A CVE delisted or downgraded in a later unsent run must not be sent with its earlier score.'
    $resentTexts = @((ConvertFrom-Json -InputObject $resent).attachments[0].content.body | Where-Object { $_.type -eq 'TextBlock' } | ForEach-Object { $_.text })
    Assert-Notify (@($resentTexts | Where-Object { $_ -like 'CVE-2026-94004*CVSS 9.8*' }).Count -eq 1 -and @($resentTexts | Where-Object { $_ -like '*新規 / 更新（CVSS変更）*' }).Count -eq 1) 'The latest score is shown with every unsent change.'
    Assert-Notify (@($resentTexts | Where-Object { $_ -like 'CVE-2026-94003*CVSS 9.1*' }).Count -eq 1) 'A later date-only change must not withdraw an unsent new CVE.'

    # The card uses the same severity scope as the review ledger: an advisory-level
    # Critical (Oracle aggregate severity) on a CVE record is not a CVE rating.
    $scopeDirectory = Join-Path $temp 'scope'
    $advisoryScope = New-NotifyEvent -Source OracleMySQL -RecordId 'cpu/CVE-2026-95001' -CveIds 'CVE-2026-95001' -MaxCvss 7.5 -Severity CRITICAL -Products 'MySQL Server'
    $advisoryScope.SeverityScope = 'Advisory'
    $cveScope = New-NotifyEvent -Source OracleMySQL -RecordId 'cpu/CVE-2026-95002' -CveIds 'CVE-2026-95002' -MaxCvss 7.5 -Severity CRITICAL -Products 'MySQL Server'
    $cveScope.SeverityScope = 'CVE'
    Write-NotifyRun $scopeDirectory 'T01' @($advisoryScope, $cveScope)
    $scopeMessage = New-CWTeamsMessage -Items @(Get-CWNotificationItems -Directory $scopeDirectory -RunIds @('T01') -Config $config) -Report (New-NotifyReport 'T01') -Config $config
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
    $wide = Read-CWNotifyConfig -Path (Join-Path $temp 'missing.json')
    $wide.MaxItemsPerMessage = 50
    $large = New-CWTeamsMessage -Items @(Get-CWNotificationItems -Directory $directory -RunIds @('R08') -Config $wide) -Report (New-NotifyReport 'R08') -Config $wide
    Assert-Notify ([Text.Encoding]::UTF8.GetByteCount($large.Json) -le 24000 -and $large.Shown -lt 50 -and $large.Shown -ge 1) 'A message that would exceed the Teams size limit shows fewer items.'

    # Scope All includes candidates outside the watched products.
    $all = Read-CWNotifyConfig -Path (Join-Path $temp 'missing.json')
    $all.Scope = 'All'
    $everything = @(Get-CWNotificationItems -Directory $directory -RunIds @('R01') -Config $all)
    Assert-Notify (@($everything | Where-Object Key -eq 'CVE-2026-91001').Count -eq 1 -and @($everything | Where-Object Key -eq 'CVE-2026-91003').Count -eq 1) 'Scope All includes unwatched products.'

    # A damaged state file is preserved, not silently reset.
    $damaged = Join-Path $temp 'damaged'
    Write-NotifyRun $damaged 'R01' @()
    [IO.File]::WriteAllText((Join-Path $damaged 'notify-state.json'), '{"SchemaVersion":9}')
    $failed = $false
    try { Invoke-CWNotification -Directory $damaged -Report (New-NotifyReport 'R01') -Config $config -Send $send | Out-Null } catch { $failed = $_.Exception.Message -like '*notify-state.json*' }
    Assert-Notify ($failed -and ([IO.File]::ReadAllText((Join-Path $damaged 'notify-state.json')) -eq '{"SchemaVersion":9}')) 'A damaged notify-state.json stops notification and is preserved.'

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
Write-Host 'PASS: Teams notification selection, grouping, retry, latest state of unsent runs, severity scope, Red Hat vector changes, failure/recovery, unsent source failures and recoveries, failures turned off, first run with an invalid config, start saved before collecting, size limit, config, local config override and transport'
