#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$projectRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $projectRoot 'src/Core.ps1')
. (Join-Path $projectRoot 'src/Notify.ps1')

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
    param([string]$Directory, [string]$RunId, [object[]]$Events)
    $runDirectory = Join-Path (Join-Path $Directory 'runs') $RunId
    [IO.Directory]::CreateDirectory($runDirectory) | Out-Null
    $payload = [ordered]@{ SchemaVersion = 2; RunId = $RunId; Items = @($Events) }
    Write-CWAtomicText (Join-Path $runDirectory 'candidates.json') (ConvertTo-Json -InputObject $payload -Depth 20)
}

function New-NotifyReport {
    param([string]$RunId, [hashtable]$SourceStatus = @{ NVD = 'Success'; RedHat = 'Success'; AmazonLinux2023 = 'Success'; OracleMySQL = 'Success' })
    $sources = @(foreach ($name in ($SourceStatus.Keys | Sort-Object)) {
        $errorText = $null
        if ($SourceStatus[$name] -eq 'Failed') { $errorText = 'synthetic ' + $name + ' failure' }
        [pscustomobject]@{ Source = $name; Status = $SourceStatus[$name]; Error = $errorText }
    })
    $status = 'Success'
    if (@($sources | Where-Object Status -eq 'Failed').Count -gt 0) { $status = 'Partial' }
    return [pscustomobject]@{ RunId = $RunId; StartedAt = '2026-12-04T00:00:00Z'; Status = $status; CandidateCount = 7; Sources = $sources }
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
Write-Host 'PASS: Teams notification selection, grouping, retry, failure/recovery, size limit, config, local config override and transport'
