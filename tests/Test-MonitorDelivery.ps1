#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot '../src/Core.ps1')
. (Join-Path $PSScriptRoot '../src/Notify.ps1')
. (Join-Path $PSScriptRoot '../src/Environment.ps1')
. (Join-Path $PSScriptRoot '../src/BatchMonitor.ps1')
. (Join-Path $PSScriptRoot '../src/WindowsNotification.ps1')
. (Join-Path $PSScriptRoot '../src/MonitorSetup.ps1')

function Assert-Delivery {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw ('FAIL: ' + $Message) }
}

function New-DeliveryConfig {
    param([hashtable]$Overrides = @{})
    $config = @{
        SchemaVersion = 1; SettingId = '0123456789abcdef'; TaskPath = '\CriticalWatch'; OutputDirectory = 'C:\Critical Watch\data'
        TeamsRequired = $false; MonitorStartUtc = '2026-12-05T08:50:00Z'; ReceiverSid = 'S-1-5-21-1000'
    }
    foreach ($key in $Overrides.Keys) { $config[$key] = $Overrides[$key] }
    return $config
}

function New-DeliveryRecord {
    # A finished scheduled run that started at $Started and ended one minute later.
    param([string]$Id, [string]$Started, [hashtable]$Overrides = @{})
    $record = @{
        SchemaVersion = 1; AttemptId = $Id; RunId = ('run-' + $Id); TaskPath = '\CriticalWatch'; OperationsVersion = 1; Origin = 'ScheduledTask'
        RunAsSid = 'S-1-5-21-1000'; StartedUtc = $Started; FinishedUtc = ([DateTimeOffset]$Started).AddMinutes(1).ToString('o'); Phase = 'Finished'
        Sources = @{ NVD = 'Success'; RedHat = 'Success'; AmazonLinux2023 = 'Success'; OracleMySQL = 'Success' }
        CollectionStatus = 'Success'; OutputStatus = 'Success'; OutputFailures = @(); TeamsStatus = 'Sent'; TeamsSettingId = 'sha256:00112233aabbccdd'; TeamsErrorCode = $null; PendingItems = 0
        ErrorStage = $null; ErrorCode = $null; ExitCode = 0; RecordFailures = @()
    }
    foreach ($key in $Overrides.Keys) { $record[$key] = $Overrides[$key] }
    return $record
}

function Reset-DeliveryFeed {
    $script:feed = @{
        Task = @{
            Status = 'Present'; Enabled = $true; Running = $false; LogonType = 'Password'; CollectorIsMonitorUser = $true
            StartBoundaryUtc = '2026-12-05T09:00:00Z'; IntervalMinutes = 720; ScheduledTaskPath = '\CriticalWatch'; OperationsVersion = 1
            OutputDirectory = 'C:\Critical Watch\data'; LastRunUtc = $null; LastTaskResult = $null; Issues = @()
        }
        Records = New-Object 'Collections.Generic.List[object]'
    }
    $script:gatherCount = 0
    $script:accepted = New-Object 'Collections.Generic.List[object]'
    $script:beforeAccept = $null
    $script:afterAccept = $null
}

# Fakes for the two boundaries: what the monitor reads, and Windows accepting a toast.
# They stay plain script blocks and use script-scoped names only, so the variables of
# Invoke-CWBatchMonitor cannot shadow them.
$gather = {
    param($Config, $State)
    $script:gatherCount++
    return @{ Task = $script:feed.Task; Records = @($script:feed.Records.ToArray()); RecordsStatus = 'Ok'; LaunchEvidence = @(); CorruptRecords = @() }
}
$deliver = {
    param($Alert)
    if ($null -ne $script:beforeAccept) { & $script:beforeAccept $Alert }
    $script:accepted.Add(@{ Id = [string]$Alert.NotificationId; Kind = [string]$Alert.Kind; Title = [string]$Alert.Title })
    if ($null -ne $script:afterAccept) { & $script:afterAccept $Alert }
}

function Invoke-DeliveryCheck {
    param([string]$Directory, [hashtable]$Config, [string]$At)
    return (Invoke-CWBatchMonitor -Directory $Directory -Config $Config -Gather $gather -Deliver $deliver -NowUtc ([DateTimeOffset]$At))
}

function Read-DeliveryLedger {
    param([string]$Directory)
    return (ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $Directory 'ledger.json')))))
}

function Get-DeliveryEpisodeIds {
    param([string]$Directory)
    return (@((Read-DeliveryLedger $Directory).State.Episodes | ForEach-Object { [string]$_.EpisodeId } | Sort-Object) -join ',')
}

function Write-DeliveryCandidates {
    param([string]$Directory, [string]$RunId, $Event)
    $runDir = Join-Path $Directory ('runs/' + $RunId)
    [void][IO.Directory]::CreateDirectory($runDir)
    Write-CWAtomicText (Join-Path $runDir 'candidates.json') (ConvertTo-Json @{ SchemaVersion=2; EvidenceVersion=2; RunId=$RunId; Items=@($Event) } -Depth 6)
}

$temporary = Join-Path ([IO.Path]::GetTempPath()) ('cw monitor delivery ' + [guid]::NewGuid().ToString('N'))
try {
    # A failed manual selection is retried on a later collection even if that
    # collection has no candidates. Keep the historical result and notice identity.
    $archive = Join-Path $temporary 'selection retry'
    $configFile = Join-Path $archive 'notify.json'
    [void][IO.Directory]::CreateDirectory($archive)
    Write-CWAtomicText (Join-Path $archive 'state.json') (ConvertTo-Json @{ SchemaVersion=2; Sources=@{} })
    Write-CWAtomicText $configFile 'invalid'
    $original = New-DeliveryRecord 'pending' '2026-12-05T09:00:00Z' @{ Origin='Manual'; TaskPath=$null; OperationsVersion=$null }
    $oldReport = [pscustomobject]@{ RunId=$original.RunId; CandidateCount=1 }
    Set-CWOperationVulnerabilityNotice $original $oldReport $archive $configFile
    Write-CWOperation $archive $original
    $oldPath = Join-Path $archive 'operations/pending.json'
    $unchanged = [IO.File]::ReadAllText($oldPath)
    $fresh = New-DeliveryRecord 'fresh' '2026-12-05T09:08:00Z'
    $freshReport = [pscustomobject]@{ RunId=$fresh.RunId; CandidateCount=0 }
    Write-CWAtomicText $configFile '{"Scope":"All"}'
    $otherConfig = Join-Path $archive 'another.json'
    Write-CWAtomicText $otherConfig '{"Scope":"All"}'
    Set-CWOperationVulnerabilityNotice $fresh $freshReport $archive $otherConfig
    Assert-Delivery (-not $fresh['VulnerabilityRetryFailures']) 'A different selection config must not consume a failed run.'
    Set-CWOperationVulnerabilityNotice $fresh $freshReport $archive $configFile
    Assert-Delivery ($fresh['VulnerabilityRetryFailures'] -eq 1) 'An inaccessible candidate archive must remain pending even with zero fresh events.'
    $event = @{ Source='NVD'; RecordId='CVE-2026-12345'; CveIds=@('CVE-2026-12345'); RecordType='CVE'; SeverityScope='CVE'; Severity='Critical'; MaxCvss=9.5;
        ChangeType='Updated'; ChangeReasons=@('BecameCritical'); NeedsReview=$true; MeetsThreshold=$true; Products=@('MySQL'); ObservationStatus='Observed' }
    $monitor = Join-Path $temporary 'historical notice'
    $config = New-DeliveryConfig
    Reset-DeliveryFeed
    $script:feed.Records.Add($original)
    $warning = Invoke-DeliveryCheck $monitor $config '2026-12-05T09:05:00Z'
    Assert-Delivery ($warning.Delivered -eq 1) 'An unfinished selection is reported once before repair.'
    $script:feed.Records.Clear()
    $notObserved = Invoke-DeliveryCheck $monitor $config '2026-12-05T09:06:00Z'
    Assert-Delivery ($notObserved.Delivered -eq 0) 'A temporarily absent operation does not prove a pending selection was repaired.'
    $downgrade = New-DeliveryRecord 'downgrade' '2026-12-05T09:06:00Z'
    $quiet = $event.Clone()
    $quiet.MeetsThreshold = $false
    $quiet.Severity = 'Medium'
    $quiet.MaxCvss = 6.3
    Write-DeliveryCandidates $archive $downgrade.RunId $quiet
    Set-CWOperationVulnerabilityNotice $downgrade @{RunId=$downgrade.RunId; CandidateCount=1} $archive $configFile
    Assert-Delivery (-not $downgrade['VulnerabilityNotice']) 'A downgraded event is not promoted as a new critical item.'
    $newer = New-DeliveryRecord 'newer' '2026-12-05T09:08:00Z'
    Write-DeliveryCandidates $archive $newer.RunId $event
    Set-CWOperationVulnerabilityNotice $newer @{RunId=$newer.RunId; CandidateCount=1} $archive $configFile
    Assert-Delivery ($newer.VulnerabilityNotice.Count -eq 1 -and $newer.VulnerabilityRetryFailures -eq 1) 'A newly re-escalated CVE must survive the independent retry failure.'
    $script:feed.Records.Add($newer)
    $script:feed.Records.Add($original)
    $script:feed.Records.Add($downgrade)
    $current = Invoke-DeliveryCheck $monitor $config '2026-12-05T09:10:00Z'
    Assert-Delivery ($current.Delivered -eq 1 -and $current.Alerts[0].Kind -eq 'Vulnerabilities' -and $current.Alerts[0].Lines[1] -like '*run-newer*') 'Deliver the latest escalation while the earlier archive remains pending.'
    Write-DeliveryCandidates $archive $original.RunId $event
    $next = New-DeliveryRecord 'next' '2026-12-05T09:10:00Z'
    Set-CWOperationVulnerabilityNotice $next $freshReport $archive $configFile
    $corrected = (Read-CWOperationRecords $archive).Records[0]
    $script:feed.Records.Clear()
    $script:feed.Records.Add($corrected)
    $script:feed.Records.Add($newer)
    $retry = Invoke-DeliveryCheck $monitor $config '2026-12-05T09:12:00Z'
    $historical = @($retry.Alerts | Where-Object Kind -eq 'Vulnerabilities')
    Assert-Delivery ($historical.Count -eq 1 -and $historical[0].Title -like '*過去*' -and $historical[0].Lines[0] -like '*CVE-2026-12345*') 'A corrected older escalation gets its own explicitly historical CVE notice.'
    Assert-Delivery ([IO.File]::ReadAllText($oldPath) -ceq $unchanged) 'Retry must preserve the original operation and exit status.'
    Set-CWOperationVulnerabilityNotice $next $freshReport $archive $configFile
    Assert-Delivery ((Invoke-DeliveryCheck $monitor $config '2026-12-05T09:17:00Z').Delivered -eq 0) 'Polling and repeating a repaired run must not resend it.'
    $quietRecord = New-DeliveryRecord 'quietPending' '2026-12-05T09:18:00Z' @{ VulnerabilityNotice=$original.VulnerabilityNotice }
    Write-CWOperation $archive $quietRecord
    Write-DeliveryCandidates $archive $quietRecord.RunId $quiet
    Set-CWOperationVulnerabilityNotice $next $freshReport $archive $configFile
    $quietResult = @((Read-CWOperationRecords $archive).Records | Where-Object AttemptId -eq 'quietPending')[0]
    Assert-Delivery ($quietResult.VulnerabilityNoticeCorrection['Count'] -eq 0) 'A repaired run with no actionable item must be explicitly settled.'
    $script:feed.Records.Add($quietResult)
    Assert-Delivery ((Invoke-DeliveryCheck $monitor $config '2026-12-05T09:20:00Z').Delivered -eq 0) 'An empty historical selection does not emit a CVE notification.'
    $correctionPath = Join-Path $archive 'operations/windows-retry/pending.json'
    Write-CWAtomicText $correctionPath '{"SchemaVersion":1,"RunId":"different"}'
    $damagedRead = Read-CWOperationRecords $archive
    Assert-Delivery ($damagedRead.Corrupt -contains 'pending.json') 'A mismatched correction must be reported as corrupt, never applied to the wrong attempt.'
    # A completed manual or matching scheduled collection can report a watched CVE,
    # even when Teams was disabled. Records from a different task or before setup do not.
    $directory = Join-Path $temporary 'vulnerabilities'
    $config = New-DeliveryConfig
    Reset-DeliveryFeed
    $notice = @{ Count = 1; Example = 'CVE-2026-12345 / MySQL / 悪用確認（CISA KEV）' }
    $record = New-DeliveryRecord 'v1' '2026-12-05T09:00:00Z' @{ VulnerabilityNotice = $notice; TeamsStatus = 'Skipped' }
    $manual = New-DeliveryRecord 'v2' '2026-12-05T09:01:00Z' @{ Origin = 'Manual'; TaskPath = $null; OperationsVersion = $null; VulnerabilityNotice = $notice; TeamsStatus = 'NotConfigured' }
    $script:feed.Records.Add($record)
    $script:feed.Records.Add($manual)
    $script:feed.Records.Add((New-DeliveryRecord 'foreign' '2026-12-05T09:00:00Z' @{ TaskPath = '\Other'; VulnerabilityNotice = $notice }))
    $script:feed.Records.Add((New-DeliveryRecord 'old' '2026-12-05T08:00:00Z' @{ VulnerabilityNotice = $notice }))
    $script:feed.Records.Add((New-DeliveryRecord 'no-candidates' '2026-12-05T09:02:00Z'))
    $first = Invoke-DeliveryCheck $directory $config '2026-12-05T09:05:00Z'
    $vulnerabilityAlerts = @($first.Alerts | Where-Object Kind -eq 'Vulnerabilities')
    Assert-Delivery ($vulnerabilityAlerts.Count -eq 2) 'Notify once for each eligible completed collection, including manual runs.'
    Assert-Delivery ($vulnerabilityAlerts[0].Lines[0] -like '*CVE-2026-12345*MySQL*悪用*') 'Show the CVE, affected product and notification reason.'
    $again = Invoke-DeliveryCheck $directory $config '2026-12-05T09:10:00Z'
    Assert-Delivery ($again.Delivered -eq 0) 'A second check must not replay a vulnerability toast.'

    $warningDir = Join-Path $temporary 'source-warnings'
    Reset-DeliveryFeed
    $warningRecord = New-DeliveryRecord 'warning' '2026-12-05T09:00:00Z' @{ VulnerabilityNotice = $notice }
    $source = [pscustomobject]@{ Source='OracleMySQL'; Status='Success'; Warnings=@(("Conflicting`r`nrelease dates " + ('w' * 300)), 'Another warning'); WarningRunId='20261204T090000000Z-00000001' }
    $warningReport = [pscustomobject]@{RunId=$warningRecord.RunId; CollectionStatus='Success'; LatestRefreshErrors=@(); Sources=@($source)}
    Set-CWOperationCollection $warningRecord $warningReport
    Assert-Delivery ($warningRecord.Contains('SourceWarnings') -and $warningRecord.SourceWarnings.OracleMySQL.Count -eq 2) 'The operation keeps bounded source warning counts and samples.'
    $summary = $warningRecord.SourceWarnings.OracleMySQL
    Assert-Delivery ($summary.Example -like 'Conflicting*release dates*' -and $summary.Example.Length -le 256 -and $summary.Example -notmatch '[\r\n]') 'The warning sample fits one display line.'
    Assert-Delivery (Test-CWMonitorOperationRecord $warningRecord 'warning.json') 'A valid operation can carry both CVE and warning notices.'
    foreach ($overrides in @(@{WarningRunId='../bad'}, @{Example="broken`nline"}, @{Count=-1})) {
        $invalid = $summary.Clone()
        foreach ($field in $overrides.Keys) { $invalid[$field] = $overrides[$field] }
        $bad = $warningRecord.Clone(); $bad.SourceWarnings = @{OracleMySQL=$invalid}
        Assert-Delivery (-not (Test-CWMonitorOperationRecord $bad 'warning.json')) 'Malformed optional warnings cannot enter the monitor.'
    }
    $script:feed.Records.Add($warningRecord)
    $script:feed.Records.Add((New-DeliveryRecord 'other-warning' '2026-12-05T09:01:00Z' @{TaskPath='\Other';SourceWarnings=@{NVD=@{WarningRunId=$source.WarningRunId;Count=1;Example='Foreign task warning'}}}))
    $script:beforeAccept = { param($Alert) if ($Alert.Kind -eq 'SourceWarning') { throw 'Delivery interrupted.' } }
    $first = Invoke-DeliveryCheck $warningDir $config '2026-12-05T09:05:00Z'
    $alert = @($first.Alerts | Where-Object Kind -eq 'SourceWarning')
    Assert-Delivery ($first.Delivered -eq 1 -and $alert.Count -eq 1 -and $alert[0].Lines -like '*Conflicting*' -and $alert[0].Lines -like '*runs\run-warning\status.json*') 'A current observation of an older warning links to this run, independently of its CVE.'
    $script:beforeAccept = $null
    $second = Invoke-DeliveryCheck $warningDir $config '2026-12-05T09:10:00Z'
    Assert-Delivery ($second.Delivered -eq 1 -and $script:accepted[1].Id -eq $alert[0].NotificationId) 'The interrupted warning retries with its original id.'
    $manualWarning = New-DeliveryRecord 'manual-warning' '2026-12-05T09:11:00Z' @{Origin='Manual';TaskPath=$null;OperationsVersion=$null;SourceWarnings=$warningRecord.SourceWarnings}
    $script:feed.Records.Add($manualWarning)
    Assert-Delivery ((Invoke-DeliveryCheck $warningDir $config '2026-12-05T09:15:00Z').Delivered -eq 0) 'Additional scheduled or manual observations do not repeat an ongoing warning.'
    $script:feed.Records.Clear()
    $manualWarning.StartedUtc = '2027-05-01T09:00:00Z'; $manualWarning.FinishedUtc = '2027-05-01T09:01:00Z'
    $script:feed.Records.Add($manualWarning)
    $late = Invoke-DeliveryCheck $warningDir $config '2027-05-01T09:05:00Z'
    Assert-Delivery (@($late.Alerts | Where-Object Kind -eq 'SourceWarning').Count -eq 0) 'An uninterrupted warning survives even a gap longer than ordinary processed-record retention.'
    $manualWarning.SourceWarnings = @{ OracleMySQL=@{ WarningRunId='20270501T090000000Z-00000002'; Count=1; Example='Observed again.' } }
    $nextWarning = Invoke-DeliveryCheck $warningDir $config '2027-05-01T09:10:00Z'
    Assert-Delivery (@($nextWarning.Alerts | Where-Object Kind -eq 'SourceWarning').Count -eq 1) 'A new occurrence after clearing or a changed warning set notifies again, including from a manual run.'

    $operations = Join-Path $temporary 'input/operations'
    [void][IO.Directory]::CreateDirectory($operations)
    $candidatePath = Join-Path $operations 'v1.json'
    foreach ($invalid in @(@{ Count = 0; Example = 'CVE' }, @{ Count = 1; Example = '' }, @{ Failed = 'false' }, @{ Failed = $true }, 'invalid')) {
        $record.VulnerabilityNotice = $invalid
        Write-CWAtomicText $candidatePath (ConvertTo-Json -InputObject $record -Depth 6)
        $inputRecords = Read-CWOperationRecords -OutputDirectory (Split-Path $operations)
        Assert-Delivery ($inputRecords.Records.Count -eq 0 -and $inputRecords.Corrupt -contains 'v1.json' -and $inputRecords.Held.Count -eq 1) 'An invalid notice must be held without consuming the collection.'
    }
    $record.VulnerabilityNotice = $notice
    Write-CWAtomicText $candidatePath (ConvertTo-Json -InputObject $record -Depth 6)
    $inputRecords = Read-CWOperationRecords -OutputDirectory (Split-Path $operations)
    Assert-Delivery ($inputRecords.Records.Count -eq 1 -and $inputRecords.Held.Count -eq 0) 'A corrected notice must be usable on the next check.'
    foreach ($change in @(@{ Origin = $null }, @{ FinishedUtc = 'bad date' }, @{ Sources = @{ NVD = 'Unknown' } }, @{ OutputStatus = 'Success'; OutputFailures = 'not an array' }, @{ TeamsStatus = 'unknown' })) {
        $invalidRecord = New-DeliveryRecord 'v1' '2026-12-05T09:00:00Z' $change
        Write-CWAtomicText $candidatePath (ConvertTo-Json -InputObject $invalidRecord -Depth 6)
        $inputRecords = Read-CWOperationRecords -OutputDirectory (Split-Path $operations)
        Assert-Delivery ($inputRecords.Records.Count -eq 0 -and $inputRecords.Corrupt -contains 'v1.json') 'A finished record with invalid operational evidence must not advance delivery or recovery.'
    }

    $failureConfig = New-DeliveryConfig
    $failedRecord = New-DeliveryRecord 'selection' '2026-12-05T09:00:00Z' @{ RecordFailures = @('StartNotSaved') }
    Set-CWOperationVulnerabilityNotice $failedRecord @{RunId=$failedRecord.RunId; CandidateCount=0} $archive 'MissingCWTestDrive:\notify.json'
    Assert-Delivery ($failedRecord.VulnerabilityNotice['Failed'] -and $failedRecord.VulnerabilityNotice.Contains('ConfigId') -and $null -eq $failedRecord.VulnerabilityNotice.ConfigId) 'An unusable config path explicitly records why its selection cannot be replayed.'
    $observation = & $gather $failureConfig $null
    $observation.Records = @($failedRecord)
    $transition = Get-CWMonitorTransitions -Config $failureConfig -Observation $observation -NowUtc ([DateTimeOffset]'2026-12-05T09:05:00Z')
    $failures = @($transition.Transitions | Where-Object Type -eq 'Opened' | ForEach-Object { $_.Kind })
    Assert-Delivery ($failures -contains 'VulnerabilitySelectionFailed' -and $failures -contains 'OperationWriteFailed') 'A finished collection with incomplete recording or notification selection remains unhealthy.'
    $observation.Records += New-DeliveryRecord 'fixed' '2026-12-05T09:06:00Z'
    $transition = Get-CWMonitorTransitions -Config $failureConfig -State $transition.NextState -Observation $observation -NowUtc ([DateTimeOffset]'2026-12-05T09:10:00Z')
    $recoveries = @($transition.Transitions | Where-Object Type -eq 'Recovered' | ForEach-Object { $_.Kind })
    Assert-Delivery ($recoveries -contains 'VulnerabilitySelectionFailed' -and $recoveries -contains 'OperationWriteFailed') 'A later successful scheduled run recovers both problems.'

    # 1. Teams fails in two runs and the same record is read again in between: one
    #    failure notification. The later successful send gives one recovery notification.
    $directory = Join-Path $temporary 'teams'
    # Checks hours apart are one observed period here, so no absence summary is involved.
    $config = New-DeliveryConfig @{ CheckIntervalMinutes = 720 }
    Reset-DeliveryFeed
    $script:feed.Records.Add((New-DeliveryRecord 'a1' '2026-12-05T09:00:00Z' @{ TeamsStatus = 'Failed'; PendingItems = 3; ErrorStage = 'TeamsSend'; ErrorCode = 'HTTP400' }))
    $first = Invoke-DeliveryCheck $directory $config '2026-12-05T09:05:00Z'
    Assert-Delivery ($first.Status -eq 'Checked' -and $first.Delivered -eq 1 -and @($first.Alerts).Count -eq 1 -and $first.Alerts[0].Kind -eq 'Opened') 'A Teams failure must give one failure notification.'
    Assert-Delivery ($script:accepted[0].Title -like '*Teams*') 'The failure notification names Teams.'
    $again = Invoke-DeliveryCheck $directory $config '2026-12-05T09:10:00Z'
    Assert-Delivery ($again.Delivered -eq 0 -and @($again.Alerts).Count -eq 0) 'Reading the same record again must not notify again.'
    $script:feed.Records.Add((New-DeliveryRecord 'a2' '2026-12-05T21:00:00Z' @{ TeamsStatus = 'Failed'; PendingItems = 4; ErrorStage = 'TeamsSend'; ErrorCode = 'HTTP400' }))
    $second = Invoke-DeliveryCheck $directory $config '2026-12-05T21:05:00Z'
    Assert-Delivery ($second.Delivered -eq 0 -and -not $second.IsResume) 'A second failure of an open problem is counted, not notified again.'
    $script:feed.Records.Add((New-DeliveryRecord 'a3' '2026-12-06T09:00:00Z'))
    $recovered = Invoke-DeliveryCheck $directory $config '2026-12-06T09:05:00Z'
    Assert-Delivery ($recovered.Delivered -eq 1 -and $recovered.Alerts[0].Kind -eq 'Recovered') 'The next successful send by the same account must give one recovery notification.'
    Assert-Delivery ($script:accepted.Count -eq 2 -and $script:accepted[0].Id -ne $script:accepted[1].Id) 'Failure and recovery are two notifications with their own ids.'
    $ledger = Read-DeliveryLedger $directory
    $episode = @($ledger.State.Episodes | Where-Object { $_.Kind -eq 'TeamsSendFailed' })
    Assert-Delivery ($episode.Count -eq 1 -and $episode[0].Status -eq 'Recovered' -and [int]$episode[0].Count -eq 2) 'Both failures belong to one recovered episode.'
    Assert-Delivery (@($ledger.Outbox | Where-Object { -not $_.Delivered }).Count -eq 0) 'Nothing stays pending after both notifications were accepted.'

    # 2. After an absence, a problem that is still open comes first, then one summary of
    #    what began and ended while nobody was observing.
    $directory = Join-Path $temporary 'away'
    $config = New-DeliveryConfig
    Reset-DeliveryFeed
    [void](Invoke-DeliveryCheck $directory $config '2026-12-05T08:55:00Z')
    $script:feed.Records.Add((New-DeliveryRecord 'b1' '2026-12-05T09:00:00Z' @{ Sources = @{ NVD = 'Failed'; RedHat = 'Success'; AmazonLinux2023 = 'Success'; OracleMySQL = 'Success' } }))
    $script:feed.Records.Add((New-DeliveryRecord 'b2' '2026-12-05T21:00:00Z' @{ Sources = @{ NVD = 'Success'; RedHat = 'Failed'; AmazonLinux2023 = 'Success'; OracleMySQL = 'Success' } }))
    $resume = Invoke-DeliveryCheck $directory $config '2026-12-06T09:05:00Z'
    $kinds = @($resume.Alerts | ForEach-Object { $_.Kind })
    Assert-Delivery ($resume.IsResume -and ($kinds -join ',') -eq 'Continuing,AwaySummary') ('After an absence the continuing problem must come before the summary. Got ' + ($kinds -join ','))
    Assert-Delivery ((@($script:accepted | ForEach-Object { $_.Kind }) -join ',') -eq 'Continuing,AwaySummary') 'Windows must receive them in that order.'
    Assert-Delivery ($script:accepted[0].Title -like '*Red Hat*' -and $script:accepted[0].Title -like '*継続中*') 'The continuing notification names the source that still fails.'
    $outboxKinds = @((Read-DeliveryLedger $directory).Outbox | ForEach-Object { $_.Kind })
    Assert-Delivery (($outboxKinds -join ',') -eq 'Continuing,AwaySummary') 'The saved outbox keeps the planned order.'

    # 3. Stopped right after the ledger was saved, before Windows accepted anything: the
    #    next run shows the same notification id and decides nothing new.
    $directory = Join-Path $temporary 'crash before accept'
    $config = New-DeliveryConfig @{ CheckIntervalMinutes = 720 }
    Reset-DeliveryFeed
    $script:feed.Records.Add((New-DeliveryRecord 'c1' '2026-12-05T09:00:00Z' @{ TeamsStatus = 'Failed'; PendingItems = 2; ErrorStage = 'TeamsSend'; ErrorCode = 'Transport' }))
    $script:ledgerPath = Join-Path $directory 'ledger.json'
    $script:savedAtDelivery = $null
    $script:beforeAccept = { param($Alert) $script:savedAtDelivery = [IO.File]::ReadAllText($script:ledgerPath); throw 'Simulated stop before Windows accepted the notification.' }
    $stopped = Invoke-DeliveryCheck $directory $config '2026-12-05T09:05:00Z'
    Assert-Delivery ($stopped.Status -eq 'DeliveryFailed') 'A refused notification fails this monitor check.'
    Assert-Delivery ($stopped.Delivered -eq 0 -and @($stopped.Alerts).Count -eq 1 -and $null -ne $script:savedAtDelivery) 'The notification was planned but not accepted.'
    $planned = ConvertTo-CWHashtable (ConvertFrom-CWJsonText $script:savedAtDelivery)
    $plannedItem = @($planned.Outbox | Where-Object { $_.NotificationId -eq $stopped.Alerts[0].NotificationId })
    Assert-Delivery ($plannedItem.Count -eq 1 -and -not $plannedItem[0].Delivered -and $planned.State.Processed.ContainsKey('c1|Finished')) 'Before Windows is called, the ledger on disk already holds the decision and the pending notification.'
    # The process ends here: the ledger stays as it was at the moment of delivery.
    [IO.File]::WriteAllText($script:ledgerPath, $script:savedAtDelivery)
    $episodesBefore = Get-DeliveryEpisodeIds $directory
    $script:beforeAccept = $null
    $restarted = Invoke-DeliveryCheck $directory $config '2026-12-05T09:10:00Z'
    Assert-Delivery ($restarted.Delivered -eq 1 -and @($restarted.Transitions).Count -eq 0 -and @($restarted.Alerts).Count -eq 0) 'The next run delivers the pending notification without deciding anything new.'
    Assert-Delivery ($script:accepted.Count -eq 1 -and $script:accepted[0].Id -eq $stopped.Alerts[0].NotificationId) 'The same notification id is shown after the stop.'
    Assert-Delivery ((Get-DeliveryEpisodeIds $directory) -eq $episodesBefore) 'No new episode is created by the restart.'

    # 4. Stopped right after Windows accepted the notification, before that was saved: the
    #    next run shows it again with the same id, which replaces the earlier toast.
    $directory = Join-Path $temporary 'crash after accept'
    Reset-DeliveryFeed
    $script:feed.Records.Add((New-DeliveryRecord 'd1' '2026-12-05T09:00:00Z' @{ TeamsStatus = 'Failed'; PendingItems = 2; ErrorStage = 'TeamsSend'; ErrorCode = 'Transport' }))
    $script:ledgerPath = Join-Path $directory 'ledger.json'
    $script:afterAccept = { param($Alert) $script:savedAtDelivery = [IO.File]::ReadAllText($script:ledgerPath); throw 'Simulated stop after Windows accepted the notification.' }
    [void](Invoke-DeliveryCheck $directory $config '2026-12-05T09:05:00Z')
    [IO.File]::WriteAllText($script:ledgerPath, $script:savedAtDelivery)
    $script:afterAccept = $null
    $repeat = Invoke-DeliveryCheck $directory $config '2026-12-05T09:10:00Z'
    Assert-Delivery ($repeat.Delivered -eq 1 -and @($repeat.Transitions).Count -eq 0) 'The unconfirmed notification is shown again.'
    Assert-Delivery ($script:accepted.Count -eq 2 -and $script:accepted[0].Id -eq $script:accepted[1].Id) 'It is shown again with the same id, so Windows replaces it instead of adding one.'
    $final = Invoke-DeliveryCheck $directory $config '2026-12-05T09:15:00Z'
    Assert-Delivery ($final.Delivered -eq 0 -and $script:accepted.Count -eq 2) 'Once saved as delivered, it is not shown again.'

    # 5. Windows keeps refusing: retried every check, given up after about one day, and
    #    still kept in the ledger for the list.
    $directory = Join-Path $temporary 'refused'
    Reset-DeliveryFeed
    $script:feed.Records.Add((New-DeliveryRecord 'e1' '2026-12-05T09:00:00Z' @{ TeamsStatus = 'Failed'; PendingItems = 1; ErrorStage = 'TeamsSend'; ErrorCode = 'HTTP500' }))
    $script:beforeAccept = { param($Alert) throw (New-Object InvalidOperationException 'Refused.') }
    [void](Invoke-DeliveryCheck $directory $config '2026-12-05T09:05:00Z')
    [void](Invoke-DeliveryCheck $directory $config '2026-12-05T09:10:00Z')
    $ledger = Read-DeliveryLedger $directory
    Assert-Delivery ([int]$ledger.Outbox[0].Attempts -eq 2 -and $ledger.Outbox[0].LastErrorType -eq 'InvalidOperationException' -and -not $ledger.Outbox[0].Abandoned) 'Each refused delivery is counted by error type and retried.'
    $ledger.Outbox[0].Attempts = 287
    Save-CWMonitorLedger -Path (Join-Path $directory 'ledger.json') -Ledger $ledger
    [void](Invoke-DeliveryCheck $directory $config '2026-12-05T09:15:00Z')
    $ledger = Read-DeliveryLedger $directory
    Assert-Delivery ($ledger.Outbox[0].Abandoned -and [int]$ledger.Outbox[0].Attempts -eq 288) 'After about one day of retries the notification is given up.'
    $script:beforeAccept = $null
    $after = Invoke-DeliveryCheck $directory $config '2026-12-05T09:20:00Z'
    $status = Get-CWBatchStatus -Directory $directory -Config $config -MonitorTaskSnapshot @{ Status = 'Present'; Enabled = $true } -NowUtc ([DateTimeOffset]'2026-12-05T09:20:00Z')
    Assert-Delivery ($after.Status -eq 'DeliveryFailed' -and $status.AbandonedNotifications -eq 1 -and $status.Overall -like '*Windows通知*') 'The unresolved delivery failure remains visible when retries stop.'
    Assert-Delivery ((ConvertTo-CWBatchStatusHtml -Statuses @($status)).Contains('再試行終了')) 'The status page shows which notifications exhausted their retries.'
    $ledger = Read-DeliveryLedger $directory
    Assert-Delivery ($after.Delivered -eq 0 -and $script:accepted.Count -eq 0 -and @($ledger.Outbox).Count -eq 1 -and [int]$ledger.Outbox[0].Attempts -eq 288) 'A given-up notification is not retried but stays in the ledger.'

    # 6. A second monitor process finds the lock held and leaves everything to the first.
    $directory = Join-Path $temporary 'busy'
    Reset-DeliveryFeed
    [void][IO.Directory]::CreateDirectory($directory)
    $held = [IO.File]::Open((Join-Path $directory '.monitor.lock'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    try { $busy = Invoke-DeliveryCheck $directory $config '2026-12-05T09:05:00Z' }
    finally { $held.Dispose() }
    Assert-Delivery ($busy.Status -eq 'Busy' -and $script:gatherCount -eq 0 -and -not [IO.File]::Exists((Join-Path $directory 'ledger.json'))) 'A busy monitor reads nothing and writes nothing.'
    $free = Invoke-DeliveryCheck $directory $config '2026-12-05T09:06:00Z'
    Assert-Delivery ($free.Status -eq 'Checked') 'The lock is released when the first process ends.'
    $badLock = Join-Path $temporary 'bad lock'
    [void][IO.Directory]::CreateDirectory((Join-Path $badLock '.monitor.lock'))
    $lockFailed = $false
    try { [void](Invoke-DeliveryCheck $badLock $config '2026-12-05T09:06:00Z') } catch { $lockFailed = $true }
    Assert-Delivery $lockFailed 'An unusable lock file is an error distinct from a concurrent check.'

    $path = Join-Path $directory 'ledger.json'
    $ledger = New-CWMonitorLedger -SettingId $config.SettingId
    $ledger.State.Remove('OpenAttempts')
    Save-CWMonitorLedger $path $ledger
    Assert-Delivery ((Read-CWMonitorLedger $path).Status -eq 'Corrupt') 'Missing persisted attempts cannot be silently recreated as an empty set.'
    $ledger = New-CWMonitorLedger -SettingId $config.SettingId
    $ledger.State.SchemaVersion = 2
    Save-CWMonitorLedger $path $ledger
    Assert-Delivery ((Read-CWMonitorLedger $path).Status -eq 'Corrupt') 'Unknown state schema must not be read as the current one.'
    $ledger = New-CWMonitorLedger -SettingId $config.SettingId
    $laterIdentity = @{ SettingId='sha256:00112233aabbccdd'; RunAsSid='S-1-5-21-1000' }
    $ledger.State.Episodes = @(New-CWMonitorEpisodeEntry $config 'TeamsSendFailed' 'Teams' ([DateTimeOffset]'2026-12-05T09:06:00Z') $laterIdentity 'a1')
    Save-CWMonitorLedger $path $ledger
    Assert-Delivery ((Read-CWMonitorLedger $path).Status -eq 'Corrupt') 'A later attempt cannot replace a missing original Teams failure identity.'
    foreach ($badItem in @('broken', @{NotificationId='n1';Delivered='false';Title='title';Lines=@('CVE')})) {
        $ledger = New-CWMonitorLedger -SettingId $config.SettingId
        $ledger.Outbox = @($badItem)
        Save-CWMonitorLedger -Path $path -Ledger $ledger
        $before = [IO.File]::ReadAllText($path)
        $check = Invoke-DeliveryCheck $directory $config '2026-12-05T09:07:00Z'
        Assert-Delivery ($check.Status -eq 'LedgerCorrupt' -and [IO.File]::ReadAllText($path) -ceq $before) 'Structurally invalid queued notifications must survive intact for diagnosis.'
    }

    # 7. A damaged ledger is kept as it is, reported once per damaged content, and the
    #    list says the monitor cannot judge.
    $directory = Join-Path $temporary 'damaged'
    Reset-DeliveryFeed
    [void][IO.Directory]::CreateDirectory($directory)
    $ledgerPath = Join-Path $directory 'ledger.json'
    $damaged = [Text.Encoding]::UTF8.GetBytes('{"SchemaVersion":1,"State":')
    [IO.File]::WriteAllBytes($ledgerPath, $damaged)
    $script:beforeAccept = { param($Alert) throw 'Refused.' }
    $broken = Invoke-DeliveryCheck $directory $config '2026-12-05T09:05:00Z'
    Assert-Delivery ($broken.Status -eq 'LedgerCorrupt' -and $broken.Delivered -eq 0 -and $script:gatherCount -eq 0) 'A damaged ledger stops judging; a refused notice is retried.'
    $script:beforeAccept = $null
    $broken = Invoke-DeliveryCheck $directory $config '2026-12-05T09:10:00Z'
    Assert-Delivery ($broken.Delivered -eq 1 -and $script:accepted[0].Kind -eq 'LedgerCorrupt' -and $script:accepted[0].Title -like '*監視不能*') 'The damage is reported as the monitor being unable to judge.'
    $broken = Invoke-DeliveryCheck $directory $config '2026-12-05T09:15:00Z'
    Assert-Delivery ($broken.Delivered -eq 0 -and $script:accepted.Count -eq 1) 'The same damage is reported only once.'
    Assert-Delivery ([Convert]::ToBase64String([IO.File]::ReadAllBytes($ledgerPath)) -eq [Convert]::ToBase64String($damaged)) 'The damaged ledger is left untouched.'
    $status = Get-CWBatchStatus -Directory $directory -Config $config -MonitorTaskSnapshot @{ Status = 'Present'; Enabled = $true } -NowUtc ([DateTimeOffset]'2026-12-05T09:16:00Z')
    Assert-Delivery ($status.LedgerStatus -eq 'Corrupt' -and $status.Overall -like '監視不能*') 'The list shows the monitor as unable to judge.'
    [IO.File]::WriteAllBytes($ledgerPath, [Text.Encoding]::UTF8.GetBytes('not json'))
    $broken = Invoke-DeliveryCheck $directory $config '2026-12-05T09:20:00Z'
    Assert-Delivery ($broken.Delivered -eq 1 -and $script:accepted.Count -eq 2) 'Different damage is reported again.'

    # Run the actual launcher with only its system boundaries replaced. It must
    # propagate an unhealthy exit to Task Scheduler without sending a real toast.
    $launcher = Join-Path $temporary 'launcher'
    $launcherSrc = Join-Path $launcher 'src'
    [void][IO.Directory]::CreateDirectory($launcherSrc)
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../Watch-CriticalBatch.ps1') -Destination $launcher
    foreach ($name in @('Core.ps1', 'Http.ps1', 'Review.ps1', 'BatchMonitor.ps1', 'Operations.ps1')) {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot ('../src/' + $name)) -Destination $launcherSrc
    }
    [IO.File]::WriteAllText((Join-Path $launcherSrc 'Environment.ps1'), '')
    $fakeSystem = @'
function Send-CWWindowsAlert { throw 'Refused by test transport' }
function Get-CWMonitorObservation { return @{ Task = @{ Status = 'Missing' }; RecordsStatus = 'Ok'; Records = @() } }
'@
    [IO.File]::WriteAllText((Join-Path $launcherSrc 'WindowsNotification.ps1'), $fakeSystem)
    $savedRoot = $env:CRITICAL_WATCH_MONITOR_ROOT
    try {
        $env:CRITICAL_WATCH_MONITOR_ROOT = Join-Path $temporary 'entrypoint'
        $settings = Join-Path $env:CRITICAL_WATCH_MONITOR_ROOT $config.SettingId
        [void][IO.Directory]::CreateDirectory($settings)
        $config.AppId = 'test'
        $config.MonitorTaskName = 'test'
        $config.CollectorPath = Join-Path $launcher 'Collect-Critical.ps1'
        Write-CWAtomicText (Join-Path $settings 'config.json') (ConvertTo-Json -InputObject $config)
        $executable = (Get-Process -Id $PID).Path
        $entry = Join-Path $launcher 'Watch-CriticalBatch.ps1'
        $console = & $executable -NoProfile -File $entry -SettingId $config.SettingId
        Assert-Delivery ($LASTEXITCODE -eq 1 -and ($console -join ' ') -like '*DeliveryFailed*') 'The launcher returns 1 after refused Windows delivery.'
        Write-CWAtomicText (Join-Path $settings 'ledger.json') 'broken json'
        $console = & $executable -NoProfile -File $entry -SettingId $config.SettingId
        Assert-Delivery ($LASTEXITCODE -eq 1 -and ($console -join ' ') -like '*LedgerCorrupt*') 'The launcher returns 1 when monitoring cannot judge a corrupt ledger.'
    }
    finally { $env:CRITICAL_WATCH_MONITOR_ROOT = $savedRoot }

    # 8. The notification reaches Windows with the notification id as its tag, escaped
    #    text, and at most a title and two lines.
    $script:message = $null
    $transport = { param($Message) $script:message = $Message }
    $alert = @{ NotificationId = 'n0123456789abcdef'; Title = 'Critical Watch — A & <B>'; Lines = @('一行目 "x"', '二行目', '三行目') }
    Send-CWWindowsAlert -Alert $alert -AppId 'CriticalWatch.BatchMonitor.test' -Transport $transport
    Assert-Delivery ($script:message.Tag -eq 'n0123456789abcdef' -and $script:message.Group -eq 'CriticalWatch' -and $script:message.AppId -eq 'CriticalWatch.BatchMonitor.test') 'The toast is tagged with the notification id under the Critical Watch group.'
    $xml = [xml]$script:message.Xml
    $texts = @($xml.SelectNodes('//text') | ForEach-Object { $_.InnerText })
    Assert-Delivery ($texts.Count -eq 3 -and $texts[0] -eq 'Critical Watch — A & <B>' -and $texts[1] -eq '一行目 "x"' -and $texts -notcontains '三行目') 'The toast text is escaped and limited to a title and two lines.'

    Write-Host 'PASS: batch monitor delivery once per failure and recovery, absence summary order, restart after stops before and after Windows accepts, retry limit, busy lock, damaged ledger, toast tag and escaping'
}
finally {
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Recurse -Force }
}
