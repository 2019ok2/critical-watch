#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot '../src/Core.ps1')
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
        OutputStatus = 'Success'; OutputFailures = @(); TeamsStatus = 'Sent'; TeamsSettingId = 'sha256:00112233aabbccdd'; PendingItems = 0
        ErrorStage = $null; ErrorCode = $null; ExitCode = 0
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

$temporary = Join-Path ([IO.Path]::GetTempPath()) ('cw monitor delivery ' + [guid]::NewGuid().ToString('N'))
try {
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
