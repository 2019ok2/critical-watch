#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src/Core.ps1')
. (Join-Path $root 'src/Notify.ps1')
. (Join-Path $root 'src/BatchMonitor.ps1')
# Every collection saves its notification decision; these tests use the shipped defaults.
$PSDefaultParameterValues = @{ 'Invoke-CriticalWatch:NoticeConfig' = (Get-CWNotifyDefaultConfig) }
function Assert-Journal($condition, $message) { if (-not $condition) { throw ('FAIL: ' + $message) } }

$temp = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('cw-teams-journal-' + [guid]::NewGuid().ToString('N')))).FullName
$beforeWebhook = $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL
try {
    $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL = 'https://fixture.invalid/workflows/test'
    # The Teams delivery records, by name and content.
    $deliveryFolder = Join-Path (Join-Path $temp 'delivery') 'teams'
    function Get-DeliveryState {
        if (-not [IO.Directory]::Exists($deliveryFolder)) { return '(none)' }
        return (@([IO.Directory]::GetFiles($deliveryFolder) | Sort-Object | ForEach-Object { [IO.Path]::GetFileName($_) + ':' + (Get-CWBytesHash ([IO.File]::ReadAllBytes($_))) }) -join ';')
    }
    $journalPath = Join-Path $temp 'pending-commit.json'
    $new = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $root 'tests/fixtures/entrypoint/cisa-kev.json'))))
    $old = $new.vulnerabilities[0].Clone()
    $old.cveID = 'CVE-2026-91004'; $old.dateAdded = '2026-01-01'
    $initial = $new.Clone(); $initial.vulnerabilities = @($old)
    $new.vulnerabilities = @($old, $new.vulnerabilities[0]); $new.count = 2
    $race = @{ Inject=$true; Body=(ConvertTo-Json $initial -Depth 10); BeforeDelivery=''; Posts=(New-Object 'Collections.Generic.List[string]') }
    $start = [DateTimeOffset]'2026-12-02T12:00:00Z'
    function Invoke-WebRequest {
        [CmdletBinding()] param([uri]$Uri,$Headers,$UserAgent,[switch]$UseBasicParsing,$TimeoutSec,$MaximumRedirection,$Method,$Body,$ContentType)
        if ($Uri.Host -eq 'raw.githubusercontent.com') {
            return [pscustomobject]@{StatusCode=200; Content=$race.Body; Headers=@{'Content-Type'='application/json; charset=utf-8'}}
        }
        if ($Uri.Host -ne 'fixture.invalid' -or $Method -ne 'Post') { throw 'Unexpected network request.' }
        $race.Posts.Add([Text.Encoding]::UTF8.GetString($Body))
        return [pscustomobject]@{StatusCode=202}
    }
    # A's results reach the console after its collection lock has been released,
    # before Teams starts. Run B in that gap and interrupt its actual commit.
    function Out-Host {
        if (-not $race.Inject) { return }
        $race.Inject = $false
        $race.BeforeDelivery = Get-DeliveryState
        $race.Body = ConvertTo-Json $new -Depth 10
        $writer = (Get-Command Write-CWAtomicText).ScriptBlock
        function Write-CWAtomicText($Path,$Text,[switch]$Bom) {
            if ($Path.EndsWith('review-state.json')) { throw 'fixture crash before checkpoints' }
            & $writer $Path $Text -Bom:$Bom
        }
        $fetch = @{CISAKEV={ Get-CisaKevCandidates { ConvertFrom-CWJsonText $race.Body } }}
        try { [void](Invoke-CriticalWatch $temp $fetch $start.AddHours(1)); throw 'The interrupted collection unexpectedly succeeded.' }
        catch { if ($_.Exception.Message -cne 'fixture crash before checkpoints') { throw } }
    }
    $collector = Join-Path $root 'Collect-Critical.ps1'
    $options = @{OutputDirectory=$temp; Sources=@('CISAKEV'); NotifyConfigPath=(Join-Path $root 'config/notify.json')}
    $log = & $collector @options -NowUtc $start *>&1
    $exitCode = $LASTEXITCODE
    $journal = ConvertFrom-CWJsonText (ConvertFrom-CWJsonText ([IO.File]::ReadAllText($journalPath))).JsonText
    Assert-Journal ($journal.Items.Count -eq 1 -and $journal.Items[0].RecordId -ceq 'CVE-2026-91005') 'A new watched KEV is waiting in the journal.'
    Assert-Journal ($exitCode -eq 2 -and ($log | Out-String) -like '*pending-commit.json*' -and $race.Posts.Count -eq 0 -and
        (Get-DeliveryState) -ceq $race.BeforeDelivery) 'The original entry point must report the pending journal, skip delivery and add no delivery record.'
    $opFile = Get-ChildItem -LiteralPath (Join-Path $temp 'operations') -File -Filter '*.json'
    $op = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText($opFile.FullName)))
    Assert-Journal ($op.Origin -eq 'Manual' -and $op.TeamsStatus -eq 'Failed' -and $op.ErrorStage -eq 'NotifyState' -and $op.ErrorCode -eq 'PendingCollectionCommit' -and
        $op.ExitCode -eq 2 -and $null -eq $op.PendingItems) 'A manual run records a Teams failure with an unknown pending count.'
    # B can also stop after Teams has prepared the webhook, before the final
    # delivery lock. That second lock must independently verify the journal.
    $priorReport = ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $temp 'status.json')))
    $held = $false
    try { [void](Invoke-CWNotification $temp $priorReport (Get-CWNotifyDefaultConfig) { param($json) $race.Posts.Add($json) }) }
    catch { $held = $_.Exception.Message -like '*pending-commit.json*' }
    Assert-Journal ($held -and $race.Posts.Count -eq 0 -and (Get-DeliveryState) -ceq $race.BeforeDelivery) 'The final delivery lock also defers an interrupted commit.'
    $log = & $collector @options -NowUtc $start.AddHours(2) *>&1
    $report = ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $temp 'status.json')))
    Assert-Journal ($LASTEXITCODE -eq 0 -and $report.RecoveredPendingCommit -and $report.CandidateCount -eq 0 -and
        $race.Posts.Count -eq 1 -and $race.Posts[0].Contains('CVE-2026-91005')) 'The repairing collection sends the previously interrupted KEV from its original archive.'
    $log = & $collector @options -NowUtc $start.AddHours(3) *>&1
    Assert-Journal ($LASTEXITCODE -eq 0 -and $race.Posts.Count -eq 1) 'A later unchanged catalog does not repeat the repaired KEV notification.'
    $log = & $collector @options -NowUtc $start.AddHours(4) -NoNotify *>&1
    Assert-Journal ($LASTEXITCODE -eq 0 -and $race.Posts.Count -eq 1) 'An explicit Teams skip is recorded separately from the hold.'

    $other = $op.Clone(); $other.AttemptId = [guid]::NewGuid().ToString()
    $other.ErrorCode='NotifyStateUnavailable'; $other.TeamsErrorCode=$other.ErrorCode
    Write-CWOperation $temp $other
    $clock = [DateTimeOffset]::UtcNow
    $monitorConfig = @{SettingId='0123456789abcdef'; TaskPath='\Fixture'; OutputDirectory=$temp; MonitorStartUtc=$clock.AddMinutes(-10).ToString('o')}
    $monitorFolder = Join-Path $temp 'monitor'
    $gather = {
        $read = Read-CWOperationRecords $temp
        $task = @{Status='Present'; Enabled=$true; LogonType='Password'; IntervalMinutes=720; StartBoundaryUtc=$clock.AddHours(1).ToString('o')
            ScheduledTaskPath='\Fixture'; OutputDirectory=$temp}
        @{Task=$task; Records=$read.Records; RecordsStatus=$read.Status; CorruptRecords=$read.Corrupt; HeldRecords=$read.Held}
    }
    $firstCheck = Invoke-CWBatchMonitor $monitorFolder $monitorConfig $gather {throw 'fixture Windows delivery declined'} $clock
    Assert-Journal ($firstCheck.Alerts.Count -eq 1 -and $firstCheck.Alerts[0].Title -like '*Teams*' -and
        ($firstCheck.Alerts[0].Lines -join ' ') -like '*pending-commit.json*' -and $firstCheck.Status -eq 'DeliveryFailed' -and
        $firstCheck.Transitions.Count -eq 0) 'Only the manual journal hold queues a Windows failure notice. Ordinary manual failures and skipped or healthy runs do not affect scheduled incidents.'
    $receipts = New-Object 'Collections.Generic.List[string]'
    $receive = {param($alert) $receipts.Add($alert.NotificationId)}
    $retry = Invoke-CWBatchMonitor $monitorFolder $monitorConfig $gather $receive $clock.AddMinutes(5)
    $again = Invoke-CWBatchMonitor $monitorFolder $monitorConfig $gather $receive $clock.AddMinutes(10)
    Assert-Journal ($retry.Delivered -eq 1 -and $receipts.Count -eq 1 -and $receipts[0] -ceq $firstCheck.Alerts[0].NotificationId -and
        $again.Delivered -eq 0) 'Windows retries the same journal-hold notification and subsequent polls do not repeat it.'
    $scheduled = $op.Clone()
    $scheduled.AttemptId = [guid]::NewGuid().ToString(); $scheduled.Origin = 'ScheduledTask'
    $scheduled.TaskPath = $monitorConfig.TaskPath
    $scheduled.StartedUtc = $clock.AddMinutes(11).ToString('o'); $scheduled.FinishedUtc = $clock.AddMinutes(12).ToString('o')
    Write-CWOperation $temp $scheduled
    $scheduledCheck = Invoke-CWBatchMonitor $monitorFolder $monitorConfig $gather $receive $clock.AddMinutes(15)
    Assert-Journal (@($scheduledCheck.Transitions | Where-Object { $_.Kind -eq 'TeamsSendFailed' -and $_.Type -eq 'Opened' }).Count -eq 1 -and
        $scheduledCheck.Alerts.Count -eq 1 -and ($scheduledCheck.Alerts[0].Lines -join ' ') -like '*pending-commit.json*') 'A matching scheduled hold uses its normal Teams incident and has no duplicate manual notice.'
}
finally {
    $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL = $beforeWebhook
    if ([IO.Directory]::Exists($temp)) { [IO.Directory]::Delete($temp,$true) }
}
Write-Host 'PASS: Teams notification waits for a concurrent pending collection to commit'
