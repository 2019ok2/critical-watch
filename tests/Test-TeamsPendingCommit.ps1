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
    $new = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $root 'tests/fixtures/entrypoint/cisa-kev.json'))))
    $old = $new.vulnerabilities[0].Clone()
    $old.cveID = 'CVE-2026-91004'; $old.dateAdded = '2026-01-01'
    $initial = $new.Clone(); $initial.vulnerabilities = @($old)
    $new.vulnerabilities = @($old, $new.vulnerabilities[0]); $new.count = 2
    $race = @{ Inject=$true; Body=(ConvertTo-Json $initial -Depth 10); RunId=$null; Posts=(New-Object 'Collections.Generic.List[string]') }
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
    # A's results reach the console after its collection lock has been released, before
    # Teams starts. Collection B runs in that gap and stops while saving its run files,
    # after its journal and before the history publishes the run.
    function Out-Host {
        if (-not $race.Inject) { return }
        $race.Inject = $false
        $race.Body = ConvertTo-Json $new -Depth 10
        $writer = (Get-Command Write-CWNewText).ScriptBlock
        function Write-CWNewText([string]$Path, [AllowEmptyString()][string]$Text, [switch]$Bom) {
            if ([IO.Path]::GetFileName($Path) -eq 'candidates.csv') { throw 'fixture stop while saving the run files' }
            & $writer $Path $Text -Bom:$Bom
        }
        $fetch = @{CISAKEV={ Get-CisaKevCandidates { ConvertFrom-CWJsonText $race.Body } }}
        try { [void](Invoke-CriticalWatch $temp $fetch $start.AddHours(1)); throw 'The interrupted collection unexpectedly succeeded.' }
        catch { if ($_.Exception.Message -cne 'fixture stop while saving the run files') { throw } }
        $journals = @([IO.Directory]::GetFiles((Join-Path $temp 'journal')) | Sort-Object)
        $race.RunId = [string](ConvertFrom-CWJsonText ([IO.File]::ReadAllText($journals[$journals.Count - 1]))).RunId
    }
    $collector = Join-Path $root 'Collect-Critical.ps1'
    $options = @{OutputDirectory=$temp; Sources=@('CISAKEV'); NotifyConfigPath=(Join-Path $root 'config/notify.json')}
    $log = & $collector @options -NowUtc $start *>&1
    $exitCode = $LASTEXITCODE
    $history = Read-CWHistory -Directory $temp
    $stopped = Join-Path (Join-Path $temp 'runs') $race.RunId
    Assert-Journal ($race.RunId -and $history.RunIds.ContainsKey($race.RunId) -and [IO.File]::Exists((Join-Path $stopped 'candidates.csv')) -and
        [IO.File]::Exists((Join-Path $stopped 'status.json'))) 'Teams delivery first finishes the save that B left, from its journal.'
    Assert-Journal ($exitCode -eq 0 -and $race.Posts.Count -eq 1 -and $race.Posts[0].Contains('CVE-2026-91005') -and
        ($log | Out-String) -like ('*' + $race.RunId + '*was finished before this delivery*')) ('The entry point delivers the new KEV of the finished run in the same post and says so. ' + ($log | Out-String))
    $ledger = Get-CWTeamsLedger -Directory $temp -History $history
    Assert-Journal ($ledger.Records -eq 1 -and $ledger.Pending.Count -eq 0) 'One delivery record covers both runs.'
    $op = @((Read-CWOperationRecords $temp).Records)
    Assert-Journal ($op.Count -eq 1 -and $op[0].Phase -eq 'Finished' -and $op[0].TeamsStatus -eq 'Sent' -and $op[0].ExitCode -eq 0) 'The attempt records a sent notification.'
    $log = & $collector @options -NowUtc $start.AddHours(2) *>&1
    $report = ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $temp 'status.json')))
    Assert-Journal ($LASTEXITCODE -eq 0 -and -not $report.RecoveredPendingCommit -and $report.CandidateCount -eq 0 -and $race.Posts.Count -eq 1) 'The next collection finds nothing to finish and does not repeat the KEV.'

    # A manual attempt whose Teams step could not read its state queues no Windows notice
    # of its own; a scheduled one opens the Teams incident.
    $manual = $op[0].Clone(); $manual.AttemptId = [guid]::NewGuid().ToString()
    $manual.TeamsStatus = 'Failed'; $manual.ErrorStage = 'NotifyState'; $manual.ErrorCode = 'NotifyStateUnavailable'; $manual.TeamsErrorCode = $manual.ErrorCode
    $manual.ExitCode = 2; $manual.PendingItems = $null
    Write-CWOperation $temp $manual
    $clock = [DateTimeOffset]::UtcNow
    $monitorConfig = @{SettingId='0123456789abcdef'; TaskPath='\Fixture'; OutputDirectory=$temp; MonitorStartUtc=$clock.AddMinutes(-10).ToString('o')}
    $monitorFolder = Join-Path $temp 'monitor'
    $gather = {
        $read = Read-CWOperationRecords $temp
        $culture = [Globalization.CultureInfo]::InvariantCulture
        $schedule = @(foreach ($hours in @(1, 13)) { @{StartLocal=$clock.AddHours($hours).UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss', $culture); DaysOfWeek=127} })
        $task = @{Status='Present'; Enabled=$true; LogonType='Password'; Schedule=$schedule; TimeZoneId='UTC'
            ScheduledTaskPath='\Fixture'; OutputDirectory=$temp}
        @{Task=$task; Records=$read.Records; RecordsStatus=$read.Status; CorruptRecords=$read.Corrupt; HeldRecords=$read.Held}
    }
    $receipts = New-Object 'Collections.Generic.List[string]'
    $receive = {param($alert) $receipts.Add($alert.NotificationId)}
    $firstCheck = Invoke-CWBatchMonitor $monitorFolder $monitorConfig $gather $receive $clock
    Assert-Journal ($firstCheck.Status -eq 'Checked' -and $firstCheck.Alerts.Count -eq 0 -and $firstCheck.Transitions.Count -eq 0) 'Manual attempts do not affect scheduled incidents.'
    $scheduled = $manual.Clone()
    $scheduled.AttemptId = [guid]::NewGuid().ToString(); $scheduled.Origin = 'ScheduledTask'
    $scheduled.TaskPath = $monitorConfig.TaskPath
    $scheduled.StartedUtc = $clock.AddMinutes(11).ToString('o'); $scheduled.FinishedUtc = $clock.AddMinutes(12).ToString('o')
    Write-CWOperation $temp $scheduled
    $scheduledCheck = Invoke-CWBatchMonitor $monitorFolder $monitorConfig $gather $receive $clock.AddMinutes(15)
    Assert-Journal (@($scheduledCheck.Transitions | Where-Object { $_.Kind -eq 'TeamsSendFailed' -and $_.Type -eq 'Opened' }).Count -eq 1 -and
        $scheduledCheck.Alerts.Count -eq 1 -and $receipts.Count -eq 1) 'A scheduled attempt whose Teams step failed opens the Teams incident.'
}
finally {
    $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL = $beforeWebhook
    if ([IO.Directory]::Exists($temp)) { [IO.Directory]::Delete($temp,$true) }
}
Write-Host 'PASS: Teams delivery finishes a save that a concurrent collection left and sends its run once'
