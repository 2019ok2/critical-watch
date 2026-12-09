#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot '../src/Core.ps1')
. (Join-Path $PSScriptRoot '../src/Operations.ps1')
. (Join-Path $PSScriptRoot '../src/Environment.ps1')
. (Join-Path $PSScriptRoot '../src/BatchMonitor.ps1')

function Assert-Operations {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw ('FAIL: ' + $Message) }
}

function Read-OperationRecords {
    # One record per attempt: its finished record once saved, otherwise its start.
    param([string]$OutputDirectory)
    $folder = Join-Path $OutputDirectory 'operations'
    if (-not (Test-Path -LiteralPath $folder -PathType Container)) { return @() }
    $byAttempt = [ordered]@{}
    foreach ($file in @(Get-ChildItem -LiteralPath $folder -Filter '*.json' -File | Sort-Object Name)) {
        $record = ConvertFrom-CWJsonText (Get-Content -Encoding UTF8 -Raw -LiteralPath $file.FullName)
        if (-not $byAttempt.Contains($record.AttemptId) -or $record.Phase -eq 'Finished') { $byAttempt[$record.AttemptId] = $record }
    }
    return @($byAttempt.Values)
}

$temporary = Join-Path ([IO.Path]::GetTempPath()) ('cw operations ' + [guid]::NewGuid().ToString('N'))
$previousTelemetry = $env:POWERSHELL_TELEMETRY_OPTOUT
try {
    # The start and the final result of one attempt are two new files; neither is
    # replaced, so a monitor reading the start never blocks the result.
    $direct = Join-Path $temporary 'direct'
    $record = New-CWOperationRecord -TaskPath '\CriticalWatch' -StartedUtc ([DateTimeOffset]'2026-12-03T00:00:00Z')
    Assert-Operations (Save-CWOperation -Directory $direct -Record $record) 'The start record must be saved.'
    $saved = @(Read-OperationRecords $direct)
    Assert-Operations ($saved.Count -eq 1 -and $saved[0].Phase -eq 'Started' -and $saved[0].AttemptId -eq $record.AttemptId -and $null -eq $saved[0].FinishedUtc) 'A started attempt must be visible before the collection ends.'
    $startPath = Join-Path (Join-Path $direct 'operations') ($record.AttemptId + '.started.json')
    $startBytes = [IO.File]::ReadAllBytes($startPath)
    $reader = [IO.File]::Open($startPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $record.ExitCode = 0
        Assert-Operations (Complete-CWOperation -Directory $direct -Record $record -FinishedUtc ([DateTimeOffset]'2026-12-03T00:01:00Z')) 'The final record must be saved while the start is open in another reader.'
    }
    finally { $reader.Dispose() }
    $saved = @(Read-OperationRecords $direct)
    $names = @(Get-ChildItem -LiteralPath (Join-Path $direct 'operations') -File | ForEach-Object { $_.Name } | Sort-Object)
    Assert-Operations ($saved.Count -eq 1 -and $saved[0].Phase -eq 'Finished' -and $saved[0].AttemptId -eq $record.AttemptId -and
        ($names -join ',') -ceq ($record.AttemptId + '.finished.json,' + $record.AttemptId + '.started.json') -and
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($startPath)) -ceq [Convert]::ToBase64String($startBytes)) 'The final record is a file of its own; the start stays as it was.'
    $fields = @($saved[0].PSObject.Properties | ForEach-Object { $_.Name })
    foreach ($name in @('SchemaVersion','AttemptId','RunId','TaskPath','Origin','StartedUtc','FinishedUtc','Phase','Sources','OutputStatus','TeamsStatus','ErrorStage','ErrorCode','PendingItems','ExitCode')) {
        Assert-Operations ($fields -contains $name) ('The operations record must contain ' + $name)
    }

    # The real entry point runs in a clean child process; only HTTP is replaced.
    $projectRoot = Split-Path -Parent $PSScriptRoot
    $installation = Join-Path $temporary 'installation with spaces'
    [IO.Directory]::CreateDirectory($installation) | Out-Null
    Copy-Item -LiteralPath (Join-Path $projectRoot 'Collect-Critical.ps1') -Destination $installation
    Copy-Item -LiteralPath (Join-Path $projectRoot 'src') -Destination $installation -Recurse
    Copy-Item -LiteralPath (Join-Path $projectRoot 'config') -Destination $installation -Recurse
    $outputRoot = Join-Path $temporary 'output with spaces'
    $engineName = if ($PSVersionTable.PSEdition -eq 'Desktop') { 'powershell.exe' } else { 'pwsh.exe' }
    $engine = Join-Path $PSHOME $engineName
    $wrapper = Join-Path $PSScriptRoot 'fixtures/operations/Invoke-OperationsFixture.ps1'
    $env:POWERSHELL_TELEMETRY_OPTOUT = '1'
    $childOutput = (& $engine -NoLogo -NoProfile -NonInteractive -File $wrapper -CollectorPath (Join-Path $installation 'Collect-Critical.ps1') -OutputRoot $outputRoot -FixtureDirectory (Join-Path $PSScriptRoot 'fixtures/entrypoint') 2>&1 | Out-String)
    $summaryPath = Join-Path $outputRoot 'fixture-results.json'
    Assert-Operations (Test-Path -LiteralPath $summaryPath) ('The fixture scenarios must all run. Output=' + $childOutput)
    $results = @{}
    # Windows PowerShell 5.1 emits a JSON array as one object; read it as the collector does.
    $parsedResults = ConvertFrom-CWJsonText (Get-Content -Encoding UTF8 -Raw -LiteralPath $summaryPath)
    foreach ($result in $parsedResults) { $results[$result.Name] = $result }

    # Collection succeeded, then the Teams post failed: one finished record says both.
    $case = $results['TeamsFailed']
    $records = @(Read-OperationRecords $case.OutputDirectory)
    $status = Get-Content -Encoding UTF8 -Raw -LiteralPath (Join-Path $case.OutputDirectory 'status.json') | ConvertFrom-Json
    Assert-Operations ($records.Count -eq 1) 'One scheduled attempt must leave exactly one operations record.'
    $op = $records[0]
    Assert-Operations ($op.Phase -eq 'Finished' -and $op.Origin -eq 'ScheduledTask' -and $op.TaskPath -eq '\CriticalWatch') 'A scheduled attempt must record its origin and task path.'
    Assert-Operations ($op.RunId -eq $status.RunId -and $op.Sources.RedHat -eq 'Success' -and $op.Sources.NVD -eq 'Success' -and $op.OutputStatus -eq 'Success') 'The record must link the saved collection run and its per-source results.'
    Assert-Operations ($op.TeamsStatus -eq 'Failed' -and $op.ErrorStage -eq 'TeamsSend' -and $op.ErrorCode -eq 'HTTP400' -and $op.PendingItems -eq 4) 'A failed Teams post after a saved collection must be recorded as a send failure with its unsent count.'
    Assert-Operations ($op.ExitCode -eq 2 -and $case.ExitCode -eq 2) 'A Teams failure must keep exit code 2 in both the record and the process.'
    Assert-Operations ($op.RunAsSid -match '^S-1-' -and $op.TeamsSettingId -match '^sha256:[0-9a-f]{16}$') 'The record must carry the account SID and a non-secret Teams setting identifier.'
    $operationsText = (Get-ChildItem -LiteralPath (Join-Path $case.OutputDirectory 'operations') -File | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }) -join "`n"
    Assert-Operations ($operationsText -notmatch 'fixture-signature' -and $operationsText -notmatch 'teams\.example') 'The webhook URL and its signature must never reach the operations records.'

    $case = $results['NothingToSend']
    $op = @(Read-OperationRecords $case.OutputDirectory)[0]
    Assert-Operations ($op.TeamsStatus -eq 'NothingToSend' -and $op.PendingItems -eq 0 -and $op.ExitCode -eq 0 -and $null -eq $op.ErrorStage -and $case.TeamsPosts -eq 0) 'No watched item must be recorded as nothing to send, not as a send.'
    Assert-Operations (@($op.Sources.PSObject.Properties).Count -eq 1 -and $op.Sources.NVD -eq 'Success') 'Only the collected sources must appear in the record.'

    # Each run decides what to notify while it is saved, so an unreadable config stops
    # the run before any source is fetched: the next run after the fix collects the
    # same period.
    $case = $results['ConfigError']
    $op = @(Read-OperationRecords $case.OutputDirectory)[0]
    Assert-Operations ($op.Phase -eq 'Finished' -and $op.ErrorStage -eq 'Collect' -and $op.ErrorCode -eq 'InvalidNotifyConfig' -and $op.ExitCode -eq 1 -and $case.ExitCode -eq 1) 'An unreadable notification config aborts the collection with its own error code.'
    Assert-Operations ($null -eq $op.RunId -and $op.OutputStatus -eq 'NotReached' -and $op.TeamsStatus -eq 'Sent' -and $case.TeamsPosts -eq 1) 'No run is saved, and Teams is told the collection stopped.'
    Assert-Operations (-not (Test-Path -LiteralPath (Join-Path $case.OutputDirectory 'state.json')) -and -not (Test-Path -LiteralPath (Join-Path $case.OutputDirectory 'runs'))) 'No checkpoint or run exists after a config failure.'

    $case = $results['Aborted']
    $op = @(Read-OperationRecords $case.OutputDirectory)[0]
    Assert-Operations ($op.Phase -eq 'Finished' -and $op.ErrorStage -eq 'Collect' -and $op.ExitCode -eq 1 -and $case.ExitCode -eq 1) 'An aborted collection must still finish its record with exit code 1.'
    Assert-Operations ($null -eq $op.RunId -and $op.OutputStatus -eq 'NotReached' -and $op.TeamsStatus -eq 'Sent' -and $case.TeamsPosts -eq 1) 'An aborted collection has no run, no outputs, and records its failure notice.'
    Assert-Operations ($op.ErrorCode -match '^[A-Za-z]+$') 'The abort is classified by exception type only, never by its message.'

    $case = $results['Manual']
    $op = @(Read-OperationRecords $case.OutputDirectory)[0]
    Assert-Operations ($op.Origin -eq 'Manual' -and $null -eq $op.TaskPath -and $op.TeamsStatus -eq 'Skipped' -and $op.ExitCode -eq 0 -and $case.ExitCode -eq 0) 'A manual run is recorded as manual and keeps its exit code.'
    $notices = ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path $case.OutputDirectory 'runs') $op.RunId) 'notices.json')))
    Assert-Operations ($notices.Summary.Count -eq 4 -and $notices.Summary.Example -match 'CVE-2026-91005' -and $notices.Summary.Example -match 'MySQL' -and $notices.Summary.Example -match '悪用') 'A Teams-skipped collection still saves its watched KEV decision for Windows.'
    Assert-Operations ($null -eq $op.PSObject.Properties['VulnerabilityNotice']) 'The operations record does not carry notification decisions.'

    $case = $results['RecordFailure']
    Assert-Operations ($results['ManualRecordFailure'].ExitCode -eq 2) 'Manual collection must report failure to save the record used by the Windows monitor.'
    $startFailure=$results['TeamsStartFailure']
    $startOutput=$startFailure.OutputDirectory
    Assert-Operations ($startFailure.ExitCode -eq 1 -and -not (Test-Path -LiteralPath (Join-Path $startOutput 'state.json')) -and -not (Test-Path -LiteralPath (Join-Path $startOutput 'runs')) -and
        -not (Test-Path -LiteralPath (Join-Path $startOutput 'journal'))) 'When the start of Teams delivery cannot be saved, the collection stops before collecting and saves no run Teams would not owe.'
    $empty = $results['EmptyInvalidConfig']
    $emptyOp = @(Read-OperationRecords $empty.OutputDirectory | Where-Object { $_.ErrorCode -eq 'InvalidNotifyConfig' })
    Assert-Operations ($empty.ExitCode -eq 1 -and $emptyOp.Count -eq 1 -and @(Get-ChildItem -LiteralPath (Join-Path $empty.OutputDirectory 'runs') -Directory).Count -eq 1) 'An invalid config aborts even with Teams skipped, adding no run after the earlier one.'
    $held=$results['DamagedRunFile']
    $failedHistory=@(Read-OperationRecords $held.OutputDirectory | Where-Object { $_.TeamsStatus -eq 'Failed' })
    Assert-Operations ($held.ExitCode -eq 2 -and $failedHistory.Count -eq 1 -and $failedHistory[0].ErrorStage -eq 'NotifyState' -and $failedHistory[0].ErrorCode -eq 'NotifyStateUnavailable' -and
        $null -eq $failedHistory[0].PendingItems -and $held.TeamsPosts -eq 0) 'A saved run file that differs from its Commit entry stops delivery as a notification state failure with an unknown pending count.'
    $status = Get-Content -Encoding UTF8 -Raw -LiteralPath (Join-Path $case.OutputDirectory 'status.json') | ConvertFrom-Json
    Assert-Operations ($status.Status -eq 'Success' -and $case.ExitCode -eq 2) 'A scheduled run that cannot write its operations record still saves the collection and exits with 2.'
    Assert-Operations (@($case.Warnings | Where-Object { $_ -like '*operations record*' }).Count -ge 1) 'A record failure must be reported as a warning.'

    # Only the start record failed; collecting and the Teams post succeeded. The final
    # record and the process report the same exit code.
    $case = $results['StartRecordFailure']
    $records = @(Read-OperationRecords $case.OutputDirectory)
    Assert-Operations ($records.Count -eq 1 -and $case.TeamsPosts -eq 1) 'The final record is saved once the folder can be written, and Teams is posted.'
    $op = $records[0]
    Assert-Operations ($op.Phase -eq 'Finished' -and $op.TeamsStatus -eq 'Sent' -and $op.OutputStatus -eq 'Success') 'Collecting and the Teams post are recorded as successful.'
    Assert-Operations ($op.ErrorStage -eq 'Record' -and $op.ErrorCode -eq 'StartNotSaved' -and @($op.RecordFailures) -contains 'StartNotSaved') 'The final record says the start record was not saved.'
    Assert-Operations ($op.ExitCode -eq 2 -and $case.ExitCode -eq 2) ('The record and the process both report 2. Record=' + $op.ExitCode + ' Process=' + $case.ExitCode)

    # The monitor reads what the collector wrote: the files pass its checks and the
    # saved Teams failure opens exactly one episode.
    $case = $results['TeamsFailed']
    $read = Read-CWOperationRecords -OutputDirectory $case.OutputDirectory
    Assert-Operations ($read.Status -eq 'Ok' -and @($read.Records).Count -eq 1 -and @($read.Corrupt).Count -eq 0) 'The monitor must accept the records the collector writes.'
    $monitorConfig = @{ SettingId = '0123456789abcdef'; TaskPath = '\CriticalWatch'; OutputDirectory = $case.OutputDirectory; MonitorStartUtc = '2026-12-02T00:00:00Z' }
    $monitorTask = @{
        Status = 'Present'; Enabled = $true; Running = $false; LogonType = 'Password'; CollectorIsMonitorUser = $true
        Schedule = @(@{ StartLocal = '2026-12-03T00:00:00'; DaysOfWeek = 127 }, @{ StartLocal = '2026-12-03T12:00:00'; DaysOfWeek = 127 }); TimeZoneId = 'UTC'
        ScheduledTaskPath = '\CriticalWatch'
        OutputDirectory = $case.OutputDirectory; LastRunUtc = $null; LastTaskResult = $null; Issues = @()
    }
    $observation = @{ Task = $monitorTask; Records = $read.Records; RecordsStatus = $read.Status; LaunchEvidence = @(); CorruptRecords = $read.Corrupt }
    $judged = Get-CWMonitorTransitions -Config $monitorConfig -State $null -Observation $observation -NowUtc ([DateTimeOffset]'2026-12-03T00:05:00Z')
    $opened = @($judged.Transitions | Where-Object { $_.Type -eq 'Opened' })
    Assert-Operations ($opened.Count -eq 1 -and $opened[0].Kind -eq 'TeamsSendFailed' -and $opened[0].Detail.PendingItems -eq 4 -and $opened[0].Detail.ErrorCode -eq 'HTTP400') 'A saved Teams failure must open one Teams episode in the monitor with its unsent count.'
    $case = $results['Aborted']
    $read = Read-CWOperationRecords -OutputDirectory $case.OutputDirectory
    $monitorConfig.OutputDirectory = $case.OutputDirectory
    $monitorTask.OutputDirectory = $case.OutputDirectory
    $observation = @{ Task = $monitorTask; Records = $read.Records; RecordsStatus = $read.Status; LaunchEvidence = @(); CorruptRecords = $read.Corrupt }
    $judged = Get-CWMonitorTransitions -Config $monitorConfig -State $null -Observation $observation -NowUtc ([DateTimeOffset]'2026-12-03T00:05:00Z')
    Assert-Operations (@($judged.Transitions | Where-Object { $_.Type -eq 'Opened' -and $_.Kind -eq 'CollectionAborted' }).Count -eq 1) 'An aborted collection must open a collection-aborted episode in the monitor.'
    $case = $results['ConfigError']
    $read = Read-CWOperationRecords -OutputDirectory $case.OutputDirectory
    $monitorConfig.OutputDirectory = $case.OutputDirectory
    $monitorTask.OutputDirectory = $case.OutputDirectory
    $observation = @{ Task = $monitorTask; Records = $read.Records; RecordsStatus = $read.Status; LaunchEvidence = @(); CorruptRecords = $read.Corrupt }
    $judged = Get-CWMonitorTransitions -Config $monitorConfig -State $null -Observation $observation -NowUtc ([DateTimeOffset]'2026-12-03T00:05:00Z')
    $aborted = @($judged.Transitions | Where-Object { $_.Type -eq 'Opened' -and $_.Kind -eq 'CollectionAborted' })
    Assert-Operations ($aborted.Count -eq 1 -and (Get-CWMonitorOpenedText $aborted[0]) -match '通知設定') 'The monitor says a config failure stopped the collection before fetching.'

    Write-Host 'PASS: operations records for scheduled and manual runs, Teams failure after a saved collection, nothing to send, config errors, aborted runs and record failures, a start record that alone failed, read back by the batch monitor'
}
finally {
    $env:POWERSHELL_TELEMETRY_OPTOUT = $previousTelemetry
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Recurse -Force }
}
