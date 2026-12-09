#Requires -Version 5.1
# A change a collection observed reaches Teams and the Windows monitor exactly once,
# wherever the collector stops while saving it: the run's notification decision is
# part of the commit (runs\<id>\notices.json), and both channels only deliver it.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$projectRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $projectRoot 'src/Core.ps1')
. (Join-Path $projectRoot 'src/Operations.ps1')
. (Join-Path $projectRoot 'src/BatchMonitor.ps1')

function Assert-Commit($Condition, [string]$Message) { if (-not $Condition) { throw ('FAIL: ' + $Message) } }

function Start-FixtureCollector([string]$Directory, [string]$Fault, [string]$ConfigPath = $shipped) {
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $engine
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -OutputDirectory "{1}" -NotifyConfigPath "{2}" -Sources CISAKEV -NowUtc 2026-12-03T00:00:00Z' -f $collector, $Directory, $ConfigPath
    $start.EnvironmentVariables['CW_TEST_COMMIT_FAULT'] = $Fault
    return [Diagnostics.Process]::Start($start)
}

function Complete-FixtureProcess($Process) {
    try {
        # Both streams are read while waiting, so a full pipe cannot stall the child.
        $output = $Process.StandardOutput.ReadToEndAsync()
        $errors = $Process.StandardError.ReadToEndAsync()
        if (-not $Process.WaitForExit(120000)) { $Process.Kill(); throw 'Fixture collector timed out.' }
        return @{ Code = $Process.ExitCode; Log = ($output.Result + $errors.Result) }
    }
    finally { $Process.Dispose() }
}

function Invoke-FixtureCollection([string]$Directory, [int]$Hours, [int]$ExpectedCandidates = 0, [string]$ConfigPath = $shipped) {
    $end = ([DateTimeOffset]'2026-12-03T00:00:00Z').AddHours($Hours)
    $log = & $collector -OutputDirectory $Directory -NotifyConfigPath $ConfigPath -Sources CISAKEV -NowUtc $end *>&1
    Assert-Commit ($LASTEXITCODE -eq 0) ("The collection in $Directory at hour $Hours exited $LASTEXITCODE. " + ($log | Out-String))
    $latest = ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $Directory 'status.json')))
    Assert-Commit ($latest.CandidateCount -eq $ExpectedCandidates) ("Unexpected candidate count in $Directory at hour $Hours. Expected $ExpectedCandidates, got " + $latest.CandidateCount)
}

function Get-FixtureWindowsNotices([string]$Directory, [string]$At) {
    # One monitor check with its real ledger, run reader and outbox.
    $config = @{ SettingId = '0123456789abcdef'; TaskPath = '\Fixture'; OutputDirectory = $Directory; MonitorStartUtc = '2026-12-02T00:00:00Z' }
    $observe = {
        param($Settings, $LedgerState)
        $known = $null
        if ($null -ne $LedgerState -and $LedgerState['Processed'] -is [Collections.IDictionary]) { $known = $LedgerState.Processed }
        $runs = Read-CWRunNoticeFiles -OutputDirectory $Settings.OutputDirectory -SinceUtc $Settings.MonitorStartUtc -Known $known
        $read = Read-CWOperationRecords $Settings.OutputDirectory
        $task = @{ Status = 'Present'; Enabled = $true; LogonType = 'Password'; TimeZoneId = 'UTC'
            Schedule = @(@{ StartLocal = '2026-12-03T00:00:00'; DaysOfWeek = 127 }, @{ StartLocal = '2026-12-03T12:00:00'; DaysOfWeek = 127 })
            ScheduledTaskPath = '\Fixture'; OutputDirectory = $Settings.OutputDirectory }
        @{ Task = $task; Records = $read.Records; RecordsStatus = $read.Status; CorruptRecords = $read.Corrupt; HeldRecords = $read.Held; LaunchEvidence = @()
            Notices = $runs.Notices; NoticesStatus = $runs.Status; CorruptNotices = $runs.Corrupt }
    }
    $fixtureInbox = New-Object 'Collections.Generic.List[object]'
    $result = Invoke-CWBatchMonitor -Directory (Join-Path $Directory 'monitor') -Config $config -Gather $observe -Deliver { param($Alert) $fixtureInbox.Add($Alert) } -NowUtc ([DateTimeOffset]$At)
    Assert-Commit ($result.Status -eq 'Checked') ('Windows monitor status: ' + $result.Status)
    $fixtureInbox | Where-Object { $_.Kind -eq 'Vulnerabilities' }
}

function Assert-OriginalWindowsNotice($Alerts, [string]$RunId, [string]$Scenario) {
    $Alerts = @($Alerts)
    Assert-Commit ($Alerts.Count -eq 1) ("$Scenario - expected 1 Windows CVE notification, received " + $Alerts.Count)
    $text = $Alerts[0].Lines -join ' '
    Assert-Commit ($text.Contains('CVE-2026-91005') -and $text.Contains($RunId) -and
        $Alerts[0].NotificationId -ceq ('n' + (Get-CWMonitorHash ('0123456789abcdef|Vulnerabilities|' + $RunId)))) "$Scenario - the notification must identify the CVE and the run that decided it."
}

function Get-FixtureTeamsPosts([string]$Directory) {
    $posts = Join-Path $Directory 'fixture-cve-posts.txt'
    if (-not [IO.File]::Exists($posts)) { return 0 }
    return @([IO.File]::ReadAllLines($posts)).Count
}

$temporary = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('cw-commit-notices-' + [guid]::NewGuid().ToString('N')))).FullName
$previousWebhook = $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL
$previousCatalog = $env:CW_TEST_KEV_CATALOG
$previousFault = $env:CW_TEST_COMMIT_FAULT
try {
    $installation = [IO.Directory]::CreateDirectory((Join-Path $temporary 'installation')).FullName
    Copy-Item -LiteralPath (Join-Path $projectRoot 'Collect-Critical.ps1') -Destination $installation
    Copy-Item -LiteralPath (Join-Path $projectRoot 'src') -Destination $installation -Recurse
    $collector = Join-Path $installation 'Collect-Critical.ps1'
    $shipped = Join-Path $projectRoot 'config/notify.json'
    $hooks = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'fixtures/operations/CommitFaults.ps1'))
    [IO.File]::AppendAllText((Join-Path $installation 'src/Operations.ps1'), "`n" + $hooks)
    $engineName = if ($PSVersionTable.PSEdition -eq 'Desktop') { 'powershell.exe' } else { 'pwsh.exe' }
    $engine = Join-Path $PSHOME $engineName
    $catalog = Join-Path $PSScriptRoot 'fixtures/entrypoint/cisa-kev.json'
    $env:CW_TEST_KEV_CATALOG = $catalog
    $env:CW_TEST_COMMIT_FAULT = $null

    # Stops after the journal is written, at a run report that cannot be saved, and after
    # the commit finished (before Teams), with and without Teams.
    foreach ($teams in @('Unconfigured', 'Configured')) {
        $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL = if ($teams -eq 'Configured') { 'https://teams.example.invalid/workflows/fixture' } else { $null }
        foreach ($case in @(@{ Name = 'JournalWritten'; Exit = 71 }, @{ Name = 'StatusWrite'; Exit = 1 }, @{ Name = 'StatusWritten'; Exit = 72 })) {
            $scenario = $teams + '-' + $case.Name
            $directory = Join-Path $temporary $scenario
            $child = Complete-FixtureProcess (Start-FixtureCollector $directory $case.Name)
            Assert-Commit ($child.Code -eq $case.Exit) ("$scenario - unexpected child exit " + $child.Code + ': ' + $child.Log)
            # The journal is written first and kept whatever happens next.
            $journals = @(Get-ChildItem -LiteralPath (Join-Path $directory 'journal') -File)
            Assert-Commit ($journals.Count -eq 1 -and $journals[0].Name -cmatch '^[0-9]{8}\.json$') "$scenario - one journal is saved and kept."
            $journalPath = $journals[0].FullName
            $savedJournal = ConvertFrom-CWJsonText ([IO.File]::ReadAllText($journalPath))
            Assert-Commit ($savedJournal.SchemaVersion -eq 1 -and $savedJournal.NoticesText -is [string]) "$scenario - the journal carries the run's decision."
            $runId = [string]$savedJournal.RunId
            # The run folder is saved right after the journal.
            $runs = Join-Path $directory 'runs'
            $original = @(if ([IO.Directory]::Exists($runs)) { Get-ChildItem -LiteralPath $runs -Directory })
            Assert-Commit ($original.Count -eq [int]($case.Name -ne 'JournalWritten') -and ($original.Count -eq 0 -or $original[0].Name -ceq $runId)) "$scenario - the run folder is saved after the journal."
            $runFolder = Join-Path $runs $runId
            Assert-Commit ([IO.File]::Exists((Join-Path $runFolder 'status.json')) -eq ($case.Name -eq 'StatusWritten')) "$scenario - the run's status.json marks a finished commit."
            $attempts = @((Read-CWOperationRecords $directory).Records)
            Assert-Commit ($attempts.Count -eq 1) "$scenario - the original attempt must be recorded."
            $first = $attempts[0]
            if ($case.Name -eq 'StatusWrite') {
                Assert-Commit ($first.Phase -eq 'Finished' -and $first.ExitCode -eq 1 -and $first.ErrorStage -eq 'Collect' -and $first.ErrorCode -eq 'IOException') "$scenario - the caught file failure remains observable."
            }
            else { Assert-Commit ($first.Phase -eq 'Started') "$scenario - a hard exit leaves the original attempt unfinished." }

            # Windows shows a decision as soon as it is saved, without waiting for the
            # collector; a run that has only its journal is still being saved.
            $decided = [IO.File]::Exists((Join-Path $runFolder 'notices.json'))
            Assert-Commit ($decided -eq ($case.Name -ne 'JournalWritten')) "$scenario - the decision is written right after the journal."
            $shown = @(Get-FixtureWindowsNotices $directory '2026-12-03T00:30:00Z')
            Assert-Commit ($shown.Count -eq [int]$decided) "$scenario - only a saved decision is shown before recovery."
            Invoke-FixtureCollection $directory 1
            Assert-Commit ((Read-CWHistory -Directory $directory).RunIds.ContainsKey($runId) -and [IO.File]::Exists((Join-Path $runFolder 'status.json')) -and
                [IO.File]::Exists($journalPath)) "$scenario - the next collection finishes the commit and keeps the journal."
            $archive = ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path $runFolder 'candidates.json')))
            Assert-Commit ($archive.Items.Count -eq 1 -and $archive.Items[0].RecordId -eq 'CVE-2026-91005') "$scenario - recovery keeps the CVE in the original run."
            $shown += @(Get-FixtureWindowsNotices $directory '2026-12-03T01:30:00Z')
            Assert-OriginalWindowsNotice $shown $runId $scenario
            Invoke-FixtureCollection $directory 2
            Assert-Commit (@(Get-FixtureWindowsNotices $directory '2026-12-03T02:30:00Z').Count -eq 0) "$scenario - later collections and checks do not repeat the notice."
            $again = @((Read-CWOperationRecords $directory).Records | Where-Object { $_.AttemptId -eq $first.AttemptId })
            Assert-Commit ($again.Count -eq 1 -and $again[0].Phase -eq $first.Phase -and $again[0].ExitCode -eq $first.ExitCode) "$scenario - recovery keeps the failure history."
            $expectedPosts = if ($teams -eq 'Configured') { 1 } else { 0 }
            Assert-Commit ((Get-FixtureTeamsPosts $directory) -eq $expectedPosts) ("$scenario - Teams posts the CVE $expectedPosts time(s); posted " + (Get-FixtureTeamsPosts $directory))
        }
    }

    # The collector stops between its commit and Teams. Before it is gone the KEV entry
    # is withdrawn and the next collection sees that. Both channels still deliver the
    # first run's decision once, as it was made.
    $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL = 'https://teams.example.invalid/workflows/fixture'
    $directory = Join-Path $temporary 'held-before-teams'
    $active = Start-FixtureCollector $directory 'HoldBeforeTeams'
    try {
        $timeout = [Diagnostics.Stopwatch]::StartNew()
        while (-not [IO.File]::Exists((Join-Path $directory 'collector.waiting'))) {
            if ($active.HasExited -or $timeout.Elapsed.TotalSeconds -gt 60) { throw 'The fixture collector did not reach its hold point.' }
            Start-Sleep -Milliseconds 50
        }
        $original = @(Get-ChildItem -LiteralPath (Join-Path $directory 'runs') -Directory)
        Assert-OriginalWindowsNotice @(Get-FixtureWindowsNotices $directory '2026-12-03T00:30:00Z') $original[0].Name 'Held collector'
        $withdrawn = [IO.File]::ReadAllText($catalog).Replace('CVE-2026-91005', 'CVE-2026-92006').Replace('MySQL', 'Other Product').Replace('Oracle', 'Other Vendor')
        $env:CW_TEST_KEV_CATALOG = Join-Path $temporary 'withdrawn-kev.json'
        [IO.File]::WriteAllText($env:CW_TEST_KEV_CATALOG, $withdrawn)
        Invoke-FixtureCollection $directory 1 2
        Assert-Commit ((Get-FixtureTeamsPosts $directory) -eq 1) 'The next collection posts the held run''s saved decision although the KEV entry is now withdrawn.'
    }
    finally {
        if (-not $active.HasExited) { $active.Kill() }
        $held = Complete-FixtureProcess $active
    }
    Assert-Commit ($held.Code -ne 0) 'The held collector must have been stopped before Teams.'
    Invoke-FixtureCollection $directory 2
    Assert-Commit (@(Get-FixtureWindowsNotices $directory '2026-12-03T02:30:00Z').Count -eq 0 -and (Get-FixtureTeamsPosts $directory) -eq 1) 'Neither channel repeats the decision.'

    # An unreadable notification config stops the collection before fetching: no run,
    # no checkpoint move. After the fix the next collection decides as usual.
    $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL = $null
    $env:CW_TEST_KEV_CATALOG = $catalog
    $directory = [IO.Directory]::CreateDirectory((Join-Path $temporary 'invalid-config')).FullName
    $rule = Join-Path $directory 'notify.json'
    [IO.File]::WriteAllText($rule, '{')
    $log = & $collector -OutputDirectory $directory -NotifyConfigPath $rule -Sources CISAKEV -NowUtc ([DateTimeOffset]'2026-12-03T00:00:00Z') *>&1
    $records = @((Read-CWOperationRecords $directory).Records)
    Assert-Commit ($LASTEXITCODE -eq 1 -and -not [IO.Directory]::Exists((Join-Path $directory 'runs')) -and -not [IO.File]::Exists((Join-Path $directory 'state.json')) -and
        $records.Count -eq 1 -and $records[0].ErrorCode -eq 'InvalidNotifyConfig') ('An unreadable config stops before fetching. ' + ($log | Out-String))
    [IO.File]::Copy($shipped, $rule, $true)
    Invoke-FixtureCollection $directory 1 1 $rule
    $original = @(Get-ChildItem -LiteralPath (Join-Path $directory 'runs') -Directory)
    Assert-OriginalWindowsNotice @(Get-FixtureWindowsNotices $directory '2026-12-03T01:30:00Z') $original[0].Name 'Config repaired'
}
finally {
    $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL = $previousWebhook
    $env:CW_TEST_KEV_CATALOG = $previousCatalog
    $env:CW_TEST_COMMIT_FAULT = $previousFault
    if ([IO.Directory]::Exists($temporary)) { [IO.Directory]::Delete($temporary, $true) }
}
Write-Host 'PASS: each saved decision reaches Teams and Windows exactly once through three commit stops with and without Teams, a collector held before Teams while its KEV is withdrawn, and an unreadable config that stops before fetching'
