#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot '../src/Core.ps1')
. (Join-Path $PSScriptRoot '../src/Environment.ps1')
. (Join-Path $PSScriptRoot '../src/BatchMonitor.ps1')

function Assert-Monitor {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw ('FAIL: ' + $Message) }
}

$config = @{ SettingId = '0123456789abcdef'; TaskPath = '\CriticalWatch'; OutputDirectory = 'C:\Critical Watch\data'; TeamsRequired = $false; MonitorStartUtc = '2026-12-05T08:50:00Z' }

function New-TestSchedule {
    # Two daily triggers twelve hours apart from Start, read in UTC: one slot every twelve hours.
    param([string]$Start)
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $second = [datetime]::ParseExact($Start, 'yyyy-MM-ddTHH:mm:ss', $culture).AddHours(12).ToString('yyyy-MM-ddTHH:mm:ss', $culture)
    return @(@{ StartLocal = $Start; DaysOfWeek = 127 }, @{ StartLocal = $second; DaysOfWeek = 127 })
}

function New-TestTask {
    param([hashtable]$Overrides = @{})
    $task = @{
        Status = 'Present'; Enabled = $true; Running = $false; LogonType = 'Password'; CollectorIsMonitorUser = $true
        Schedule = (New-TestSchedule '2026-12-05T09:00:00'); TimeZoneId = 'UTC'; ScheduledTaskPath = '\CriticalWatch'
        OutputDirectory = 'C:\Critical Watch\data'; LastRunUtc = $null; LastTaskResult = $null; Issues = @()
    }
    foreach ($key in $Overrides.Keys) { $task[$key] = $Overrides[$key] }
    return $task
}

function New-TestRecord {
    param([string]$Id, [string]$Started, [string]$Finished, [hashtable]$Overrides = @{})
    $phase = 'Started'
    if ($Finished) { $phase = 'Finished' }
    $record = @{
        SchemaVersion = 1; AttemptId = $Id; RunId = ('run-' + $Id); TaskPath = '\CriticalWatch'; Origin = 'ScheduledTask'
        RunAsSid = 'S-1-5-21-1000'; StartedUtc = $Started; FinishedUtc = $null; Phase = $phase
        Sources = @{ NVD = 'Success'; RedHat = 'Success'; AmazonLinux2023 = 'Success'; OracleMySQL = 'Success' }
        OutputStatus = 'Success'; OutputFailures = @(); TeamsStatus = 'Sent'; TeamsSettingId = 'sha256:00112233aabbccdd'; PendingItems = 0
        ErrorStage = $null; ErrorCode = $null; ExitCode = 0
    }
    if ($Finished) { $record.FinishedUtc = $Finished }
    foreach ($key in $Overrides.Keys) { $record[$key] = $Overrides[$key] }
    return $record
}

function New-TestObservation {
    param($Task, [object[]]$Records = @(), [string]$RecordsStatus = 'Ok', [object[]]$Evidence = @(), [string[]]$Corrupt = @())
    return @{ Task = $Task; Records = @($Records); RecordsStatus = $RecordsStatus; LaunchEvidence = @($Evidence); CorruptRecords = @($Corrupt) }
}

$script:monitorState = $null
$script:allTransitions = New-Object 'Collections.Generic.List[object]'
function Invoke-TestCheck {
    param([string]$At, [hashtable]$Observation, [hashtable]$Config = $config)
    $result = Get-CWMonitorTransitions -Config $Config -State $script:monitorState -Observation $Observation -NowUtc ([DateTimeOffset]$At)
    $script:monitorState = $result.NextState
    foreach ($transition in $result.Transitions) { $script:allTransitions.Add($transition) }
    return $result
}
function Reset-TestMonitor { $script:monitorState = $null; $script:allTransitions.Clear() }
function Get-TestTransitions {
    param([string]$Type, [string]$Kind)
    return @($script:allTransitions | Where-Object { $_.Type -eq $Type -and $_.Kind -eq $Kind })
}
function Get-TestEpisodes {
    param([string]$Kind, [string]$Status)
    return @($script:monitorState.Episodes | Where-Object { $_.Kind -eq $Kind -and (-not $Status -or $_.Status -eq $Status) })
}

# 1. A monitored task that never starts after installation: first slot 09:00, no success ever.
Reset-TestMonitor
$quiet = New-TestObservation (New-TestTask)
foreach ($at in @('08:50', '08:55', '09:00', '09:05', '09:10', '09:15', '09:20', '09:25', '09:29')) { [void](Invoke-TestCheck ('2026-12-05T' + $at + ':00Z') $quiet) }
Assert-Monitor (@(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 0) 'No missed-run alert before 30 minutes have passed (09:29).'
[void](Invoke-TestCheck '2026-12-05T09:30:00Z' $quiet)
Assert-Monitor (@(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 1) 'The first check at or after 09:30 must open one missed-run alert without waiting for a first success.'
[void](Invoke-TestCheck '2026-12-05T09:35:00Z' $quiet)
Assert-Monitor (@(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 1) 'The next five-minute check must not repeat the alert (cumulative 1 at 09:35).'
$missed = @(Get-TestEpisodes 'MissedRun' 'Open')
Assert-Monitor ($missed.Count -eq 1 -and $missed[0].Detail.SlotUtc -eq ([DateTimeOffset]'2026-12-05T09:00:00Z').ToString('o')) 'The alert names the missed 09:00 slot.'

# 2. A manual collection succeeds afterwards, and so does a late start of the task with no
#    trigger evidence: neither settles the missed scheduled run.
$manual = New-TestRecord 'manual-1' '2026-12-05T09:38:00Z' '2026-12-05T09:39:00Z' @{ Origin = 'Manual'; TaskPath = $null }
$late = New-TestRecord 'late-1' '2026-12-05T09:42:00Z' '2026-12-05T09:43:00Z'
[void](Invoke-TestCheck '2026-12-05T09:40:00Z' (New-TestObservation (New-TestTask) @($manual)))
[void](Invoke-TestCheck '2026-12-05T09:45:00Z' (New-TestObservation (New-TestTask @{ LastRunUtc = '2026-12-05T09:42:00Z' }) @($manual, $late)))
Assert-Monitor (@(Get-TestTransitions 'Recovered' 'MissedRun').Count -eq 0 -and @(Get-TestEpisodes 'MissedRun' 'Open').Count -eq 1) 'A manual success or an unexplained late start must not resolve the missed scheduled run.'
# Only the next scheduled start resolves it. Checks every ten minutes stay one observed period.
$at = [DateTimeOffset]'2026-12-05T09:55:00Z'
$records = @($manual, $late)
while ($at -le [DateTimeOffset]'2026-12-05T21:05:00Z') {
    $task = New-TestTask @{ LastRunUtc = '2026-12-05T09:42:00Z' }
    if ($at -ge [DateTimeOffset]'2026-12-05T21:05:00Z') {
        $records = @($manual, $late, (New-TestRecord 'slot-2100' '2026-12-05T21:00:07Z' '2026-12-05T21:04:00Z'))
        $task = New-TestTask @{ LastRunUtc = '2026-12-05T21:00:00Z' }
    }
    [void](Invoke-TestCheck $at.ToString('o') (New-TestObservation $task $records))
    $at = $at.AddMinutes(10)
}
Assert-Monitor (@(Get-TestTransitions 'Recovered' 'MissedRun').Count -eq 1 -and @(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 1) 'The next scheduled start resolves the missed run once.'
Assert-Monitor (@(Get-TestTransitions 'Opened' 'RunInterrupted').Count -eq 0) 'Finished records and a described launch are not interruptions.'

# 3. The scheduled run started, then was stopped: no final record and the scheduler says it ended.
Reset-TestMonitor
$started = New-TestRecord 'killed-1' '2026-12-05T09:00:05Z' $null
[void](Invoke-TestCheck '2026-12-05T08:55:00Z' (New-TestObservation (New-TestTask)))
[void](Invoke-TestCheck '2026-12-05T09:05:00Z' (New-TestObservation (New-TestTask @{ Running = $true; LastRunUtc = '2026-12-05T09:00:00Z' }) @($started)))
Assert-Monitor (@(Get-TestTransitions 'Opened' 'RunInterrupted').Count -eq 0) 'A running attempt is not interrupted.'
[void](Invoke-TestCheck '2026-12-05T09:10:00Z' (New-TestObservation (New-TestTask @{ LastRunUtc = '2026-12-05T09:00:00Z'; LastTaskResult = 267014 }) @($started)))
[void](Invoke-TestCheck '2026-12-05T09:15:00Z' (New-TestObservation (New-TestTask @{ LastRunUtc = '2026-12-05T09:00:00Z'; LastTaskResult = 267014 }) @($started)))
Assert-Monitor (@(Get-TestTransitions 'Opened' 'RunInterrupted').Count -eq 1 -and @(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 0) 'A forced stop after the scheduled start is one interruption, not a missed run.'
$interrupted = @(Get-TestEpisodes 'RunInterrupted' 'Open')[0]
Assert-Monitor ($interrupted.Detail.Reason -eq 'EndedWithoutRecord' -and $interrupted.Count -eq 1) 'The interruption says the run ended without its final record.'
[void](Invoke-TestCheck '2026-12-05T21:05:00Z' (New-TestObservation (New-TestTask @{ LastRunUtc = '2026-12-05T21:00:00Z' }) @($started, (New-TestRecord 'next-1' '2026-12-05T21:00:04Z' '2026-12-05T21:03:00Z'))))
Assert-Monitor (@(Get-TestTransitions 'Recovered' 'RunInterrupted').Count -eq 1) 'The final record of the next scheduled run settles the interruption.'

# A launch the scheduler reports with no record at all ended before the collector loaded.
Reset-TestMonitor
[void](Invoke-TestCheck '2026-12-05T08:55:00Z' (New-TestObservation (New-TestTask)))
[void](Invoke-TestCheck '2026-12-05T09:05:00Z' (New-TestObservation (New-TestTask @{ LastRunUtc = '2026-12-05T09:00:00Z'; LastTaskResult = 1 })))
[void](Invoke-TestCheck '2026-12-05T09:30:00Z' (New-TestObservation (New-TestTask @{ LastRunUtc = '2026-12-05T09:00:00Z'; LastTaskResult = 1 })))
Assert-Monitor (@(Get-TestTransitions 'Opened' 'RunInterrupted').Count -eq 1 -and @(Get-TestEpisodes 'RunInterrupted')[0].Detail.Reason -eq 'NoRecord') 'A launch without any record is reported once as ended before recording.'
Assert-Monitor (@(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 0) 'The scheduler launch still counts as the slot start.'

# A start the scheduler logged as user-requested never fills a slot.
Reset-TestMonitor
$userRun = New-TestRecord 'user-1' '2026-12-05T09:01:00Z' '2026-12-05T09:02:00Z'
foreach ($at in @('08:55', '09:05', '09:15', '09:25', '09:30')) {
    [void](Invoke-TestCheck ('2026-12-05T' + $at + ':00Z') (New-TestObservation (New-TestTask) @($userRun) -Evidence @(@{ TimeUtc = '2026-12-05T09:01:00Z'; Trigger = 'User' })))
}
Assert-Monitor (@(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 1) 'A user-triggered start in the slot window must not count as the scheduled start.'

# 4. Access problems are "monitor unavailable", distinct from a missing task, and never
#    become missed runs or recoveries.
Reset-TestMonitor
foreach ($at in @('08:55', '09:05', '09:15', '09:25', '09:35', '09:45')) {
    [void](Invoke-TestCheck ('2026-12-05T' + $at + ':00Z') (New-TestObservation (New-TestTask) -RecordsStatus 'AccessDenied'))
}
Assert-Monitor (@(Get-TestTransitions 'Opened' 'MonitorUnavailable').Count -eq 1 -and @(Get-TestEpisodes 'MonitorUnavailable' 'Open')[0].Target -eq 'OutputAccess') 'Unreadable records must open one monitor-unavailable episode.'
Assert-Monitor (@(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 0) 'While records cannot be read, no slot may be judged missed.'
[void](Invoke-TestCheck '2026-12-05T09:50:00Z' (New-TestObservation (New-TestTask)))
Assert-Monitor (@(Get-TestTransitions 'Recovered' 'MonitorUnavailable').Count -eq 1 -and @(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 0) 'Readable records end the blind period without judging the slot it hid.'
Reset-TestMonitor
[void](Invoke-TestCheck '2026-12-05T09:00:00Z' (New-TestObservation @{ Status = 'AccessDenied' }))
[void](Invoke-TestCheck '2026-12-05T09:05:00Z' (New-TestObservation @{ Status = 'Missing' }))
Assert-Monitor (@(Get-TestEpisodes 'MonitorUnavailable')[0].Target -eq 'TaskAccess' -and @(Get-TestEpisodes 'TaskMissing' 'Open').Count -eq 1) 'Access denied to the task must be told apart from an unregistered task.'
Reset-TestMonitor
[void](Invoke-TestCheck '2026-12-05T09:00:00Z' (New-TestObservation (New-TestTask) -Corrupt @('broken.json')))
Assert-Monitor (@(Get-TestEpisodes 'MonitorUnavailable' 'Open')[0].Target -eq 'Records') 'A damaged record makes the monitor unavailable instead of being guessed.'

# 5. Right after a resume: the slot fell while the PC was not observed. The grace starts at
#    the resume and is not reset by later checks; a catch-up start fills the slot.
Reset-TestMonitor
$gapConfig = $config.Clone(); $gapConfig.MonitorStartUtc = '2026-12-05T07:50:00Z'
foreach ($at in @('2026-12-05T08:00:00Z', '2026-12-05T08:05:00Z')) { [void](Invoke-TestCheck $at (New-TestObservation (New-TestTask @{ Schedule = (New-TestSchedule '2026-12-05T21:00:00') })) $gapConfig) }
$resume = Invoke-TestCheck '2026-12-05T22:00:00Z' (New-TestObservation (New-TestTask @{ Schedule = (New-TestSchedule '2026-12-05T21:00:00') })) $gapConfig
Assert-Monitor ($resume.IsResume -and @(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 0) 'Right after a resume nothing is judged missed yet.'
$snapshot = $script:monitorState
$catchUp = New-TestRecord 'catchup-1' '2026-12-05T22:01:30Z' '2026-12-05T22:05:00Z'
[void](Invoke-TestCheck '2026-12-05T22:06:00Z' (New-TestObservation (New-TestTask @{ Schedule = (New-TestSchedule '2026-12-05T21:00:00'); LastRunUtc = '2026-12-05T22:01:20Z' }) @($catchUp)) $gapConfig)
[void](Invoke-TestCheck '2026-12-05T22:35:00Z' (New-TestObservation (New-TestTask @{ Schedule = (New-TestSchedule '2026-12-05T21:00:00'); LastRunUtc = '2026-12-05T22:01:20Z' }) @($catchUp)) $gapConfig)
Assert-Monitor (@(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 0) 'The scheduler catch-up start after the resume fills the slot.'
$script:monitorState = $snapshot
$script:allTransitions.Clear()
foreach ($at in @('2026-12-05T22:10:00Z', '2026-12-05T22:20:00Z', '2026-12-05T22:29:00Z')) { [void](Invoke-TestCheck $at (New-TestObservation (New-TestTask @{ Schedule = (New-TestSchedule '2026-12-05T21:00:00') })) $gapConfig) }
Assert-Monitor (@(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 0) 'Checks after the resume must not reset or shorten the 30-minute grace.'
[void](Invoke-TestCheck '2026-12-05T22:30:00Z' (New-TestObservation (New-TestTask @{ Schedule = (New-TestSchedule '2026-12-05T21:00:00') })) $gapConfig)
$opened = @(Get-TestTransitions 'Opened' 'MissedRun')
Assert-Monitor ($opened.Count -eq 1 -and $opened[0].Detail.InObservationGap) 'Without a start, the slot is missed 30 minutes after the resume and marked as found after a gap.'
Assert-Monitor (@($script:monitorState.Gaps | Where-Object { $_.Kind -eq 'Coverage' }).Count -eq 1 -and @($script:monitorState.Gaps | Where-Object { $_.Reason -eq 'ObservationGap' }).Count -eq 1) 'The unobserved period and the slot judged after it are kept for the list.'

# An interactive task cannot run while its account is signed out: such slots are gaps, not misses.
Reset-TestMonitor
$interactive = @{ Schedule = (New-TestSchedule '2026-12-05T21:00:00'); LogonType = 'Interactive' }
foreach ($at in @('2026-12-05T08:00:00Z', '2026-12-05T22:00:00Z', '2026-12-05T22:30:00Z', '2026-12-05T22:40:00Z')) { [void](Invoke-TestCheck $at (New-TestObservation (New-TestTask $interactive)) $gapConfig) }
Assert-Monitor (@(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 0 -and @($script:monitorState.Gaps | Where-Object { $_.Reason -eq 'CollectorSignedOut' }).Count -eq 1) 'An interactive slot during sign-out is shown as a gap.'
$at = [DateTimeOffset]'2026-12-05T22:40:00Z'
while ($at -le [DateTimeOffset]'2026-12-06T09:30:00Z') { [void](Invoke-TestCheck $at.ToString('o') (New-TestObservation (New-TestTask $interactive)) $gapConfig); $at = $at.AddMinutes(10) }
Assert-Monitor (@(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 1) 'An interactive slot while the account was signed in is still judged missed.'

# 6. Separate sources fail and recover separately; a continuing failure only counts up.
Reset-TestMonitor
$bothFailed = New-TestRecord 'src-1' '2026-12-05T09:00:05Z' '2026-12-05T09:04:00Z' @{ Sources = @{ NVD = 'Failed'; RedHat = 'Failed'; AmazonLinux2023 = 'Success'; OracleMySQL = 'Success' }; ErrorStage = 'Source'; ExitCode = 2 }
$redHatOnly = New-TestRecord 'src-2' '2026-12-05T21:00:05Z' '2026-12-05T21:04:00Z' @{ Sources = @{ NVD = 'Success'; RedHat = 'Failed'; AmazonLinux2023 = 'Success'; OracleMySQL = 'Success' }; ErrorStage = 'Source'; ExitCode = 2 }
[void](Invoke-TestCheck '2026-12-05T08:55:00Z' (New-TestObservation (New-TestTask)))
[void](Invoke-TestCheck '2026-12-05T09:05:00Z' (New-TestObservation (New-TestTask @{ LastRunUtc = '2026-12-05T09:00:00Z' }) @($bothFailed)))
[void](Invoke-TestCheck '2026-12-05T09:10:00Z' (New-TestObservation (New-TestTask @{ LastRunUtc = '2026-12-05T09:00:00Z' }) @($bothFailed)))
Assert-Monitor (@(Get-TestTransitions 'Opened' 'SourceFailed').Count -eq 2) 'Each failed source opens its own episode once, however often the record is read.'
[void](Invoke-TestCheck '2026-12-05T21:05:00Z' (New-TestObservation (New-TestTask @{ LastRunUtc = '2026-12-05T21:00:00Z' }) @($bothFailed, $redHatOnly)))
$recovered = @(Get-TestTransitions 'Recovered' 'SourceFailed')
$redHat = @(Get-TestEpisodes 'SourceFailed' 'Open')
Assert-Monitor ($recovered.Count -eq 1 -and $recovered[0].Target -eq 'NVD') 'Only the source that succeeded recovers.'
Assert-Monitor ($redHat.Count -eq 1 -and $redHat[0].Target -eq 'RedHat' -and $redHat[0].Count -eq 2 -and @(Get-TestTransitions 'Opened' 'SourceFailed').Count -eq 2) 'The other source continues with two failures and no new alert.'

# 7. Teams: two failures, a run with nothing left to send, then a successful post.
Reset-TestMonitor
$teams1 = New-TestRecord 'teams-1' '2026-12-05T09:00:05Z' '2026-12-05T09:03:00Z' @{ TeamsStatus = 'Failed'; PendingItems = 3; ErrorStage = 'TeamsSend'; ErrorCode = 'HTTP400'; ExitCode = 2 }
$teams2 = New-TestRecord 'teams-2' '2026-12-05T21:00:05Z' '2026-12-05T21:03:00Z' @{ TeamsStatus = 'Failed'; PendingItems = 4; ErrorStage = 'TeamsSend'; ErrorCode = 'HTTP500'; ExitCode = 2 }
$teams3 = New-TestRecord 'teams-3' '2026-12-06T09:00:05Z' '2026-12-06T09:03:00Z' @{ TeamsStatus = 'NothingToSend'; PendingItems = 0 }
$teams4 = New-TestRecord 'teams-4' '2026-12-06T21:00:05Z' '2026-12-06T21:03:00Z' @{ TeamsStatus = 'Sent'; PendingItems = 0; RunAsSid = 'S-1-5-21-9999' }
$teams5 = New-TestRecord 'teams-5' '2026-12-07T09:00:05Z' '2026-12-07T09:03:00Z' @{ TeamsStatus = 'Sent'; PendingItems = 0 }
$longConfig = $config.Clone(); $longConfig.CheckIntervalMinutes = 720
[void](Invoke-TestCheck '2026-12-05T08:55:00Z' (New-TestObservation (New-TestTask)) $longConfig)
[void](Invoke-TestCheck '2026-12-05T09:05:00Z' (New-TestObservation (New-TestTask) @($teams1)) $longConfig)
[void](Invoke-TestCheck '2026-12-05T09:10:00Z' (New-TestObservation (New-TestTask) @($teams1)) $longConfig)
[void](Invoke-TestCheck '2026-12-05T21:05:00Z' (New-TestObservation (New-TestTask) @($teams1, $teams2)) $longConfig)
$teamsEpisode = @(Get-TestEpisodes 'TeamsSendFailed' 'Open')[0]
Assert-Monitor (@(Get-TestTransitions 'Opened' 'TeamsSendFailed').Count -eq 1 -and $teamsEpisode.Count -eq 2 -and $teamsEpisode.Detail.PendingItems -eq 4) 'Two send failures are one episode with two failures and the latest unsent count.'
[void](Invoke-TestCheck '2026-12-06T09:05:00Z' (New-TestObservation (New-TestTask) @($teams1, $teams2, $teams3)) $longConfig)
$teamsEpisode = @(Get-TestEpisodes 'TeamsSendFailed' 'Open')[0]
Assert-Monitor ($teamsEpisode.Status -eq 'Open' -and $teamsEpisode.DisplayState -eq 'TargetsResolvedUnverified' -and @(Get-TestTransitions 'Recovered' 'TeamsSendFailed').Count -eq 0) 'Nothing to send is "targets resolved, delivery unverified", never a recovery.'
[void](Invoke-TestCheck '2026-12-06T21:05:00Z' (New-TestObservation (New-TestTask) @($teams1, $teams2, $teams3, $teams4)) $longConfig)
Assert-Monitor (@(Get-TestTransitions 'Recovered' 'TeamsSendFailed').Count -eq 0) 'A post by another account does not prove this account can send.'
[void](Invoke-TestCheck '2026-12-07T09:05:00Z' (New-TestObservation (New-TestTask) @($teams1, $teams2, $teams3, $teams4, $teams5)) $longConfig)
Assert-Monitor (@(Get-TestTransitions 'Opened' 'TeamsSendFailed').Count -eq 1 -and @(Get-TestTransitions 'Recovered' 'TeamsSendFailed').Count -eq 1) 'A post by the same account recovers: one opening, one recovery.'
Reset-TestMonitor
$requiredConfig = $config.Clone(); $requiredConfig.TeamsRequired = $true
$unset = New-TestRecord 'unset-1' '2026-12-05T09:00:05Z' '2026-12-05T09:03:00Z' @{ TeamsStatus = 'NotConfigured'; PendingItems = $null }
[void](Invoke-TestCheck '2026-12-05T09:05:00Z' (New-TestObservation (New-TestTask) @($unset)))
Assert-Monitor (@(Get-TestTransitions 'Opened' 'TeamsNotConfigured').Count -eq 0) 'An optional Teams setting that is absent is not a failure.'
Reset-TestMonitor
[void](Invoke-TestCheck '2026-12-05T09:05:00Z' (New-TestObservation (New-TestTask) @($unset)) $requiredConfig)
Assert-Monitor (@(Get-TestTransitions 'Opened' 'TeamsNotConfigured').Count -eq 1) 'A required Teams setting that is absent is a failure.'

# Records from before monitoring began never alert.
Reset-TestMonitor
$old = New-TestRecord 'old-1' '2026-12-05T07:00:00Z' '2026-12-05T07:03:00Z' @{ TeamsStatus = 'Failed'; PendingItems = 2; ErrorStage = 'TeamsSend'; ExitCode = 2 }
[void](Invoke-TestCheck '2026-12-05T08:55:00Z' (New-TestObservation (New-TestTask) @($old)))
Assert-Monitor ($script:allTransitions.Count -eq 0) 'History before the monitor start must not alert.'

# 8. A disabled task is one episode; its slots are not judged; judging resumes after re-enabling.
Reset-TestMonitor
$disabled = New-TestTask @{ Enabled = $false }
$at = [DateTimeOffset]'2026-12-05T08:55:00Z'
while ($at -le [DateTimeOffset]'2026-12-05T22:00:00Z') { [void](Invoke-TestCheck $at.ToString('o') (New-TestObservation $disabled)); $at = $at.AddMinutes(10) }
Assert-Monitor (@(Get-TestTransitions 'Opened' 'TaskDisabled').Count -eq 1 -and @(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 0) 'A disabled task alerts once and its slots are not reported as missed.'
while ($at -le [DateTimeOffset]'2026-12-06T09:20:00Z') { [void](Invoke-TestCheck $at.ToString('o') (New-TestObservation (New-TestTask))); $at = $at.AddMinutes(10) }
Assert-Monitor (@(Get-TestTransitions 'Recovered' 'TaskDisabled').Count -eq 1 -and @(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 0) 'Re-enabling recovers; the 21:00 slot during the disabled period is not judged.'
while ($at -le [DateTimeOffset]'2026-12-06T09:40:00Z') { [void](Invoke-TestCheck $at.ToString('o') (New-TestObservation (New-TestTask))); $at = $at.AddMinutes(10) }
Assert-Monitor (@(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 1) 'The first slot after re-enabling is judged.'

# A task whose arguments are not the registered form is a mismatch, not a missed run per slot.
Reset-TestMonitor
$at = [DateTimeOffset]'2026-12-05T08:55:00Z'
while ($at -le [DateTimeOffset]'2026-12-05T10:00:00Z') { [void](Invoke-TestCheck $at.ToString('o') (New-TestObservation (New-TestTask @{ ScheduledTaskPath = $null; Issues = @('UnexpectedActionArguments') }))); $at = $at.AddMinutes(5) }
Assert-Monitor (@(Get-TestTransitions 'Opened' 'TaskMismatch').Count -eq 1 -and @(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 0) 'Unexpected task arguments are reported once as a mismatch, not as missed runs.'

# 9. The same inputs give the same ids: a retried check never issues new episode ids.
Reset-TestMonitor
[void](Invoke-TestCheck '2026-12-05T08:55:00Z' (New-TestObservation (New-TestTask)))
$before = $script:monitorState
$first = Get-CWMonitorTransitions -Config $config -State $before -Observation (New-TestObservation (New-TestTask) @($teams1)) -NowUtc ([DateTimeOffset]'2026-12-05T09:05:00Z')
$retry = Get-CWMonitorTransitions -Config $config -State $before -Observation (New-TestObservation (New-TestTask) @($teams1)) -NowUtc ([DateTimeOffset]'2026-12-05T09:06:00Z')
Assert-Monitor (@($first.Transitions).Count -eq 1 -and $first.Transitions[0].EpisodeId -eq $retry.Transitions[0].EpisodeId) 'A retried check must produce the same episode id.'
Assert-Monitor (@($before.Episodes).Count -eq 0) 'The caller state must stay unchanged until it is saved.'

# 11. While nobody watched, the 09:00 run stopped after its start record and the 21:00 run
#     succeeded. One check after sign-in reads both and ends where five-minute checks end.
function Get-TestFinalState {
    $open = @($script:monitorState.Episodes | Where-Object { $_.Status -eq 'Open' } | ForEach-Object { $_.Kind + '/' + $_.Target } | Sort-Object)
    $closed = @($script:monitorState.Episodes | Where-Object { $_.Status -ne 'Open' } | ForEach-Object { $_.Kind + '/' + $_.Target + '/' + $_.Status } | Sort-Object)
    return (($open -join ',') + '|' + ($closed -join ','))
}
$stoppedRun = New-TestRecord 'away-0900' '2026-12-05T09:00:05Z' $null
$eveningStart = New-TestRecord 'away-2100' '2026-12-05T21:00:05Z' $null
$eveningRun = New-TestRecord 'away-2100' '2026-12-05T21:00:05Z' '2026-12-05T21:04:00Z'
Reset-TestMonitor
[void](Invoke-TestCheck '2026-12-05T08:55:00Z' (New-TestObservation (New-TestTask)))
$signIn = Invoke-TestCheck '2026-12-05T22:00:00Z' (New-TestObservation (New-TestTask @{ LastRunUtc = '2026-12-05T21:00:00Z' }) @($stoppedRun, $eveningRun))
$interruption = @(Get-TestEpisodes 'RunInterrupted')
Assert-Monitor ($signIn.IsResume -and @(Get-TestTransitions 'Opened' 'RunInterrupted').Count -eq 1 -and @(Get-TestTransitions 'Recovered' 'RunInterrupted').Count -eq 1) 'The stopped run and the later success are both applied, in the order they happened.'
Assert-Monitor (@($script:monitorState.Episodes | Where-Object { $_.Status -eq 'Open' }).Count -eq 0) 'Nothing is left continuing after the later run succeeded.'
Assert-Monitor ($interruption.Count -eq 1 -and $interruption[0].Detail.Reason -eq 'Superseded' -and $interruption[0].OpenedUtc -eq ([DateTimeOffset]'2026-12-05T09:00:05Z').ToString('o') -and $interruption[0].Detail.EstablishedUtc -eq ([DateTimeOffset]'2026-12-05T21:00:05Z').ToString('o') -and $interruption[0].Detail.DetectedUtc -eq ([DateTimeOffset]'2026-12-05T22:00:00Z').ToString('o')) 'The interruption starts with the stopped run and keeps when its end became certain and when it was found apart.'
$awayAlerts = @(New-CWMonitorAlerts -Result $signIn -NowUtc ([DateTimeOffset]'2026-12-05T22:00:00Z'))
Assert-Monitor ($awayAlerts.Count -eq 1 -and $awayAlerts[0].Kind -eq 'AwaySummary' -and $awayAlerts[0].Title -like '*離席中の障害と復旧 1件') ('One absence summary is shown: ' + (@($awayAlerts | ForEach-Object { $_.Title }) -join ' | '))
$transitionCount = $script:allTransitions.Count
[void](Invoke-TestCheck '2026-12-05T22:05:00Z' (New-TestObservation (New-TestTask @{ LastRunUtc = '2026-12-05T21:00:00Z' }) @($stoppedRun, $eveningRun)))
Assert-Monitor ($script:allTransitions.Count -eq $transitionCount) 'The next five-minute check adds nothing.'
$readOnce = Get-TestFinalState
Reset-TestMonitor
$at = [DateTimeOffset]'2026-12-05T08:55:00Z'
while ($at -le [DateTimeOffset]'2026-12-05T22:05:00Z') {
    $observation = if ($at -lt [DateTimeOffset]'2026-12-05T09:00:00Z') { New-TestObservation (New-TestTask) }
        elseif ($at -lt [DateTimeOffset]'2026-12-05T09:20:00Z') { New-TestObservation (New-TestTask @{ Running = $true; LastRunUtc = '2026-12-05T09:00:00Z' }) @($stoppedRun) }
        elseif ($at -lt [DateTimeOffset]'2026-12-05T21:00:00Z') { New-TestObservation (New-TestTask @{ LastRunUtc = '2026-12-05T09:00:00Z'; LastTaskResult = 267014 }) @($stoppedRun) }
        elseif ($at -lt [DateTimeOffset]'2026-12-05T21:04:00Z') { New-TestObservation (New-TestTask @{ Running = $true; LastRunUtc = '2026-12-05T21:00:00Z' }) @($stoppedRun, $eveningStart) }
        else { New-TestObservation (New-TestTask @{ LastRunUtc = '2026-12-05T21:00:00Z' }) @($stoppedRun, $eveningRun) }
    [void](Invoke-TestCheck $at.ToString('o') $observation)
    $at = $at.AddMinutes(5)
}
Assert-Monitor ((Get-TestFinalState) -eq $readOnce) ('Checks every five minutes and one late check end in the same state: ' + (Get-TestFinalState) + ' vs ' + $readOnce)

# 12. The record of the run that just ended cannot be read: the monitor says it cannot
#     judge, guesses no interruption, and applies the repaired record once.
Reset-TestMonitor
$heldStart = New-TestRecord 'held-1' '2026-12-05T09:00:05Z' $null
$endedTask = New-TestTask @{ LastRunUtc = '2026-12-05T09:00:00Z' }
[void](Invoke-TestCheck '2026-12-05T08:55:00Z' (New-TestObservation (New-TestTask)))
[void](Invoke-TestCheck '2026-12-05T09:05:00Z' (New-TestObservation (New-TestTask @{ Running = $true; LastRunUtc = '2026-12-05T09:00:00Z' }) @($heldStart)))
$damagedRecord = New-TestObservation $endedTask -Corrupt @('held-1.json')
$damagedRecord.HeldRecords = @(@{ Name = 'held-1.json'; LastWriteUtc = '2026-12-05T09:08:00Z' })
foreach ($at in @('09:10', '09:20', '09:30', '09:40')) { [void](Invoke-TestCheck ('2026-12-05T' + $at + ':00Z') $damagedRecord) }
Assert-Monitor (@(Get-TestTransitions 'Opened' 'MonitorUnavailable').Count -eq 1 -and @(Get-TestEpisodes 'MonitorUnavailable' 'Open')[0].Target -eq 'Records') 'A damaged final record makes the monitor unavailable.'
Assert-Monitor (@(Get-TestTransitions 'Opened' 'RunInterrupted').Count -eq 0 -and @(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 0) 'No interruption or missed run is guessed while the record cannot be read.'
$repaired = New-TestRecord 'held-1' '2026-12-05T09:00:05Z' '2026-12-05T09:08:00Z' @{ TeamsStatus = 'Failed'; PendingItems = 2; ErrorStage = 'TeamsSend'; ErrorCode = 'HTTP500'; ExitCode = 2 }
foreach ($at in @('09:45', '09:50')) { [void](Invoke-TestCheck ('2026-12-05T' + $at + ':00Z') (New-TestObservation $endedTask @($repaired))) }
Assert-Monitor (@(Get-TestTransitions 'Opened' 'TeamsSendFailed').Count -eq 1 -and @(Get-TestTransitions 'Recovered' 'MonitorUnavailable').Count -eq 1) 'The repaired record is applied once and the monitor can judge again.'
Assert-Monitor (@(Get-TestTransitions 'Opened' 'RunInterrupted').Count -eq 0 -and @(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 0) 'The repaired run is not reported as interrupted or missed.'
# The 09:00 record is damaged and found only after the 21:00 run: the 09:00 slot waits for
# it. A damaged file written before the slot cannot be its record and holds nothing.
foreach ($case in @(@{ Written = '2026-12-05T09:01:00Z'; Missed = 0 }, @{ Written = '2026-12-04T09:00:00Z'; Missed = 1 })) {
    Reset-TestMonitor
    [void](Invoke-TestCheck '2026-12-05T08:55:00Z' (New-TestObservation (New-TestTask)))
    $lateTask = New-TestTask @{ LastRunUtc = '2026-12-05T21:00:00Z' }
    $hidden = New-TestObservation $lateTask @($eveningRun) -Corrupt @('morning.json')
    $hidden.HeldRecords = @(@{ Name = 'morning.json'; LastWriteUtc = $case.Written })
    foreach ($at in @('21:10', '21:20', '21:30', '21:40', '21:45')) { [void](Invoke-TestCheck ('2026-12-05T' + $at + ':00Z') $hidden) }
    Assert-Monitor (@(Get-TestTransitions 'Opened' 'MissedRun').Count -eq $case.Missed) ('A damaged record written at ' + $case.Written + ' must decide whether the 09:00 slot waits.')
}
# Once repaired, the held 09:00 record fills its slot and the monitor can judge again.
Reset-TestMonitor
[void](Invoke-TestCheck '2026-12-05T08:55:00Z' (New-TestObservation (New-TestTask)))
$hidden.HeldRecords = @(@{ Name = 'morning.json'; LastWriteUtc = '2026-12-05T09:01:00Z' })
foreach ($at in @('21:10', '21:20', '21:30', '21:40', '21:45')) { [void](Invoke-TestCheck ('2026-12-05T' + $at + ':00Z') $hidden) }
[void](Invoke-TestCheck '2026-12-05T21:50:00Z' (New-TestObservation $lateTask @((New-TestRecord 'morning' '2026-12-05T09:00:05Z' '2026-12-05T09:04:00Z'), $eveningRun)))
Assert-Monitor (@(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 0 -and @(Get-TestTransitions 'Recovered' 'MonitorUnavailable').Count -eq 1) 'The repaired 09:00 record fills its slot.'

# 13. A Teams failure recovers only through the same account and webhook setting.
$teamsFailA = New-TestRecord 'tm-1' '2026-12-05T09:00:05Z' '2026-12-05T09:03:00Z' @{ TeamsStatus = 'Failed'; PendingItems = 1; ErrorStage = 'TeamsSend'; ErrorCode = 'HTTP404'; ExitCode = 2; TeamsSettingId = 'sha256:aaaaaaaaaaaaaaaa' }
$sentToB = New-TestRecord 'tm-2' '2026-12-05T21:00:05Z' '2026-12-05T21:03:00Z' @{ TeamsSettingId = 'sha256:bbbbbbbbbbbbbbbb' }
$sentToA = New-TestRecord 'tm-2' '2026-12-05T21:00:05Z' '2026-12-05T21:03:00Z' @{ TeamsSettingId = 'sha256:aaaaaaaaaaaaaaaa' }
function Invoke-TeamsCase {
    param([object[]]$Later)
    Reset-TestMonitor
    [void](Invoke-TestCheck '2026-12-05T08:55:00Z' (New-TestObservation (New-TestTask)) $longConfig)
    [void](Invoke-TestCheck '2026-12-05T09:05:00Z' (New-TestObservation (New-TestTask) @($Later[0])) $longConfig)
    return (Invoke-TestCheck '2026-12-05T21:05:00Z' (New-TestObservation (New-TestTask) $Later) $longConfig)
}
$changed = Invoke-TeamsCase @($teamsFailA, $sentToB)
$teamsEpisode = @(Get-TestEpisodes 'TeamsSendFailed')[0]
$changedAlerts = @(New-CWMonitorAlerts -Result $changed -NowUtc ([DateTimeOffset]'2026-12-05T21:05:00Z'))
Assert-Monitor (@(Get-TestTransitions 'Recovered' 'TeamsSendFailed').Count -eq 0 -and @(Get-TestTransitions 'Resolved' 'TeamsSendFailed').Count -eq 1 -and $teamsEpisode.Status -eq 'Resolved' -and $teamsEpisode.Outcome -eq 'SettingChanged') 'A post through another webhook resolves the failure as a webhook change, not as a recovery.'
Assert-Monitor ($changedAlerts.Count -eq 1 -and $changedAlerts[0].Title -eq 'Critical Watch — Teams送信先の変更' -and $changedAlerts[0].Lines[0] -like '*元の送信先に届くかは確認していません*') 'The change is told as such.'
[void](Invoke-TeamsCase @($teamsFailA, $sentToA))
Assert-Monitor (@(Get-TestTransitions 'Recovered' 'TeamsSendFailed').Count -eq 1 -and @(Get-TestTransitions 'Resolved' 'TeamsSendFailed').Count -eq 0) 'A post through the same webhook by the same account is one recovery.'
$noSid = $teamsFailA.Clone(); $noSid.RunAsSid = $null
[void](Invoke-TeamsCase @($noSid, $sentToA))
Assert-Monitor (@(Get-TestTransitions 'Recovered' 'TeamsSendFailed').Count -eq 0 -and @(Get-TestEpisodes 'TeamsSendFailed' 'Open')[0].DisplayState -eq 'SentUnmatched') 'A failure without an account cannot be matched and stays open.'
$unreadable = $teamsFailA.Clone(); $unreadable.TeamsSettingId = $null; $unreadable.ErrorStage = 'WebhookRead'; $unreadable.ErrorCode = 'WebhookUnreadable'
[void](Invoke-TeamsCase @($unreadable, $sentToB))
Assert-Monitor (@(Get-TestTransitions 'Recovered' 'TeamsSendFailed').Count -eq 1) 'An unreadable saved webhook recovers when the same account posts again.'

# 10. A scheduler snapshot is reduced with the collector task assessment.
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$snapshotTask = [pscustomobject]@{
    TaskPath = '\'; TaskName = 'CriticalWatch'; State = 'Ready'
    Principal = [pscustomobject]@{ UserId = $identity.Name; LogonType = 'Interactive'; RunLevel = 'Limited' }
    Settings = [pscustomobject]@{ Enabled = $true; StartWhenAvailable = $true; MultipleInstances = 'IgnoreNew'; ExecutionTimeLimit = 'PT6H'; WakeToRun = $false; DisallowStartIfOnBatteries = $false; StopIfGoingOnBatteries = $false; RunOnlyIfIdle = $false; RunOnlyIfNetworkAvailable = $false }
    Triggers = @(foreach ($time in @('10:00', '12:00', '17:00')) { [pscustomobject]@{ CimClass = [pscustomobject]@{ CimClassName = 'MSFT_TaskWeeklyTrigger' }; Enabled = $true; DaysOfWeek = 62; WeeksInterval = 1; StartBoundary = ('2026-12-07T' + $time + ':00'); EndBoundary = ''; RandomDelay = $null; Repetition = [pscustomobject]@{ Interval = ''; Duration = '' } } })
    Actions = @([pscustomobject]@{ Execute = (Join-Path $PSHOME 'pwsh.exe'); WorkingDirectory = 'C:\Critical Watch'; Arguments = (New-CWTaskArguments -CollectorPath 'C:\Critical Watch\Collect-Critical.ps1' -OutputDirectory 'C:\Critical Watch\data' -ScheduledTaskPath '\CriticalWatch') })
}
$snapshotConfig = $config.Clone(); $snapshotConfig.CollectorPath = 'C:\Critical Watch\Collect-Critical.ps1'; $snapshotConfig.ReceiverSid = $identity.User.Value
$observed = ConvertTo-CWMonitorTaskObservation -Snapshot @{ Status = 'Present'; Task = $snapshotTask; Enabled = $true; Running = $false; LastRunUtc = $null; LastTaskResult = 0 } -Config $snapshotConfig
$observedSchedule = (@($observed.Schedule | ForEach-Object { $_.StartLocal + '/' + $_.DaysOfWeek }) -join ',')
Assert-Monitor (@($observed.Issues) -notcontains 'UnexpectedActionArguments' -and @($observed.Issues) -notcontains 'WrongSchedule' -and $observed.ScheduledTaskPath -eq '\CriticalWatch' -and
    $observedSchedule -eq '2026-12-07T10:00:00/62,2026-12-07T12:00:00/62,2026-12-07T17:00:00/62' -and $observed.TimeZoneId -eq [TimeZoneInfo]::Local.Id) 'The monitor reads the task path and the weekday triggers in local time from the registered task.'
Assert-Monitor ($observed.CollectorIsMonitorUser -and $observed.LogonType -eq 'Interactive') 'The collector account is compared with the receiving user by SID.'

# 11. Weekdays at 10:00, 12:00 and 17:00: after Friday 17:00 the next slot is Monday 10:00.
#     The weekend raises nothing; a Monday 10:00 that does not start is reported as missed.
Reset-TestMonitor
$weekConfig = $config.Clone(); $weekConfig.MonitorStartUtc = '2026-12-04T09:50:00Z'; $weekConfig.CheckIntervalMinutes = 60
$weekdays = @{ Schedule = @(foreach ($time in @('10:00', '12:00', '17:00')) { @{ StartLocal = ('2026-12-04T' + $time + ':00'); DaysOfWeek = 62 } }) }
$friday = @(foreach ($hour in @('10', '12', '17')) { New-TestRecord ('fri-' + $hour) ('2026-12-04T' + $hour + ':00:20Z') ('2026-12-04T' + $hour + ':05:00Z') })
$at = [DateTimeOffset]'2026-12-04T09:50:00Z'
while ($at -le [DateTimeOffset]'2026-12-07T10:20:00Z') {
    $seen = @($friday | Where-Object { [DateTimeOffset]$_.FinishedUtc -le $at })
    [void](Invoke-TestCheck $at.ToString('o') (New-TestObservation (New-TestTask $weekdays) $seen) $weekConfig)
    $at = $at.AddMinutes(30)
}
Assert-Monitor (@(Get-TestTransitions 'Opened' 'MissedRun').Count -eq 0) 'Friday starts fill their slots, the weekend has none, and Monday 10:00 is still within its grace at 10:20.'
[void](Invoke-TestCheck '2026-12-07T10:50:00Z' (New-TestObservation (New-TestTask $weekdays) $friday) $weekConfig)
$opened = @(Get-TestTransitions 'Opened' 'MissedRun')
Assert-Monitor ($opened.Count -eq 1 -and $opened[0].Detail.SlotUtc -eq ([DateTimeOffset]'2026-12-07T10:00:00Z').ToString('o')) 'A Monday 10:00 that did not start is reported after its grace as that slot.'

Write-Host 'PASS: batch monitor first missed run at 30 minutes, manual and late runs, forced stops, launches without records, user-triggered starts, access problems, resume grace, interactive sign-out, per-source recovery, Teams failure and recovery rules, webhook changes, disabled and mismatched tasks, stable ids, one late reading after an absence, damaged records held until repaired, weekday schedule over a weekend'
