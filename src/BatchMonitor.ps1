# Batch monitor. Decides failures and recoveries of the scheduled collection from facts
# gathered elsewhere: the task configuration, scheduler evidence and the operations
# records in <output>\operations. CVE notifications are the decisions each collection
# saved in <output>\runs\<id>\notices.json; the monitor only delivers them, once per run
# (Processed 'Vulnerabilities|<run id>'). Get-CWMonitorTransitions is pure; it never reads the
# clock, files or the scheduler, and never shows a notification. Invoke-CWBatchMonitor
# saves the outcome and the planned notifications before handing anything to Windows.

. (Join-Path $PSScriptRoot 'Operations.ps1')

function Get-CWMonitorHash {
    param([string]$Text, [int]$Length = 16)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $bytes = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)) }
    finally { $sha.Dispose() }
    return ((($bytes | ForEach-Object { $_.ToString('x2') }) -join '').Substring(0, $Length))
}

function Get-CWMonitorSettingId {
    # One monitor setting per host, collector task and output directory.
    param([Parameter(Mandatory = $true)][string]$TaskPath, [Parameter(Mandatory = $true)][string]$OutputDirectory, [string]$ComputerName = [Environment]::MachineName)
    $task = '\' + $TaskPath.Trim().TrimStart('\')
    $output = [IO.Path]::GetFullPath($OutputDirectory).TrimEnd('\')
    return (Get-CWMonitorHash ($ComputerName + '|' + $task + '|' + $output).ToUpperInvariant())
}

function Get-CWMonitorRoot {
    # The override lets tests keep their ledgers out of the real profile.
    $override = [Environment]::GetEnvironmentVariable('CRITICAL_WATCH_MONITOR_ROOT')
    if (-not [string]::IsNullOrWhiteSpace($override)) { return $override }
    $base = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
    return (Join-Path (Join-Path $base 'CriticalWatch') 'monitor')
}

function ConvertTo-CWMonitorTime {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [DateTimeOffset]) { return $Value.ToUniversalTime() }
    if ($Value -is [DateTime]) { return ([DateTimeOffset]$Value).ToUniversalTime() }
    $text = [string]$Value
    if ([string]::IsNullOrWhiteSpace($text)) { return $null }
    $parsed = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParse($text, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) { return $parsed.ToUniversalTime() }
    return $null
}

function Get-CWMonitorTimings {
    param([Collections.IDictionary]$Config)
    # Grace and interval are proposed values (design); the run limit follows the
    # collector task's PT6H execution limit plus one monitor period.
    $timing = @{ GraceMinutes = 30; CheckIntervalMinutes = 5; MaxRunMinutes = 365; EarlyStartMinutes = 2 }
    foreach ($name in @($timing.Keys)) {
        if ($null -ne $Config -and $Config.Contains($name) -and $null -ne $Config[$name]) { $timing[$name] = [int]$Config[$name] }
    }
    $timing.CoverageToleranceMinutes = 2 * $timing.CheckIntervalMinutes + 2
    return $timing
}

function Add-CWMonitorDefaults {
    # Strict mode rejects a missing key read with dot notation, so every input the
    # monitor judges is completed with neutral values first. Inputs come from files
    # and the scheduler, and a partial one must not stop the monitor.
    param($Value, [Parameter(Mandatory = $true)][hashtable]$Defaults)
    $result = @{}
    foreach ($key in $Defaults.Keys) { $result[$key] = $Defaults[$key] }
    if ($Value -is [Collections.IDictionary]) { foreach ($key in $Value.Keys) { $result[[string]$key] = $Value[$key] } }
    return $result
}

function Get-CWMonitorInputDefaults {
    param([ValidateSet('Config', 'Observation', 'Task', 'Record')][string]$Kind)
    switch ($Kind) {
        'Config' { return @{ SettingId = $null; TaskPath = $null; CollectorPath = $null; OutputDirectory = $null; TeamsRequired = $false; MonitorStartUtc = $null; ReceiverSid = $null } }
        'Observation' { return @{ Task = $null; Records = @(); RecordsStatus = 'Error'; LaunchEvidence = @(); CorruptRecords = @(); HeldRecords = @(); Notices = @(); NoticesStatus = 'Ok'; CorruptNotices = @() } }
        'Task' {
            return @{
                Status = 'Error'; ErrorCode = $null; Enabled = $false; Running = $false; LogonType = $null; CollectorIsMonitorUser = $false
                Schedule = @(); TimeZoneId = $null; ScheduledTaskPath = $null; OutputDirectory = $null
                LastRunUtc = $null; LastTaskResult = $null; Issues = @()
            }
        }
        'Record' {
            return @{
                SchemaVersion = $null; AttemptId = $null; RunId = $null; TaskPath = $null; Origin = $null; RunAsSid = $null
                StartedUtc = $null; FinishedUtc = $null; Phase = $null; Sources = @{}; CollectionStatus = $null; OutputStatus = $null; OutputFailures = @()
                TeamsStatus = $null; TeamsSettingId = $null; TeamsErrorCode = $null; PendingItems = $null; ErrorStage = $null; ErrorCode = $null; ExitCode = $null
                RecordFailures = @()
            }
        }
    }
}

function Get-CWMonitorHeldRecords {
    # Record files that exist but could not be read (damaged, or held open). Any of
    # them may hold the start or the result of a run, so judgments that rest on a record
    # being absent wait for them. A damaged file named only in CorruptRecords has no
    # known write time and holds every such judgment.
    param([Collections.IDictionary]$Observation)
    $held = @{}
    foreach ($item in @($Observation.HeldRecords | Where-Object { $_ -is [Collections.IDictionary] })) {
        $name = [string]$item['Name']
        if ($name) { $held[$name.ToLowerInvariant()] = @{ AttemptId = (Get-CWOperationAttemptId $name); LastWriteUtc = (ConvertTo-CWMonitorTime $item['LastWriteUtc']) } }
    }
    foreach ($name in @($Observation.CorruptRecords | Where-Object { $_ } | ForEach-Object { [string]$_ })) {
        if (-not $held.ContainsKey($name.ToLowerInvariant())) { $held[$name.ToLowerInvariant()] = @{ AttemptId = (Get-CWOperationAttemptId $name); LastWriteUtc = $null } }
    }
    return @($held.Values)
}

function Test-CWMonitorHeld {
    # True when an unreadable record may describe a run that started at or after SinceUtc:
    # a record file is written when its run starts, so an older file cannot be it.
    param([object[]]$Held, [DateTimeOffset]$SinceUtc)
    foreach ($item in @($Held)) {
        if ($null -eq $item.LastWriteUtc -or $item.LastWriteUtc -ge $SinceUtc) { return $true }
    }
    return $false
}

function Get-CWMonitorGapDefaults {
    # Coverage gaps carry a period, slot gaps a slot and a reason; both keep every key.
    return @{ Kind = $null; Reason = $null; SlotUtc = $null; FromUtc = $null; ToUtc = $null; ResumedUtc = $null }
}

function Add-CWMonitorGap {
    param([hashtable]$State, [hashtable]$Gap)
    $State.Gaps = @(@($State.Gaps) + (Add-CWMonitorDefaults $Gap (Get-CWMonitorGapDefaults)) | Select-Object -Last 30)
}

function New-CWMonitorState {
    return @{
        SchemaVersion = 1; LastCheckUtc = $null; Coverage = @(); SlotCursorUtc = $null; TaskHealthySinceUtc = $null
        Processed = @{}; OpenAttempts = @{}; LaunchesSeen = @{}; Episodes = @(); Gaps = @()
    }
}

function Find-CWOpenEpisode {
    param($Context, [string]$Kind, [string]$Target)
    foreach ($episode in @($Context.State.Episodes)) {
        if ($episode.Status -eq 'Open' -and $episode.Kind -eq $Kind -and $episode.Target -eq $Target) { return $episode }
    }
    return $null
}

function New-CWMonitorEpisodeEntry {
    # The id depends only on facts, so a retried check issues the same id.
    param($Context, [string]$Kind, [string]$Target, [DateTimeOffset]$EventUtc, [Collections.IDictionary]$Detail, [string]$CountKey)
    $eventText = $EventUtc.ToString('o')
    $id = 'e' + (Get-CWMonitorHash ($Context.SettingId + '|' + $Kind + '|' + $Target + '|' + $eventText + '|' + $CountKey))
    $keys = @()
    if ($CountKey) { $keys = @($CountKey) }
    return @{
        EpisodeId = $id; Kind = $Kind; Target = $Target; Status = 'Open'; OpenedUtc = $eventText; LastSeenUtc = $eventText
        RecoveredUtc = $null; Count = 1; CountKeys = $keys; Detail = $Detail; RecoveryDetail = $null; DisplayState = $null; Outcome = $null
    }
}

function Add-CWMonitorEpisodeCount {
    # CountKey (an attempt or a slot) counts each failure once however often the same
    # record is read.
    param([Collections.IDictionary]$Episode, [string]$CountKey)
    if (-not $CountKey -or @($Episode.CountKeys) -contains $CountKey) { return }
    $Episode.Count = [int]$Episode.Count + 1
    $Episode.CountKeys = @(@($Episode.CountKeys) + $CountKey | Select-Object -Last 50)
}

function Open-CWMonitorEpisode {
    # A continuing failure only updates its last time and count; it never adds a
    # transition.
    param($Context, [string]$Kind, [string]$Target, [DateTimeOffset]$EventUtc, [Collections.IDictionary]$Detail, [string]$CountKey)
    $eventText = $EventUtc.ToString('o')
    $episode = Find-CWOpenEpisode $Context $Kind $Target
    if ($null -ne $episode) {
        Add-CWMonitorEpisodeCount $episode $CountKey
        $lastSeen = ConvertTo-CWMonitorTime $episode.LastSeenUtc
        if ($null -eq $lastSeen -or $lastSeen -lt $EventUtc) { $episode.LastSeenUtc = $eventText }
        if ($null -ne $Detail) { $episode.Detail = $Detail }
        return
    }
    $entry = New-CWMonitorEpisodeEntry $Context $Kind $Target $EventUtc $Detail $CountKey
    $Context.State.Episodes = @(@($Context.State.Episodes) + $entry)
    $Context.Transitions.Add(@{ Type = 'Opened'; EpisodeId = $entry.EpisodeId; Kind = $Kind; Target = $Target; EventUtc = $eventText; OpenedUtc = $eventText; Detail = $Detail })
}

function Close-CWMonitorEpisode {
    # Silent closes a superseded episode (for example a disabled task that was then
    # deleted) without announcing a recovery. Outcome closes it as resolved without
    # proof of recovery (for example a Teams post that worked through another webhook).
    param($Context, [string]$Kind, [string]$Target, [DateTimeOffset]$EventUtc, [Collections.IDictionary]$Detail, [switch]$Silent, [string]$Outcome)
    $episode = Find-CWOpenEpisode $Context $Kind $Target
    if ($null -eq $episode) { return }
    $opened = ConvertTo-CWMonitorTime $episode.OpenedUtc
    if ($null -ne $opened -and $EventUtc -lt $opened) { $EventUtc = $opened }
    $episode.RecoveredUtc = $EventUtc.ToString('o')
    $episode.RecoveryDetail = $Detail
    if ($Silent) { $episode.Status = 'Superseded'; return }
    $type = 'Recovered'
    if ($Outcome) { $type = 'Resolved'; $episode.Outcome = $Outcome }
    $episode.Status = $type
    $Context.Transitions.Add(@{ Type = $type; EpisodeId = $episode.EpisodeId; Kind = $Kind; Target = $Target; EventUtc = $episode.RecoveredUtc; OpenedUtc = $episode.OpenedUtc; Detail = $Detail; Outcome = $Outcome })
}

function Set-CWMonitorInterrupted {
    # The moment a run stopped is never recorded. The episode starts when the run
    # started; EstablishedUtc says from when its end is certain and DetectedUtc when
    # this monitor found out, so a run judged after an absence keeps its real order.
    param($Context, [string]$AttemptId, [DateTimeOffset]$StartedUtc, [string]$Reason, [DateTimeOffset]$EstablishedUtc, [DateTimeOffset]$NowUtc, $LastTaskResult)
    $Context.State.OpenAttempts.Remove($AttemptId)
    $Context.State.Processed[$AttemptId + '|Interrupted'] = $NowUtc.ToString('o')
    $detail = @{
        AttemptId = $AttemptId; StartedUtc = $StartedUtc.ToString('o'); Reason = $Reason; LastTaskResult = $LastTaskResult
        EstablishedUtc = $EstablishedUtc.ToString('o'); DetectedUtc = $NowUtc.ToString('o')
    }
    Open-CWMonitorEpisode $Context 'RunInterrupted' 'Collector' $StartedUtc $detail $AttemptId
}

function Get-CWTeamsRecoveryMatch {
    # A Teams failure recovers only by a post from the account it began with (its own
    # saved webhook) to the webhook setting it began with. Missing values on either side
    # never count as equal. A failure that could not read the saved webhook has no
    # setting id; a post by the same account then proves that its saved webhook is
    # readable and works. Any other failure without a setting id cannot be matched.
    param($Failure, [Collections.IDictionary]$Record)
    $first = $Failure.FirstFailure
    $failedSid = [string]$first.RunAsSid
    $sentSid = [string]$Record['RunAsSid']
    $sentSetting = [string]$Record['TeamsSettingId']
    if (-not $failedSid -or -not $sentSid -or -not $sentSetting) { return 'Unmatched' }
    if ($failedSid -ne $sentSid) { return 'OtherAccount' }
    $failedSetting = [string]$first.SettingId
    if ($failedSetting) {
        if ($failedSetting -eq $sentSetting) { return 'Recovered' }
        return 'SettingChanged'
    }
    if ([string]$first.TeamsErrorCode -eq 'WebhookUnreadable' -or [string]$first.ErrorStage -eq 'WebhookRead') { return 'Recovered' }
    return 'Unmatched'
}

function Get-CWMonitorRecordTime {
    # The time a final record's facts are placed at: its end, else its start.
    param([Collections.IDictionary]$Record)
    $at = ConvertTo-CWMonitorTime $Record['FinishedUtc']
    if ($null -eq $at) { $at = ConvertTo-CWMonitorTime $Record['StartedUtc'] }
    return $at
}

function New-CWMonitorEffect {
    param([string]$Kind, [string]$Target, [string]$Type, [Collections.IDictionary]$Detail, [string]$CountKey, [string[]]$Except = @(), [string]$State)
    return @{ Kind = $Kind; Target = $Target; Type = $Type; Detail = $Detail; CountKey = $CountKey; Except = @($Except); State = $State }
}

function Get-CWMonitorRecordEffects {
    # What one final record says, in the order it is applied. Open is a failure, Close a
    # success, Settle ends an earlier unfinished run, CloseOthers is a success for every
    # target of its kind but Except, Teams is a post that is matched with the failure, and
    # Display changes only the state shown in the list.
    param([Collections.IDictionary]$Record, [Collections.IDictionary]$Config)
    $id = [string]$Record.AttemptId
    $at = Get-CWMonitorRecordTime $Record
    $base = @{ AttemptId = $id; StartedUtc = [string]$Record.StartedUtc; FinishedUtc = $at.ToString('o'); ExitCode = $Record.ExitCode }
    $effects = New-Object 'Collections.Generic.List[object]'
    # Any final record of a later scheduled run settles an earlier unfinished one.
    $effects.Add((New-CWMonitorEffect -Kind 'RunInterrupted' -Target 'Collector' -Type 'Settle' -Detail $base))
    $recordEffect = if (@($Record.RecordFailures | Where-Object { $_ }).Count -gt 0) { 'Open' } else { 'Close' }
    $effects.Add((New-CWMonitorEffect -Kind 'OperationWriteFailed' -Target 'Collector' -Type $recordEffect -Detail $base -CountKey $id))
    $collected = [string]$Record.ErrorStage -ne 'Collect'
    if (-not $collected) {
        $detail = $base.Clone(); $detail.ErrorCode = [string]$Record.ErrorCode
        $effects.Add((New-CWMonitorEffect -Kind 'CollectionAborted' -Target 'Collector' -Type 'Open' -Detail $detail -CountKey $id))
    }
    else {
        $effects.Add((New-CWMonitorEffect -Kind 'CollectionAborted' -Target 'Collector' -Type 'Close' -Detail $base))
        $sources = $Record.Sources
        if ($sources -is [Collections.IDictionary]) {
            foreach ($name in @($sources.Keys | Sort-Object)) {
                switch ([string]$sources[$name]) {
                    'Failed' { $effects.Add((New-CWMonitorEffect -Kind 'SourceFailed' -Target ([string]$name) -Type 'Open' -Detail $base -CountKey $id)) }
                    'Success' { $effects.Add((New-CWMonitorEffect -Kind 'SourceFailed' -Target ([string]$name) -Type 'Close' -Detail $base)) }
                }
            }
        }
        $outputFailures = @($Record.OutputFailures | Where-Object { $_ } | ForEach-Object { [string]$_ })
        foreach ($name in $outputFailures) { $effects.Add((New-CWMonitorEffect -Kind 'OutputFailed' -Target $name -Type 'Open' -Detail $base -CountKey $id)) }
        if ([string]$Record.OutputStatus -in @('Success', 'Partial')) { $effects.Add((New-CWMonitorEffect -Kind 'OutputFailed' -Target '' -Type 'CloseOthers' -Detail $base -Except $outputFailures)) }
    }

    $teams = $base.Clone()
    foreach ($name in @('ErrorStage', 'ErrorCode', 'PendingItems', 'RunAsSid', 'TeamsErrorCode')) { $teams[$name] = $Record[$name] }
    $teams.SettingId = $Record['TeamsSettingId']
    $teams.CollectionCompleted = $collected
    switch ([string]$Record.TeamsStatus) {
        'Failed' {
            $teams.FirstFailure = @{ SettingId = $teams.SettingId; RunAsSid = $teams.RunAsSid; ErrorStage = $teams.ErrorStage; TeamsErrorCode = $teams.TeamsErrorCode }
            $effects.Add((New-CWMonitorEffect -Kind 'TeamsNotConfigured' -Target 'Teams' -Type 'Close' -Detail $base))
            $effects.Add((New-CWMonitorEffect -Kind 'TeamsSendFailed' -Target 'Teams' -Type 'Open' -Detail $teams -CountKey $id))
        }
        'Sent' {
            $recovery = $base.Clone()
            $recovery.SettingId = $Record['TeamsSettingId']
            $recovery.RunAsSid = $Record['RunAsSid']
            $effects.Add((New-CWMonitorEffect -Kind 'TeamsNotConfigured' -Target 'Teams' -Type 'Close' -Detail $base))
            $effects.Add((New-CWMonitorEffect -Kind 'TeamsSendFailed' -Target 'Teams' -Type 'Teams' -Detail $recovery))
        }
        'NothingToSend' {
            $effects.Add((New-CWMonitorEffect -Kind 'TeamsNotConfigured' -Target 'Teams' -Type 'Close' -Detail $base))
            # Nothing left to send proves the unsent items are gone, not that Teams works.
            if ($null -ne $Record.PendingItems -and [int]$Record.PendingItems -eq 0) {
                $effects.Add((New-CWMonitorEffect -Kind 'TeamsSendFailed' -Target 'Teams' -Type 'Display' -State 'TargetsResolvedUnverified'))
            }
        }
        'NotConfigured' {
            if ([bool]$Config.TeamsRequired) { $effects.Add((New-CWMonitorEffect -Kind 'TeamsNotConfigured' -Target 'Teams' -Type 'Open' -Detail $base -CountKey $id)) }
        }
    }
    return @{ AttemptId = $id; At = $at; Record = $Record; Effects = @($effects.ToArray()) }
}

function Invoke-CWMonitorEffect {
    # Applies one effect of a final record read in time order.
    param($Context, [Collections.IDictionary]$Effect, [DateTimeOffset]$At, [Collections.IDictionary]$Record)
    $kind = [string]$Effect.Kind
    $target = [string]$Effect.Target
    switch ([string]$Effect.Type) {
        'Open' {
            $detail = $Effect.Detail
            $open = Find-CWOpenEpisode $Context $kind $target
            if ($kind -eq 'TeamsSendFailed' -and $null -ne $open) {
                $detail = $detail.Clone()
                $detail.FirstFailure = $open.Detail.FirstFailure
            }
            Open-CWMonitorEpisode $Context $kind $target $At $detail ([string]$Effect.CountKey)
            # A new failure ends an earlier "targets resolved, delivery unverified" state.
            if ($kind -eq 'TeamsSendFailed') { (Find-CWOpenEpisode $Context $kind $target).DisplayState = $null }
        }
        'Close' { Close-CWMonitorEpisode $Context $kind $target $At $Effect.Detail }
        'Settle' { Close-CWMonitorEpisode $Context $kind $target $At $Effect.Detail }
        'CloseOthers' {
            foreach ($episode in @($Context.State.Episodes | Where-Object { $_.Status -eq 'Open' -and $_.Kind -eq $kind })) {
                if (@($Effect.Except) -notcontains [string]$episode.Target) { Close-CWMonitorEpisode $Context $kind ([string]$episode.Target) $At $Effect.Detail }
            }
        }
        'Teams' {
            $open = Find-CWOpenEpisode $Context $kind $target
            if ($null -ne $open) {
                switch (Get-CWTeamsRecoveryMatch -Failure $open.Detail -Record $Record) {
                    'Recovered' { Close-CWMonitorEpisode $Context $kind $target $At $Effect.Detail }
                    'SettingChanged' { Close-CWMonitorEpisode $Context $kind $target $At $Effect.Detail -Outcome 'SettingChanged' }
                    # Another account, or values that cannot be compared: the post proves
                    # nothing about the account and webhook that failed.
                    'OtherAccount' { $open.DisplayState = 'OtherAccountSent' }
                    default { $open.DisplayState = 'SentUnmatched' }
                }
            }
        }
        'Display' {
            $open = Find-CWOpenEpisode $Context $kind $target
            if ($null -ne $open) {
                $open.DisplayState = [string]$Effect.State
                $open.LastSeenUtc = $At.ToString('o')
            }
        }
    }
}

function Invoke-CWMonitorFinishedRecord {
    param($Context, [Collections.IDictionary]$Record, [Collections.IDictionary]$Config)
    $facts = Get-CWMonitorRecordEffects -Record $Record -Config $Config
    foreach ($effect in $facts.Effects) { Invoke-CWMonitorEffect -Context $Context -Effect $effect -At $facts.At -Record $Record }
}

function Get-CWMonitorLaterEffects {
    # The effects of later final records on one episode (kind and target), oldest first.
    param([object[]]$LaterFacts, [string]$Kind, [string]$Target)
    foreach ($facts in @($LaterFacts)) {
        foreach ($effect in @($facts.Effects)) {
            $type = [string]$effect.Type
            if ([string]$effect.Kind -ne $Kind -or $type -eq 'Settle') { continue }
            if ($type -eq 'CloseOthers') {
                if (@($effect.Except) -contains $Target) { continue }
                $type = 'Close'
            }
            elseif ([string]$effect.Target -ne $Target) { continue }
            @{ Type = $type; Effect = $effect; At = $facts.At; AttemptId = [string]$facts.AttemptId; Record = $facts.Record }
        }
    }
}

function Copy-CWMonitorDetail {
    param($Detail)
    if ($Detail -is [Collections.IDictionary]) { return $Detail.Clone() }
    return $Detail
}

function Add-CWMonitorLateEntry {
    # Adds an episode a late record began, announced as reading in order would have: opened,
    # and closed as well when a later record ended it.
    param($Context, [Collections.IDictionary]$Entry, [Collections.IDictionary]$OpenedDetail, $ClosedUtc, [Collections.IDictionary]$ClosedDetail, [string]$Outcome)
    $Context.State.Episodes = @(@($Context.State.Episodes) + $Entry)
    $Context.Transitions.Add(@{ Type = 'Opened'; EpisodeId = $Entry.EpisodeId; Kind = $Entry.Kind; Target = $Entry.Target; EventUtc = $Entry.OpenedUtc; OpenedUtc = $Entry.OpenedUtc; Detail = $OpenedDetail })
    if ($null -eq $ClosedUtc) { return }
    $Entry.RecoveredUtc = ([DateTimeOffset]$ClosedUtc).ToString('o')
    $Entry.RecoveryDetail = $ClosedDetail
    $type = 'Recovered'
    if ($Outcome) { $type = 'Resolved'; $Entry.Outcome = $Outcome }
    $Entry.Status = $type
    $Context.Transitions.Add(@{ Type = $type; EpisodeId = $Entry.EpisodeId; Kind = $Entry.Kind; Target = $Entry.Target; EventUtc = $Entry.RecoveredUtc; OpenedUtc = $Entry.OpenedUtc; Detail = $ClosedDetail; Outcome = $Outcome })
}

function Merge-CWMonitorLateEpisode {
    # A late failure began an episode that later records continued: the episode now starts
    # at the earlier failure. Its id, and what was already announced, stay as they were.
    param([Collections.IDictionary]$Episode, [Collections.IDictionary]$Late)
    $opened = ConvertTo-CWMonitorTime $Episode.OpenedUtc
    $lateOpened = ConvertTo-CWMonitorTime $Late.OpenedUtc
    if ($null -ne $lateOpened -and ($null -eq $opened -or $lateOpened -lt $opened)) {
        $Episode.OpenedUtc = $Late.OpenedUtc
        if ([string]$Episode.Kind -eq 'TeamsSendFailed' -and $Episode.Detail -is [Collections.IDictionary]) {
            $Episode.Detail.FirstFailure = $Late.Detail.FirstFailure
        }
    }
    foreach ($key in @($Late.CountKeys)) { Add-CWMonitorEpisodeCount $Episode ([string]$key) }
}

function Add-CWMonitorLateFailure {
    # A failure from a late record. Inside an episode already under way at its time it is
    # one more failure of it. Otherwise it began an episode, and the later records tell
    # how that went on: joined by a later failure, ended by a later success, or still open.
    param($Context, [Collections.IDictionary]$Effect, [DateTimeOffset]$At, [object[]]$LaterFacts)
    $kind = [string]$Effect.Kind
    $target = [string]$Effect.Target
    $countKey = [string]$Effect.CountKey
    $episodes = @($Context.State.Episodes | Where-Object { $_.Kind -eq $kind -and $_.Target -eq $target -and $_.Status -ne 'Superseded' })
    foreach ($episode in $episodes) {
        $opened = ConvertTo-CWMonitorTime $episode.OpenedUtc
        $ended = ConvertTo-CWMonitorTime $episode.RecoveredUtc
        if ($null -ne $opened -and $opened -le $At -and ($episode.Status -eq 'Open' -or ($null -ne $ended -and $ended -ge $At))) {
            Add-CWMonitorEpisodeCount $episode $countKey
            return
        }
    }
    $entry = New-CWMonitorEpisodeEntry $Context $kind $target $At $Effect.Detail $countKey
    $openedDetail = $Effect.Detail
    foreach ($later in @(Get-CWMonitorLaterEffects -LaterFacts $LaterFacts -Kind $kind -Target $target)) {
        $closeType = $null
        switch ($later.Type) {
            'Open' {
                $joined = @($episodes | Where-Object { @($_.CountKeys) -contains $later.AttemptId }) | Select-Object -First 1
                if ($null -ne $joined) { Merge-CWMonitorLateEpisode -Episode $joined -Late $entry; return }
                Add-CWMonitorEpisodeCount $entry $later.AttemptId
                $entry.LastSeenUtc = $later.At.ToString('o')
                $detail = Copy-CWMonitorDetail $later.Effect.Detail
                if ($kind -eq 'TeamsSendFailed' -and $detail -is [Collections.IDictionary]) {
                    $detail.FirstFailure = $entry.Detail.FirstFailure
                    $entry.DisplayState = $null
                }
                $entry.Detail = $detail
            }
            'Close' { $closeType = 'Recovered' }
            'Teams' {
                switch (Get-CWTeamsRecoveryMatch -Failure $entry.Detail -Record $later.Record) {
                    'Recovered' { $closeType = 'Recovered' }
                    'SettingChanged' { $closeType = 'SettingChanged' }
                    'OtherAccount' { $entry.DisplayState = 'OtherAccountSent' }
                    default { $entry.DisplayState = 'SentUnmatched' }
                }
            }
            'Display' {
                $entry.DisplayState = [string]$later.Effect.State
                $entry.LastSeenUtc = $later.At.ToString('o')
            }
        }
        if ($closeType) {
            $outcome = $null
            if ($closeType -eq 'SettingChanged') { $outcome = 'SettingChanged' }
            Add-CWMonitorLateEntry $Context $entry $openedDetail $later.At $later.Effect.Detail $outcome
            return
        }
    }
    # Still failing after every later record. An episode open now began after this
    # failure without a record of it in between (its history was trimmed): it is the same one.
    $open = Find-CWOpenEpisode $Context $kind $target
    if ($null -ne $open) { Merge-CWMonitorLateEpisode -Episode $open -Late $entry; return }
    Add-CWMonitorLateEntry $Context $entry $openedDetail $null $null $null
}

function Close-CWMonitorLateEpisode {
    # A success from a late record ends the episode that was under way at its time, at
    # that time; the later failures counted in it form the episode they would have
    # opened. An episode that began later, or one already closed, is left as it is.
    param($Context, [string]$Kind, [string]$Target, [DateTimeOffset]$At, [Collections.IDictionary]$Detail, [string]$Outcome, [object[]]$LaterFacts)
    $open = Find-CWOpenEpisode $Context $Kind $Target
    if ($null -eq $open) { return }
    $opened = ConvertTo-CWMonitorTime $open.OpenedUtc
    if ($null -eq $opened -or $opened -gt $At) { return }
    $failures = @(Get-CWMonitorLaterEffects -LaterFacts $LaterFacts -Kind $Kind -Target $Target | Where-Object { $_.Type -eq 'Open' })
    $next = $null
    $nextDetail = $null
    if ($failures.Count -gt 0) {
        $first = $failures[0]
        $nextDetail = $first.Effect.Detail
        $next = New-CWMonitorEpisodeEntry $Context $Kind $Target $first.At $nextDetail $first.AttemptId
        foreach ($failure in @($failures | Select-Object -Skip 1)) { Add-CWMonitorEpisodeCount $next $failure.AttemptId }
        $next.LastSeenUtc = $open.LastSeenUtc
        $next.Detail = Copy-CWMonitorDetail $open.Detail
        if ($Kind -eq 'TeamsSendFailed' -and $next.Detail -is [Collections.IDictionary]) { $next.Detail.FirstFailure = $nextDetail.FirstFailure }
        $next.DisplayState = $open['DisplayState']
        $moved = @($failures | ForEach-Object { $_.AttemptId })
        $kept = @($open.CountKeys | Where-Object { $moved -notcontains [string]$_ })
        $open.Count = [Math]::Max(1, [int]$open.Count - (@($open.CountKeys).Count - $kept.Count))
        $open.CountKeys = $kept
        # The last failure seen before the success, from the records still readable.
        $lastSeen = $opened
        $times = $Context['RecordTimes']
        foreach ($key in $kept) {
            if ($times -isnot [Collections.IDictionary] -or -not $times.Contains([string]$key)) { continue }
            $time = $times[[string]$key]
            if ($time -gt $lastSeen -and $time -le $At) { $lastSeen = $time }
        }
        $open.LastSeenUtc = $lastSeen.ToString('o')
        $open.DisplayState = $null
    }
    if ($Outcome) { Close-CWMonitorEpisode $Context $Kind $Target $At $Detail -Outcome $Outcome }
    else { Close-CWMonitorEpisode $Context $Kind $Target $At $Detail }
    if ($null -ne $next) { Add-CWMonitorLateEntry $Context $next $nextDetail $null $null $null }
}

function Set-CWMonitorLateDisplay {
    # A shown state from a late record counts only when no later record said anything
    # about the episode since.
    param($Context, [string]$Kind, [string]$Target, [DateTimeOffset]$At, [string]$State, [switch]$Touch, [object[]]$LaterFacts)
    $open = Find-CWOpenEpisode $Context $Kind $Target
    if ($null -eq $open) { return }
    $opened = ConvertTo-CWMonitorTime $open.OpenedUtc
    if ($null -eq $opened -or $opened -gt $At) { return }
    if (@(Get-CWMonitorLaterEffects -LaterFacts $LaterFacts -Kind $Kind -Target $Target).Count -gt 0) { return }
    $open.DisplayState = $State
    if ($Touch) {
        $seen = ConvertTo-CWMonitorTime $open.LastSeenUtc
        if ($null -eq $seen -or $seen -lt $At) { $open.LastSeenUtc = $At.ToString('o') }
    }
}

function Invoke-CWMonitorLateRecord {
    # A final record read only after the results of later runs were applied (it could not
    # be read then). Each of its facts is placed in time order among those later facts,
    # episode by episode, so the outcome matches reading every record in order, and is
    # announced once. Episodes it says nothing about are left alone.
    param($Context, [Collections.IDictionary]$Record, [object[]]$Later, [Collections.IDictionary]$Config)
    $facts = Get-CWMonitorRecordEffects -Record $Record -Config $Config
    $at = $facts.At
    $started = ConvertTo-CWMonitorTime $Record.StartedUtc
    $laterFacts = @($Later | ForEach-Object { Get-CWMonitorRecordEffects -Record $_ -Config $Config })
    foreach ($effect in $facts.Effects) {
        $kind = [string]$effect.Kind
        $target = [string]$effect.Target
        switch ([string]$effect.Type) {
            'Settle' {
                # Only a run that started before this one is settled by it.
                $open = Find-CWOpenEpisode $Context $kind $target
                $openedAt = $null
                if ($null -ne $open) { $openedAt = ConvertTo-CWMonitorTime $open.OpenedUtc }
                if ($null -ne $openedAt -and $openedAt -lt $started) { Close-CWMonitorEpisode $Context $kind $target $at $effect.Detail }
            }
            'Open' { Add-CWMonitorLateFailure -Context $Context -Effect $effect -At $at -LaterFacts $laterFacts }
            'Close' { Close-CWMonitorLateEpisode -Context $Context -Kind $kind -Target $target -At $at -Detail $effect.Detail -LaterFacts $laterFacts }
            'CloseOthers' {
                foreach ($episode in @($Context.State.Episodes | Where-Object { $_.Status -eq 'Open' -and $_.Kind -eq $kind })) {
                    if (@($effect.Except) -notcontains [string]$episode.Target) {
                        Close-CWMonitorLateEpisode -Context $Context -Kind $kind -Target ([string]$episode.Target) -At $at -Detail $effect.Detail -LaterFacts $laterFacts
                    }
                }
            }
            'Teams' {
                $open = Find-CWOpenEpisode $Context $kind $target
                $match = $null
                if ($null -ne $open) { $match = Get-CWTeamsRecoveryMatch -Failure $open.Detail -Record $Record }
                switch ($match) {
                    'Recovered' { Close-CWMonitorLateEpisode -Context $Context -Kind $kind -Target $target -At $at -Detail $effect.Detail -LaterFacts $laterFacts }
                    'SettingChanged' { Close-CWMonitorLateEpisode -Context $Context -Kind $kind -Target $target -At $at -Detail $effect.Detail -Outcome 'SettingChanged' -LaterFacts $laterFacts }
                    'OtherAccount' { Set-CWMonitorLateDisplay -Context $Context -Kind $kind -Target $target -At $at -State 'OtherAccountSent' -LaterFacts $laterFacts }
                    'Unmatched' { Set-CWMonitorLateDisplay -Context $Context -Kind $kind -Target $target -At $at -State 'SentUnmatched' -LaterFacts $laterFacts }
                }
            }
            'Display' { Set-CWMonitorLateDisplay -Context $Context -Kind $kind -Target $target -At $at -State ([string]$effect.State) -Touch -LaterFacts $laterFacts }
        }
    }
}

function Get-CWMonitorCoverageWindow {
    # The first moment the slot's grace period was fully observed: the slot itself
    # when the PC was observed then, otherwise the next resume. Grace is never reset
    # by a monitor restart, only by a real gap in observation.
    param([object[]]$Coverage, [DateTimeOffset]$SlotUtc, [int]$GraceMinutes)
    foreach ($interval in $Coverage) {
        $start = ConvertTo-CWMonitorTime $interval.StartUtc
        $end = ConvertTo-CWMonitorTime $interval.EndUtc
        if ($end -lt $SlotUtc) { continue }
        $begin = $SlotUtc
        if ($start -gt $SlotUtc) { $begin = $start }
        if ($end -ge $begin.AddMinutes($GraceMinutes)) {
            return @{ DeadlineUtc = $begin.AddMinutes($GraceMinutes); InGap = ($start -gt $SlotUtc); WindowStartUtc = $begin }
        }
    }
    return $null
}

function Test-CWMonitorCovered {
    param([object[]]$Coverage, [DateTimeOffset]$Moment)
    foreach ($interval in $Coverage) {
        if ((ConvertTo-CWMonitorTime $interval.StartUtc) -le $Moment -and (ConvertTo-CWMonitorTime $interval.EndUtc) -ge $Moment) { return $true }
    }
    return $false
}

function Get-CWMonitorScheduleSlots {
    # The collector's scheduled starts after AfterUtc, up to and including ToUtc, in time
    # order. Each weekly trigger fires at its start boundary's local time on the days of
    # its mask (Sunday 1, Monday 2 ... Saturday 64), from that boundary on.
    param([object[]]$Schedule, [string]$TimeZoneId, [DateTimeOffset]$AfterUtc, [DateTimeOffset]$ToUtc)
    $zone = [TimeZoneInfo]::FindSystemTimeZoneById($TimeZoneId)
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $firstDay = [TimeZoneInfo]::ConvertTime($AfterUtc, $zone).Date
    $lastDay = [TimeZoneInfo]::ConvertTime($ToUtc, $zone).Date
    $ticks = New-Object 'Collections.Generic.SortedSet[long]'
    foreach ($entry in $Schedule) {
        $start = [datetime]::ParseExact([string]$entry.StartLocal, 'yyyy-MM-ddTHH:mm:ss', $culture)
        for ($day = $firstDay; $day -le $lastDay; $day = $day.AddDays(1)) {
            if (([int]$entry.DaysOfWeek -band (1 -shl [int]$day.DayOfWeek)) -eq 0) { continue }
            $local = $day.Add($start.TimeOfDay)
            # A time skipped by a daylight-saving change has no start.
            if ($local -lt $start -or $zone.IsInvalidTime($local)) { continue }
            $utc = [DateTimeOffset][TimeZoneInfo]::ConvertTimeToUtc($local, $zone)
            if ($utc -gt $AfterUtc -and $utc -le $ToUtc) { [void]$ticks.Add($utc.UtcTicks) }
        }
    }
    return @(foreach ($value in $ticks) { New-Object DateTimeOffset($value, [TimeSpan]::Zero) })
}

function Invoke-CWMonitorSlots {
    param($Context, [Collections.IDictionary]$Task, [object[]]$Starts, [object[]]$LaunchEvidence, [DateTimeOffset]$FromUtc, [DateTimeOffset]$NowUtc, $Timing, [object[]]$Held = @())
    $state = $Context.State
    # Slots from FromUtc on that come after the last judged one. Eight days past now always
    # hold the slot that follows a weekly schedule's last slot, which ends its start window.
    $after = $FromUtc.AddTicks(-1)
    $cursor = ConvertTo-CWMonitorTime $state.SlotCursorUtc
    if ($null -ne $cursor -and $cursor -gt $after) { $after = $cursor }
    $slots = @(Get-CWMonitorScheduleSlots -Schedule @($Task.Schedule) -TimeZoneId ([string]$Task.TimeZoneId) -AfterUtc $after -ToUtc $NowUtc.AddDays(8))
    $unattended = [string]$Task.LogonType -in @('Password', 'InteractiveOrPassword')
    $coverage = @($state.Coverage)
    $early = [TimeSpan]::FromMinutes($Timing.EarlyStartMinutes)
    for ($index = 0; $index -lt ($slots.Count - 1) -and $index -lt 400; $index++) {
        $slot = $slots[$index]
        if ($slot -gt $NowUtc) { break }
        $next = $slots[$index + 1]
        $window = Get-CWMonitorCoverageWindow -Coverage $coverage -SlotUtc $slot -GraceMinutes $Timing.GraceMinutes
        $inGap = $null -ne $window -and $window.InGap
        $attributedAt = $null
        foreach ($start in $Starts) {
            $time = $start.TimeUtc
            if ($time -lt ($slot - $early) -or $time -ge ($next - $early)) { continue }
            # A start that the scheduler logged as user-triggered never fills a slot.
            $userStarted = @($LaunchEvidence | Where-Object { $_.Trigger -eq 'User' -and [Math]::Abs(((ConvertTo-CWMonitorTime $_.TimeUtc) - $time).TotalMinutes) -le 2 }).Count -gt 0
            if ($userStarted) { continue }
            $logged = @($LaunchEvidence | Where-Object { $_.Trigger -eq 'Schedule' -and [Math]::Abs(((ConvertTo-CWMonitorTime $_.TimeUtc) - $time).TotalMinutes) -le 2 }).Count -gt 0
            $punctual = $time -le $slot.AddMinutes($Timing.GraceMinutes)
            # While the PC was not observed, the scheduler's own catch-up start counts
            # until the grace after the resume ends.
            $catchUp = $inGap -and $time -le $window.DeadlineUtc
            if ($punctual -or $logged -or $catchUp) { $attributedAt = $time; break }
        }
        if ($null -ne $attributedAt) {
            Close-CWMonitorEpisode $Context 'MissedRun' 'Schedule' $attributedAt @{ SlotUtc = $slot.ToString('o') }
            $state.SlotCursorUtc = $slot.ToString('o')
            continue
        }
        # An unreadable record may be this slot's start: the slot, and every later one,
        # waits until it can be read.
        if (Test-CWMonitorHeld $Held ($slot - $early)) { break }
        if (-not $unattended) {
            # An interactive task runs only while its account is signed in. Slots
            # without proof of that are shown as observation gaps, never as missed.
            $reason = $null
            if (-not [bool]$Task.CollectorIsMonitorUser) { $reason = 'CollectorSessionUnknown' }
            elseif (-not (Test-CWMonitorCovered -Coverage $coverage -Moment $slot)) { $reason = 'CollectorSignedOut' }
            if ($reason) {
                if ($NowUtc -lt $slot.AddMinutes($Timing.GraceMinutes)) { break }
                Add-CWMonitorGap $state @{ Kind = 'Slot'; SlotUtc = $slot.ToString('o'); Reason = $reason }
                $state.SlotCursorUtc = $slot.ToString('o')
                continue
            }
        }
        if ($null -eq $window -or $NowUtc -lt $window.DeadlineUtc) { break }
        if ($inGap) {
            Add-CWMonitorGap $state @{ Kind = 'Slot'; SlotUtc = $slot.ToString('o'); Reason = 'ObservationGap'; ResumedUtc = $window.WindowStartUtc.ToString('o') }
        }
        Open-CWMonitorEpisode $Context 'MissedRun' 'Schedule' $window.DeadlineUtc @{ SlotUtc = $slot.ToString('o'); InObservationGap = $inGap } ('slot:' + $slot.UtcTicks)
        $state.SlotCursorUtc = $slot.ToString('o')
    }
}

function Get-CWMonitorTransitions {
    param(
        [Parameter(Mandatory = $true)][Collections.IDictionary]$Config,
        [Collections.IDictionary]$State,
        [Parameter(Mandatory = $true)][Collections.IDictionary]$Observation,
        [Parameter(Mandatory = $true)][DateTimeOffset]$NowUtc
    )
    $Config = Add-CWMonitorDefaults $Config (Get-CWMonitorInputDefaults 'Config')
    $Observation = Add-CWMonitorDefaults $Observation (Get-CWMonitorInputDefaults 'Observation')
    $timing = Get-CWMonitorTimings $Config
    $now = $NowUtc.ToUniversalTime()
    $nowText = $now.ToString('o')
    $monitorStart = ConvertTo-CWMonitorTime $Config.MonitorStartUtc
    if ($null -eq $monitorStart) { $monitorStart = $now }
    # Work on a copy: the caller's state stays as it was until it saves the result.
    $state = if ($null -eq $State) { New-CWMonitorState } else { ConvertTo-CWHashtable $State }
    $transitions = New-Object 'Collections.Generic.List[object]'
    $context = @{ State = $state; Transitions = $transitions; SettingId = [string]$Config.SettingId; RecordTimes = @{} }
    $firstCheck = -not $state.LastCheckUtc

    # 1. Observation coverage. Checks closer than the tolerance form one period; a
    #    longer silence is a gap (PC off, asleep, or the user signed out).
    $isResume = $false
    $resumeUtc = $null
    $coverage = @($state.Coverage)
    if ($coverage.Count -gt 0) {
        $last = $coverage[$coverage.Count - 1]
        $lastEnd = ConvertTo-CWMonitorTime $last.EndUtc
        if ($now -le $lastEnd.AddMinutes($timing.CoverageToleranceMinutes)) {
            if ($now -gt $lastEnd) { $last.EndUtc = $nowText }
        }
        else {
            $isResume = $true
            $resumeUtc = $now
            Add-CWMonitorGap $state @{ Kind = 'Coverage'; FromUtc = $lastEnd.ToString('o'); ToUtc = $nowText }
            $coverage += @{ StartUtc = $nowText; EndUtc = $nowText }
        }
    }
    else { $coverage = @(@{ StartUtc = $nowText; EndUtc = $nowText }) }
    $state.Coverage = @($coverage | Where-Object { (ConvertTo-CWMonitorTime $_.EndUtc) -ge $now.AddDays(-35) })

    # 2. The collector task as the scheduler reports it now.
    $task = Add-CWMonitorDefaults $Observation.Task (Get-CWMonitorInputDefaults 'Task')
    $taskPath = [string]$Config.TaskPath
    $scheduleUsable = $false
    switch ([string]$task.Status) {
        'Present' {
            Close-CWMonitorEpisode $context 'MonitorUnavailable' 'TaskAccess' $now $null
            Close-CWMonitorEpisode $context 'MonitorUnavailable' 'TaskQuery' $now $null
            Close-CWMonitorEpisode $context 'TaskMissing' $taskPath $now $null
            $enabled = [bool]$task.Enabled
            if ($enabled) { Close-CWMonitorEpisode $context 'TaskDisabled' $taskPath $now $null }
            else { Open-CWMonitorEpisode $context 'TaskDisabled' $taskPath $now @{ TaskPath = $taskPath } $null }
            # A task whose arguments are not the registered form has no task path here and
            # is reported by its issues (UnexpectedActionArguments).
            $reasons = @($task.Issues | Where-Object { $_ })
            if ($task.ScheduledTaskPath -and [string]$task.ScheduledTaskPath -ine $taskPath) { $reasons += 'WrongScheduledTaskPath' }
            if ($task.OutputDirectory -and ([string]$task.OutputDirectory).TrimEnd('\') -ine ([string]$Config.OutputDirectory).TrimEnd('\')) { $reasons += 'WrongOutputDirectory' }
            if (@($task.Schedule).Count -eq 0 -or -not $task.TimeZoneId) { $reasons += 'UnsupportedTrigger' }
            $reasons = @($reasons | Sort-Object -Unique)
            if ($reasons.Count -gt 0) { Open-CWMonitorEpisode $context 'TaskMismatch' $taskPath $now @{ TaskPath = $taskPath; Reasons = $reasons } $null }
            else { Close-CWMonitorEpisode $context 'TaskMismatch' $taskPath $now $null }
            $scheduleUsable = $enabled -and $reasons.Count -eq 0
        }
        'Missing' {
            Close-CWMonitorEpisode $context 'MonitorUnavailable' 'TaskAccess' $now $null
            Close-CWMonitorEpisode $context 'MonitorUnavailable' 'TaskQuery' $now $null
            foreach ($kind in @('TaskDisabled', 'TaskMismatch')) { Close-CWMonitorEpisode $context $kind $taskPath $now $null -Silent }
            Open-CWMonitorEpisode $context 'TaskMissing' $taskPath $now @{ TaskPath = $taskPath } $null
        }
        'AccessDenied' { Open-CWMonitorEpisode $context 'MonitorUnavailable' 'TaskAccess' $now @{ TaskPath = $taskPath } $null }
        default { Open-CWMonitorEpisode $context 'MonitorUnavailable' 'TaskQuery' $now @{ TaskPath = $taskPath; ErrorCode = $task.ErrorCode } $null }
    }

    # 3. Operations records. Unreadable or damaged records make the monitor blind,
    #    which is shown as such; no recovery or missed run is inferred from them.
    $recordsOk = [string]$Observation.RecordsStatus -eq 'Ok'
    switch ([string]$Observation.RecordsStatus) {
        'Ok' {
            Close-CWMonitorEpisode $context 'MonitorUnavailable' 'OutputAccess' $now $null
            Close-CWMonitorEpisode $context 'MonitorUnavailable' 'OutputRead' $now $null
        }
        'AccessDenied' { Open-CWMonitorEpisode $context 'MonitorUnavailable' 'OutputAccess' $now @{ OutputDirectory = [string]$Config.OutputDirectory } $null }
        default { Open-CWMonitorEpisode $context 'MonitorUnavailable' 'OutputRead' $now @{ OutputDirectory = [string]$Config.OutputDirectory } $null }
    }
    $corrupt = @($Observation.CorruptRecords | Where-Object { $_ })
    if ($corrupt.Count -gt 0) { Open-CWMonitorEpisode $context 'MonitorUnavailable' 'Records' $now @{ Files = $corrupt.Count } $null }
    elseif ($recordsOk) { Close-CWMonitorEpisode $context 'MonitorUnavailable' 'Records' $now $null }
    # The saved notification decisions (runs\<id>\notices.json). One that cannot be
    # read is retried at every check and never counted as delivered.
    $damagedNotices = @($Observation.CorruptNotices | Where-Object { $_ })
    if ([string]$Observation.NoticesStatus -ne 'Ok' -or $damagedNotices.Count -gt 0) {
        Open-CWMonitorEpisode $context 'MonitorUnavailable' 'Notices' $now @{ Status = [string]$Observation.NoticesStatus; Runs = $damagedNotices.Count } $null
    }
    else { Close-CWMonitorEpisode $context 'MonitorUnavailable' 'Notices' $now $null }
    # Readable records are applied; judgments that rest on a record being absent wait
    # while a file that may hold it cannot be read, and are made once it can.
    $held = @(Get-CWMonitorHeldRecords $Observation)
    $heldIds = @($held | ForEach-Object { [string]$_.AttemptId })

    $scheduled = @()
    if ($recordsOk) {
        $oldest = $now.AddDays(-95)
        $recordDefaults = Get-CWMonitorInputDefaults 'Record'
        $scheduled = @($Observation.Records | Where-Object { $_ -is [Collections.IDictionary] } | ForEach-Object { Add-CWMonitorDefaults $_ $recordDefaults } | Where-Object {
            [string]$_.Origin -eq 'ScheduledTask' -and [string]$_.TaskPath -ieq $taskPath -and
            $null -ne (ConvertTo-CWMonitorTime $_.StartedUtc) -and (ConvertTo-CWMonitorTime $_.StartedUtc) -ge $oldest
        } | Sort-Object @{ Expression = { (ConvertTo-CWMonitorTime $_.StartedUtc).UtcTicks } })
        # Records are applied in the order the runs started, so the state after one late
        # reading (after an absence) is the state five-minute checks would have reached.
        # A record that could not be read while later results were applied is placed among
        # them in time order (Invoke-CWMonitorLateRecord).
        $appliedBefore = @{}
        $latestApplied = $null
        foreach ($record in $scheduled) {
            $recordId = [string]$record.AttemptId
            $context.RecordTimes[$recordId] = Get-CWMonitorRecordTime $record
            if ($state.Processed.ContainsKey($recordId + '|Finished')) {
                $recordStart = ConvertTo-CWMonitorTime $record.StartedUtc
                $appliedBefore[$recordId] = $recordStart
                if ($null -eq $latestApplied -or $recordStart -gt $latestApplied) { $latestApplied = $recordStart }
            }
        }
        foreach ($record in $scheduled) {
            $id = [string]$record.AttemptId
            $finished = [string]$record.Phase -eq 'Finished'
            $startedAt = ConvertTo-CWMonitorTime $record.StartedUtc
            if ($startedAt -lt $monitorStart) {
                # History from before monitoring began is never an alert.
                $state.Processed[$id + '|Started'] = $nowText
                if ($finished) { $state.Processed[$id + '|Finished'] = $nowText }
                continue
            }
            # A later scheduled start proves that an earlier run without a final record has
            # ended (the task never runs twice at once). That interruption comes before this
            # run's own result, which may then settle it.
            foreach ($openId in @($state.OpenAttempts.Keys)) {
                if ($openId -eq $id -or $heldIds -contains $openId) { continue }
                $openStarted = ConvertTo-CWMonitorTime $state.OpenAttempts[$openId]
                if ($null -ne $openStarted -and $openStarted -lt $startedAt) {
                    Set-CWMonitorInterrupted $context $openId $openStarted 'Superseded' $startedAt $now $null
                }
            }
            # The start and the final result share one file; each phase is applied once.
            if (-not $state.Processed.ContainsKey($id + '|Started')) {
                $state.Processed[$id + '|Started'] = $nowText
                if (-not $finished) { $state.OpenAttempts[$id] = [string]$record.StartedUtc }
            }
            if ($finished -and -not $state.Processed.ContainsKey($id + '|Finished')) {
                $state.Processed[$id + '|Finished'] = $nowText
                $state.OpenAttempts.Remove($id)
                $later = @()
                if ($null -ne $latestApplied -and $startedAt -lt $latestApplied) {
                    $later = @($scheduled | Where-Object { $appliedBefore.ContainsKey([string]$_.AttemptId) -and $appliedBefore[[string]$_.AttemptId] -gt $startedAt -and [string]$_.Phase -eq 'Finished' })
                }
                if ($later.Count -gt 0) { Invoke-CWMonitorLateRecord -Context $context -Record $record -Later $later -Config $Config }
                else { Invoke-CWMonitorFinishedRecord -Context $context -Record $record -Config $Config }
            }
        }

        # Started without a final record, and no later run: the scheduler says the run
        # ended, or the task's time limit has passed. A run whose own file cannot be
        # read now is not judged until it can.
        $lastRun = ConvertTo-CWMonitorTime $task.LastRunUtc
        $ended = [string]$task.Status -eq 'Present' -and -not [bool]$task.Running
        foreach ($id in @($state.OpenAttempts.Keys)) {
            if ($heldIds -contains $id) { continue }
            $started = ConvertTo-CWMonitorTime $state.OpenAttempts[$id]
            if ($null -eq $started) { $state.OpenAttempts.Remove($id); continue }
            if ($ended -and $null -ne $lastRun -and $started -ge $lastRun.AddMinutes(-1) -and $started -le $lastRun.AddMinutes(10)) {
                Set-CWMonitorInterrupted $context $id $started 'EndedWithoutRecord' $now $now $task.LastTaskResult
            }
            elseif ($now -ge $started.AddMinutes($timing.MaxRunMinutes)) {
                Set-CWMonitorInterrupted $context $id $started 'TimedOut' $started.AddMinutes($timing.MaxRunMinutes) $now $task.LastTaskResult
            }
        }

        # A launch the scheduler reports but no record describes ended before the
        # collector could load (for example a missing script or a blocked policy).
        if ($scheduleUsable -and $ended -and $null -ne $lastRun -and $lastRun -ge $monitorStart) {
            $launchKey = [string]$lastRun.UtcTicks
            if (-not $state.LaunchesSeen.ContainsKey($launchKey)) {
                $described = @($scheduled | Where-Object { $time = ConvertTo-CWMonitorTime $_.StartedUtc; $time -ge $lastRun.AddMinutes(-1) -and $time -le $lastRun.AddMinutes(10) }).Count -gt 0
                if ($described) { $state.LaunchesSeen[$launchKey] = $nowText }
                elseif ($now -ge $lastRun.AddMinutes(2) -and -not (Test-CWMonitorHeld $held $lastRun.AddMinutes(-1))) {
                    $state.LaunchesSeen[$launchKey] = $nowText
                    $detail = @{ StartedUtc = $lastRun.ToString('o'); Reason = 'NoRecord'; LastTaskResult = $task.LastTaskResult; EstablishedUtc = $nowText; DetectedUtc = $nowText }
                    Open-CWMonitorEpisode $context 'RunInterrupted' 'Collector' $lastRun $detail ('launch:' + $launchKey)
                }
            }
        }
    }

    # 4. Scheduled slots. Judged only while the task is usable and its records are readable.
    if ($scheduleUsable -and $recordsOk) {
        $healthySince = ConvertTo-CWMonitorTime $state.TaskHealthySinceUtc
        if ($null -eq $healthySince) {
            $healthySince = $now
            if ($firstCheck) { $healthySince = $monitorStart }
            $state.TaskHealthySinceUtc = $healthySince.ToString('o')
        }
        $from = $monitorStart
        if ($healthySince -gt $from) { $from = $healthySince }
        $starts = New-Object 'Collections.Generic.List[object]'
        foreach ($record in $scheduled) { $starts.Add(@{ TimeUtc = (ConvertTo-CWMonitorTime $record.StartedUtc) }) }
        $lastRun = ConvertTo-CWMonitorTime $task.LastRunUtc
        if ($null -ne $lastRun) { $starts.Add(@{ TimeUtc = $lastRun }) }
        $ordered = @($starts | Sort-Object @{ Expression = { $_.TimeUtc.UtcTicks } })
        Invoke-CWMonitorSlots -Context $context -Task $task -Starts $ordered -LaunchEvidence @($Observation.LaunchEvidence | Where-Object { $_ }) -FromUtc $from -NowUtc $now -Timing $timing -Held $held
    }
    else { $state.TaskHealthySinceUtc = $null }

    # 5. Bounded history.
    $state.LastCheckUtc = $nowText
    $state.SchemaVersion = 1
    # Each source can keep one warning through an arbitrarily long absence.
    # Superseded warning ids expire with the ordinary processed history.
    $latestWarning = @{}
    foreach ($key in $state.Processed.Keys) {
        if ($key -match '^SourceWarning\|([^|]+)\|') {
            $source = $Matches[1]
            $previous = $latestWarning[$source]
            if (-not $previous -or [string]::CompareOrdinal($key, $previous) -gt 0) { $latestWarning[$source] = $key }
        }
    }
    foreach ($name in @('Processed', 'LaunchesSeen')) {
        foreach ($key in @($state[$name].Keys)) {
            # A run's CVE notice stays acknowledged for as long as its run is kept:
            # runs are read back to the monitor's start, so a forgotten key would
            # deliver it again. Each run adds one short key.
            if ($name -eq 'Processed' -and $key.StartsWith('Vulnerabilities|')) { continue }
            $seen = ConvertTo-CWMonitorTime $state[$name][$key]
            if (($null -eq $seen -or $seen -lt $now.AddDays(-120)) -and $key -notin $latestWarning.Values) { $state[$name].Remove($key) }
        }
    }
    $state.Episodes = @($state.Episodes | Where-Object {
        $_.Status -eq 'Open' -or $null -eq (ConvertTo-CWMonitorTime $_.RecoveredUtc) -or (ConvertTo-CWMonitorTime $_.RecoveredUtc) -ge $now.AddDays(-90)
    } | Select-Object -Last 500)
    return @{ NextState = $state; Transitions = @($transitions.ToArray()); IsResume = $isResume; ResumeUtc = $resumeUtc }
}

function Get-CWMonitorSourceLabel {
    param([string]$Source)
    switch ($Source) {
        'NVD' { return 'NVD' }
        'RedHat' { return 'Red Hat' }
        'AmazonLinux2023' { return 'Amazon Linux 2023' }
        'OracleMySQL' { return 'Oracle MySQL' }
        'CISAKEV' { return 'CISA KEV' }
        default { return $Source }
    }
}

function Get-CWMonitorEpisodeLabel {
    param([string]$Kind, [string]$Target)
    switch ($Kind) {
        'TeamsSendFailed' { return 'Teams送信失敗' }
        'TeamsNotConfigured' { return 'Teams通知が未設定' }
        'SourceFailed' { return ('取得失敗（' + (Get-CWMonitorSourceLabel $Target) + '）') }
        'OutputFailed' { return ('一覧ファイルの更新失敗（' + $Target + '）') }
        'OperationWriteFailed' { return '収集の実行記録を保存できません' }
        'CollectionAborted' { return '収集の中断' }
        'RunInterrupted' { return '収集が完了していない' }
        'MissedRun' { return '定期収集が始まっていない' }
        'TaskMissing' { return '収集タスクが見つからない' }
        'TaskDisabled' { return '収集タスクが無効' }
        'TaskMismatch' { return '収集タスクの設定が監視と不一致' }
        'MonitorUnavailable' {
            $reason = switch ($Target) {
                'TaskAccess' { '収集タスクを読み取れない' }
                'TaskQuery' { '収集タスクを照会できない' }
                'OutputAccess' { '実行記録を読み取る権限がない' }
                'OutputRead' { '実行記録を読み取れない' }
                'Records' { '実行記録の破損' }
                'Notices' { '脆弱性の通知内容を読み取れない' }
                'Ledger' { '監視台帳の破損' }
                default { $Target }
            }
            return ('監視不能（' + $reason + '）')
        }
        default { return $Kind }
    }
}

function Get-CWMonitorOutcomeLabel {
    # How an episode closed without proof of recovery.
    param([string]$Outcome)
    switch ($Outcome) {
        'SettingChanged' { return '送信先変更・元の送信先の疎通は未確認' }
        default { return '' }
    }
}

function Format-CWMonitorTime {
    param($Value)
    $time = ConvertTo-CWMonitorTime $Value
    if ($null -eq $time) { return '' }
    return $time.ToLocalTime().ToString('M/d HH:mm', [Globalization.CultureInfo]::InvariantCulture)
}

function Get-CWMonitorFooter { return 'スタートメニューの「Critical Watch 運用状況」で詳細を確認できます。' }

function Get-CWMonitorOpenedText {
    # One line for a newly opened episode. Only fixed text, times and counts are used.
    param([Collections.IDictionary]$Transition)
    $detail = $Transition.Detail
    if ($null -eq $detail) { $detail = @{} }
    $at = Format-CWMonitorTime $Transition.EventUtc
    switch ([string]$Transition.Kind) {
        'TeamsSendFailed' {
            $head = ''
            if ($detail.CollectionCompleted) { $head = (Format-CWMonitorTime $detail.StartedUtc) + 'の収集は完了しました。' }
            switch ([string]$detail.ErrorStage) {
                'WebhookRead' { return ($head + '保存したWebhookを読み取れず、Teamsへ送信できませんでした。') }
                'NotifyState' { return ($head + '通知に必要な状態や実行記録を確認できません。') }
            }
            if ([string]$detail['TeamsErrorCode'] -eq 'WebhookUnreadable') { return ($head + '保存したWebhookを読み取れず、Teamsへ送信できませんでした。') }
            if ($null -ne $detail.PendingItems -and [int]$detail.PendingItems -gt 0) { return ($head + '監視対象' + [int]$detail.PendingItems + '件の通知を送信できませんでした。次回の通知処理で再判定します。') }
            return ($head + 'Teamsへの通知を送信できませんでした。次回の通知処理で再判定します。')
        }
        'TeamsNotConfigured' { return ((Format-CWMonitorTime $detail.StartedUtc) + 'の収集で、Teams通知が設定されていませんでした。') }
        'SourceFailed' { return ((Format-CWMonitorTime $detail.StartedUtc) + 'の収集で取得できませんでした。次回も取得を試み、復旧時点で公開されている状態を確認します。') }
        'OutputFailed' { return ((Format-CWMonitorTime $detail.StartedUtc) + 'の収集で ' + $Transition.Target + ' を更新できませんでした。') }
        'OperationWriteFailed' { return ((Format-CWMonitorTime $detail.StartedUtc) + 'の収集で開始記録を保存できませんでした。operations フォルダーの空き容量と書き込み権限を確認してください。') }
        'CollectionAborted' {
            if ([string]$detail['ErrorCode'] -eq 'InvalidNotifyConfig') {
                return ((Format-CWMonitorTime $detail.StartedUtc) + 'の収集は、通知設定を読み取れないため取得前に中止しました。設定を直すと、次の収集が同じ期間から取得します。')
            }
            return ((Format-CWMonitorTime $detail.StartedUtc) + 'の収集が中断しました。前回の結果を今回の結果として扱わないでください。')
        }
        'RunInterrupted' {
            if ([string]$detail.Reason -eq 'NoRecord') { return ((Format-CWMonitorTime $detail.StartedUtc) + 'に起動した収集が、記録を残さずに終了しました。') }
            return ((Format-CWMonitorTime $detail.StartedUtc) + 'に始まった収集の最終記録がありません。')
        }
        'MissedRun' {
            $text = (Format-CWMonitorTime $detail.SlotUtc) + 'の定期収集が、30分経っても始まっていません。'
            if ($detail.InObservationGap) { $text += '（PCの停止・サインアウト明けに確認）' }
            return $text
        }
        'TaskMissing' { return ('収集タスク ' + $Transition.Target + ' が見つかりません。') }
        'TaskDisabled' { return ('収集タスク ' + $Transition.Target + ' が無効です。有効にするまで定期収集は行われません。') }
        'TaskMismatch' { return '収集タスクの設定が監視の設定と一致しないため、定期実行を判定できません。Register-CriticalTask.ps1 で登録し直してください。' }
        'MonitorUnavailable' {
            # Registration with the same arguments and -WhatIf prints the read grant for this user.
            $grantHint = 'Register-CriticalBatchMonitor.ps1 を登録時と同じ指定と -WhatIf で実行すると、読み取りを許可するコマンドを表示します。'
            if ([string]$Transition.Target -eq 'Notices') {
                if ([string]$detail['Status'] -eq 'AccessDenied') { return ($at + ' から、runs フォルダーを読み取る権限がないため、脆弱性の Windows 通知を届けられません。' + $grantHint) }
                return ($at + ' から、保存された脆弱性の通知内容（runs\<実行ID>\notices.json）を読み取れないため、その回の Windows 通知を届けられません。読み取れるようになると届けます。')
            }
            if ([string]$Transition.Target -eq 'OutputAccess') { return ($at + ' から、operations フォルダーを読み取る権限がないため、障害の有無を判定できません。' + $grantHint) }
            return ($at + ' から障害の有無を判定できません。')
        }
        default { return $at }
    }
}

function New-CWMonitorAlert {
    param([string]$Kind, [string]$Title, [string[]]$Lines, [object[]]$Transitions, [DateTimeOffset]$NowUtc)
    $keys = @($Transitions | ForEach-Object { [string]$_.EpisodeId + ':' + [string]$_.Type } | Sort-Object)
    $id = 'n' + (Get-CWMonitorHash ($Kind + '|' + ($keys -join ',')))
    return @{
        NotificationId = $id; Kind = $Kind; CreatedUtc = $NowUtc.ToString('o'); Title = $Title; Lines = @($Lines | Where-Object { $_ })
        EpisodeIds = @($Transitions | ForEach-Object { [string]$_.EpisodeId } | Sort-Object -Unique)
        Delivered = $false; DeliveredUtc = $null; Attempts = 0; LastErrorType = $null; Abandoned = $false
    }
}

function Get-CWMonitorOutboxDefaults {
    return @{
        NotificationId = $null; Kind = $null; CreatedUtc = $null; Title = ''; Lines = @(); EpisodeIds = @()
        Delivered = $false; DeliveredUtc = $null; Attempts = 0; LastErrorType = $null; Abandoned = $false
    }
}

function Join-CWMonitorLabels {
    param([string[]]$Labels)
    $shown = @($Labels | Select-Object -First 3)
    $text = $shown -join '、'
    if ($Labels.Count -gt 3) { $text += ('、ほか' + ($Labels.Count - 3) + '件') }
    return $text
}

function New-CWMonitorAlerts {
    # Turns transitions into at most a few notifications. After an absence (a resume),
    # episodes still open are shown first, and episodes that began or ended while
    # nobody was observing are summarized in one notification.
    param([Parameter(Mandatory = $true)]$Result, [DateTimeOffset]$NowUtc)
    $footer = Get-CWMonitorFooter
    $episodes = @{}
    foreach ($episode in @($Result.NextState.Episodes)) { $episodes[[string]$episode.EpisodeId] = $episode }
    $relevant = @($Result.Transitions | Where-Object { $_.Type -in @('Opened', 'Recovered', 'Resolved') })
    $away = @()
    $present = $relevant
    if ($Result.IsResume -and $null -ne $Result.ResumeUtc) {
        $resume = ConvertTo-CWMonitorTime $Result.ResumeUtc
        $away = @($relevant | Where-Object { (ConvertTo-CWMonitorTime $_.EventUtc) -lt $resume })
        $present = @($relevant | Where-Object { (ConvertTo-CWMonitorTime $_.EventUtc) -ge $resume })
    }
    $alerts = New-Object 'Collections.Generic.List[object]'

    if ($away.Count -gt 0) {
        $continuing = @($away | Where-Object { $_.Type -eq 'Opened' -and $episodes.ContainsKey([string]$_.EpisodeId) -and $episodes[[string]$_.EpisodeId].Status -eq 'Open' })
        if ($continuing.Count -gt 0) {
            $labels = @($continuing | ForEach-Object { (Get-CWMonitorEpisodeLabel $_.Kind $_.Target) + '（' + (Format-CWMonitorTime $_.EventUtc) + '～）' })
            if ($continuing.Count -eq 1) {
                $only = $continuing[0]
                $alerts.Add((New-CWMonitorAlert -Kind 'Continuing' -Title ('Critical Watch — ' + (Get-CWMonitorEpisodeLabel $only.Kind $only.Target) + '（継続中）') -Lines @((Get-CWMonitorOpenedText $only), $footer) -Transitions $continuing -NowUtc $NowUtc))
            }
            else {
                $alerts.Add((New-CWMonitorAlert -Kind 'Continuing' -Title ('Critical Watch — 継続中の障害 ' + $continuing.Count + '件') -Lines @((Join-CWMonitorLabels $labels), $footer) -Transitions $continuing -NowUtc $NowUtc))
            }
        }
        $summarized = @($away | Where-Object { $continuing -notcontains $_ })
        if ($summarized.Count -gt 0) {
            $lines = New-Object 'Collections.Generic.List[string]'
            foreach ($group in @($summarized | Group-Object { [string]$_.EpisodeId })) {
                $first = $group.Group[0]
                $episode = $episodes[[string]$first.EpisodeId]
                $text = Get-CWMonitorEpisodeLabel $first.Kind $first.Target
                if ($null -ne $episode) {
                    $text += (' ' + (Format-CWMonitorTime $episode.OpenedUtc) + '～' + (Format-CWMonitorTime $episode.RecoveredUtc))
                    $outcome = Get-CWMonitorOutcomeLabel ([string]$episode['Outcome'])
                    if ($outcome) { $text += ('（' + $outcome + '）') }
                }
                $lines.Add($text)
            }
            $alerts.Add((New-CWMonitorAlert -Kind 'AwaySummary' -Title ('Critical Watch — 離席中の障害と復旧 ' + $lines.Count + '件') -Lines @((Join-CWMonitorLabels $lines.ToArray()), $footer) -Transitions $summarized -NowUtc $NowUtc))
        }
    }

    $opened = @($present | Where-Object { $_.Type -eq 'Opened' })
    if ($opened.Count -eq 1) {
        $only = $opened[0]
        $alerts.Add((New-CWMonitorAlert -Kind 'Opened' -Title ('Critical Watch — ' + (Get-CWMonitorEpisodeLabel $only.Kind $only.Target)) -Lines @((Get-CWMonitorOpenedText $only), $footer) -Transitions $opened -NowUtc $NowUtc))
    }
    elseif ($opened.Count -gt 1) {
        $labels = @($opened | ForEach-Object { Get-CWMonitorEpisodeLabel $_.Kind $_.Target })
        $alerts.Add((New-CWMonitorAlert -Kind 'Opened' -Title ('Critical Watch — 障害 ' + $opened.Count + '件') -Lines @((Join-CWMonitorLabels $labels), $footer) -Transitions $opened -NowUtc $NowUtc))
    }
    $recovered = @($present | Where-Object { $_.Type -eq 'Recovered' })
    if ($recovered.Count -gt 0) {
        $labels = @($recovered | ForEach-Object { (Get-CWMonitorEpisodeLabel $_.Kind $_.Target) + '（' + (Format-CWMonitorTime $_.OpenedUtc) + '～' + (Format-CWMonitorTime $_.EventUtc) + '）' })
        $title = 'Critical Watch — 復旧 ' + $recovered.Count + '件'
        if ($recovered.Count -eq 1) { $title = 'Critical Watch — 復旧：' + (Get-CWMonitorEpisodeLabel $recovered[0].Kind $recovered[0].Target) }
        $alerts.Add((New-CWMonitorAlert -Kind 'Recovered' -Title $title -Lines @((Join-CWMonitorLabels $labels), $footer) -Transitions $recovered -NowUtc $NowUtc))
    }
    # Closed without proof of recovery: said as such, never as "復旧".
    $resolved = @($present | Where-Object { $_.Type -eq 'Resolved' })
    if ($resolved.Count -gt 0) {
        $labels = @($resolved | ForEach-Object { (Get-CWMonitorEpisodeLabel $_.Kind $_.Target) + '（' + (Format-CWMonitorTime $_.OpenedUtc) + '～' + (Format-CWMonitorTime $_.EventUtc) + '）' })
        $line = Join-CWMonitorLabels $labels
        $title = 'Critical Watch — 解消（疎通は未確認）'
        if (@($resolved | Where-Object { [string]$_['Outcome'] -ne 'SettingChanged' }).Count -eq 0) {
            $title = 'Critical Watch — Teams送信先の変更'
            $line += ' は、新しい送信先への送信成功で解消しました。元の送信先に届くかは確認していません。'
        }
        $alerts.Add((New-CWMonitorAlert -Kind 'Resolved' -Title $title -Lines @($line, $footer) -Transitions $resolved -NowUtc $NowUtc))
    }
    return @($alerts.ToArray())
}

function New-CWMonitorLedger {
    param([string]$SettingId)
    return @{ SchemaVersion = 1; SettingId = $SettingId; State = (New-CWMonitorState); Outbox = @(); LastCheck = $null }
}

function Test-CWMonitorLedgerStructure {
    param($Ledger, [string]$SettingId)
    if ($Ledger -isnot [Collections.IDictionary] -or $Ledger['SchemaVersion'] -ne 1 -or
        $Ledger['State'] -isnot [Collections.IDictionary] -or $Ledger['Outbox'] -isnot [array]) { return $false }
    $state = $Ledger.State
    if (-not $Ledger.Contains('LastCheck') -or -not $Ledger['SettingId'] -or ($SettingId -and $Ledger.SettingId -ne $SettingId) -or $state['SchemaVersion'] -ne 1) { return $false }
    foreach ($key in @('LastCheckUtc', 'SlotCursorUtc', 'TaskHealthySinceUtc')) {
        if (-not $state.Contains($key) -or ($null -ne $state[$key] -and $null -eq (ConvertTo-CWMonitorTime $state[$key]))) { return $false }
    }
    foreach ($key in @('Processed', 'OpenAttempts', 'LaunchesSeen')) {
        if ($state[$key] -isnot [Collections.IDictionary]) { return $false }
        foreach ($value in $state[$key].Values) {
            if ($null -eq (ConvertTo-CWMonitorTime $value)) { return $false }
        }
    }
    foreach ($key in @('Coverage', 'Episodes', 'Gaps')) {
        if ($state[$key] -isnot [array]) { return $false }
        foreach ($row in $state[$key]) {
            if ($row -isnot [Collections.IDictionary]) { return $false }
            if ($key -eq 'Coverage' -and ($null -eq (ConvertTo-CWMonitorTime $row['StartUtc']) -or $null -eq (ConvertTo-CWMonitorTime $row['EndUtc']))) { return $false }
            if ($key -eq 'Gaps') {
                foreach ($field in (Get-CWMonitorGapDefaults).Keys) { if (-not $row.Contains($field)) { return $false } }
            }
            if ($key -eq 'Episodes' -and (-not $row['EpisodeId'] -or $row['Status'] -notin @('Open', 'Recovered', 'Resolved', 'Superseded') -or
                -not $row.Contains('Outcome') -or -not $row['Kind'] -or $null -eq (ConvertTo-CWMonitorTime $row['OpenedUtc']))) { return $false }
            if ($key -eq 'Episodes' -and $row.Kind -eq 'TeamsSendFailed') {
                if ($row['Detail'] -isnot [Collections.IDictionary] -or $row.Detail['FirstFailure'] -isnot [Collections.IDictionary]) { return $false }
                foreach ($field in @('SettingId', 'RunAsSid', 'ErrorStage', 'TeamsErrorCode')) { if (-not $row.Detail.FirstFailure.Contains($field)) { return $false } }
            }
        }
    }
    $ids = @{}
    foreach ($item in $Ledger.Outbox) {
        if ($item -isnot [Collections.IDictionary] -or [string]::IsNullOrWhiteSpace($item['NotificationId']) -or
            [string]::IsNullOrWhiteSpace($item['Title']) -or $item['Lines'] -isnot [array] -or $item['Delivered'] -isnot [bool]) { return $false }
        foreach ($field in (Get-CWMonitorOutboxDefaults).Keys) { if (-not $item.Contains($field)) { return $false } }
        if ($ids.ContainsKey($item.NotificationId)) { return $false }
        $ids[$item.NotificationId] = $true
        if ($item.Abandoned -isnot [bool] -or ($item.Attempts -isnot [int] -and $item.Attempts -isnot [long]) -or $item.Attempts -lt 0) { return $false }
    }
    return $true
}

function Read-CWMonitorLedger {
    param([Parameter(Mandatory = $true)][string]$Path, [string]$SettingId)
    try { $bytes = [IO.File]::ReadAllBytes($Path) }
    catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] { return @{ Status = 'Missing'; Ledger = $null; Hash = $null } }
    catch [UnauthorizedAccessException], [IO.IOException] { return @{ Status = 'Unreadable'; Ledger = $null; Hash = $null } }
    $hash = Get-CWMonitorHash ([Convert]::ToBase64String($bytes)) 32
    try {
        $ledger = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([Text.Encoding]::UTF8.GetString($bytes)))
        if (-not (Test-CWMonitorLedgerStructure $ledger $SettingId)) { throw 'Unexpected ledger structure.' }
        return @{ Status = 'Ok'; Ledger = $ledger; Hash = $hash }
    }
    catch { return @{ Status = 'Corrupt'; Ledger = $null; Hash = $hash } }
}

function Save-CWMonitorLedger {
    param([string]$Path, [Collections.IDictionary]$Ledger)
    Write-CWAtomicText $Path (ConvertTo-Json -InputObject $Ledger -Depth 12)
}

function Invoke-CWCorruptMonitorLedger {
    # The damaged ledger is left untouched for inspection. One notification is shown
    # per distinct damaged content, tracked in a separate marker file.
    param([string]$Directory, [string]$Hash, [scriptblock]$Deliver, [DateTimeOffset]$NowUtc)
    $markerPath = Join-Path $Directory 'ledger-damaged.json'
    $marker = $null
    if ([IO.File]::Exists($markerPath)) {
        try { $marker = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText($markerPath))) } catch { $marker = $null }
    }
    if ($marker -is [Collections.IDictionary] -and [string]$marker.Hash -eq $Hash -and [bool]$marker.Delivered) {
        return [pscustomobject]@{ Status = 'LedgerCorrupt'; Alerts = @(); Delivered = 0 }
    }
    $transition = @{ EpisodeId = 'ledger-' + $Hash; Type = 'Opened' }
    $alert = New-CWMonitorAlert -Kind 'LedgerCorrupt' -Title ('Critical Watch — ' + (Get-CWMonitorEpisodeLabel 'MonitorUnavailable' 'Ledger')) -Lines @('監視台帳 ledger.json を読み取れないため、障害の有無を判定できません。元のファイルはそのまま残しています。', (Get-CWMonitorFooter)) -Transitions @($transition) -NowUtc $NowUtc
    $marker = @{ Hash = $Hash; NotificationId = $alert.NotificationId; DetectedUtc = $NowUtc.ToString('o'); Delivered = $false }
    Write-CWAtomicText $markerPath (ConvertTo-Json -InputObject $marker -Depth 4)
    $delivered = 0
    try { & $Deliver $alert; $marker.Delivered = $true; $delivered = 1 } catch { $marker.LastErrorType = $_.Exception.GetType().Name }
    Write-CWAtomicText $markerPath (ConvertTo-Json -InputObject $marker -Depth 4)
    return [pscustomobject]@{ Status = 'LedgerCorrupt'; Alerts = @($alert); Delivered = $delivered }
}

function Get-CWMonitoredRunRecords {
    # Finished records, since monitoring began, that carry a notice of their own.
    param($Config, $Observation, [DateTimeOffset]$NowUtc)
    if ($Observation['RecordsStatus'] -ne 'Ok') { return }
    $since = ConvertTo-CWMonitorTime $Config['MonitorStartUtc']
    if ($null -eq $since) { return }
    foreach ($record in @($Observation['Records'])) {
        if ($record -isnot [Collections.IDictionary] -or $record['Phase'] -ne 'Finished') { continue }
        if (-not $record['RunId'] -or -not $record['SourceWarnings']) { continue }
        $started = ConvertTo-CWMonitorTime $record['StartedUtc']
        if ($null -eq $started -or $started -lt $since -or $started -lt $NowUtc.AddDays(-95)) { continue }
        $manual = $record['Origin'] -eq 'Manual' -and -not $record['TaskPath']
        $scheduled = $record['Origin'] -eq 'ScheduledTask' -and $record['TaskPath'] -ieq $Config.TaskPath
        if ($manual -or $scheduled) { $record }
    }
}

function New-CWMonitorVulnerabilityAlerts {
    # One notification per run's saved CVE decision. Many at once (a long absence or
    # a lost monitor ledger) become one summary, so a resend never floods the screen.
    param($Config, $State, [object[]]$Due, [DateTimeOffset]$NowUtc)
    $due = @($Due | Where-Object { $null -ne $_ } | Sort-Object { [string]$_.RunId })
    foreach ($entry in $due) { $State.Processed['Vulnerabilities|' + $entry.RunId] = $NowUtc.ToString('o') }
    $announce = @($due | Where-Object { $_.Count -gt 0 })
    $timeOf = { param($Entry) (ConvertTo-CWMonitorTime $Entry.StartedUtc).ToLocalTime().ToString('yyyy-MM-dd HH:mm') }
    if ($announce.Count -le 3) {
        foreach ($entry in $announce) {
            $alert = Get-CWMonitorOutboxDefaults
            $alert.NotificationId = 'n' + (Get-CWMonitorHash ([string]$Config.SettingId + '|Vulnerabilities|' + $entry.RunId))
            $alert.Kind = 'Vulnerabilities'
            $alert.CreatedUtc = $NowUtc.ToString('o')
            $alert.Title = 'Critical Watch — 脆弱性情報 ' + $entry.Count + '件'
            $alert.Lines = @([string]$entry.Example, ((& $timeOf $entry) + ' の収集：runs\' + $entry.RunId + '\candidates.csv'))
            $alert
        }
        return
    }
    $total = 0
    foreach ($entry in $announce) { $total += [int]$entry.Count }
    $first = $announce[0]
    $latest = $announce[$announce.Count - 1]
    $alert = Get-CWMonitorOutboxDefaults
    $alert.NotificationId = 'n' + (Get-CWMonitorHash ([string]$Config.SettingId + '|Vulnerabilities|' + (@($announce | ForEach-Object { $_.RunId }) -join ',')))
    $alert.Kind = 'Vulnerabilities'
    $alert.CreatedUtc = $NowUtc.ToString('o')
    $alert.Title = 'Critical Watch — 脆弱性情報 ' + $total + '件（' + $announce.Count + '回の収集）'
    $alert.Lines = @(('最新：' + [string]$latest.Example), ((& $timeOf $first) + '～' + (& $timeOf $latest) + ' の収集：各回の runs\<実行ID>\candidates.csv'))
    $alert
}

function New-CWMonitorCollectionAlerts {
    param($Config, $State, $Observation, [DateTimeOffset]$NowUtc)
    $records = @(Get-CWMonitoredRunRecords $Config $Observation $NowUtc | Sort-Object { (ConvertTo-CWMonitorTime $_.StartedUtc).UtcTicks })
    foreach ($record in $records) {
        $runId = [string]$record['RunId']
        $at = (ConvertTo-CWMonitorTime $record.StartedUtc).ToLocalTime().ToString('yyyy-MM-dd HH:mm')
        $warnings = $record['SourceWarnings']
        if ($warnings) {
            foreach ($source in ($warnings.Keys | Sort-Object)) {
                $summary = $warnings[$source]
                $key = 'SourceWarning|' + $source + '|' + $summary.WarningRunId
                if ($State.Processed.ContainsKey($key)) { continue }
                $alert = Get-CWMonitorOutboxDefaults
                $alert.NotificationId = 'n' + (Get-CWMonitorHash ([string]$Config.SettingId + '|' + $key))
                $alert.Kind = 'SourceWarning'
                $alert.CreatedUtc = $NowUtc.ToString('o')
                $alert.Title = 'Critical Watch — ' + (Get-CWMonitorSourceLabel $source) + ' の収集警告 ' + $summary.Count + '件'
                $alert.Lines = @([string]$summary.Example, ($at + ' の収集：runs\' + $runId + '\status.json'))
                $State.Processed[$key] = $NowUtc.ToString('o')
                $alert
            }
        }
    }
    # Each run's decision saved with its collection (runs\<id>\notices.json), from
    # every run in the output directory since monitoring began, scheduled or manual.
    $since = ConvertTo-CWMonitorTime $Config['MonitorStartUtc']
    $due = New-Object 'Collections.Generic.List[object]'
    foreach ($notice in @($Observation['Notices'])) {
        if ($notice -isnot [Collections.IDictionary] -or $State.Processed.ContainsKey('Vulnerabilities|' + $notice.RunId)) { continue }
        $started = ConvertTo-CWMonitorTime $notice['StartedUtc']
        if ($null -eq $since -or $null -eq $started -or $started -lt $since) { continue }
        $due.Add($notice)
    }
    New-CWMonitorVulnerabilityAlerts -Config $Config -State $State -Due $due.ToArray() -NowUtc $NowUtc
}

function Invoke-CWBatchMonitor {
    param(
        [Parameter(Mandatory = $true)][string]$Directory,
        [Parameter(Mandatory = $true)][Collections.IDictionary]$Config,
        [Parameter(Mandatory = $true)][scriptblock]$Gather,
        [Parameter(Mandatory = $true)][scriptblock]$Deliver,
        [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
    )
    [void][IO.Directory]::CreateDirectory($Directory)
    $lock = $null
    try { $lock = [IO.File]::Open((Join-Path $Directory '.monitor.lock'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None) }
    catch {
        $failure = $_.Exception.GetBaseException()
        if ($failure -is [IO.IOException] -and ($failure.HResult -band 0xffff) -in @(32, 33)) {
            return [pscustomobject]@{ Status = 'Busy'; Alerts = @(); Delivered = 0 }
        }
        throw
    }
    try {
        $ledgerPath = Join-Path $Directory 'ledger.json'
        $read = Read-CWMonitorLedger -Path $ledgerPath -SettingId $Config.SettingId
        if ($read.Status -eq 'Unreadable') { throw [IO.IOException]'監視台帳 ledger.json を読み取れません。ファイルと読み取り権限を確認してください。' }
        if ($read.Status -eq 'Corrupt') { return (Invoke-CWCorruptMonitorLedger -Directory $Directory -Hash $read.Hash -Deliver $Deliver -NowUtc $NowUtc) }
        $ledger = $read.Ledger
        if ($null -eq $ledger) { $ledger = New-CWMonitorLedger -SettingId ([string]$Config.SettingId) }
        $observation = & $Gather $Config $ledger.State
        $result = Get-CWMonitorTransitions -Config $Config -State $ledger.State -Observation $observation -NowUtc $NowUtc
        $alerts = @(New-CWMonitorAlerts -Result $result -NowUtc $NowUtc)
        $alerts += @(New-CWMonitorCollectionAlerts -Config $Config -State $result.NextState -Observation $observation -NowUtc $NowUtc)
        $known = @{}
        foreach ($item in @($ledger.Outbox)) { $known[[string]$item.NotificationId] = $true }
        foreach ($alert in $alerts) {
            if (-not $known.ContainsKey([string]$alert.NotificationId)) { $ledger.Outbox = @(@($ledger.Outbox) + $alert) }
        }
        $ledger.State = $result.NextState
        $ledger.LastCheck = @{ Utc = $NowUtc.ToString('o'); IsResume = [bool]$result.IsResume; Transitions = @($result.Transitions).Count }
        # The decisions, the reading position and the planned notifications are saved
        # together before anything reaches Windows: a stop after this point delivers
        # the same notification ids next time instead of losing them.
        Save-CWMonitorLedger -Path $ledgerPath -Ledger $ledger
        $delivered = 0
        foreach ($item in @($ledger.Outbox | Where-Object { -not $_.Delivered -and -not $_.Abandoned })) {
            try {
                & $Deliver $item
                $item.Delivered = $true
                $item.DeliveredUtc = $NowUtc.ToString('o')
                $delivered++
            }
            catch {
                $item.Attempts = [int]$item.Attempts + 1
                $item.LastErrorType = $_.Exception.GetType().Name
                # About one day of five-minute retries; the list keeps it either way.
                if ($item.Attempts -ge 288) { $item.Abandoned = $true }
            }
        }
        # The outbox stays in the order alerts were planned (a continuing problem before
        # the summary of an absence); only the oldest delivered entries beyond 50 go.
        $excess = @($ledger.Outbox | Where-Object { $_.Delivered }).Count - 50
        $kept = New-Object 'Collections.Generic.List[object]'
        foreach ($item in @($ledger.Outbox)) {
            if ($item.Delivered -and $excess -gt 0) { $excess--; continue }
            $kept.Add($item)
        }
        $ledger.Outbox = @($kept.ToArray())
        Save-CWMonitorLedger -Path $ledgerPath -Ledger $ledger
        $pending = @($ledger.Outbox | Where-Object { -not $_.Delivered }).Count
        $status = if ($pending -gt 0) { 'DeliveryFailed' } else { 'Checked' }
        return [pscustomobject]@{ Status = $status; Alerts = $alerts; Delivered = $delivered; Pending = $pending; Transitions = @($result.Transitions); IsResume = [bool]$result.IsResume }
    }
    finally { if ($null -ne $lock) { $lock.Dispose() } }
}

function Test-CWMonitorOperationRecord {
    param([Collections.IDictionary]$Record, [string]$Name)
    foreach ($field in (Get-CWMonitorInputDefaults 'Record').Keys) { if (-not $Record.Contains($field)) { return $false } }
    if ($Record['SchemaVersion'] -ne 1 -or $Record['Phase'] -notin @('Started', 'Finished') -or (Get-CWOperationFileName $Record) -ine $Name -or
        $Record['Origin'] -notin @('Manual', 'ScheduledTask') -or
        $null -eq (ConvertTo-CWMonitorTime $Record['StartedUtc']) -or $Record['Sources'] -isnot [Collections.IDictionary]) { return $false }
    if (($Record['Origin'] -eq 'ScheduledTask') -ne (-not [string]::IsNullOrWhiteSpace($Record['TaskPath']))) { return $false }
    foreach ($sourceStatus in $Record.Sources.Values) {
        if ($sourceStatus -notin @('Success', 'Failed')) { return $false }
    }
    if ($Record.Phase -eq 'Finished') {
        if ($null -eq (ConvertTo-CWMonitorTime $Record['FinishedUtc']) -or $Record['ExitCode'] -notin @(0, 1, 2) -or
            $Record['OutputFailures'] -isnot [array] -or $Record['OutputStatus'] -notin @('Success', 'Partial', 'NotReached') -or
            $Record['TeamsStatus'] -notin @('Sent', 'Failed', 'Skipped', 'NotReached', 'NotConfigured', 'NothingToSend')) { return $false }
    }
    if ($Record.Contains('SourceWarnings')) {
        $warnings = $Record.SourceWarnings
        if ($Record.Phase -ne 'Finished' -or $Record['RunId'] -cnotmatch '^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$' -or
            $warnings -isnot [Collections.IDictionary] -or $warnings.Count -lt 1 -or $warnings.Count -gt 32) { return $false }
        foreach ($source in $warnings.Keys) {
            $summary = $warnings[$source]
            if ($source -cnotmatch '^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$' -or $Record.Sources[$source] -ne 'Success' -or
                $summary -isnot [Collections.IDictionary] -or $summary['WarningRunId'] -isnot [string] -or
                $summary.WarningRunId -cnotmatch '^[0-9]{8}T[0-9]{9}Z-[a-f0-9]{8}$' -or
                ($summary['Count'] -isnot [int] -and $summary['Count'] -isnot [long]) -or $summary.Count -le 0 -or $summary.Count -gt [int]::MaxValue -or
                $summary['Example'] -isnot [string] -or [string]::IsNullOrWhiteSpace($summary.Example) -or $summary.Example.Length -gt 256 -or
                $summary.Example -match '[\x00-\x1f\x7f]') { return $false }
        }
    }
    return $true
}

function Read-CWOperationRecords {
    # Reads <output>\operations: the records written in the last 90 days. Older files stay
    # where they are and are not read. An attempt is known by its finished record once
    # that can be read, otherwise by its start. A file that cannot be read now (another
    # process has it open) is read next time. Held lists every file that exists but could
    # not be used now (damaged, or held), with its write time, so the monitor can wait for
    # it; Corrupt names the damaged ones. Neither names a file of an attempt whose
    # finished record was read.
    param([Parameter(Mandatory = $true)][string]$OutputDirectory, [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow)
    $result = @{ Status = 'Ok'; Records = @(); Corrupt = @(); Held = @() }
    $folder = Join-Path $OutputDirectory 'operations'
    try { $files = @(([IO.DirectoryInfo]::new($folder)).GetFiles('*.json')) }
    catch {
        $failure = $_.Exception.GetBaseException()
        if ($failure -is [IO.DirectoryNotFoundException]) { return $result }
        if ($failure -is [UnauthorizedAccessException]) { $result.Status = 'AccessDenied' } else { $result.Status = 'Error' }
        return $result
    }
    $oldest = $NowUtc.UtcDateTime.AddDays(-90)
    $byAttempt = @{}
    $corrupt = New-Object 'Collections.Generic.List[string]'
    $held = New-Object 'Collections.Generic.List[object]'
    foreach ($file in $files) {
        if ($file.LastWriteTimeUtc -lt $oldest) { continue }
        $name = $file.Name
        $written = ([DateTimeOffset]$file.LastWriteTimeUtc).ToString('o')
        try { $text = [IO.File]::ReadAllText($file.FullName) }
        catch {
            $failure = $_.Exception.GetBaseException()
            if ($failure -is [UnauthorizedAccessException]) { $result.Status = 'AccessDenied'; return $result }
            if ($failure -isnot [IO.FileNotFoundException] -and -not ($failure -is [IO.IOException] -and ($failure.HResult -band 0xffff) -in @(32, 33))) {
                $result.Status = 'Error'; return $result
            }
            $held.Add(@{ Name = $name; LastWriteUtc = $written })
            continue
        }
        $record = $null
        try { $record = ConvertTo-CWHashtable (ConvertFrom-CWJsonText $text) } catch { $record = $null }
        $valid = $false
        if ($record -is [Collections.IDictionary]) {
            try { $valid = Test-CWMonitorOperationRecord $record $name }
            catch { $valid = $false }
        }
        if (-not $valid) {
            $corrupt.Add($name)
            $held.Add(@{ Name = $name; LastWriteUtc = $written })
            continue
        }
        $id = ([string]$record.AttemptId).ToLowerInvariant()
        if (-not $byAttempt.ContainsKey($id) -or $record.Phase -eq 'Finished') { $byAttempt[$id] = $record }
    }
    $finished = @{}
    foreach ($id in $byAttempt.Keys) { if ($byAttempt[$id].Phase -eq 'Finished') { $finished[$id] = $true } }
    $result.Records = @($byAttempt.Values)
    $result.Corrupt = @($corrupt | Where-Object { -not $finished.ContainsKey((Get-CWOperationAttemptId $_).ToLowerInvariant()) })
    $result.Held = @($held | Where-Object { -not $finished.ContainsKey((Get-CWOperationAttemptId $_.Name).ToLowerInvariant()) })
    return $result
}

function Get-CWTaskLaunchEvidence {
    # Optional: the Task Scheduler history log tells time-triggered starts (107) from
    # user-requested ones (110). It is often disabled; then nothing is known.
    param([Parameter(Mandatory = $true)][string]$TaskPath, [DateTimeOffset]$SinceUtc)
    $logName = 'Microsoft-Windows-TaskScheduler/Operational'
    try {
        $log = Get-WinEvent -ListLog $logName -ErrorAction Stop
        if (-not $log.IsEnabled) { return @() }
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = $logName; Id = @(107, 110); StartTime = $SinceUtc.LocalDateTime } -MaxEvents 500 -ErrorAction Stop)
    }
    catch { return @() }
    return @(foreach ($event in $events) {
        if ($event.Properties.Count -lt 1 -or [string]$event.Properties[0].Value -ine $TaskPath) { continue }
        $trigger = 'User'
        if ($event.Id -eq 107) { $trigger = 'Schedule' }
        @{ TimeUtc = ([DateTimeOffset]$event.TimeCreated).ToUniversalTime().ToString('o'); Trigger = $trigger }
    })
}

function Resolve-CWAccountSid {
    # A task principal is stored as an account name or as a SID; null when neither resolves.
    param([string]$Account)
    if ([string]::IsNullOrWhiteSpace($Account)) { return $null }
    try { return (New-Object Security.Principal.NTAccount($Account)).Translate([Security.Principal.SecurityIdentifier]).Value }
    catch { try { return (New-Object Security.Principal.SecurityIdentifier($Account)).Value } catch { return $null } }
}

function ConvertTo-CWMonitorTaskObservation {
    # Reduces a scheduler snapshot (Get-CWScheduledTaskSnapshot) to the facts the
    # monitor judges, reusing the collector task assessment for its arguments.
    param([Collections.IDictionary]$Snapshot, [Collections.IDictionary]$Config)
    # Only Error snapshots carry an error code; strict mode needs the indexer here.
    if ([string]$Snapshot['Status'] -ne 'Present') { return @{ Status = [string]$Snapshot['Status']; ErrorCode = $Snapshot['ErrorCode'] } }
    $task = $Snapshot.Task
    $engineExists = $false
    $actions = @($task.Actions)
    if ($actions.Count -eq 1 -and $actions[0].Execute) { $engineExists = Test-Path -LiteralPath $actions[0].Execute -PathType Leaf }
    $collectorPath = [string]$Config.CollectorPath
    $assessment = Get-CWTaskAssessment -WindowsPlatform $true -Task $task -CollectorPath $collectorPath -OutputDirectory ([string]$Config.OutputDirectory) -EngineExists $engineExists -RequireTask
    # The weekly triggers as local start boundaries and day masks, read in this PC's time
    # zone. Any other trigger leaves the schedule empty, reported as UnsupportedTrigger.
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $schedule = New-Object 'Collections.Generic.List[object]'
    foreach ($trigger in @($task.Triggers)) {
        $daysProperty = $trigger.PSObject.Properties['DaysOfWeek']
        $start = [datetime]::MinValue
        $parsed = [datetime]::TryParse([string]$trigger.StartBoundary, $culture, [Globalization.DateTimeStyles]::None, [ref]$start)
        if (-not $parsed -or [string]$trigger.CimClass.CimClassName -ne 'MSFT_TaskWeeklyTrigger' -or -not $trigger.Enabled -or $null -eq $daysProperty) { $schedule.Clear(); break }
        $schedule.Add(@{ StartLocal = $start.ToString('yyyy-MM-ddTHH:mm:ss', $culture); DaysOfWeek = [int]$daysProperty.Value })
    }
    $collectorSid = Resolve-CWAccountSid ([string]$task.Principal.UserId)
    $action = $null
    if (@($assessment.Actions).Count -eq 1) { $action = $assessment.Actions[0] }
    $scheduledTaskPath = $null; $outputDirectory = $null
    if ($null -ne $action) { $scheduledTaskPath = $action.ScheduledTaskPath; $outputDirectory = $action.OutputDirectory }
    return @{
        Status = 'Present'; Enabled = [bool]$Snapshot.Enabled; Running = [bool]$Snapshot.Running
        LogonType = [string]$task.Principal.LogonType
        CollectorIsMonitorUser = [bool]($collectorSid -and $collectorSid -eq [string]$Config.ReceiverSid)
        # @() over a List of hashtables throws "Argument types do not match"; ToArray does not.
        Schedule = $schedule.ToArray(); TimeZoneId = [TimeZoneInfo]::Local.Id
        ScheduledTaskPath = $scheduledTaskPath; OutputDirectory = $outputDirectory
        LastRunUtc = $Snapshot.LastRunUtc; LastTaskResult = $Snapshot.LastTaskResult
        Issues = @($assessment.Issues | Where-Object { $_ -notin @('TaskDisabled', 'WrongScheduledTaskPath') })
    }
}

function Get-CWRunIdTime {
    # Run ids begin with their UTC start (yyyyMMddTHHmmssfffZ).
    param([string]$RunId)
    if ($RunId -notmatch '^(\d{8}T\d{9}Z)-') { return $null }
    $parsed = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParseExact($Matches[1], 'yyyyMMdd\THHmmssfff\Z', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) { return $parsed.ToUniversalTime() }
    return $null
}

function Read-CWRunNoticeFiles {
    # The saved notification decisions of runs started since SinceUtc that the monitor
    # has not acknowledged yet (Known). A run without notices.json is still being saved
    # while it has no status.json (written after the decision), and damaged once it has.
    param([Parameter(Mandatory = $true)][string]$OutputDirectory, $SinceUtc, [Collections.IDictionary]$Known)
    $result = @{ Status = 'Ok'; Notices = @(); Corrupt = @() }
    try { $folders = [IO.Directory]::GetDirectories((Join-Path $OutputDirectory 'runs')) }
    catch {
        $failure = $_.Exception.GetBaseException()
        if ($failure -is [IO.DirectoryNotFoundException]) { return $result }
        if ($failure -is [UnauthorizedAccessException]) { $result.Status = 'AccessDenied' } else { $result.Status = 'Error' }
        return $result
    }
    $since = ConvertTo-CWMonitorTime $SinceUtc
    $notices = New-Object 'Collections.Generic.List[object]'
    $corrupt = New-Object 'Collections.Generic.List[string]'
    foreach ($folder in @($folders | Sort-Object)) {
        $runId = [IO.Path]::GetFileName($folder)
        if ($null -ne $Known -and $Known.Contains('Vulnerabilities|' + $runId)) { continue }
        $started = Get-CWRunIdTime $runId
        if ($null -eq $started -or ($null -ne $since -and $started -lt $since)) { continue }
        $path = Join-Path $folder 'notices.json'
        $statusPath = Join-Path $folder 'status.json'
        try {
            if (-not [IO.File]::Exists($path)) {
                if (-not [IO.File]::Exists($statusPath)) { continue }
                # The decision is written before the status; both may have just appeared.
                if (-not [IO.File]::Exists($path)) { $corrupt.Add($runId); continue }
            }
            $value = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText($path)))
            Assert-CWRunNotices $value $runId
            $notices.Add(@{ RunId = $runId; StartedUtc = [string]$value.StartedAt; Count = [int]$value.Summary.Count; Example = [string]$value.Summary['Example'] })
        }
        catch {
            $failure = $_.Exception.GetBaseException()
            if ($failure -is [UnauthorizedAccessException]) { $result.Status = 'AccessDenied'; return $result }
            # A file another process has open right now is read at the next check.
            if ($failure -is [IO.FileNotFoundException] -or ($failure -is [IO.IOException] -and ($failure.HResult -band 0xffff) -in @(32, 33))) { continue }
            $corrupt.Add($runId)
        }
    }
    $result.Notices = @($notices.ToArray())
    $result.Corrupt = @($corrupt.ToArray())
    return $result
}

function Get-CWMonitorObservation {
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Config, [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow, [Collections.IDictionary]$State)
    # The scheduler is read before the records: a run that ends in between then
    # already shows its final record.
    $snapshot = Get-CWScheduledTaskSnapshot -TaskPath ([string]$Config.TaskPath)
    $task = ConvertTo-CWMonitorTaskObservation -Snapshot $snapshot -Config $Config
    $evidence = @()
    if ($task.Status -eq 'Present') { $evidence = @(Get-CWTaskLaunchEvidence -TaskPath ([string]$Config.TaskPath) -SinceUtc $NowUtc.AddDays(-14)) }
    $records = Read-CWOperationRecords -OutputDirectory ([string]$Config.OutputDirectory) -NowUtc $NowUtc
    $known = $null
    if ($null -ne $State -and $State['Processed'] -is [Collections.IDictionary]) { $known = $State.Processed }
    $notices = Read-CWRunNoticeFiles -OutputDirectory ([string]$Config.OutputDirectory) -SinceUtc $Config['MonitorStartUtc'] -Known $known
    return @{
        Task = $task; LaunchEvidence = $evidence; RecordsStatus = $records.Status; Records = $records.Records; CorruptRecords = $records.Corrupt; HeldRecords = $records.Held
        Notices = $notices.Notices; NoticesStatus = $notices.Status; CorruptNotices = $notices.Corrupt
    }
}

function Read-CWMonitorConfig {
    param([Parameter(Mandatory = $true)][string]$Directory)
    $path = Join-Path $Directory 'config.json'
    $config = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText($path)))
    if ($config -isnot [Collections.IDictionary] -or [int]$config.SchemaVersion -ne 1 -or -not $config.SettingId -or
        -not $config.TaskPath -or -not $config.OutputDirectory -or -not $config['AppId'] -or -not $config['MonitorTaskName'] -or
        -not $config['CollectorPath'] -or -not $config['ReceiverSid'] -or
        $null -eq (ConvertTo-CWMonitorTime $config['MonitorStartUtc']) -or $config['TeamsRequired'] -isnot [bool]) {
        throw ('Invalid monitor config: ' + $path)
    }
    return $config
}
