# Registration, removal and the status list of the batch monitor. Every change to
# Windows goes through an operations table, so tests can replace the scheduler, the
# Start menu and the registry. Removal never touches the collector task, its output
# or the saved Teams webhook.

function New-CWMonitorRegistrationPlan {
    param(
        [Parameter(Mandatory = $true)][string]$TaskPath,
        [Parameter(Mandatory = $true)][string]$OutputDirectory,
        [bool]$TeamsRequired,
        [Parameter(Mandatory = $true)][string]$ScriptRoot,
        [Parameter(Mandatory = $true)][string]$ReceiverSid,
        [Parameter(Mandatory = $true)][string]$ReceiverName,
        [string]$CollectorPath,
        [string]$MonitorRoot,
        [string]$StartMenuDirectory,
        [string]$SystemRoot = $env:SystemRoot,
        [string]$ComputerName = [Environment]::MachineName,
        [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
    )
    $normalizedTask = '\' + $TaskPath.Trim().TrimStart('\')
    if ($normalizedTask -notmatch '^\\[^"\\/:*?<>|\x00-\x1F]+(?:\\[^"\\/:*?<>|\x00-\x1F]+)*$') { throw 'TaskPath must look like \CriticalWatch.' }
    if (-not $MonitorRoot) { $MonitorRoot = Get-CWMonitorRoot }
    if (-not $StartMenuDirectory) { $StartMenuDirectory = [Environment]::GetFolderPath([Environment+SpecialFolder]::Programs) }
    if (-not $CollectorPath) { $CollectorPath = Join-Path $ScriptRoot 'Collect-Critical.ps1' }
    $output = [IO.Path]::GetFullPath($OutputDirectory)
    $settingId = Get-CWMonitorSettingId -TaskPath $normalizedTask -OutputDirectory $output -ComputerName $ComputerName
    $short = $settingId.Substring(0, 8)
    # The monitor task lives in the scheduler shared by every user of this PC, so its name
    # carries both the setting and the receiving user. The Start menu item and the sender
    # are per user; the item's file name still carries the setting, so two settings with
    # the same task name (another folder or output) never share one.
    $receiverKey = Get-CWMonitorHash ('receiver|' + $ReceiverSid.ToUpperInvariant()) 8
    $monitorTaskName = 'CriticalWatch Monitor ' + $short + '-' + $receiverKey
    $taskLeaf = $normalizedTask.Substring($normalizedTask.LastIndexOf('\') + 1)
    $displayName = 'Critical Watch 運用状況'
    if ($taskLeaf -ine 'CriticalWatch') { $displayName += (' - ' + $taskLeaf) }
    $powershell = Get-CWWindowsPowerShellPath -SystemRoot $SystemRoot
    $conhost = Join-Path $SystemRoot 'System32\conhost.exe'
    # The monitor always runs under Windows PowerShell 5.1, fixed here at registration.
    # conhost --headless keeps the five-minute check from flashing a console window.
    $hostArguments = '--headless "{0}" -NoProfile -NonInteractive -WindowStyle Hidden -File "{1}" -SettingId {2}'
    $settingDirectory = Join-Path $MonitorRoot $settingId
    $shortcutPath = Join-Path $StartMenuDirectory ($displayName + ' (' + $short + ').lnk')
    return [pscustomobject]@{
        SettingId = $settingId; SettingDirectory = $settingDirectory; ConfigPath = (Join-Path $settingDirectory 'config.json')
        MonitorTaskName = $monitorTaskName; AppId = ('CriticalWatch.BatchMonitor.' + $short); DisplayName = $displayName
        ShortcutPath = $shortcutPath
        TaskExecute = $conhost; TaskArguments = ($hostArguments -f $powershell, (Join-Path $ScriptRoot 'Watch-CriticalBatch.ps1'), $settingId)
        ShortcutTarget = $conhost; ShortcutArguments = ($hostArguments -f $powershell, (Join-Path $ScriptRoot 'Show-CriticalBatchStatus.ps1'), $settingId)
        WorkingDirectory = $ScriptRoot; IconPath = $powershell
        Config = [ordered]@{
            SchemaVersion = 1; SettingId = $settingId; ComputerName = $ComputerName; TaskPath = $normalizedTask
            CollectorPath = $CollectorPath; OutputDirectory = $output; TeamsRequired = $TeamsRequired
            MonitorStartUtc = $NowUtc.ToUniversalTime().ToString('o'); ReceiverSid = $ReceiverSid; ReceiverName = $ReceiverName
            AppId = ('CriticalWatch.BatchMonitor.' + $short); MonitorTaskName = $monitorTaskName
            DisplayName = $displayName; ShortcutPath = $shortcutPath
        }
    }
}

function Register-CWMonitorTask {
    param([Parameter(Mandatory = $true)]$Plan)
    $service = New-Object -ComObject 'Schedule.Service'
    $service.Connect()
    $folder = $service.GetFolder('\')
    $definition = $service.NewTask(0)
    $definition.RegistrationInfo.Description = 'Critical Watch batch monitor: Windows notifications when scheduled collections or Teams posts fail.'
    $receiver = [string]$Plan.Config.ReceiverName
    $taskLogonInteractiveToken = 3
    $definition.Principal.UserId = $receiver
    $definition.Principal.LogonType = $taskLogonInteractiveToken
    $definition.Principal.RunLevel = 0
    $settings = $definition.Settings
    $settings.StartWhenAvailable = $true
    $settings.MultipleInstances = 2
    $settings.ExecutionTimeLimit = 'PT10M'
    $settings.DisallowStartIfOnBatteries = $false
    $settings.StopIfGoingOnBatteries = $false
    $taskTriggerLogon = 9
    $logon = $definition.Triggers.Create($taskTriggerLogon)
    $logon.UserId = $receiver
    $taskTriggerTime = 1
    $repeat = $definition.Triggers.Create($taskTriggerTime)
    $repeat.StartBoundary = Format-CWTaskStartBoundary -StartAt (Get-Date)
    $repeat.Repetition.Interval = 'PT5M'
    $action = $definition.Actions.Create(0)
    $action.Path = [string]$Plan.TaskExecute
    $action.Arguments = [string]$Plan.TaskArguments
    $action.WorkingDirectory = [string]$Plan.WorkingDirectory
    # TASK_CREATE_OR_UPDATE keeps a repeated registration of the same setting idempotent.
    $taskCreateOrUpdate = 6
    [void]$folder.RegisterTaskDefinition([string]$Plan.MonitorTaskName, $definition, $taskCreateOrUpdate, $receiver, $null, $taskLogonInteractiveToken, $null)
}

function Unregister-CWMonitorTask {
    param([Parameter(Mandatory = $true)][string]$Name)
    $service = New-Object -ComObject 'Schedule.Service'
    $service.Connect()
    try { $service.GetFolder('\').DeleteTask($Name, 0) }
    catch { if ($_.Exception.GetBaseException().HResult -notin @(0x80070002, 0x80070003)) { throw } }
}

function Get-CWMonitorTaskInfo {
    # The owner and arguments of a monitor task, enough to tell this user's task for this
    # setting from anyone else's.
    param([Parameter(Mandatory = $true)][string]$Name)
    $snapshot = Get-CWScheduledTaskSnapshot -TaskPath ('\' + $Name)
    if ([string]$snapshot['Status'] -ne 'Present') { return @{ Status = [string]$snapshot['Status'] } }
    $task = $snapshot.Task
    return @{
        Status = 'Present'; UserSid = (Resolve-CWAccountSid ([string]$task.Principal.UserId))
        Arguments = (@($task.Actions | ForEach-Object { [string]$_.Arguments }) -join ' ')
    }
}

function Get-CWMonitorTaskOwnership {
    # Missing, Owned (this receiving user and this setting), Foreign (confirmed to belong to
    # another user or setting) or Unknown (the scheduler could not be asked, or the task's
    # account could not be resolved). Only an owned task is updated or deleted, and only
    # a confirmed answer lets the rest of a setting be removed.
    param($Plan, [Collections.IDictionary]$Operations)
    $task = $null
    try { $task = & $Operations.GetMonitorTask $Plan.MonitorTaskName }
    catch { return 'Unknown' }
    if ($task -isnot [Collections.IDictionary]) { return 'Unknown' }
    switch ([string]$task['Status']) {
        'Missing' { return 'Missing' }
        'Present' {
            $sid = [string]$task['UserSid']
            if (-not $sid) { return 'Unknown' }
            $ownUser = $sid -eq [string]$Plan.Config.ReceiverSid
            $ownSetting = [string]$task['Arguments'] -match ('(?:^|\s)-SettingId\s+' + [regex]::Escape([string]$Plan.SettingId) + '(?:\s|$)')
            if ($ownUser -and $ownSetting) { return 'Owned' }
            return 'Foreign'
        }
        default { return 'Unknown' }
    }
}

function Test-CWMonitorShortcutForeign {
    # A Start menu item at this path that opens another setting's list.
    param($Plan, [Collections.IDictionary]$Operations)
    if (-not (& $Operations.TestShortcut $Plan.ShortcutPath)) { return $false }
    return ([string](& $Operations.GetShortcutAppId $Plan.ShortcutPath) -ne [string]$Plan.AppId)
}

function New-CWMonitorSetupOperations {
    return @{
        GetCollectorTask = { param($TaskPath) Get-CWScheduledTaskSnapshot -TaskPath $TaskPath }
        TestOutputRead = { param($OutputDirectory) Get-CWMonitorFolderAccess -OutputDirectory $OutputDirectory }
        ReadConfig = { param($Path) if (Test-Path -LiteralPath $Path -PathType Leaf) { Read-CWMonitorConfig -Directory (Split-Path -Parent $Path) } }
        WriteConfig = { param($Path, $Text) [void][IO.Directory]::CreateDirectory((Split-Path -Parent $Path)); Write-CWAtomicText $Path $Text }
        RemoveConfig = { param($Path) [IO.File]::Delete($Path) }
        RemoveSettingDirectory = { param($Path) if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Recurse -Force } }
        TestApp = { param($AppId) Test-CWNotificationApp -AppId $AppId }
        RegisterApp = { param($AppId, $DisplayName, $IconPath) Register-CWNotificationApp -AppId $AppId -DisplayName $DisplayName -IconPath $IconPath }
        UnregisterApp = { param($AppId) Unregister-CWNotificationApp -AppId $AppId }
        TestShortcut = { param($Path) Test-Path -LiteralPath $Path -PathType Leaf }
        GetShortcutAppId = { param($Path) try { Get-CWShortcutAppId -Path $Path } catch { $null } }
        WriteShortcut = { param($Plan) New-CWStartMenuShortcut -Path $Plan.ShortcutPath -Target $Plan.ShortcutTarget -Arguments $Plan.ShortcutArguments -WorkingDirectory $Plan.WorkingDirectory -Description 'Critical Watch の定期収集とTeams通知の運用状況' -IconPath $Plan.IconPath -AppId $Plan.AppId }
        RemoveShortcut = { param($Path) if (Test-Path -LiteralPath $Path -PathType Leaf) { Remove-Item -LiteralPath $Path -Force } }
        GetMonitorTask = { param($Name) Get-CWMonitorTaskInfo -Name $Name }
        RegisterMonitorTask = { param($Plan) Register-CWMonitorTask -Plan $Plan }
        UnregisterMonitorTask = { param($Name) Unregister-CWMonitorTask -Name $Name }
    }
}

function Get-CWMonitorFolderAccess {
    # Whether this account can list the two output folders the monitor reads: operations
    # (each collector attempt) and runs (each run's saved notification decision and its
    # changes). Ok, Missing (no collection has created it yet), AccessDenied or Error.
    param([Parameter(Mandatory = $true)][string]$OutputDirectory)
    $access = [ordered]@{}
    foreach ($name in @('operations', 'runs')) {
        try { [void][IO.Directory]::GetFileSystemEntries((Join-Path $OutputDirectory $name)); $access[$name] = 'Ok' }
        catch {
            $failure = $_.Exception.GetBaseException()
            if ($failure -is [IO.DirectoryNotFoundException]) { $access[$name] = 'Missing' }
            elseif ($failure -is [UnauthorizedAccessException]) { $access[$name] = 'AccessDenied' }
            else { $access[$name] = 'Error' }
        }
    }
    return $access
}

function Get-CWMonitorRegistrationNotes {
    # Read-only checks before registration. Access problems are explained, never fixed by
    # widening permissions.
    param($Plan, [Collections.IDictionary]$Operations)
    $notes = New-Object 'Collections.Generic.List[string]'
    $taskPath = [string]$Plan.Config.TaskPath
    $collector = & $Operations.GetCollectorTask $taskPath
    switch ([string]$collector.Status) {
        'Present' {
            $observed = ConvertTo-CWMonitorTaskObservation -Snapshot $collector -Config $Plan.Config
            if (-not $observed.Enabled) { $notes.Add('収集タスク ' + $taskPath + ' は無効です。有効にするまで「収集タスクが無効」と表示します。') }
            $issues = @($observed.Issues | Where-Object { $_ })
            if ($issues.Count -gt 0) { $notes.Add('収集タスク ' + $taskPath + ' の設定が想定と異なります（' + ($issues -join ', ') + '）。「収集タスクの設定が監視と不一致」と表示します。Register-CriticalTask.ps1 で登録し直してください。') }
            if ($observed.LogonType -in @('Interactive', 'InteractiveToken') -and -not $observed.CollectorIsMonitorUser) {
                $notes.Add('対話ログオンで収集するアカウントと監視するアカウントが同一であることを確認できません。収集の実行記録がない予定時刻は、ログオンの有無が不明なため未実行と判定できず、監視の空白として記録します。')
            }
        }
        'Missing' { $notes.Add('収集タスク ' + $taskPath + ' が見つかりません。Register-CriticalTask.ps1 で登録するまで「収集タスクが見つからない」と表示します。') }
        'AccessDenied' { $notes.Add('このアカウントでは収集タスク ' + $taskPath + ' を読み取れません。監視は「監視不能」と表示します。タスクの読み取りを、このユーザーだけに許可するよう管理者に依頼してください。') }
        default { $notes.Add('収集タスク ' + $taskPath + ' を照会できませんでした。') }
    }
    $access = & $Operations.TestOutputRead ([string]$Plan.Config.OutputDirectory)
    $purposes = [ordered]@{ operations = '実行記録のフォルダー（operations）'; runs = '各回の通知内容と変更一覧のフォルダー（runs）' }
    $missing = New-Object 'Collections.Generic.List[string]'
    foreach ($name in @($purposes.Keys)) {
        $folder = Join-Path ([string]$Plan.Config.OutputDirectory) $name
        switch ([string]$access[$name]) {
            'Ok' { }
            'Missing' { $missing.Add($name) }
            'AccessDenied' { $notes.Add('このアカウントでは' + $purposes[$name] + 'を読み取れません。出力先全体のアクセス権は広げず、このフォルダーだけにこのユーザーの読み取りを許可してください：icacls "' + $folder + '" /grant "' + [string]$Plan.Config.ReceiverName + ':(OI)(CI)RX"') }
            default { $notes.Add($purposes[$name] + 'を確認できませんでした。') }
        }
    }
    if ($missing.Count -gt 0) {
        $notes.Add('出力先に ' + ($missing -join '、') + ' フォルダーがまだないため、このアカウントで読み取れるかを確認できません。この出力先で一度収集した後、同じ指定で登録し直すと確認できます。')
    }
    return @($notes.ToArray())
}

function Invoke-CWMonitorRegistration {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([Parameter(Mandatory = $true)]$Plan, [Parameter(Mandatory = $true)][Collections.IDictionary]$Operations)
    $notes = @(Get-CWMonitorRegistrationNotes -Plan $Plan -Operations $Operations)
    $result = [pscustomobject]@{ Status = 'WhatIf'; Notes = $notes; Plan = $Plan; Added = @() }
    if (-not $PSCmdlet.ShouldProcess($Plan.MonitorTaskName, ('Critical Watch の監視を登録（' + $Plan.Config.TaskPath + '）'))) { return $result }

    # Nothing that belongs to another user or setting is overwritten; that is checked
    # before anything changes.
    $taskOwnership = Get-CWMonitorTaskOwnership -Plan $Plan -Operations $Operations
    if ($taskOwnership -eq 'Foreign') { throw ('監視タスク ' + $Plan.MonitorTaskName + ' は別のユーザーまたは別の監視設定のものです。上書きしません。') }
    if ($taskOwnership -eq 'Unknown') { throw ('監視タスク ' + $Plan.MonitorTaskName + ' をタスクスケジューラに照会できず、誰のものか確認できません。何も変更していません。時間をおいて再実行してください。') }
    if (Test-CWMonitorShortcutForeign -Plan $Plan -Operations $Operations) { throw ('スタートメニューの項目 ' + $Plan.ShortcutPath + ' は別の監視設定のものです。上書きしません。') }

    # Only what this call adds is rolled back; an earlier registration of the same
    # setting is updated in place and left as it was if a later step fails.
    $rollback = New-Object 'Collections.Generic.List[object]'
    $added = New-Object 'Collections.Generic.List[string]'
    try {
        $existing = & $Operations.ReadConfig $Plan.ConfigPath
        $config = [ordered]@{}
        foreach ($key in $Plan.Config.Keys) { $config[$key] = $Plan.Config[$key] }
        # A repeated registration keeps its original start, so history is not re-judged.
        if ($existing -is [Collections.IDictionary] -and $existing['MonitorStartUtc']) { $config.MonitorStartUtc = [string]$existing['MonitorStartUtc'] }
        & $Operations.WriteConfig $Plan.ConfigPath (ConvertTo-Json -InputObject $config -Depth 4)
        if ($null -eq $existing) {
            $rollback.Add(@{ Name = 'Config'; Undo = { & $Operations.RemoveConfig $Plan.ConfigPath } })
            $added.Add('Config')
        }
        else {
            $rollback.Add(@{ Name = 'Config'; Undo = { & $Operations.WriteConfig $Plan.ConfigPath (ConvertTo-Json -InputObject $existing -Depth 4) } })
        }

        $appExisted = [bool](& $Operations.TestApp $Plan.AppId)
        & $Operations.RegisterApp $Plan.AppId $Plan.DisplayName $Plan.IconPath
        if (-not $appExisted) { $rollback.Add(@{ Name = 'App'; Undo = { & $Operations.UnregisterApp $Plan.AppId } }); $added.Add('App') }

        $shortcutExisted = [bool](& $Operations.TestShortcut $Plan.ShortcutPath)
        & $Operations.WriteShortcut $Plan
        if (-not $shortcutExisted) { $rollback.Add(@{ Name = 'Shortcut'; Undo = { & $Operations.RemoveShortcut $Plan.ShortcutPath } }); $added.Add('Shortcut') }

        & $Operations.RegisterMonitorTask $Plan
        if ($taskOwnership -eq 'Missing') { $added.Add('MonitorTask') }
    }
    catch {
        $failure = $_
        for ($index = $rollback.Count - 1; $index -ge 0; $index--) {
            try { & $rollback[$index].Undo }
            catch { Write-Warning ('Rollback of ' + $rollback[$index].Name + ' failed: ' + $_.Exception.Message) }
        }
        throw $failure
    }
    $result.Status = 'Registered'
    $result.Added = @($added.ToArray())
    return $result
}

function Invoke-CWMonitorUnregistration {
    # Removes this user's monitor setting only: its task, Start menu item, sender and
    # ledger. The collector task, the output directory and the webhook stay.
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([Parameter(Mandatory = $true)]$Plan, [Parameter(Mandatory = $true)][Collections.IDictionary]$Operations)
    $result = [pscustomobject]@{ Status = 'WhatIf'; Removed = @(); Notes = @() }
    if (-not $PSCmdlet.ShouldProcess($Plan.MonitorTaskName, 'Critical Watch の監視を解除')) { return $result }
    $removed = New-Object 'Collections.Generic.List[string]'
    $notes = New-Object 'Collections.Generic.List[string]'
    # Another user's task or another setting's item is left alone.
    switch (Get-CWMonitorTaskOwnership -Plan $Plan -Operations $Operations) {
        'Owned' { & $Operations.UnregisterMonitorTask $Plan.MonitorTaskName; $removed.Add('MonitorTask') }
        'Foreign' { $notes.Add('監視タスク ' + $Plan.MonitorTaskName + ' は別のユーザーまたは別の監視設定のものなので、削除していません。') }
        'Unknown' {
            # The task may be this user's and still running: removing the setting, the
            # ledger or the sender now would leave it failing every five minutes, and a
            # later removal could no longer find it. Nothing changes; a retry can finish.
            $result.Status = 'Incomplete'
            $result.Notes = @('監視タスク ' + $Plan.MonitorTaskName + ' をタスクスケジューラに照会できなかったため、解除を中断しました。監視の設定と記録は残しています。時間をおいて、同じ指定でもう一度 -Remove を実行してください。')
            return $result
        }
    }
    if (& $Operations.TestShortcut $Plan.ShortcutPath) {
        if (Test-CWMonitorShortcutForeign -Plan $Plan -Operations $Operations) { $notes.Add('スタートメニューの項目 ' + $Plan.ShortcutPath + ' は別の監視設定のものなので、削除していません。') }
        else { & $Operations.RemoveShortcut $Plan.ShortcutPath; $removed.Add('Shortcut') }
    }
    if (& $Operations.TestApp $Plan.AppId) { & $Operations.UnregisterApp $Plan.AppId; $removed.Add('App') }
    & $Operations.RemoveSettingDirectory $Plan.SettingDirectory
    $removed.Add('Setting')
    $result.Status = 'Removed'
    $result.Removed = @($removed.ToArray())
    $result.Notes = @($notes.ToArray())
    return $result
}

function Get-CWMonitorDisplayState {
    param([string]$Value)
    switch ($Value) {
        'TargetsResolvedUnverified' { return '未送信対象は解消、疎通未確認' }
        'OtherAccountSent' { return '別のアカウントで送信成功、失敗したアカウントでは未確認' }
        'SentUnmatched' { return '送信成功、送信先またはアカウントを照合できず未確認' }
        default { return '' }
    }
}

function Get-CWBatchStatus {
    # Read again each time the list is opened: the monitor task, the last check and the
    # episode history. Closing a Windows notification never removes anything here.
    param(
        [Parameter(Mandatory = $true)][string]$Directory,
        [Parameter(Mandatory = $true)][Collections.IDictionary]$Config,
        [Collections.IDictionary]$MonitorTaskSnapshot,
        [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
    )
    $timing = Get-CWMonitorTimings $Config
    $monitorTask = 'Unknown'
    if ($null -ne $MonitorTaskSnapshot) {
        switch ([string]$MonitorTaskSnapshot.Status) {
            'Present' { if ($MonitorTaskSnapshot.Enabled) { $monitorTask = 'Enabled' } else { $monitorTask = 'Disabled' } }
            default { $monitorTask = [string]$MonitorTaskSnapshot.Status }
        }
    }
    $read = Read-CWMonitorLedger -Path (Join-Path $Directory 'ledger.json') -SettingId $Config.SettingId
    $status = [ordered]@{
        SettingId = [string]$Config.SettingId; TaskPath = [string]$Config.TaskPath; OutputDirectory = [string]$Config.OutputDirectory
        TeamsRequired = [bool]$Config.TeamsRequired; MonitorTask = $monitorTask; LedgerStatus = $read.Status
        LastCheckUtc = $null; MinutesSinceCheck = $null; MonitorStale = $false; Overall = ''
        Open = @(); Recovered = @(); Gaps = @(); PendingNotifications = 0; AbandonedNotifications = 0; Undelivered = @(); RecentNotifications = @(); LastError = $null
    }
    $errorPath = Join-Path $Directory 'last-error.json'
    try {
        $lastError = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText($errorPath)))
        $status.LastError = Add-CWMonitorDefaults $lastError @{ Utc = $null; ErrorType = 'Unreadable' }
    }
    catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] { }
    catch { $status.LastError = @{ Utc = $null; ErrorType = 'Unreadable' } }
    if ($read.Status -eq 'Ok') {
        $state = $read.Ledger.State
        $last = ConvertTo-CWMonitorTime $state.LastCheckUtc
        if ($null -ne $last) {
            $status.LastCheckUtc = $last.ToString('o')
            $status.MinutesSinceCheck = [int][Math]::Floor(($NowUtc - $last).TotalMinutes)
            $status.MonitorStale = $status.MinutesSinceCheck -gt (3 * $timing.CheckIntervalMinutes)
        }
        $episodes = @($state.Episodes | Where-Object { $_ -is [Collections.IDictionary] })
        $status.Open = @($episodes | Where-Object { $_.Status -eq 'Open' } | Sort-Object @{ Expression = { (ConvertTo-CWMonitorTime $_.OpenedUtc).UtcTicks } } | ForEach-Object {
            [pscustomobject]@{ Label = (Get-CWMonitorEpisodeLabel $_.Kind $_.Target); Kind = $_.Kind; Target = $_.Target; OpenedUtc = $_.OpenedUtc; LastSeenUtc = $_.LastSeenUtc; Count = [int]$_.Count; State = (Get-CWMonitorDisplayState ([string]$_.DisplayState)) }
        })
        $since = $NowUtc.AddDays(-30)
        $status.Recovered = @($episodes | Where-Object { $_.Status -in @('Recovered', 'Resolved') -and (ConvertTo-CWMonitorTime $_.RecoveredUtc) -ge $since } | Sort-Object @{ Expression = { (ConvertTo-CWMonitorTime $_.RecoveredUtc).UtcTicks }; Descending = $true } | ForEach-Object {
            [pscustomobject]@{ Label = (Get-CWMonitorEpisodeLabel $_.Kind $_.Target); Kind = $_.Kind; Target = $_.Target; OpenedUtc = $_.OpenedUtc; RecoveredUtc = $_.RecoveredUtc; Count = [int]$_.Count; State = (Get-CWMonitorOutcomeLabel ([string]$_['Outcome'])) }
        })
        $status.Gaps = @($state.Gaps | Where-Object { $_ -is [Collections.IDictionary] } | Select-Object -Last 10)
        $outbox = @($read.Ledger.Outbox)
        $status.Undelivered = @($outbox | Where-Object { -not $_.Delivered })
        $status.PendingNotifications = $status.Undelivered.Count
        $status.AbandonedNotifications = @($status.Undelivered | Where-Object { $_.Abandoned }).Count
        $status.RecentNotifications = @($outbox | Select-Object -Last 10)
    }
    # last-error.json holds the latest check that failed and is never removed: a check
    # completed after it supersedes it. One that cannot be read or dated stays shown.
    if ($status.LastError -and $status.LastCheckUtc) {
        $failedAt = ConvertTo-CWMonitorTime $status.LastError.Utc
        if ($null -ne $failedAt -and (ConvertTo-CWMonitorTime $status.LastCheckUtc) -gt $failedAt) { $status.LastError = $null }
    }
    $status.Overall = if ($read.Status -eq 'Corrupt') { Get-CWMonitorEpisodeLabel 'MonitorUnavailable' 'Ledger' }
        elseif ($read.Status -eq 'Unreadable') { '監視不能（監視台帳を読み取れません）' }
        elseif ($monitorTask -in @('Disabled', 'Missing')) { '監視停止（監視タスクが無効または未登録）' }
        elseif ($monitorTask -ne 'Enabled') { '監視タスクの状態を取得できません' }
        elseif ($status.MonitorStale) { '監視の確認が止まっています（最終確認 ' + $status.MinutesSinceCheck + '分前）' }
        elseif ($status.PendingNotifications -gt 0) { 'Windows通知に未配信があります（' + $status.PendingNotifications + '件）' }
        elseif (@($status.Open).Count -gt 0) { '障害あり（' + @($status.Open).Count + '件）' }
        elseif ($status.LastError) { '監視処理でエラーが発生しました' }
        elseif (-not $status.LastCheckUtc) { '未確認（監視はまだ実行されていません）' }
        else { '正常' }
    return [pscustomobject]$status
}

function ConvertTo-CWHtmlText {
    param($Value)
    return [Net.WebUtility]::HtmlEncode([string]$Value)
}

function ConvertTo-CWBatchStatusHtml {
    param([object[]]$Statuses, [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow)
    $builder = New-Object Text.StringBuilder
    [void]$builder.Append('<!DOCTYPE html><html lang="ja"><head><meta charset="utf-8"><title>Critical Watch 運用状況</title><style>')
    [void]$builder.Append('body{font-family:"Segoe UI","Yu Gothic UI",sans-serif;margin:24px;color:#222}h1{font-size:20px}h2{font-size:16px;margin-top:28px}h3{font-size:14px;margin:16px 0 6px}')
    [void]$builder.Append('table{border-collapse:collapse;margin:4px 0 8px}td,th{border:1px solid #ccc;padding:4px 8px;text-align:left;font-size:13px}th{background:#f3f3f3}.overall{font-weight:bold;font-size:15px}.note{color:#555;font-size:12px}')
    [void]$builder.Append('</style></head><body><h1>Critical Watch 運用状況</h1>')
    [void]$builder.Append('<p class="note">表示 ' + (ConvertTo-CWHtmlText (Format-CWMonitorTime $NowUtc)) + '。このページは開くたびに作り直します。Windows通知を閉じても、ここから確認できます。</p>')
    if (@($Statuses).Count -eq 0) { [void]$builder.Append('<p>監視は登録されていません。Register-CriticalBatchMonitor.ps1 で登録します。</p>') }
    foreach ($status in @($Statuses)) {
        [void]$builder.Append('<h2>' + (ConvertTo-CWHtmlText ($status.TaskPath + ' ／ ' + $status.OutputDirectory)) + '</h2>')
        [void]$builder.Append('<p class="overall">' + (ConvertTo-CWHtmlText $status.Overall) + '</p><table>')
        $taskText = switch ($status.MonitorTask) { 'Enabled' { '有効' } 'Disabled' { '無効' } 'Missing' { '未登録' } default { '確認できません' } }
        $checkText = '未実行'
        if ($status.LastCheckUtc) { $checkText = (Format-CWMonitorTime $status.LastCheckUtc) + '（' + $status.MinutesSinceCheck + '分前）' }
        $teamsText = 'いいえ'
        if ($status.TeamsRequired) { $teamsText = 'はい' }
        foreach ($row in @(@('監視タスク', $taskText), @('最終確認', $checkText), @('Teams必須', $teamsText), @('未表示の通知', [string]$status.PendingNotifications + '件'))) {
            [void]$builder.Append('<tr><th>' + (ConvertTo-CWHtmlText $row[0]) + '</th><td>' + (ConvertTo-CWHtmlText $row[1]) + '</td></tr>')
        }
        if ($status.LastError) { [void]$builder.Append('<tr><th>監視処理のエラー</th><td>' + (ConvertTo-CWHtmlText ((Format-CWMonitorTime $status.LastError.Utc) + ' ' + $status.LastError.ErrorType)) + '</td></tr>') }
        [void]$builder.Append('</table>')
        if ($status.PendingNotifications -gt 0) {
            [void]$builder.Append('<h3>未配信のWindows通知</h3><ul>')
            foreach ($item in $status.Undelivered) {
                $deliveryState = if ($item.Abandoned) { '再試行終了' } else { '再試行待ち' }
                $description = (@($item.Title) + @($item.Lines) + @($deliveryState, ($item.Attempts.ToString() + '回失敗'), $item.LastErrorType)) -join '　'
                [void]$builder.Append('<li>' + (ConvertTo-CWHtmlText $description) + '</li>')
            }
            [void]$builder.Append('</ul>')
        }
        [void]$builder.Append('<h3>継続中の障害</h3>')
        if (@($status.Open).Count -eq 0) { [void]$builder.Append('<p>なし</p>') }
        else {
            [void]$builder.Append('<table><tr><th>内容</th><th>発生</th><th>最終確認</th><th>回数</th><th>状態</th></tr>')
            foreach ($item in $status.Open) {
                [void]$builder.Append('<tr><td>' + (ConvertTo-CWHtmlText $item.Label) + '</td><td>' + (ConvertTo-CWHtmlText (Format-CWMonitorTime $item.OpenedUtc)) + '</td><td>' + (ConvertTo-CWHtmlText (Format-CWMonitorTime $item.LastSeenUtc)) + '</td><td>' + $item.Count + '</td><td>' + (ConvertTo-CWHtmlText $item.State) + '</td></tr>')
            }
            [void]$builder.Append('</table>')
        }
        [void]$builder.Append('<h3>復旧・解消済み（30日以内）</h3>')
        if (@($status.Recovered).Count -eq 0) { [void]$builder.Append('<p>なし</p>') }
        else {
            [void]$builder.Append('<table><tr><th>内容</th><th>発生</th><th>復旧・解消</th><th>回数</th><th>状態</th></tr>')
            foreach ($item in $status.Recovered) {
                [void]$builder.Append('<tr><td>' + (ConvertTo-CWHtmlText $item.Label) + '</td><td>' + (ConvertTo-CWHtmlText (Format-CWMonitorTime $item.OpenedUtc)) + '</td><td>' + (ConvertTo-CWHtmlText (Format-CWMonitorTime $item.RecoveredUtc)) + '</td><td>' + $item.Count + '</td><td>' + (ConvertTo-CWHtmlText $item.State) + '</td></tr>')
            }
            [void]$builder.Append('</table>')
        }
        [void]$builder.Append('<h3>観測空白</h3>')
        if (@($status.Gaps).Count -eq 0) { [void]$builder.Append('<p>なし</p>') }
        else {
            [void]$builder.Append('<ul>')
            foreach ($gap in $status.Gaps) {
                $text = if ($gap.Kind -eq 'Coverage') { '監視が動いていない期間 ' + (Format-CWMonitorTime $gap.FromUtc) + '～' + (Format-CWMonitorTime $gap.ToUtc) }
                    elseif ($gap.Reason -eq 'CollectorSignedOut') { (Format-CWMonitorTime $gap.SlotUtc) + ' の予定：収集アカウントがサインアウト中のため判定外' }
                    elseif ($gap.Reason -eq 'CollectorSessionUnknown') { (Format-CWMonitorTime $gap.SlotUtc) + ' の予定：収集アカウントのサインイン状態が分からないため判定外' }
                    else { (Format-CWMonitorTime $gap.SlotUtc) + ' の予定：PCの停止・サインアウト明けに判定' }
                [void]$builder.Append('<li>' + (ConvertTo-CWHtmlText $text) + '</li>')
            }
            [void]$builder.Append('</ul>')
        }
        [void]$builder.Append('<p class="note">PCの電源が切れている間は判定も通知もできません。監視タスクが止まると、このページを開いた時にだけ分かります。</p>')
    }
    [void]$builder.Append('</body></html>')
    return $builder.ToString()
}
