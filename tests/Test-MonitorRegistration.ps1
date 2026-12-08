#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot '../src/Core.ps1')
. (Join-Path $PSScriptRoot '../src/Environment.ps1')
. (Join-Path $PSScriptRoot '../src/BatchMonitor.ps1')
. (Join-Path $PSScriptRoot '../src/WindowsNotification.ps1')
. (Join-Path $PSScriptRoot '../src/MonitorSetup.ps1')

function Assert-Registration {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw ('FAIL: ' + $Message) }
}

$mutating = @('WriteConfig', 'RemoveConfig', 'RemoveSettingDirectory', 'RegisterApp', 'UnregisterApp', 'WriteShortcut', 'RemoveShortcut', 'RegisterMonitorTask', 'UnregisterMonitorTask')

function Invoke-FakeChange {
    param([string]$Name)
    $script:calls.Add($Name)
    if ($script:world.FailOn -eq $Name) { throw ('Simulated failure: ' + $Name) }
}

function New-FakeWorld {
    # The scheduler, the registry and the Start menu as plain tables. The collector
    # task is part of the world only to show that nothing here changes it.
    $script:calls = New-Object 'Collections.Generic.List[string]'
    $script:world = @{
        Configs = @{}; Apps = @{}; Shortcuts = @{}; Tasks = @{}; FailOn = $null; OutputRead = @{ operations = 'Ok'; runs = 'Ok' }
        Collector = @{ Status = 'Missing' }
    }
    return @{
        GetCollectorTask = { param($TaskPath) $script:calls.Add('GetCollectorTask'); return $script:world.Collector }
        TestOutputRead = { param($OutputDirectory) $script:calls.Add('TestOutputRead'); return $script:world.OutputRead }
        ReadConfig = {
            param($Path)
            $script:calls.Add('ReadConfig')
            if ($script:world.Configs.ContainsKey($Path)) { return (ConvertTo-CWHashtable (ConvertFrom-CWJsonText $script:world.Configs[$Path])) }
        }
        WriteConfig = { param($Path, $Text) Invoke-FakeChange 'WriteConfig'; $script:world.Configs[$Path] = $Text }
        RemoveConfig = { param($Path) Invoke-FakeChange 'RemoveConfig'; $script:world.Configs.Remove($Path) }
        RemoveSettingDirectory = {
            param($Path)
            Invoke-FakeChange 'RemoveSettingDirectory'
            foreach ($key in @($script:world.Configs.Keys)) { if ($key.StartsWith($Path + '\')) { $script:world.Configs.Remove($key) } }
        }
        TestApp = { param($AppId) $script:calls.Add('TestApp'); return $script:world.Apps.ContainsKey($AppId) }
        RegisterApp = { param($AppId, $DisplayName, $IconPath) Invoke-FakeChange 'RegisterApp'; $script:world.Apps[$AppId] = $DisplayName }
        UnregisterApp = { param($AppId) Invoke-FakeChange 'UnregisterApp'; $script:world.Apps.Remove($AppId) }
        TestShortcut = { param($Path) $script:calls.Add('TestShortcut'); return $script:world.Shortcuts.ContainsKey($Path) }
        GetShortcutAppId = { param($Path) $script:calls.Add('GetShortcutAppId'); return $script:world.Shortcuts[$Path] }
        WriteShortcut = { param($Plan) Invoke-FakeChange 'WriteShortcut'; $script:world.Shortcuts[$Plan.ShortcutPath] = $Plan.AppId }
        RemoveShortcut = { param($Path) Invoke-FakeChange 'RemoveShortcut'; $script:world.Shortcuts.Remove($Path) }
        GetMonitorTask = {
            param($Name)
            $script:calls.Add('GetMonitorTask')
            if (-not $script:world.Tasks.ContainsKey($Name)) { return @{ Status = 'Missing' } }
            $task = $script:world.Tasks[$Name]
            return @{ Status = 'Present'; UserSid = $task.UserSid; Arguments = $task.Arguments }
        }
        RegisterMonitorTask = { param($Plan) Invoke-FakeChange 'RegisterMonitorTask'; $script:world.Tasks[$Plan.MonitorTaskName] = @{ UserSid = [string]$Plan.Config.ReceiverSid; Arguments = $Plan.TaskArguments } }
        UnregisterMonitorTask = { param($Name) Invoke-FakeChange 'UnregisterMonitorTask'; $script:world.Tasks.Remove($Name) }
    }
}

function Get-MutatingCalls { return @($script:calls | Where-Object { $mutating -contains $_ }) }

$temporary = Join-Path ([IO.Path]::GetTempPath()) ('cw monitor registration ' + [guid]::NewGuid().ToString('N'))
try {
    $monitorRoot = Join-Path $temporary 'monitor root'
    $startMenu = Join-Path $temporary 'Start Menu\Programs'
    $planArguments = @{
        TaskPath = 'CriticalWatch'; OutputDirectory = 'C:\Critical Watch\data'; ScriptRoot = 'C:\Program Files\Critical Watch'
        ReceiverSid = 'S-1-5-21-1000'; ReceiverName = 'PC1\operator'; MonitorRoot = $monitorRoot; StartMenuDirectory = $startMenu
        SystemRoot = 'C:\Windows'; ComputerName = 'PC1'; NowUtc = [DateTimeOffset]'2026-12-05T08:50:00Z'
    }

    # 1. The plan: one setting per host, collector task and output directory.
    $plan = New-CWMonitorRegistrationPlan @planArguments
    $id = $plan.SettingId
    Assert-Registration ($id -match '^[0-9a-f]{16}$') 'The setting id is 16 hexadecimal characters.'
    $same = $planArguments.Clone(); $same.TaskPath = '\CriticalWatch'; $same.OutputDirectory = 'c:\critical watch\DATA\'; $same.NowUtc = [DateTimeOffset]'2026-12-06T00:00:00Z'
    Assert-Registration ((New-CWMonitorRegistrationPlan @same).SettingId -eq $id) 'The same task and folder, written differently or registered later, keep the same setting.'
    $other = $planArguments.Clone(); $other.OutputDirectory = 'D:\Critical Watch\data'
    Assert-Registration ((New-CWMonitorRegistrationPlan @other).SettingId -ne $id) 'Another output directory is another setting.'
    $other = $planArguments.Clone(); $other.ComputerName = 'PC2'
    Assert-Registration ((New-CWMonitorRegistrationPlan @other).SettingId -ne $id) 'Another computer is another setting.'
    $short = $id.Substring(0, 8)
    $receiverKey = Get-CWMonitorHash 'receiver|S-1-5-21-1000' 8
    Assert-Registration ($plan.MonitorTaskName -eq ('CriticalWatch Monitor ' + $short + '-' + $receiverKey) -and $plan.AppId -eq ('CriticalWatch.BatchMonitor.' + $short)) ('The monitor task is named after the setting and the receiving user, the sender after the setting. Got ' + $plan.MonitorTaskName)
    $otherUser = $planArguments.Clone(); $otherUser.ReceiverSid = 's-1-5-21-1000'
    Assert-Registration ((New-CWMonitorRegistrationPlan @otherUser).MonitorTaskName -eq $plan.MonitorTaskName) 'The receiving user is matched without regard to case.'
    $otherUser.ReceiverSid = 'S-1-5-21-2000'
    Assert-Registration ((New-CWMonitorRegistrationPlan @otherUser).MonitorTaskName -ne $plan.MonitorTaskName) 'Another user watching the same collector gets another monitor task.'
    Assert-Registration ($plan.TaskExecute -eq 'C:\Windows\System32\conhost.exe') 'The monitor runs through the headless console host.'
    $expected = '--headless "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -File "C:\Program Files\Critical Watch\Watch-CriticalBatch.ps1" -SettingId ' + $id
    Assert-Registration ($plan.TaskArguments -eq $expected) ('The monitor task arguments quote paths with spaces and fix Windows PowerShell 5.1. Got ' + $plan.TaskArguments)
    Assert-Registration ($plan.ShortcutArguments -like '*-File "C:\Program Files\Critical Watch\Show-CriticalBatchStatus.ps1" -SettingId *' -and $plan.ShortcutTarget -eq $plan.TaskExecute) 'The Start menu item opens the list without a console window.'
    Assert-Registration ($plan.DisplayName -eq 'Critical Watch 運用状況' -and $plan.ShortcutPath -eq (Join-Path $startMenu ('Critical Watch 運用状況 (' + $short + ').lnk'))) 'The Start menu item is called Critical Watch 運用状況 and its file carries the setting.'
    $other = $planArguments.Clone(); $other.OutputDirectory = 'D:\Critical Watch\data'
    Assert-Registration ((New-CWMonitorRegistrationPlan @other).ShortcutPath -ne $plan.ShortcutPath) 'The same collector task with another output folder gets its own Start menu item.'
    $other = $planArguments.Clone(); $other.TaskPath = '\Ops\CriticalWatch-Test'
    Assert-Registration ((New-CWMonitorRegistrationPlan @other).DisplayName -eq 'Critical Watch 運用状況 - CriticalWatch-Test') 'A test alias gets its own Start menu name.'
    Assert-Registration ($plan.Config.TaskPath -eq '\CriticalWatch' -and $plan.Config.MonitorStartUtc -eq '2026-12-05T08:50:00.0000000+00:00' -and $plan.SettingDirectory -eq (Join-Path $monitorRoot $id)) 'The config records the normalized task path and the start of monitoring.'
    $bad = $planArguments.Clone(); $bad.TaskPath = 'Critical"Watch'
    $rejected = $false
    try { [void](New-CWMonitorRegistrationPlan @bad) } catch { $rejected = $true }
    Assert-Registration $rejected 'A task path with a quote is rejected.'

    # 2. -WhatIf only reads.
    $operations = New-FakeWorld
    $preview = Invoke-CWMonitorRegistration -Plan $plan -Operations $operations -WhatIf
    Assert-Registration ($preview.Status -eq 'WhatIf' -and @(Get-MutatingCalls).Count -eq 0) 'Registration with -WhatIf changes nothing.'
    $preview = Invoke-CWMonitorUnregistration -Plan $plan -Operations $operations -WhatIf
    Assert-Registration ($preview.Status -eq 'WhatIf' -and @(Get-MutatingCalls).Count -eq 0) 'Removal with -WhatIf changes nothing.'

    # 3. Registration, then the same registration again later.
    $registered = Invoke-CWMonitorRegistration -Plan $plan -Operations $operations -Confirm:$false
    Assert-Registration ($registered.Status -eq 'Registered' -and ($registered.Added -join ',') -eq 'Config,App,Shortcut,MonitorTask') 'A first registration adds the config, the sender, the Start menu item and the task.'
    Assert-Registration ($script:world.Tasks[$plan.MonitorTaskName].Arguments -eq $plan.TaskArguments -and $script:world.Tasks[$plan.MonitorTaskName].UserSid -eq 'S-1-5-21-1000' -and $script:world.Shortcuts[$plan.ShortcutPath] -eq $plan.AppId -and $script:world.Apps[$plan.AppId] -eq $plan.DisplayName) 'The task, the Start menu item and the sender belong together.'
    Assert-Registration (@($registered.Notes | Where-Object { $_ -like '*見つかりません*' }).Count -eq 1) 'A missing collector task is explained before monitoring starts.'
    $later = $planArguments.Clone(); $later.NowUtc = [DateTimeOffset]'2026-12-20T00:00:00Z'
    $again = Invoke-CWMonitorRegistration -Plan (New-CWMonitorRegistrationPlan @later) -Operations $operations -Confirm:$false
    $config = ConvertTo-CWHashtable (ConvertFrom-CWJsonText $script:world.Configs[$plan.ConfigPath])
    Assert-Registration ($again.Status -eq 'Registered' -and @($again.Added).Count -eq 0) 'Registering again adds nothing new.'
    Assert-Registration ($config.MonitorStartUtc -eq '2026-12-05T08:50:00.0000000+00:00') 'Registering again keeps the original start, so history is not judged again.'
    Assert-Registration ($script:world.Tasks.Count -eq 1 -and $script:world.Apps.Count -eq 1 -and $script:world.Shortcuts.Count -eq 1) 'Registering again keeps one task, one sender and one Start menu item.'

    # 4. A failed step undoes only what this call added.
    $operations = New-FakeWorld
    $script:world.FailOn = 'WriteShortcut'
    $failed = $false
    try { [void](Invoke-CWMonitorRegistration -Plan $plan -Operations $operations -Confirm:$false) } catch { $failed = $true }
    Assert-Registration ($failed -and $script:world.Configs.Count -eq 0 -and $script:world.Apps.Count -eq 0 -and $script:world.Shortcuts.Count -eq 0 -and $script:world.Tasks.Count -eq 0) 'A failed first registration leaves nothing behind.'
    Assert-Registration ($script:calls -notcontains 'RemoveSettingDirectory') 'A rollback must preserve preexisting ledgers and reports in the setting directory.'
    $operations = New-FakeWorld
    [void](Invoke-CWMonitorRegistration -Plan $plan -Operations $operations -Confirm:$false)
    $script:world.Apps.Clear()
    $script:world.FailOn = 'RegisterMonitorTask'
    $originalRequirement = $plan.Config.TeamsRequired
    $plan.Config.TeamsRequired = -not $originalRequirement
    $failed = $false
    try { [void](Invoke-CWMonitorRegistration -Plan $plan -Operations $operations -Confirm:$false) } catch { $failed = $true }
    Assert-Registration ($failed -and $script:world.Configs.ContainsKey($plan.ConfigPath) -and $script:world.Shortcuts.ContainsKey($plan.ShortcutPath) -and $script:world.Tasks.ContainsKey($plan.MonitorTaskName)) 'A failed update keeps the earlier registration.'
    Assert-Registration ($script:world.Apps.Count -eq 0) 'Only the sender this call added again is removed.'
    Assert-Registration ((& $operations.ReadConfig $plan.ConfigPath).TeamsRequired -eq $originalRequirement) 'Updating a registration must restore its previous options if task setup fails.'
    $plan.Config.TeamsRequired = $originalRequirement

    # 5. Another account's collector: access problems are explained, never fixed by
    #    widening permissions.
    $operations = New-FakeWorld
    $script:world.Collector = @{ Status = 'AccessDenied' }
    $script:world.OutputRead = @{ operations = 'AccessDenied'; runs = 'AccessDenied' }
    $registered = Invoke-CWMonitorRegistration -Plan $plan -Operations $operations -Confirm:$false
    $grant = 'icacls "C:\Critical Watch\data\operations" /grant "PC1\operator:(OI)(CI)RX"'
    Assert-Registration ($registered.Status -eq 'Registered' -and @($registered.Notes | Where-Object { $_.Contains($grant) }).Count -eq 1) 'Unreadable records give a read grant for the operations folder and this user only.'
    $grant = 'icacls "C:\Critical Watch\data\runs" /grant "PC1\operator:(OI)(CI)RX"'
    Assert-Registration (@($registered.Notes | Where-Object { $_.Contains($grant) }).Count -eq 1) 'The vulnerability notifications are read from runs, so an unreadable runs folder gets its own read grant.'
    Assert-Registration (@($registered.Notes | Where-Object { $_ -like '*icacls "C:\Critical Watch\data"*' }).Count -eq 0) 'The whole output folder is never offered to another account.'
    Assert-Registration (@($registered.Notes | Where-Object { $_ -like '*読み取れません*監視不能*' }).Count -eq 1) 'An unreadable collector task is explained as the monitor being unable to judge.'
    Assert-Registration (@($script:calls | Where-Object { $_ -notin (@($operations.Keys)) }).Count -eq 0) 'Only the listed operations run; none changes permissions.'
    $script:world.Collector = @{ Status = 'Missing' }
    $script:world.OutputRead = @{ operations = 'Ok'; runs = 'AccessDenied' }
    $notes = @(Get-CWMonitorRegistrationNotes $plan $operations | Where-Object { $_ -like '*icacls*' })
    Assert-Registration ($notes.Count -eq 1 -and $notes[0].Contains('（runs）')) 'Readable run records alone do not hide an unreadable runs folder.'
    $script:world.OutputRead = @{ operations = 'Missing'; runs = 'Missing' }
    $notes = @(Get-CWMonitorRegistrationNotes $plan $operations | Where-Object { $_ -like '*まだない*' })
    Assert-Registration ($notes.Count -eq 1 -and $notes[0].Contains('operations、runs') -and $notes[0].Contains('登録し直す')) 'Before the first collection, registration says it could not check access and how to check it later.'

    # The real check lists the two folders: one that a collection has not created yet is
    # Missing, never Ok.
    $output = Join-Path $temporary 'access output'
    [void][IO.Directory]::CreateDirectory((Join-Path $output 'operations'))
    $access = Get-CWMonitorFolderAccess -OutputDirectory $output
    Assert-Registration ($access.operations -eq 'Ok' -and $access.runs -eq 'Missing' -and @($access.Keys).Count -eq 2) 'The access check reports each folder the monitor reads.'

    # When access is lost later, the notification says what to run for the grant.
    $transition = @{ Kind = 'MonitorUnavailable'; Target = 'Notices'; EventUtc = '2026-12-05T09:00:00Z'; Detail = @{ Status = 'AccessDenied'; Runs = 0 } }
    $text = Get-CWMonitorOpenedText $transition
    Assert-Registration ($text.Contains('runs フォルダーを読み取る権限がない') -and $text.Contains('-WhatIf')) ('An unreadable runs folder is explained with the way to get the grant. Got ' + $text)
    $transition.Detail = @{ Status = 'Ok'; Runs = 1 }
    Assert-Registration ((Get-CWMonitorOpenedText $transition).Contains('notices.json')) 'A damaged notices file is still explained as damaged, not as a permission problem.'
    $transition = @{ Kind = 'MonitorUnavailable'; Target = 'OutputAccess'; EventUtc = '2026-12-05T09:00:00Z'; Detail = @{ OutputDirectory = 'C:\Critical Watch\data' } }
    Assert-Registration ((Get-CWMonitorOpenedText $transition).Contains('operations フォルダーを読み取る権限がない')) 'Unreadable run records are explained with the folder and the way to get the grant.'

    # Registration explains the scheduled-slot limit only when relevant.
    & {
        $operations = New-FakeWorld
        $script:world.Collector = @{Status='Present'}
        function ConvertTo-CWMonitorTaskObservation { param($Snapshot,$Config) return $taskObservation }
        $taskObservation = @{Enabled=$true; LogonType='Interactive'; CollectorIsMonitorUser=$false; Issues=@()}
        $notes = @(Get-CWMonitorRegistrationNotes $plan $operations)
        Assert-Registration (@($notes | Where-Object { $_ -like '*同一*確認でき*未実行*判定*' }).Count -eq 1) 'Explain that an interactive collector with another or unresolved account cannot establish a missed slot.'
        $taskObservation.CollectorIsMonitorUser=$true
        Assert-Registration (@(Get-CWMonitorRegistrationNotes $plan $operations).Count -eq 0) 'An interactive collector for the same user needs no cross-account note.'
        $taskObservation.CollectorIsMonitorUser=$false
        $taskObservation.LogonType='Password'
        Assert-Registration (@(Get-CWMonitorRegistrationNotes $plan $operations).Count -eq 0) 'A password collector runs independently of the interactive session.'
    }

    # 6. The list: a stopped monitor task is shown before anything else it might say.
    $directory = Join-Path $temporary 'status'
    [void][IO.Directory]::CreateDirectory($directory)
    $ledger = New-CWMonitorLedger -SettingId $id
    $ledger.State.LastCheckUtc = '2026-12-05T09:00:00Z'
    Save-CWMonitorLedger -Path (Join-Path $directory 'ledger.json') -Ledger $ledger
    $at = [DateTimeOffset]'2026-12-05T09:05:00Z'
    $status = Get-CWBatchStatus -Directory $directory -Config $plan.Config -MonitorTaskSnapshot @{ Status = 'Present'; Enabled = $false } -NowUtc $at
    Assert-Registration ($status.MonitorTask -eq 'Disabled' -and $status.Overall -eq '監視停止（監視タスクが無効または未登録）') 'A disabled monitor task shows the monitor as stopped.'
    $status = Get-CWBatchStatus -Directory $directory -Config $plan.Config -MonitorTaskSnapshot @{ Status = 'Missing' } -NowUtc $at
    Assert-Registration ($status.Overall -eq '監視停止（監視タスクが無効または未登録）') 'A deleted monitor task shows the monitor as stopped.'
    $status = Get-CWBatchStatus -Directory $directory -Config $plan.Config -MonitorTaskSnapshot @{ Status = 'Present'; Enabled = $true } -NowUtc $at
    Assert-Registration ($status.Overall -eq '正常') 'A recent check without problems is shown as normal.'
    $status = Get-CWBatchStatus -Directory $directory -Config $plan.Config -MonitorTaskSnapshot @{ Status = 'Present'; Enabled = $true } -NowUtc $at.AddMinutes(30)
    Assert-Registration ($status.MonitorStale -and $status.Overall -like '監視の確認が止まっています*') 'Checks that stopped coming are shown when the list is opened.'
    # last-error.json is never removed: a check completed after the failure supersedes it.
    [IO.File]::WriteAllText((Join-Path $directory 'last-error.json'), '{"Utc":"2026-12-05T08:55:00Z","ErrorType":"IOException"}')
    $status = Get-CWBatchStatus -Directory $directory -Config $plan.Config -MonitorTaskSnapshot @{ Status = 'Present'; Enabled = $true } -NowUtc $at
    Assert-Registration ($null -eq $status.LastError -and $status.Overall -eq '正常' -and [IO.File]::Exists((Join-Path $directory 'last-error.json'))) 'An error that a later completed check superseded is kept but not shown.'
    [IO.File]::WriteAllText((Join-Path $directory 'last-error.json'), '{"Utc":"2026-12-05T09:02:00Z","ErrorType":"IOException"}')
    $status = Get-CWBatchStatus -Directory $directory -Config $plan.Config -MonitorTaskSnapshot @{ Status = 'Present'; Enabled = $true } -NowUtc $at
    Assert-Registration ($status.LastError.ErrorType -eq 'IOException' -and $status.Overall -eq '監視処理でエラーが発生しました') 'An error after the last completed check is shown.'
    [IO.File]::WriteAllText((Join-Path $directory 'last-error.json'), '{"Utc":')
    $status = Get-CWBatchStatus -Directory $directory -Config $plan.Config -MonitorTaskSnapshot @{ Status = 'Present'; Enabled = $true } -NowUtc $at
    Assert-Registration ($status.LastError.ErrorType -eq 'Unreadable' -and $status.Overall -ne '正常') 'An unreadable error file cannot appear healthy.'
    [void](ConvertTo-CWBatchStatusHtml -Statuses @($status) -NowUtc $at)

    # 7. The list escapes everything it shows.
    $ledger.State.Episodes = @(@{
        EpisodeId = 'e1'; Kind = 'OutputFailed'; Target = 'report<script>alert(1)</script>.html'; Status = 'Open'; OpenedUtc = '2026-12-05T09:01:00Z'
        LastSeenUtc = '2026-12-05T09:01:00Z'; RecoveredUtc = $null; Count = 1; CountKeys = @('a1'); Detail = $null; RecoveryDetail = $null; DisplayState = $null; Outcome = $null
    })
    Save-CWMonitorLedger -Path (Join-Path $directory 'ledger.json') -Ledger $ledger
    $escapeConfig = [ordered]@{}
    foreach ($key in $plan.Config.Keys) { $escapeConfig[$key] = $plan.Config[$key] }
    $escapeConfig.TaskPath = '\Critical<b>&Watch'
    $status = Get-CWBatchStatus -Directory $directory -Config $escapeConfig -MonitorTaskSnapshot @{ Status = 'Present'; Enabled = $true } -NowUtc $at
    Assert-Registration ($status.Overall -eq '障害あり（1件）') 'An open problem is counted in the overall state.'
    $html = ConvertTo-CWBatchStatusHtml -Statuses @($status) -NowUtc $at
    Assert-Registration ($html -notmatch '<script>' -and $html -notmatch '<b>' -and $html.Contains('&lt;script&gt;') -and $html.Contains('\Critical&lt;b&gt;&amp;Watch')) 'File names and task paths are escaped in the list.'

    # A Teams failure ended by a post through another webhook is listed as resolved with
    # its reason; a post by another account leaves the failure open with that state.
    $failureDetail = @{ FirstFailure = @{ SettingId = 'sha256:0011223344556677'; RunAsSid = $plan.Config.ReceiverSid; ErrorStage = 'TeamsSend'; TeamsErrorCode = 'Transport' } }
    $ledger.State.Episodes = @(
        @{ EpisodeId = 'e2'; Kind = 'TeamsSendFailed'; Target = 'Teams'; Status = 'Resolved'; OpenedUtc = '2026-12-05T09:01:00Z'; LastSeenUtc = '2026-12-05T09:01:00Z'; RecoveredUtc = '2026-12-05T09:04:00Z'; Count = 1; CountKeys = @('a2'); Detail = $failureDetail; RecoveryDetail = $null; DisplayState = $null; Outcome = 'SettingChanged' }
        @{ EpisodeId = 'e3'; Kind = 'TeamsSendFailed'; Target = 'Teams'; Status = 'Open'; OpenedUtc = '2026-12-05T09:02:00Z'; LastSeenUtc = '2026-12-05T09:02:00Z'; RecoveredUtc = $null; Count = 1; CountKeys = @('a3'); Detail = $failureDetail; RecoveryDetail = $null; DisplayState = 'OtherAccountSent'; Outcome = $null }
        @{ EpisodeId = 'e4'; Kind = 'SourceFailed'; Target = 'NVD'; Status = 'Recovered'; OpenedUtc = '2026-12-05T08:00:00Z'; LastSeenUtc = '2026-12-05T08:00:00Z'; RecoveredUtc = '2026-12-05T09:03:00Z'; Count = 1; CountKeys = @('a4'); Detail = $null; RecoveryDetail = $null; DisplayState = $null; Outcome = $null }
    )
    Save-CWMonitorLedger -Path (Join-Path $directory 'ledger.json') -Ledger $ledger
    $status = Get-CWBatchStatus -Directory $directory -Config $plan.Config -MonitorTaskSnapshot @{ Status = 'Present'; Enabled = $true } -NowUtc $at
    $resolvedRow = @($status.Recovered | Where-Object { $_.Kind -eq 'TeamsSendFailed' })
    Assert-Registration ($resolvedRow.Count -eq 1 -and $resolvedRow[0].State -eq '送信先変更・元の送信先の疎通は未確認' -and @($status.Recovered).Count -eq 2) 'A failure ended by a webhook change is listed with that reason next to plain recoveries.'
    Assert-Registration (@($status.Open).Count -eq 1 -and $status.Open[0].State -eq '別のアカウントで送信成功、失敗したアカウントでは未確認') 'A post by another account is shown on the open failure.'
    $html = ConvertTo-CWBatchStatusHtml -Statuses @($status) -NowUtc $at
    Assert-Registration ($html.Contains('復旧・解消済み（30日以内）') -and $html.Contains('<th>復旧・解消</th><th>回数</th><th>状態</th>') -and $html.Contains('送信先変更・元の送信先の疎通は未確認')) 'The list shows how each closed failure ended.'

    # 8. Removal: only this user's monitor goes; the collected data stays. No operation
    #    can reach the collector task: the table above has none for it.
    $output = Join-Path $temporary 'output'
    [void][IO.Directory]::CreateDirectory((Join-Path $output 'operations'))
    [IO.File]::WriteAllText((Join-Path $output 'state.json'), '{}')
    [IO.File]::WriteAllText((Join-Path $output 'operations\a1.json'), '{}')
    $removalArguments = $planArguments.Clone(); $removalArguments.OutputDirectory = $output
    $removalPlan = New-CWMonitorRegistrationPlan @removalArguments
    $operations = New-FakeWorld
    [void](Invoke-CWMonitorRegistration -Plan $removalPlan -Operations $operations -Confirm:$false)
    # The setting folder itself is real here, with a ledger in it.
    [void][IO.Directory]::CreateDirectory($removalPlan.SettingDirectory)
    $ledgerPath = Join-Path $removalPlan.SettingDirectory 'ledger.json'
    [IO.File]::WriteAllText($ledgerPath, '{}')
    $realRemove = (New-CWMonitorSetupOperations).RemoveSettingDirectory
    $operations.RemoveSettingDirectory = { param($Path) $script:calls.Add('RemoveSettingDirectory'); $script:removedPath = $Path; & $realRemove $Path }
    # Ownership queries can fail even when the registered monitor and its ledger exist.
    $getMonitorTask = $operations.GetMonitorTask
    $unknownTaskQueries = [ordered]@{
        UnresolvedSid = { @{ Status = 'Present'; UserSid = $null; Arguments = $removalPlan.TaskArguments } }
        AccessDenied = { @{ Status = 'AccessDenied' } }
        QueryError = { @{ Status = 'Error' } }
        QueryException = { throw 'Simulated scheduler failure' }
    }
    foreach ($case in $unknownTaskQueries.GetEnumerator()) {
        $operations.GetMonitorTask = $case.Value
        $script:calls.Clear()
        $message = ''
        try { [void](Invoke-CWMonitorRegistration -Plan $removalPlan -Operations $operations -Confirm:$false) }
        catch { $message = $_.Exception.Message }
        Assert-Registration ($message -like '*誰のものか確認できません*再実行*' -and @(Get-MutatingCalls).Count -eq 0) ("$($case.Key): registration explains the unknown ownership and makes no changes.")

        $incomplete = Invoke-CWMonitorUnregistration -Plan $removalPlan -Operations $operations -Confirm:$false
        Assert-Registration ($incomplete.Status -eq 'Incomplete' -and @($incomplete.Removed).Count -eq 0 -and @(Get-MutatingCalls).Count -eq 0) ("$($case.Key): removal stops before changing anything.")
        Assert-Registration (@($incomplete.Notes | Where-Object { $_ -like '*設定と記録は残しています*もう一度 -Remove*' }).Count -eq 1) ("$($case.Key): removal explains how to retry.")
        Assert-Registration ($script:world.Tasks.ContainsKey($removalPlan.MonitorTaskName) -and $script:world.Configs.ContainsKey($removalPlan.ConfigPath) -and
            $script:world.Apps.ContainsKey($removalPlan.AppId) -and $script:world.Shortcuts.ContainsKey($removalPlan.ShortcutPath) -and
            [IO.File]::ReadAllText($ledgerPath) -eq '{}') ("$($case.Key): the task, config, sender, shortcut and ledger survive.")
    }
    $operations.GetMonitorTask = $getMonitorTask
    $removed = Invoke-CWMonitorUnregistration -Plan $removalPlan -Operations $operations -Confirm:$false
    Assert-Registration ($removed.Status -eq 'Removed' -and ($removed.Removed -join ',') -eq 'MonitorTask,Shortcut,App,Setting') 'Removal takes away the task, the Start menu item, the sender and the setting.'
    Assert-Registration ($script:world.Tasks.Count -eq 0 -and $script:world.Apps.Count -eq 0 -and $script:world.Shortcuts.Count -eq 0 -and -not (Test-Path -LiteralPath $removalPlan.SettingDirectory)) 'Nothing of the monitor is left.'
    Assert-Registration ($script:removedPath -eq $removalPlan.SettingDirectory -and $script:removedPath.StartsWith($monitorRoot)) 'Only the monitor folder of this setting is deleted.'
    Assert-Registration ((Test-Path -LiteralPath (Join-Path $output 'state.json')) -and (Test-Path -LiteralPath (Join-Path $output 'operations\a1.json'))) 'The collected data and its operations records stay.'
    $removedAgain = Invoke-CWMonitorUnregistration -Plan $removalPlan -Operations $operations -Confirm:$false
    Assert-Registration ($removedAgain.Status -eq 'Removed' -and ($removedAgain.Removed -join ',') -eq 'Setting') 'Removing twice is harmless.'

    # 9. A real Start menu item, in a temporary folder, carries the sender id Windows
    #    needs to show the notifications under the Critical Watch name.
    $shortcut = Join-Path $temporary 'Start Menu\Programs\Critical Watch 運用状況 - Test.lnk'
    New-CWStartMenuShortcut -Path $shortcut -Target (Join-Path $env:SystemRoot 'System32\conhost.exe') -Arguments $plan.ShortcutArguments -WorkingDirectory $temporary -Description 'test' -IconPath (Get-CWWindowsPowerShellPath) -AppId 'CriticalWatch.BatchMonitor.test0001'
    Assert-Registration ((Get-CWShortcutAppId -Path $shortcut) -eq 'CriticalWatch.BatchMonitor.test0001') 'The Start menu item carries the sender id.'

    # 10. Two users watch the same collector. The scheduler is shared by the PC; settings,
    #     senders and Start menu items are per user. Removing one leaves the other working.
    $userB = $planArguments.Clone()
    $userB.ReceiverSid = 'S-1-5-21-2000'; $userB.ReceiverName = 'PC1\second'
    $userB.MonitorRoot = Join-Path $temporary 'second\monitor root'; $userB.StartMenuDirectory = Join-Path $temporary 'second\Start Menu\Programs'
    $planB = New-CWMonitorRegistrationPlan @userB
    Assert-Registration ($planB.SettingId -eq $plan.SettingId -and $planB.MonitorTaskName -ne $plan.MonitorTaskName) 'Both users watch the same setting through their own monitor tasks.'
    $operations = New-FakeWorld
    $worldA = $script:world
    [void](New-FakeWorld)
    $worldB = $script:world
    $worldB.Tasks = $worldA.Tasks
    $script:world = $worldA
    [void](Invoke-CWMonitorRegistration -Plan $plan -Operations $operations -Confirm:$false)
    $script:world = $worldB
    $registeredB = Invoke-CWMonitorRegistration -Plan $planB -Operations $operations -Confirm:$false
    Assert-Registration ($registeredB.Status -eq 'Registered' -and @($registeredB.Added) -contains 'MonitorTask' -and $worldA.Tasks.Count -eq 2) 'The second user registers without touching the first user''s task.'
    $script:world = $worldA
    $removedA = Invoke-CWMonitorUnregistration -Plan $plan -Operations $operations -Confirm:$false
    Assert-Registration (@($removedA.Removed) -contains 'MonitorTask' -and -not $worldA.Tasks.ContainsKey($plan.MonitorTaskName)) 'The first user removes their own monitor task.'
    $script:world = $worldB
    Assert-Registration ($worldB.Tasks.ContainsKey($planB.MonitorTaskName) -and (Get-CWMonitorTaskOwnership -Plan $planB -Operations $operations) -eq 'Owned' -and $worldB.Shortcuts.ContainsKey($planB.ShortcutPath) -and $worldB.Apps.ContainsKey($planB.AppId)) 'The second user''s monitor still works after the first user removed theirs.'

    # A task with this name that belongs to another user or setting is never overwritten
    # or deleted, and nothing changes before that is known.
    foreach ($foreign in @(
        @{ UserSid = 'S-1-5-21-2000'; Arguments = $plan.TaskArguments },
        @{ UserSid = 'S-1-5-21-1000'; Arguments = ($plan.TaskArguments -replace [regex]::Escape($plan.SettingId), 'ffffffffffffffff') }
    )) {
        $operations = New-FakeWorld
        $script:world.Tasks[$plan.MonitorTaskName] = $foreign
        $refused = $false
        try { [void](Invoke-CWMonitorRegistration -Plan $plan -Operations $operations -Confirm:$false) } catch { $refused = $_.Exception.Message -like '*上書きしません*' }
        Assert-Registration ($refused -and @(Get-MutatingCalls).Count -eq 0) ('A foreign monitor task stops the registration before any change: ' + $foreign.UserSid)
        $removal = Invoke-CWMonitorUnregistration -Plan $plan -Operations $operations -Confirm:$false
        Assert-Registration ($removal.Status -eq 'Removed' -and $script:world.Tasks.ContainsKey($plan.MonitorTaskName) -and @($removal.Removed) -notcontains 'MonitorTask' -and @($removal.Notes | Where-Object { $_ -like '*削除していません*' }).Count -eq 1) 'Removal leaves a foreign monitor task and says so.'
    }
    $operations = New-FakeWorld
    $script:world.Shortcuts[$plan.ShortcutPath] = 'CriticalWatch.BatchMonitor.00000000'
    $refused = $false
    try { [void](Invoke-CWMonitorRegistration -Plan $plan -Operations $operations -Confirm:$false) } catch { $refused = $_.Exception.Message -like '*別の監視設定*' }
    Assert-Registration ($refused -and @(Get-MutatingCalls).Count -eq 0) 'A Start menu item of another setting at this path stops the registration.'
    $removal = Invoke-CWMonitorUnregistration -Plan $plan -Operations $operations -Confirm:$false
    Assert-Registration ($script:world.Shortcuts.ContainsKey($plan.ShortcutPath) -and @($removal.Removed) -notcontains 'Shortcut') 'Removal leaves another setting''s Start menu item.'

    Write-Host 'PASS: batch monitor registration plan, -WhatIf, repeated registration, rollback of partial registration, access notes without permission changes, monitor stopped, list escaping, closed-failure reasons, removal keeping the collector and its data, shortcut sender id, two users on one collector, foreign tasks and Start menu items left alone'
}
finally {
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Recurse -Force }
}
