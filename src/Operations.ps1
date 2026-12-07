# Operations records: one file per collector attempt in <output>\operations. The start
# is written first and replaced by the final result at the same path, so a separate
# monitor can tell "never started", "started but unfinished" and "finished" apart.
# Records hold operation codes and a small display summary, never webhook URLs or review notes.

function Get-CWCurrentUserSid {
    try { return [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
    catch { return $null }
}

function Get-CWOperationFingerprint {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $bytes = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Value.Trim())) }
    finally { $sha.Dispose() }
    return 'sha256:' + ((@($bytes)[0..7] | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Get-CWTeamsSettingId {
    param([string]$WebhookUrl)
    return (Get-CWOperationFingerprint $WebhookUrl)
}

function New-CWOperationRecord {
    param([string]$TaskPath, [int]$OperationsVersion, [DateTimeOffset]$StartedUtc = [DateTimeOffset]::UtcNow)
    # A [string] parameter turns $null into '', so the stored path uses its own variable.
    $origin = 'Manual'
    $path = $null
    $version = $null
    if (-not [string]::IsNullOrWhiteSpace($TaskPath)) { $origin = 'ScheduledTask'; $path = $TaskPath }
    if ($OperationsVersion -gt 0) { $version = $OperationsVersion }
    return [ordered]@{
        SchemaVersion = 1; AttemptId = [guid]::NewGuid().ToString(); RunId = $null
        TaskPath = $path; OperationsVersion = $version; Origin = $origin; RunAsSid = (Get-CWCurrentUserSid)
        StartedUtc = $StartedUtc.ToUniversalTime().ToString('o'); FinishedUtc = $null; Phase = 'Started'
        Sources = [ordered]@{}; CollectionStatus = $null; OutputStatus = $null; OutputFailures = @()
        TeamsStatus = $null; TeamsSettingId = $null; TeamsErrorCode = $null; PendingItems = $null
        ErrorStage = $null; ErrorCode = $null; ExitCode = $null; RecordFailures = @()
    }
}

function Write-CWOperation {
    param([Parameter(Mandatory = $true)][string]$Directory, [Parameter(Mandatory = $true)][Collections.IDictionary]$Record)
    $folder = Join-Path ([IO.Path]::GetFullPath($Directory)) 'operations'
    [void][IO.Directory]::CreateDirectory($folder)
    Write-CWAtomicText (Join-Path $folder ([string]$Record.AttemptId + '.json')) (ConvertTo-Json -InputObject $Record -Depth 6)
}

function Save-CWOperation {
    # A record failure never stops the collection; the caller turns it into exit code 2.
    param([string]$Directory, [Collections.IDictionary]$Record)
    try {
        Write-CWOperation -Directory $Directory -Record $Record
        return $true
    }
    catch {
        Write-Warning ('The operations record could not be saved (' + $_.Exception.GetType().Name + '). The collection result is kept.')
        return $false
    }
}

function Remove-CWOldOperations {
    param([string]$Directory, [int]$KeepDays = 90)
    try {
        $folder = Join-Path ([IO.Path]::GetFullPath($Directory)) 'operations'
        if (-not [IO.Directory]::Exists($folder)) { return }
        $limit = [DateTime]::UtcNow.AddDays(-$KeepDays)
        foreach ($path in @($folder, (Join-Path $folder 'windows-retry'))) {
            if (-not [IO.Directory]::Exists($path)) { continue }
            foreach ($file in [IO.Directory]::GetFiles($path, '*.json')) {
                if ([IO.File]::GetLastWriteTimeUtc($file) -lt $limit) { [IO.File]::Delete($file) }
            }
        }
    }
    catch { Write-Verbose ('Old operations records were not pruned: ' + $_.Exception.GetType().Name) }
}

function Set-CWOperationCollection {
    param([Collections.IDictionary]$Record, $Report)
    $Record.RunId = [string]$Report.RunId
    $Record.CollectionStatus = [string]$Report.CollectionStatus
    $summaries = @{}
    foreach ($source in @($Report.Sources)) {
        $Record.Sources[[string]$source.Source] = [string]$source.Status
        $detail = ConvertTo-CWHashtable $source
        if (-not $detail['WarningRunId'] -or -not $detail['Warnings']) { continue }
        $messages = @($detail.Warnings | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($messages.Count -eq 0) { continue }
        $example = ([string]$messages[0] -replace '\s+|[\x00-\x1f\x7f]', ' ').Trim()
        if (-not $example) { $example = '警告の詳細は実行レポートで確認してください。' }
        $length = [Math]::Min(256, $example.Length)
        if ([char]::IsHighSurrogate($example[$length - 1])) { $length-- }
        $summaries[[string]$source.Source] = @{
            WarningRunId = [string]$detail.WarningRunId; Count = $messages.Count
            Example = $example.Substring(0, $length)
        }
    }
    if ($summaries.Count -gt 0) { $Record.SourceWarnings = $summaries }
    # Refresh errors read "<file>: <message>"; keep the file name only.
    $failures = @(foreach ($refreshError in @($Report.LatestRefreshErrors)) {
        $name = ([string]$refreshError -split ':', 2)[0].Trim()
        if ($name -notmatch '^[A-Za-z0-9._-]{1,64}$') { $name = 'Other' }
        $name
    })
    $Record.OutputFailures = @($failures | Sort-Object -Unique)
    $Record.OutputStatus = 'Success'
    if ($Record.OutputFailures.Count -gt 0) { $Record.OutputStatus = 'Partial' }
}

function Get-CWOperationVulnerabilitySummary {
    param([string]$Directory, [string]$RunId, $Config)
    $items = @(Get-CWNotificationItems -Directory $Directory -RunIds @($RunId) -Config $Config)
    if ($items.Count -eq 0) { return @{ Count = 0 } }
    # The shared selection orders KEV entries first.
    $example = $items[0]
    $reason = if ($example.Sources -contains 'CISAKEV') { '悪用確認（CISA KEV）' }
        elseif ($example.Critical) { 'Critical' }
        else { 'CVSS ' + ([double]$example.MaxCvss).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture) }
    $label = if ($example.Label -match '^[a-zA-Z0-9_.:-]{1,80}$') { $example.Label } else { '勧告' }
    $targets = @($example.Targets | Where-Object { $_ -match '^[\p{L}\p{N} ._()+-]{1,60}$' } | Select-Object -First 2)
    $line = (@($label) + $targets + @($reason)) -join ' / '
    return @{ Count = $items.Count; Example = $line }
}

function Read-CWOperationNoticeCorrection {
    param([string]$Path, [Collections.IDictionary]$Record)
    try { $text = [IO.File]::ReadAllText($Path) }
    catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] { return $null }
    $value = ConvertTo-CWHashtable (ConvertFrom-CWJsonText $text)
    if ($value -isnot [Collections.IDictionary] -or $value['SchemaVersion'] -ne 1 -or $value['AttemptId'] -cne $Record.AttemptId -or
        $value['RunId'] -cne $Record.RunId -or $value['ConfigId'] -cne $Record.VulnerabilityNotice.ConfigId -or
        ($value['Count'] -isnot [int] -and $value['Count'] -isnot [long]) -or $value['Count'] -lt 0 -or $value['Count'] -gt [int]::MaxValue -or
        ($value['Count'] -gt 0 -and ($value['Example'] -isnot [string] -or [string]::IsNullOrWhiteSpace($value['Example']) -or
        $value['Example'].Length -gt 256 -or $value['Example'] -match '[\x00-\x1f]'))) { throw 'Invalid Windows notification retry record.' }
    return $value
}

function Repair-CWOperationVulnerabilityNotices {
    param([string]$Directory, [string]$ConfigId, $Config, [DateTimeOffset]$SinceUtc)
    $folder = Join-Path $Directory 'operations'
    $corrections = Join-Path $folder 'windows-retry'
    try { $files = [IO.Directory]::GetFiles($folder, '*.json') }
    catch [IO.DirectoryNotFoundException] { return 0 }
    $failures = 0
    foreach ($file in $files) {
        try {
            try { $text = [IO.File]::ReadAllText($file) }
            catch [IO.FileNotFoundException] { continue }
            $old = ConvertTo-CWHashtable (ConvertFrom-CWJsonText $text)
            if ($old -isnot [Collections.IDictionary] -or $old['Phase'] -ne 'Finished') { continue }
            $failed = $old['VulnerabilityNotice']
            if ($failed -isnot [Collections.IDictionary] -or $failed['Failed'] -ne $true) { continue }
            if ($old['SchemaVersion'] -ne 1 -or -not $failed.Contains('ConfigId')) { throw 'Unsupported pending Windows notification record.' }
            if ($failed['ConfigId'] -cne $ConfigId) { continue }
            if ([DateTimeOffset]::Parse([string]$old['StartedUtc'], [Globalization.CultureInfo]::InvariantCulture) -lt $SinceUtc) { continue }
            $name = [IO.Path]::GetFileName($file)
            if (([string]$old['AttemptId'] + '.json') -cne $name -or $old['RunId'] -notmatch '^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$') { throw 'Invalid pending Windows notification identity.' }
            $path = Join-Path $corrections $name
            if ($null -ne (Read-CWOperationNoticeCorrection $path $old)) { continue }
            $summary = Get-CWOperationVulnerabilitySummary $Directory $old.RunId $Config
            $summary.SchemaVersion = 1
            $summary.AttemptId = $old.AttemptId
            $summary.RunId = $old.RunId
            $summary.ConfigId = $ConfigId
            [void][IO.Directory]::CreateDirectory($corrections)
            $temp = $path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
            try {
                [IO.File]::WriteAllText($temp, (ConvertTo-Json -InputObject $summary))
                # A concurrent collector may have published this correction first.
                try { [IO.File]::Move($temp, $path) }
                catch [IO.IOException] { if ($null -eq (Read-CWOperationNoticeCorrection $path $old)) { throw } }
            }
            finally { [IO.File]::Delete($temp) }
        }
        catch { $failures++ }
    }
    return $failures
}

function Set-CWOperationVulnerabilityNotice {
    param([Collections.IDictionary]$Record, $Report, [string]$Directory, [string]$ConfigPath)
    $configId = $null
    $config = $null
    $Record.Remove('VulnerabilityNotice')
    $Record.Remove('VulnerabilityRetryFailures')
    try {
        $key = if ($ConfigPath) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ConfigPath).ToUpperInvariant() } else { 'built-in defaults' }
        $configId = Get-CWOperationFingerprint $key
        $config = Read-CWNotifyConfig -Path $ConfigPath
        if ($Report.CandidateCount -gt 0) {
            $summary = Get-CWOperationVulnerabilitySummary $Directory $Report.RunId $config
            if ($summary['Count'] -gt 0) { $Record.VulnerabilityNotice = $summary }
        }
    }
    catch {
        $Record.VulnerabilityNotice = @{ Failed = $true; ConfigId = $configId }
        Write-Warning ('Windows通知の対象を判定できませんでした。通知設定と実行レポートを確認してください。' + $_.Exception.GetType().Name)
    }
    if ($null -ne $config) {
        try {
            $since = ([DateTimeOffset]$Record.StartedUtc).AddDays(-90)
            $retryFailures = Repair-CWOperationVulnerabilityNotices $Directory $configId $config $since
        }
        catch { $retryFailures = 1 }
        if ($retryFailures -gt 0) {
            $Record.VulnerabilityRetryFailures = $retryFailures
            Write-Warning ('過去のWindows通知を再判定できませんでした。実行記録と candidates.json を確認してください（' + $retryFailures + '件）。')
        }
    }
}

function Get-CWTeamsErrorCode {
    param([string]$Message)
    if ($Message -match 'HTTP (\d{3})') { return ('HTTP' + $Matches[1]) }
    return 'Transport'
}

function Set-CWOperationNotification {
    param([Collections.IDictionary]$Record, $Notification)
    $Record.TeamsStatus = [string]$Notification.Status
    $setting = $Notification.PSObject.Properties['SettingId']
    if ($setting) { $Record.TeamsSettingId = $setting.Value }
    switch ($Record.TeamsStatus) {
        'Failed' {
            if ($Notification.PSObject.Properties['ErrorStage'] -and $Notification.ErrorStage -eq 'NotifyState') {
                $Record.PendingItems = $null
                $Record.ErrorStage = 'NotifyState'
                $Record.ErrorCode = 'NotifyStateUnavailable'
                $Record.TeamsErrorCode = $Record.ErrorCode
                break
            }
            $Record.PendingItems = [int]$Notification.Items
            $Record.ErrorStage = 'TeamsSend'
            $Record.ErrorCode = Get-CWTeamsErrorCode ([string]$Notification.Error)
            $Record.TeamsErrorCode = $Record.ErrorCode
        }
        'Sent' { $Record.PendingItems = 0 }
        'NothingToSend' { $Record.PendingItems = 0 }
    }
}

function Set-CWOperationNotificationError {
    param([Collections.IDictionary]$Record, [Management.Automation.ErrorRecord]$ErrorRecord)
    $stage = [string]$ErrorRecord.Exception.Data['CriticalWatchStage']
    if (-not $stage) { $stage = 'Notify' }
    $Record.TeamsStatus = 'Failed'
    # The setting is known once the webhook was read, so a fix of the config alone can be
    # proven by a later post to the same webhook.
    $setting = [string]$ErrorRecord.Exception.Data['CriticalWatchSettingId']
    if ($setting) { $Record.TeamsSettingId = $setting }
    $Record.ErrorStage = $stage
    $Record.ErrorCode = switch ($stage) {
        'WebhookRead' { 'WebhookUnreadable' }
        'NotifyConfig' { 'InvalidConfig' }
        'NotifyState' {
            if ($ErrorRecord.Exception.Data['CriticalWatchPendingCommit'] -eq $true) { 'PendingCollectionCommit' }
            else { 'NotifyStateUnavailable' }
        }
        default { $ErrorRecord.Exception.GetType().Name }
    }
    # TeamsErrorCode says whether the saved webhook could be read, whichever step failed:
    # only then does a missing setting id let a later post of the same account count.
    $Record.TeamsErrorCode = $Record.ErrorCode
    if ([bool]$ErrorRecord.Exception.Data['CriticalWatchWebhookUnreadable']) { $Record.TeamsErrorCode = 'WebhookUnreadable' }
}

function Complete-CWOperation {
    param([string]$Directory, [Collections.IDictionary]$Record, [DateTimeOffset]$FinishedUtc = [DateTimeOffset]::UtcNow)
    if (-not $Record.ErrorStage) {
        $failedSources = @($Record.Sources.Keys | Where-Object { $Record.Sources[$_] -eq 'Failed' })
        if (@($Record.OutputFailures).Count -gt 0) { $Record.ErrorStage = 'Output'; $Record.ErrorCode = 'RefreshFailed' }
        elseif ($failedSources.Count -gt 0) { $Record.ErrorStage = 'Source'; $Record.ErrorCode = 'SourceFailed' }
        elseif (@($Record.RecordFailures).Count -gt 0) { $Record.ErrorStage = 'Record'; $Record.ErrorCode = 'StartNotSaved' }
        elseif ($Record['VulnerabilityNotice'] -and $Record.VulnerabilityNotice['Failed']) { $Record.ErrorStage = 'WindowsNotify'; $Record.ErrorCode = 'SelectionFailed' }
        elseif ($Record['VulnerabilityRetryFailures'] -gt 0) { $Record.ErrorStage = 'WindowsNotify'; $Record.ErrorCode = 'RetryFailed' }
    }
    if (-not $Record.OutputStatus) { $Record.OutputStatus = 'NotReached' }
    if (-not $Record.TeamsStatus) { $Record.TeamsStatus = 'NotReached' }
    $Record.FinishedUtc = $FinishedUtc.ToUniversalTime().ToString('o')
    $Record.Phase = 'Finished'
    return (Save-CWOperation -Directory $Directory -Record $Record)
}
