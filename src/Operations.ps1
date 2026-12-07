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
    param([string]$TaskPath, [DateTimeOffset]$StartedUtc = [DateTimeOffset]::UtcNow)
    # A [string] parameter turns $null into '', so the stored path uses its own variable.
    $origin = 'Manual'
    $path = $null
    if (-not [string]::IsNullOrWhiteSpace($TaskPath)) { $origin = 'ScheduledTask'; $path = $TaskPath }
    return [ordered]@{
        SchemaVersion = 1; AttemptId = [guid]::NewGuid().ToString(); RunId = $null
        TaskPath = $path; Origin = $origin; RunAsSid = (Get-CWCurrentUserSid)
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
        foreach ($file in [IO.Directory]::GetFiles($folder, '*.json')) {
            if ([IO.File]::GetLastWriteTimeUtc($file) -lt $limit) { [IO.File]::Delete($file) }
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
    # The setting is known once the webhook was read, so a later post to the same
    # webhook can prove the fix.
    $setting = [string]$ErrorRecord.Exception.Data['CriticalWatchSettingId']
    if ($setting) { $Record.TeamsSettingId = $setting }
    $Record.ErrorStage = $stage
    $Record.ErrorCode = switch ($stage) {
        'WebhookRead' { 'WebhookUnreadable' }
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
    }
    if (-not $Record.OutputStatus) { $Record.OutputStatus = 'NotReached' }
    if (-not $Record.TeamsStatus) { $Record.TeamsStatus = 'NotReached' }
    $Record.FinishedUtc = $FinishedUtc.ToUniversalTime().ToString('o')
    $Record.Phase = 'Finished'
    return (Save-CWOperation -Directory $Directory -Record $Record)
}
