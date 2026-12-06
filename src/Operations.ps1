# Operations records: one file per collector attempt in <output>\operations. The start
# is written first and replaced by the final result at the same path, so a separate
# monitor can tell "never started", "started but unfinished" and "finished" apart.
# Records hold codes and counts only: never messages, URLs, signatures or review notes.

function Get-CWCurrentUserSid {
    try { return [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
    catch { return $null }
}

function Get-CWTeamsSettingId {
    # A short one-way fingerprint that tells webhook settings apart without revealing them.
    param([string]$WebhookUrl)
    if ([string]::IsNullOrWhiteSpace($WebhookUrl)) { return $null }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $bytes = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($WebhookUrl.Trim())) }
    finally { $sha.Dispose() }
    return 'sha256:' + ((@($bytes)[0..7] | ForEach-Object { $_.ToString('x2') }) -join '')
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
    foreach ($source in @($Report.Sources)) { $Record.Sources[[string]$source.Source] = [string]$source.Status }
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
        'NotifyState' { 'NotifyStateUnavailable' }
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
