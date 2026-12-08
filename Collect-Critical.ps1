#Requires -Version 5.1
<#
.SYNOPSIS
Collect CVSS >= 9, explicitly Critical and CISA KEV vulnerability candidates.
.DESCRIPTION
Retrieves NVD, Red Hat, Amazon Linux 2023, Oracle MySQL and CISA KEV information. Saves new or
changed candidates for later triage. Does not inspect hosts. When a Teams webhook is
configured (Set-CriticalTeamsWebhook.ps1), posts new watched-product candidates and
source failures to Teams after the collection is saved.
.PARAMETER NoNotify
Skip the Teams notification for this run. Skipped runs are sent with the next notified run.
.PARAMETER NotifyConfigPath
Notification scope and watched products. Defaults to config\notify.local.json next to
this script when it exists, otherwise config\notify.json.
.PARAMETER InitialLookbackDays
Initial time window, in days. Later runs use saved per-source checkpoints.
.PARAMETER Sources
One or more of NVD, RedHat, AmazonLinux2023, OracleMySQL, CISAKEV. Defaults to all five.
.PARAMETER NowUtc
Collection end time. Omit for current UTC; useful for an explicit historical run
with a separate OutputDirectory.
.PARAMETER ScheduledTaskPath
Set by the registered task to mark a scheduled run in the operations record. Manual
runs omit it.
#>
[CmdletBinding()]
param(
    [string]$OutputDirectory,
    [ValidateRange(1,3650)][int]$InitialLookbackDays=1,
    [ValidateRange(0,168)][int]$OverlapHours=2,
    [ValidateSet('NVD','RedHat','AmazonLinux2023','OracleMySQL','CISAKEV')][string[]]$Sources=@('NVD','RedHat','AmazonLinux2023','OracleMySQL','CISAKEV'),
    [ValidateRange(10,300)][int]$RequestTimeoutSeconds=60,
    [DateTimeOffset]$NowUtc=[DateTimeOffset]::UtcNow,
    [switch]$NoNotify,
    [string]$NotifyConfigPath,
    [ValidatePattern('^\\[^"]+$')][string]$ScheduledTaskPath
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
# Windows PowerShell 5.1 leaves $PSScriptRoot empty in parameter defaults under -File
# (as Task Scheduler runs it), so path defaults are resolved in the script body.
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $PSScriptRoot 'data' }
$operation = $null
$operationSaved = $true
try {
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    foreach ($file in @('Paths.ps1','Core.ps1','Nvd.ps1','RedHat.ps1','Alas.ps1','Oracle.ps1','CisaKev.ps1','Notify.ps1','Operations.ps1')) { . (Join-Path (Join-Path $PSScriptRoot 'src') $file) }
    $OutputDirectory = Resolve-CWEnvironmentOutputPath -Path $OutputDirectory
    # The start is recorded before anything can fail, so a monitor can tell a run that
    # never started from one that stopped part way.
    $operation = New-CWOperationRecord -TaskPath $ScheduledTaskPath
    $operationSaved = Save-CWOperation -Directory $OutputDirectory -Record $operation
    # The final record says so too, so the record and the exit code agree.
    if (-not $operationSaved) { $operation.RecordFailures = @('StartNotSaved') }
    if (-not $NotifyConfigPath) { $NotifyConfigPath = Get-CWDefaultNotifyConfigPath -Root $PSScriptRoot }
    # Each run decides what to notify while it is saved. A config that cannot be read
    # stops the run here, before any source is fetched or checkpoint moves, so the
    # next run after the fix collects the same period instead of skipping it.
    try { $notifyConfig = Read-CWNotifyConfig -Path $NotifyConfigPath }
    catch {
        $_.Exception.Data['CriticalWatchErrorCode'] = 'InvalidNotifyConfig'
        throw
    }
    # Teams is owed every run from the first collection that starts with a webhook set:
    # the collection saves that start in the history before its own run, so the run is
    # sent later even when its own notification fails or is skipped.
    $teamsConfigured = Test-CWTeamsWebhookConfigured
    Remove-CWOldOperations -Directory $OutputDirectory
    $clientState=@{NvdApiKey=$env:NVD_API_KEY;LastNvdRequestUtc=$null;TimeoutSeconds=$RequestTimeoutSeconds}
    # Keep callbacks in this script's scope so they can resolve the dot-sourced
    # helpers. GetNewClosure would bind them to separate dynamic modules.
    $fetchText={param($Url) Invoke-CWHttpText -Url $Url -ClientState $clientState}
    $fetchJson={param($Url) $text=& $fetchText $Url; return ,(ConvertFrom-CWJsonText $text)}
    $fetchers=[ordered]@{}
    foreach ($source in ($Sources | Select-Object -Unique)) {
        switch ($source) {
            'NVD' { $fetchers.NVD={param($Since,$Until,$TrackedRecordIds) Get-NvdCandidates -Since $Since -Until $Until -FetchJson $fetchJson -TrackedRecordIds $TrackedRecordIds} }
            'RedHat' { $fetchers.RedHat={param($Since,$Until,$TrackedRecordIds) Get-RedHatCandidates -FetchJson $fetchJson -TrackedRecordIds $TrackedRecordIds} }
            'OracleMySQL' { $fetchers.OracleMySQL={param($Since,$Until,$TrackedRecordIds) Get-OracleMySqlCandidates -Since $Since -Until $Until -FetchText $fetchText -FetchJson $fetchJson -TrackedRecordIds $TrackedRecordIds} }
            'AmazonLinux2023' { $fetchers.AmazonLinux2023={param($Since,$Until,$TrackedRecordIds) Get-AlasCandidates -FetchText $fetchText -TrackedRecordIds $TrackedRecordIds} }
            'CISAKEV' { $fetchers.CISAKEV={ Get-CisaKevCandidates -FetchJson $fetchJson } }
        }
    }
    $report=Invoke-CriticalWatch -OutputDirectory $OutputDirectory -SourceFetchers $fetchers -NowUtc $NowUtc -InitialLookbackDays $InitialLookbackDays -OverlapHours $OverlapHours -NoticeConfig $notifyConfig -StartTeams:$teamsConfigured
    Set-CWOperationCollection -Record $operation -Report $report
    $report.Sources | Select-Object Source,Status,MatchingRecords,NewOrUpdated,Error | Format-Table -Wrap -AutoSize | Out-Host
    Write-Host ('Result: {0}; new/updated candidates: {1}' -f $report.Status,$report.CandidateCount)
    Write-Host ('Review queue: {0} pending / {1} total; review-relevant changes in this run: {2}' -f $report.ReviewPendingCount,$report.ReviewTotalCount,$report.ReviewRequiredChanges)
    Write-Host ('Output: ' + [IO.Path]::GetFullPath($OutputDirectory))
    Write-Host ('Saved run: ' + $report.RunDirectory)
    foreach ($sourceResult in $report.Sources) { foreach ($warning in $sourceResult.Warnings) { Write-Warning ($sourceResult.Source + ': ' + $warning) } }
    foreach ($refreshError in $report.LatestRefreshErrors) { Write-Warning $refreshError }
    foreach ($note in $report.ProjectionNotes) { Write-Warning $note }
    $exitCode = [int]$report.ExitCode
    if ($NoNotify) { $operation.TeamsStatus = 'Skipped' }
    elseif (-not $teamsConfigured) {
        $operation.TeamsStatus = 'NotConfigured'
        Write-Host 'Teams notification: not configured (run Set-CriticalTeamsWebhook.ps1 to enable)'
    }
    else {
        # The collection is already saved; a notification problem never rolls it back.
        try {
            $notification = Invoke-CWConfiguredNotification -Directory $OutputDirectory -Report $report -Config $notifyConfig
            Set-CWOperationNotification -Record $operation -Notification $notification
            # A delivery record that cannot be read proves nothing; its runs are sent again.
            foreach ($note in @($notification.DeliveryNotes)) { Write-Warning $note }
            switch ($notification.Status) {
                'NotConfigured' { Write-Host 'Teams notification: not configured (run Set-CriticalTeamsWebhook.ps1 to enable)' }
                'NothingToSend' { Write-Host 'Teams notification: nothing new for the watched products' }
                'Sent' { Write-Host ('Teams notification: sent {0} item(s) ({1} shown)' -f $notification.Items, $notification.Shown) }
                'Failed' { Write-Warning ('Teams notification failed; it will be retried with the next run. ' + $notification.Error) }
            }
            if ($notification.Status -eq 'Failed' -and $exitCode -eq 0) { $exitCode = 2 }
        }
        catch {
            Set-CWOperationNotificationError -Record $operation -ErrorRecord $_
            Write-Warning ('Teams notification failed: ' + $_.Exception.Message)
            if ($exitCode -eq 0) { $exitCode = 2 }
        }
    }
    # The Windows receiver reads manual and scheduled records alike.
    if (-not $operationSaved -and $exitCode -eq 0) { $exitCode = 2 }
    $operation.ExitCode = $exitCode
    if (-not (Complete-CWOperation -Directory $OutputDirectory -Record $operation) -and $exitCode -eq 0) { $exitCode = 2 }
    exit $exitCode
}
catch {
    $collectorError = $_.Exception.Message
    $collectorErrorType = $_.Exception.GetBaseException().GetType().Name
    if ($_.Exception.Data['CriticalWatchErrorCode']) { $collectorErrorType = [string]$_.Exception.Data['CriticalWatchErrorCode'] }
    Write-Error -Message $collectorError -ErrorAction Continue
    $teamsStatus = 'Skipped'
    if (-not $NoNotify) {
        $teamsStatus = 'NotReached'
        if (Get-Command -Name Send-CWTeamsCollectorFailure -CommandType Function -ErrorAction SilentlyContinue) {
            $recordTeams = $null -ne $operation
            try {
                $teamsStatus = 'NotConfigured'
                # The webhook is read once: the setting recorded and the notice sent are the
                # same one. A webhook that cannot be read is recorded as such.
                $webhook = $null
                try { $webhook = Get-CWTeamsWebhook }
                catch {
                    if ($recordTeams) { $operation.TeamsErrorCode = 'WebhookUnreadable' }
                    throw
                }
                if ($null -ne $webhook) {
                    if ($recordTeams) { $operation.TeamsSettingId = Get-CWTeamsSettingId -WebhookUrl $webhook.Url }
                    if (Send-CWTeamsCollectorFailure -Message $collectorError -Webhook $webhook) { $teamsStatus = 'Sent' }
                }
            }
            catch {
                $teamsStatus = 'Failed'
                if ($recordTeams -and -not $operation.TeamsErrorCode) { $operation.TeamsErrorCode = Get-CWTeamsErrorCode ([string]$_.Exception.Message) }
                Write-Warning ('Teams notification of the collector failure also failed: ' + $_.Exception.Message)
            }
        }
    }
    if ($null -ne $operation) {
        $operation.ErrorStage = 'Collect'
        $operation.ErrorCode = $collectorErrorType
        $operation.TeamsStatus = $teamsStatus
        $operation.ExitCode = 1
        [void](Complete-CWOperation -Directory $OutputDirectory -Record $operation)
    }
    exit 1
}
