#Requires -Version 5.1
<#
.SYNOPSIS
Collect CVSS >= 9 or explicitly Critical vulnerability candidates.
.DESCRIPTION
Retrieves NVD, Red Hat, Amazon Linux 2023 and Oracle MySQL information. Saves new or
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
One or more of NVD, RedHat, AmazonLinux2023, OracleMySQL. Defaults to all four.
.PARAMETER NowUtc
Collection end time. Omit for current UTC; useful for an explicit historical run
with a separate OutputDirectory.
#>
[CmdletBinding()]
param(
    [string]$OutputDirectory,
    [ValidateRange(1,3650)][int]$InitialLookbackDays=1,
    [ValidateRange(0,168)][int]$OverlapHours=2,
    [ValidateSet('NVD','RedHat','AmazonLinux2023','OracleMySQL')][string[]]$Sources=@('NVD','RedHat','AmazonLinux2023','OracleMySQL'),
    [ValidateRange(10,300)][int]$RequestTimeoutSeconds=60,
    [DateTimeOffset]$NowUtc=[DateTimeOffset]::UtcNow,
    [switch]$NoNotify,
    [string]$NotifyConfigPath
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
# Windows PowerShell 5.1 leaves $PSScriptRoot empty in parameter defaults under -File
# (as Task Scheduler runs it), so path defaults are resolved in the script body.
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $PSScriptRoot 'data' }
try {
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    foreach ($file in @('Core.ps1','Nvd.ps1','RedHat.ps1','Alas.ps1','Oracle.ps1','Notify.ps1')) { . (Join-Path (Join-Path $PSScriptRoot 'src') $file) }
    if (-not $NotifyConfigPath) { $NotifyConfigPath = Get-CWDefaultNotifyConfigPath -Root $PSScriptRoot }
    $clientState=@{NvdApiKey=$env:NVD_API_KEY;LastNvdRequestUtc=$null;TimeoutSeconds=$RequestTimeoutSeconds}
    # Keep callbacks in this script's scope so they can resolve the dot-sourced
    # helpers. GetNewClosure would bind them to separate dynamic modules.
    $fetchText={param($Url) Invoke-CWHttpText -Url $Url -ClientState $clientState}
    $fetchJson={param($Url) $text=& $fetchText $Url; return ,(ConvertFrom-CWJsonText $text)}
    $fetchers=[ordered]@{}
    foreach ($source in ($Sources | Select-Object -Unique)) {
        switch ($source) {
            'NVD' { $fetchers.NVD={param($Since,$Until,$TrackedRecordIds) Get-NvdCandidates -Since $Since -Until $Until -FetchJson $fetchJson -TrackedRecordIds $TrackedRecordIds} }
            'RedHat' { $fetchers.RedHat={param($Since,$Until) Get-RedHatCandidates -FetchJson $fetchJson} }
            'OracleMySQL' { $fetchers.OracleMySQL={param($Since,$Until,$TrackedRecordIds) Get-OracleMySqlCandidates -Since $Since -Until $Until -FetchText $fetchText -FetchJson $fetchJson -TrackedRecordIds $TrackedRecordIds} }
            'AmazonLinux2023' { $fetchers.AmazonLinux2023={param($Since,$Until,$TrackedRecordIds) Get-AlasCandidates -FetchText $fetchText -TrackedRecordIds $TrackedRecordIds} }
        }
    }
    $report=Invoke-CriticalWatch -OutputDirectory $OutputDirectory -SourceFetchers $fetchers -NowUtc $NowUtc -InitialLookbackDays $InitialLookbackDays -OverlapHours $OverlapHours
    $report.Sources | Select-Object Source,Status,MatchingRecords,NewOrUpdated,Error | Format-Table -Wrap -AutoSize | Out-Host
    Write-Host ('Result: {0}; new/updated candidates: {1}' -f $report.Status,$report.CandidateCount)
    Write-Host ('Review queue: {0} pending / {1} total; review-relevant changes in this run: {2}' -f $report.ReviewPendingCount,$report.ReviewTotalCount,$report.ReviewRequiredChanges)
    Write-Host ('Output: ' + [IO.Path]::GetFullPath($OutputDirectory))
    Write-Host ('Saved run: ' + $report.RunDirectory)
    foreach ($sourceResult in $report.Sources) { foreach ($warning in $sourceResult.Warnings) { Write-Warning ($sourceResult.Source + ': ' + $warning) } }
    foreach ($refreshError in $report.LatestRefreshErrors) { Write-Warning $refreshError }
    $exitCode = [int]$report.ExitCode
    if (-not $NoNotify) {
        # The collection is already saved; a notification problem never rolls it back.
        try {
            $notification = Invoke-CWConfiguredNotification -Directory $OutputDirectory -Report $report -ConfigPath $NotifyConfigPath
            switch ($notification.Status) {
                'NotConfigured' { Write-Host 'Teams notification: not configured (run Set-CriticalTeamsWebhook.ps1 to enable)' }
                'NothingToSend' { Write-Host 'Teams notification: nothing new for the watched products' }
                'Sent' { Write-Host ('Teams notification: sent {0} item(s) ({1} shown)' -f $notification.Items, $notification.Shown) }
                'Failed' { Write-Warning ('Teams notification failed; it will be retried with the next run. ' + $notification.Error) }
            }
            if ($notification.Status -eq 'Failed' -and $exitCode -eq 0) { $exitCode = 2 }
        }
        catch {
            Write-Warning ('Teams notification failed: ' + $_.Exception.Message)
            if ($exitCode -eq 0) { $exitCode = 2 }
        }
    }
    exit $exitCode
}
catch {
    $collectorError = $_.Exception.Message
    Write-Error -Message $collectorError -ErrorAction Continue
    if (-not $NoNotify -and (Get-Command -Name Send-CWTeamsCollectorFailure -CommandType Function -ErrorAction SilentlyContinue)) {
        try { [void](Send-CWTeamsCollectorFailure -Message $collectorError) }
        catch { Write-Warning ('Teams notification of the collector failure also failed: ' + $_.Exception.Message) }
    }
    exit 1
}
