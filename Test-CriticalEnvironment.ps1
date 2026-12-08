#Requires -Version 5.1
<#
.SYNOPSIS
Report Critical Watch runtime, output, connectivity, and Task Scheduler facts as JSON.
.DESCRIPTION
Checks the current Windows identity's filesystem and network access. Task inspection
is read-only. Use the actual scheduled account and a signed-out scheduled run to
verify unattended operation when the task uses Password logon.
.PARAMETER RequireTask
Fail if the task is absent or its configuration does not match this installation.
.PARAMETER RequireUnattended
Require a matching task configured for Password logon.
.PARAMETER SkipNetwork
Report source probes as Skipped. The report does not certify connectivity.
.PARAMETER RequireNotification
Fail if this account has no usable Teams webhook. Without it, a missing webhook is
reported but not a failure; an unreadable webhook or invalid config always fails.
#>
[CmdletBinding()]
param(
    [ValidatePattern('^[^\\/:*?"<>|\[\]\x00-\x1F]+$')][string]$TaskName = 'CriticalWatch',
    [string]$OutputDirectory,
    [switch]$RequireTask,
    [switch]$RequireUnattended,
    [switch]$RequireNotification,
    [switch]$SkipNetwork,
    [ValidateRange(5,60)][int]$TimeoutSeconds = 15,
    [string]$NotifyConfigPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
# Windows PowerShell 5.1 leaves $PSScriptRoot empty in parameter defaults under -File,
# so path defaults are resolved in the script body.
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $PSScriptRoot 'data' }
. (Join-Path $PSScriptRoot 'src/Core.ps1')
. (Join-Path $PSScriptRoot 'src/Environment.ps1')
. (Join-Path $PSScriptRoot 'src/Notify.ps1')
if (-not $NotifyConfigPath) { $NotifyConfigPath = Get-CWDefaultNotifyConfigPath -Root $PSScriptRoot }

$isWindowsPlatform = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
$runtime = [ordered]@{
    IsWindows = $isWindowsPlatform; OperatingSystem = [Environment]::OSVersion.VersionString
    PSVersion = $PSVersionTable.PSVersion.ToString(); PSEdition = $PSVersionTable.PSEdition
    PSHome = $PSHOME; Identity = [Environment]::UserName
    ExecutionPolicy = $null; ExecutionPolicyScopes = @(); ExecutionPolicyError = $null
}
if ($isWindowsPlatform) {
    $runtime.Identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    try {
        $runtime.ExecutionPolicy = [string](Get-ExecutionPolicy -ErrorAction Stop)
        $runtime.ExecutionPolicyScopes = @(Get-ExecutionPolicy -List -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{ Scope = [string]$_.Scope; Policy = [string]$_.ExecutionPolicy }
        })
    }
    catch { $runtime.ExecutionPolicyError = $_.Exception.GetType().Name }
}

$collectorPath = Join-Path $PSScriptRoot 'Collect-Critical.ps1'
$collectorExists = Test-Path -LiteralPath $collectorPath -PathType Leaf
$resolvedOutput = $null
$lastCollection = $null
try {
    $resolvedOutput = Resolve-CWEnvironmentOutputPath -Path $OutputDirectory
    $output = Test-CWEnvironmentOutput -Path $resolvedOutput
    $lastCollection = Get-CWLastCollection -Path $resolvedOutput
}
catch { $output = [pscustomobject]@{ Path = $OutputDirectory; Status = 'NotWritable'; Error = $_.Exception.Message } }

# This TLS selection matches the collector on Windows PowerShell 5.1 and only affects this process.
$previousTls = $null
try {
    if (-not $SkipNetwork -and $PSVersionTable.PSVersion.Major -lt 6) {
        $previousTls = [Net.ServicePointManager]::SecurityProtocol
        [Net.ServicePointManager]::SecurityProtocol = $previousTls -bor [Net.SecurityProtocolType]::Tls12
    }
    $sources = @(Get-CWEnvironmentConnectivity -SkipNetwork:$SkipNetwork -TimeoutSeconds $TimeoutSeconds)
}
finally { if ($null -ne $previousTls) { [Net.ServicePointManager]::SecurityProtocol = $previousTls } }

$taskError = $null
$lastTaskInfo = $null
$task = $null
$engineExists = $false
if ($isWindowsPlatform) {
    try {
        $task = Get-CWRegisteredTask -TaskName $TaskName
        if ($null -ne $task) {
            $actions = @($task.Actions)
            if ($actions.Count -eq 1) {
                $executable = $actions[0].PSObject.Properties['Execute']
                if ($executable -and $executable.Value) { $engineExists = Test-Path -LiteralPath $executable.Value -PathType Leaf }
            }
            try {
                $info = Get-ScheduledTaskInfo -TaskName $TaskName -TaskPath '\' -ErrorAction Stop
                $lastTaskInfo = $info | Select-Object LastRunTime, LastTaskResult, NextRunTime, NumberOfMissedRuns
            }
            catch { $taskError = $_.Exception.Message; $lastTaskInfo = [pscustomobject]@{ Error = $taskError } }
        }
    }
    catch { $taskError = $_.Exception.Message }
}
$assessment = Get-CWTaskAssessment -WindowsPlatform $isWindowsPlatform -Task $task -CollectorPath $collectorPath -OutputDirectory $resolvedOutput -EngineExists $engineExists -RequireTask:$RequireTask -RequireUnattended:$RequireUnattended
if ($taskError) {
    $assessment.Status = 'InspectionFailed'
    $assessment.RequirementMet = $false
}
$assessment | Add-Member -NotePropertyMembers ([ordered]@{ TaskName = $TaskName; TaskPath = '\'; LastTaskInfo = $lastTaskInfo; InspectionError = $taskError })

# Teams notification facts for this account. The webhook URL itself is never reported.
# Delivery facts come from the output directory: whether Teams delivery has started, the
# runs still owed, the latest delivery record and the records that prove nothing.
$notification = [ordered]@{
    Status = 'NotConfigured'; WebhookOrigin = $null; WebhookHost = $null; WebhookError = $null
    ConfigPath = $NotifyConfigPath; ConfigStatus = 'Default'; ConfigError = $null; Scope = $null; Targets = @()
    DeliveryStarted = $false; PendingRuns = $null; LastDelivery = $null; DeliveryNotes = @(); StateError = $null; RequirementMet = $true
}
try {
    $config = Read-CWNotifyConfig -Path $NotifyConfigPath
    if (Test-Path -LiteralPath $NotifyConfigPath -PathType Leaf) { $notification.ConfigStatus = 'Valid' }
    $notification.Scope = $config.Scope
    $notification.Targets = @($config.Targets | ForEach-Object { $_.Name })
}
catch { $notification.ConfigStatus = 'Invalid'; $notification.ConfigError = $_.Exception.Message }
try {
    $webhook = Get-CWTeamsWebhook
    if ($null -ne $webhook) {
        $notification.WebhookOrigin = $webhook.Origin
        $notification.WebhookHost = (Test-CWTeamsWebhookUrl -Url $webhook.Url).Host
        $notification.Status = 'Configured'
    }
}
catch { $notification.Status = 'Unusable'; $notification.WebhookError = $_.Exception.Message }
if ($resolvedOutput) {
    try {
        $ledger = Get-CWTeamsLedger -Directory $resolvedOutput -History (Read-CWHistory -Directory $resolvedOutput)
        $notification.DeliveryStarted = $ledger.Started
        $notification.DeliveryNotes = @($ledger.Notes)
        if ($ledger.Started) { $notification.PendingRuns = @($ledger.Pending).Count }
        if ($null -ne $ledger.Latest) {
            $latest = $ledger.Latest
            $notification.LastDelivery = [ordered]@{ Record = $latest.Seq; At = $latest.At; Status = $latest.Status; Runs = @($latest.Runs).Count; Items = $latest.Items; Shown = $latest.Shown }
        }
    }
    catch { $notification.StateError = $_.Exception.Message }
}
if ($notification.StateError -or $notification.Status -eq 'Unusable' -or $notification.ConfigStatus -eq 'Invalid' -or ($RequireNotification -and $notification.Status -ne 'Configured')) {
    $notification.RequirementMet = $false
}

$exitCode = 0
$status = 'ChecksPassed'
if ($SkipNetwork) { $status = 'ChecksPassedWithNetworkSkipped' }
if (-not $collectorExists -or $output.Status -ne 'Writable' -or ($lastCollection -and $lastCollection.Status -eq 'Unreadable') -or -not $assessment.RequirementMet -or -not $notification.RequirementMet -or
    @($sources | Where-Object Status -eq 'Failed').Count -gt 0) {
    $status = 'ChecksFailed'
    $exitCode = 1
}
$report = [ordered]@{
    SchemaVersion = 1; CheckedAtUtc = [DateTimeOffset]::UtcNow.ToString('o'); Status = $status; ExitCode = $exitCode
    Runtime = $runtime; CollectorPath = $collectorPath; CollectorExists = $collectorExists
    Output = $output; Sources = $sources; Task = $assessment; Notification = $notification; LastCollection = $lastCollection
    VerificationScope = 'Filesystem and HTTP probes use the current process identity. Task configuration and recent records are observations. Verify unattended collection with a scheduled run while the account is signed out.'
}
ConvertTo-Json -InputObject $report -Depth 10
exit $exitCode
