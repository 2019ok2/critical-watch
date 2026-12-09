#Requires -Version 5.1
<#
.SYNOPSIS
Register a new local Critical Watch task that collects on weekdays at 10:00, 12:00 and 17:00.
.PARAMETER Credential
Use Password logon for unattended runs. Supply a PSCredential created interactively
on Windows. The script passes the password directly to Windows Task Scheduler.
If omitted, use the current user's Interactive logon.
#>
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [ValidatePattern('^[^\\/:*?"<>|\[\]\x00-\x1F]+$')][string]$TaskName = 'CriticalWatch',
    [string]$OutputDirectory,
    [System.Management.Automation.PSCredential]$Credential
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
# Windows PowerShell 5.1 leaves $PSScriptRoot empty in parameter defaults under -File.
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $PSScriptRoot 'data' }
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Task registration must be run on Windows.' }
. (Join-Path $PSScriptRoot 'src/Environment.ps1')

$collector = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot 'Collect-Critical.ps1')).ProviderPath
$output = Resolve-CWEnvironmentOutputPath -Path $OutputDirectory
$engineName = if ($PSVersionTable.PSEdition -eq 'Desktop') { 'powershell.exe' } else { 'pwsh.exe' }
$engine = Join-Path $PSHOME $engineName
if (-not (Test-Path -LiteralPath $engine -PathType Leaf)) { throw 'Unable to locate the PowerShell executable.' }
if (Get-CWRegisteredTask -TaskName $TaskName) { throw 'A task with this name already exists. Use a different TaskName or review the existing task.' }

$identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$taskLogonInteractiveToken = 3
$taskLogonPassword = 1
$logonType = $taskLogonInteractiveToken
$mode = 'Interactive (runs while the user is signed in)'
if ($Credential) {
    if ([string]::IsNullOrWhiteSpace($Credential.UserName) -or $Credential.Password.Length -eq 0) { throw 'Password logon requires a username and password.' }
    $identity = $Credential.UserName
    $logonType = $taskLogonPassword
    $mode = 'Password (configured to run when the user is signed out)'
}
$schedule = Get-CWCollectorSchedule
if (-not $PSCmdlet.ShouldProcess(('\' + $TaskName), ('Register a Critical Watch task for weekdays at ' + ($schedule.Times -join ', ') + ' using ' + $mode))) { return }

# TASK_CREATE prevents overwriting an existing task even if another process registers one concurrently.
$taskCreate = 2
$taskTriggerWeekly = 3
$taskActionExec = 0
$taskInstancesIgnoreNew = 2
$taskRunLevelLimited = 0
$scheduler = New-Object -ComObject 'Schedule.Service'
$scheduler.Connect()
$rootFolder = $scheduler.GetFolder('\')
$definition = $scheduler.NewTask(0)
$definition.RegistrationInfo.Description = 'Collect CVSS >=9 or Critical candidates for later triage.'
$definition.Principal.UserId = $identity
$definition.Principal.LogonType = $logonType
$definition.Principal.RunLevel = $taskRunLevelLimited
$definition.Settings.StartWhenAvailable = $true
$definition.Settings.MultipleInstances = $taskInstancesIgnoreNew
$definition.Settings.ExecutionTimeLimit = 'PT6H'
$definition.Settings.DisallowStartIfOnBatteries = $false
$definition.Settings.StopIfGoingOnBatteries = $false

# Each trigger starts at its next time after now. A start boundary already passed may
# let StartWhenAvailable run a collection right after registration.
$now = Get-Date
foreach ($time in $schedule.Times) {
    $first = [datetime]::Today.Add([TimeSpan]::Parse($time, [Globalization.CultureInfo]::InvariantCulture))
    if ($first -le $now) { $first = $first.AddDays(1) }
    $trigger = $definition.Triggers.Create($taskTriggerWeekly)
    $trigger.StartBoundary = Format-CWTaskStartBoundary -StartAt $first
    $trigger.DaysOfWeek = $schedule.DaysOfWeek
    $trigger.WeeksInterval = 1
}
$action = $definition.Actions.Create($taskActionExec)
$action.Path = $engine
# The task path marks scheduled runs in the operations records that the batch monitor reads.
$action.Arguments = New-CWTaskArguments -CollectorPath $collector -OutputDirectory $output -ScheduledTaskPath ('\' + $TaskName)
$action.WorkingDirectory = $PSScriptRoot

$passwordForScheduler = $null
try {
    if ($Credential) { $passwordForScheduler = $Credential.GetNetworkCredential().Password }
    [void]$rootFolder.RegisterTaskDefinition($TaskName, $definition, $taskCreate, $identity, $passwordForScheduler, $logonType, $null)
}
catch {
    $failure = $_.Exception.GetBaseException()
    if ($failure.HResult -in @(0x800700B7, 0x80070050)) { throw 'A task with this name already exists.' }
    $code = '0x{0:X8}' -f $failure.HResult
    throw "Task Scheduler could not register the task (HRESULT $code). Check the account and local Task Scheduler permissions."
}
finally { $passwordForScheduler = $null }

Write-Host ('Registered task: ' + $TaskName)
if ($logonType -eq $taskLogonInteractiveToken) {
    Write-Warning 'Interactive logon requires the user to remain signed in.'
}
else {
    Write-Host 'Password logon is configured. Verify a scheduled collection while the account is signed out.'
}
Write-Host 'The computer must be running and have network access.'
