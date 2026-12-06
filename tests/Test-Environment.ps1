$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$assessmentPath = Join-Path $PSScriptRoot '../src/Environment.ps1'
if (-not (Test-Path -LiteralPath $assessmentPath)) { throw 'FAIL: task assessment is missing.' }
. $assessmentPath

function Assert-Environment($Condition, [string]$Message) {
    if (-not $Condition) { throw "FAIL: $Message" }
}

$collector = 'C:\Critical Watch\Collect-Critical.ps1'
$output = 'C:\Critical Watch\data'
$engine = 'C:\Program Files\PowerShell\7\pwsh.exe'
$task = [pscustomobject]@{
    State = 'Ready'
    Principal = [pscustomobject]@{ UserId = 'CONTOSO\Collector'; LogonType = 'Interactive'; RunLevel = 'Limited' }
    Settings = [pscustomobject]@{
        Enabled = $true; StartWhenAvailable = $true; MultipleInstances = 'IgnoreNew'; ExecutionTimeLimit = 'PT6H'
        WakeToRun = $false; DisallowStartIfOnBatteries = $false; StopIfGoingOnBatteries = $false
        RunOnlyIfIdle = $false; RunOnlyIfNetworkAvailable = $false
    }
    Triggers = @([pscustomobject]@{
        CimClass = [pscustomobject]@{ CimClassName = 'MSFT_TaskTimeTrigger' }
        Enabled = $true; StartBoundary = '2026-12-03T01:00:00'; EndBoundary = ''; RandomDelay = 'PT0S'
        Repetition = [pscustomobject]@{ Interval = 'PT12H'; Duration = '' }
    })
    Actions = @([pscustomobject]@{
        Execute = $engine; WorkingDirectory = 'C:\Critical Watch'
        Arguments = '-NoProfile -NonInteractive -File "C:\Critical Watch\Collect-Critical.ps1" -OutputDirectory "C:\Critical Watch\data" -ScheduledTaskPath "\CriticalWatch" -OperationsVersion 1'
    })
}

$assessment = @{ WindowsPlatform = $true; Task = $task; CollectorPath = $collector; OutputDirectory = $output; EngineExists = $true }
$result = Get-CWTaskAssessment @assessment -RequireUnattended
Assert-Environment ($result.Status -eq 'InteractiveOnly' -and -not $result.RequirementMet) 'Interactive-only task must fail unattended requirement'
$result = Get-CWTaskAssessment @assessment -RequireTask
Assert-Environment ($result.RequirementMet -and $result.LastRunVerified -eq $false) 'Interactive task satisfies task-only checks, with real execution unverified'

$task.Principal.LogonType = 'Password'
$result = Get-CWTaskAssessment @assessment -RequireUnattended
Assert-Environment ($result.Status -eq 'UnattendedConfigured' -and $result.RequirementMet -and $result.LastRunVerified -eq $false) 'Password logon with a matching task confirms configuration only'

$task.Triggers[0].Repetition.Interval = 'PT720M'
$result = Get-CWTaskAssessment @assessment -RequireTask
Assert-Environment $result.RequirementMet 'Equivalent ISO duration must normalize to 12 hours'
$task.Triggers[0].Repetition.Interval = 'PT6H'
$result = Get-CWTaskAssessment @assessment -RequireTask
Assert-Environment (-not $result.RequirementMet -and 'WrongRepetition' -in $result.Issues) 'Six-hour recurrence must fail validation'
$task.Triggers[0].Repetition.Interval = 'PT12H'
$task.Triggers[0].Repetition.Duration = 'P1D'
$result = Get-CWTaskAssessment @assessment -RequireTask
Assert-Environment (-not $result.RequirementMet -and 'WrongRepetition' -in $result.Issues) 'Finite recurrence must fail validation'
$task.Triggers[0].Repetition.Duration = ''
$task.Triggers[0].Enabled = $false
$result = Get-CWTaskAssessment @assessment -RequireTask
Assert-Environment (-not $result.RequirementMet -and 'WrongRepetition' -in $result.Issues) 'Disabled trigger must fail validation'
$task.Triggers[0].Enabled = $true
$task.Triggers[0].Repetition.Interval = ''
$result = Get-CWTaskAssessment @assessment -RequireTask
Assert-Environment (-not $result.RequirementMet -and 'WrongRepetition' -in $result.Issues) 'Missing repetition interval must fail validation'
$task.Triggers[0].Repetition.Interval = 'PT12H'
$timeTrigger = $task.Triggers[0]
$task.Triggers = @([pscustomobject]@{
    CimClass = [pscustomobject]@{ CimClassName = 'MSFT_TaskEventTrigger' }
    Enabled = $true; StartBoundary = ''; EndBoundary = ''; Repetition = $null
})
$result = Get-CWTaskAssessment @assessment -RequireTask
Assert-Environment (-not $result.RequirementMet -and 'WrongRepetition' -in $result.Issues) 'An unrelated event trigger must be invalid without breaking the report'
$task.Triggers = @($timeTrigger)

$task.Settings.Enabled = $false
$result = Get-CWTaskAssessment @assessment
Assert-Environment ($result.Status -eq 'Invalid' -and -not $result.RequirementMet -and 'TaskDisabled' -in $result.Issues) 'A disabled existing task fails preflight even without an explicit requirement'
$task.Settings.Enabled = $true

$goodArguments = $task.Actions[0].Arguments
$task.Actions[0].Arguments = $goodArguments.Replace('Collect-Critical.ps1', 'Old-Collector.ps1')
$result = Get-CWTaskAssessment @assessment -RequireTask
Assert-Environment (-not $result.RequirementMet -and 'WrongCollectorPath' -in $result.Issues) 'Wrong action script path must be visible'
$task.Actions[0].Arguments = $goodArguments.Replace('Watch\data', 'Watch\temp')
$result = Get-CWTaskAssessment @assessment -RequireTask
Assert-Environment (-not $result.RequirementMet -and 'WrongOutputDirectory' -in $result.Issues) 'Wrong output argument must be visible'
$task.Actions[0].Arguments = $goodArguments + ' -Sources NVD'
$result = Get-CWTaskAssessment @assessment -RequireTask
Assert-Environment (-not $result.RequirementMet -and 'UnexpectedActionArguments' -in $result.Issues) 'Extra collection flags must never count as the requested full collection'
$task.Actions[0].Arguments = $goodArguments
$assessment.OutputDirectory = 'C:\'
$task.Actions[0].Arguments = $goodArguments.Replace('C:\Critical Watch\data', 'C:\\')
$result = Get-CWTaskAssessment @assessment -RequireTask
Assert-Environment ($result.RequirementMet -and $result.Actions[0].OutputDirectory -ceq 'C:\') 'Quoted root output directory can round-trip through the task action'
$task.Actions[0].Arguments = $goodArguments
$assessment.OutputDirectory = $output

$assessment.EngineExists = $false
$result = Get-CWTaskAssessment @assessment -RequireUnattended
Assert-Environment (-not $result.RequirementMet -and 'MissingPowerShellExecutable' -in $result.Issues) 'Missing scheduled PowerShell executable must fail validation'
$assessment.EngineExists = $true
$task.Principal.LogonType = 'S4U'
$result = Get-CWTaskAssessment @assessment -RequireUnattended
Assert-Environment (-not $result.RequirementMet -and 'UnsupportedLogonType' -in $result.Issues) 'S4U must not be treated as a network-capable logon mode'

$assessment.Task = $null
$result = Get-CWTaskAssessment @assessment
Assert-Environment ($result.Status -eq 'Unregistered' -and $result.RequirementMet) 'Initial preflight permits a missing optional task'
$result = Get-CWTaskAssessment @assessment -RequireTask
Assert-Environment ($result.Status -eq 'Unregistered' -and -not $result.RequirementMet) 'RequireTask must fail when task is missing'
$assessment.WindowsPlatform = $false
$result = Get-CWTaskAssessment @assessment
Assert-Environment ($result.Status -eq 'UnsupportedPlatform' -and -not $result.RequirementMet) 'Non-Windows must never report operational readiness'

# Tasks registered for the batch monitor pass the task path and the record version.
$assessment.WindowsPlatform = $true
$assessment.Task = $task
$task.Principal.LogonType = 'Password'
$monitoredArguments = New-CWTaskArguments -CollectorPath $collector -OutputDirectory $output -ScheduledTaskPath '\CriticalWatch'
Assert-Environment ($monitoredArguments -ceq $goodArguments) 'The registration command must include the task path and record version.'
$task.Actions[0].Arguments = $goodArguments.Replace(' -ScheduledTaskPath "\CriticalWatch" -OperationsVersion 1','')
$result = Get-CWTaskAssessment @assessment -RequireTask
Assert-Environment (-not $result.RequirementMet -and 'UnexpectedActionArguments' -in $result.Issues) 'A scheduled action missing its record identity must be flagged for re-registration.'
$task.Actions[0].Arguments = $monitoredArguments
$result = Get-CWTaskAssessment @assessment -RequireTask
Assert-Environment ($result.RequirementMet -and $result.OperationsVersion -eq 1 -and $result.Actions[0].ScheduledTaskPath -ceq '\CriticalWatch' -and $result.Actions[0].CollectorPath -ceq $collector) 'A monitored task with spaces in its paths must parse every argument'
$task | Add-Member -NotePropertyMembers @{ TaskPath = '\'; TaskName = 'CriticalWatch' }
$result = Get-CWTaskAssessment @assessment -RequireTask
Assert-Environment ($result.RequirementMet) 'The task path argument must match the registered task'
$task.TaskName = 'CriticalWatch-Test'
$result = Get-CWTaskAssessment @assessment -RequireTask
Assert-Environment (-not $result.RequirementMet -and 'WrongScheduledTaskPath' -in $result.Issues) 'A task path argument of another task must be visible'
$task.TaskName = 'CriticalWatch'
$task.Actions[0].Arguments = $monitoredArguments.Replace('-OperationsVersion 1', '-OperationsVersion 2')
$result = Get-CWTaskAssessment @assessment -RequireTask
Assert-Environment (-not $result.RequirementMet -and 'UnsupportedOperationsVersion' -in $result.Issues -and $null -eq $result.OperationsVersion) 'An unknown record version must not count as monitored'
$task.Actions[0].Arguments = $goodArguments

$arguments = New-CWTaskArguments -CollectorPath $collector -OutputDirectory 'C:\' -ScheduledTaskPath '\CriticalWatch'
Assert-Environment ($arguments -ceq $goodArguments.Replace($output, 'C:\\')) 'Trailing backslash must be escaped for Windows native argument parsing'

$specifiedStart = [datetime]::SpecifyKind([datetime]'2026-12-05T09:30:45', [DateTimeKind]::Unspecified)
Assert-Environment ((Format-CWTaskStartBoundary -StartAt $specifiedStart) -ceq '2026-12-05T09:30:45') 'An unspecified start time must use the local clock without a timezone conversion'

$temp = Join-Path ([IO.Path]::GetTempPath()) ('critical-watch-env-' + [guid]::NewGuid().ToString('N'))
try {
    $path = Join-Path $temp 'a new output folder'
    $result = Test-CWEnvironmentOutput -Path $path
    Assert-Environment ($result.Status -eq 'Writable' -and (Test-Path -LiteralPath $path -PathType Container)) 'Output check must support a new data directory'
    Assert-Environment (@(Get-ChildItem -LiteralPath $path -Force).Count -eq 0) 'Output check must clean up its own probe'
    $file = Join-Path $temp 'file.txt'
    [IO.File]::WriteAllText($file, 'keep this content')
    $result = Test-CWEnvironmentOutput -Path $file
    Assert-Environment ($result.Status -eq 'NotWritable' -and [IO.File]::ReadAllText($file) -ceq 'keep this content') 'An existing file at the output directory must fail without being modified'

    $statusPath = Join-Path $path 'status.json'
    $failedSources = @(foreach ($source in @('NVD','RedHat','AmazonLinux2023','OracleMySQL')) {
        [pscustomobject]@{ Source=$source; Status='Failed'; Error=('Fixture failure for '+$source)
            ErrorType='CommandNotFoundException'; ErrorId='CommandNotFoundException'; ErrorScript='Collect-Critical.ps1'; ErrorLine=42 }
    })
    $storedStatus = [pscustomobject]@{ SchemaVersion=2; RunId='fixture-run'; Status='Failed'; ExitCode=2; Sources=$failedSources }
    [IO.File]::WriteAllText($statusPath, (ConvertTo-Json -InputObject $storedStatus -Depth 10))
    $lastCollection = Get-CWLastCollection -Path $path
    Assert-Environment ($lastCollection.Status -eq 'Failed' -and $lastCollection.ExitCode -eq 2 -and $lastCollection.Sources.Count -eq 4) 'Preflight observation must retain the last failed collection and all four source outcomes'
    for ($index = 0; $index -lt $failedSources.Count; $index++) {
        $observedError = $lastCollection.Sources[$index].PSObject.Properties['Error']
        Assert-Environment ($observedError -and $observedError.Value -ceq $failedSources[$index].Error) 'Preflight must retain each missing candidate-function error from the stored collection'
    }
    foreach ($name in @('ErrorType', 'ErrorId', 'ErrorScript', 'ErrorLine')) {
        $observedDetail = $lastCollection.Sources[0].PSObject.Properties[$name]
        Assert-Environment ($observedDetail -and $observedDetail.Value -ceq $failedSources[0].PSObject.Properties[$name].Value) "Preflight must retain stored error detail $name"
    }
    $storedStatus.SchemaVersion=1
    [IO.File]::WriteAllText($statusPath, (ConvertTo-Json -InputObject $storedStatus -Depth 10))
    Assert-Environment ((Get-CWLastCollection -Path $path).Status -eq 'Unreadable') 'Unsupported report versions must fail diagnostics.'
    $storedStatus.SchemaVersion=2

    $savedApiKey = $env:NVD_API_KEY
    try {
        $env:NVD_API_KEY = 'synthetic-environment-secret'
        $storedStatus.Sources[0].Error = 'Request failed with synthetic-environment-secret'
        [IO.File]::WriteAllText($statusPath, (ConvertTo-Json -InputObject $storedStatus -Depth 10))
        $redactedCollection = Get-CWLastCollection -Path $path
        Assert-Environment ($redactedCollection.Sources[0].Error -ceq 'Request failed with [REDACTED]') 'Preflight must redact the current NVD API key when stored error text contains it'
    }
    finally { $env:NVD_API_KEY = $savedApiKey }

    $engineName = if ($env:OS -eq 'Windows_NT') {
        if ($PSVersionTable.PSEdition -eq 'Desktop') { 'powershell.exe' } else { 'pwsh.exe' }
    } else { 'pwsh' }
    $executable = Join-Path $PSHOME $engineName
    $entry = Join-Path $PSScriptRoot '../Test-CriticalEnvironment.ps1'
    $reportPath = Join-Path $temp 'diagnostics'
    $lines = & $executable -NoProfile -NonInteractive -File $entry -OutputDirectory $reportPath -TaskName ('CriticalWatch-' + [guid]::NewGuid().ToString('N')) -SkipNetwork
    $exitCode = $LASTEXITCODE
    $report = ($lines -join "`n") | ConvertFrom-Json
    Assert-Environment (@($report.Sources).Count -eq 5 -and 'CISAKEV' -in $report.Sources.Source -and @($report.Sources | Where-Object Status -NE 'Skipped').Count -eq 0) 'Offline CLI emits five explicit skipped probes in clean JSON'
    if ($env:OS -ne 'Windows_NT') {
        Assert-Environment ($exitCode -eq 1 -and $report.ExitCode -eq 1 -and $report.Runtime.IsWindows -eq $false -and $report.Task.Status -eq 'UnsupportedPlatform') 'Non-Windows CLI must return JSON and a nonzero exit code'
        $register = Join-Path $PSScriptRoot '../Register-CriticalTask.ps1'
        $registration = (& $executable -NoProfile -NonInteractive -File $register -WhatIf 2>&1 | Out-String)
        Assert-Environment ($LASTEXITCODE -ne 0 -and $registration -match 'must be run on Windows') 'Registration must stop at platform guard'
    }
}
finally { if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force } }

# Only the external HTTP operation is replaced; production decoding, JSON validation,
# endpoint selection, and report generation all execute against explicit fixtures.
& {
    $script:environmentRedHatContent = '[{"CVE":"CVE-2026-99999","severity":"critical"}]'
    $script:environmentKevContent = '{"catalogVersion":"2026.12.05","dateReleased":"2026-12-05T19:00:00Z","count":1,"vulnerabilities":[{"cveID":"CVE-2026-99999","vendorProject":"Example","product":"App","vulnerabilityName":"Example issue","shortDescription":"Example","dateAdded":"2026-12-05","dueDate":"2026-12-26","requiredAction":"Update."}]}'
    $script:environmentProbeUrls = New-Object 'Collections.Generic.List[string]'
    $script:environmentNvdContent = '{"startIndex":0,"resultsPerPage":1,"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2026-99999","published":"2026-12-01T10:00:00Z","lastModified":"2026-12-02T10:00:00Z"}}]}'
    $script:environmentAlasContent = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'fixtures/entrypoint/alas.html'))
    $script:environmentOracleContent = '<rss><channel><item><link>https://www.oracle.com/docs/tech/security-alerts/cpu.json</link></item></channel></rss>'
    function Invoke-WebRequest {
        [CmdletBinding()]
        param([string]$Uri, $Headers, [string]$UserAgent, [switch]$UseBasicParsing, [int]$TimeoutSec, [int]$MaximumRedirection)

        $script:environmentProbeUrls.Add($Uri)
        $body = $null
        $responseHeaders = @{'Content-Type' = 'application/json; charset=utf-8'; 'Content-Encoding' = 'identity'}
        switch -Wildcard ($Uri) {
            '*services.nvd.nist.gov/*' { $body = $script:environmentNvdContent }
            '*access.redhat.com/*' { $body = $script:environmentRedHatContent }
            'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json' { $body = $script:environmentKevContent }
            '*alas.aws.amazon.com/*' { $body = $script:environmentAlasContent; $responseHeaders['Content-Type'] = 'text/html' }
            '*www.oracle.com/*' { $body = $script:environmentOracleContent; $responseHeaders['Content-Type'] = 'application/xml' }
            default { throw 'Unexpected fixture URL.' }
        }
        [pscustomobject]@{ StatusCode = 200; Headers = $responseHeaders; Content = $body }
    }

    $probes = @(Get-CWEnvironmentConnectivity -TimeoutSeconds 5)
    Assert-Environment ($script:environmentProbeUrls -contains 'https://access.redhat.com/hydra/rest/securitydata/cve.json?page=1&per_page=1&isCompressed=false') 'Red Hat connectivity must request the same uncompressed response mode as its collector'
    Assert-Environment ($probes.Count -eq 5 -and @($probes | Where-Object Status -NE 'Reachable').Count -eq 0) 'All five ordinary endpoint fixtures must remain reachable'
    $script:environmentNvdContent = '{"vulnerabilities":null}'
    $script:environmentAlasContent = '<html>Temporarily unable to provide ALAS2023 updates</html>'
    $script:environmentOracleContent = '<rss><channel/></rss>'
    $badSources = @(Get-CWEnvironmentConnectivity -TimeoutSeconds 5 | Where-Object { $_.Source -in @('NVD','AmazonLinux2023','OracleMySQL') })
    Assert-Environment (@($badSources | Where-Object Status -NE 'Failed').Count -eq 0) 'An advisory page or feed header without usable records must not pass preflight.'
    $script:environmentKevContent = '{"catalogVersion":"2026.12.05","dateReleased":"2026-12-05T19:00:00Z","count":1,"vulnerabilities":[]}'
    $kev = @(Get-CWEnvironmentConnectivity -TimeoutSeconds 5 | Where-Object Source -EQ 'CISAKEV')[0]
    Assert-Environment ($kev.Status -eq 'Failed' -and $kev.ContentKind -eq 'JsonObject') 'A truncated KEV response is a failed JSON probe.'

    $cases = @(
        @{ Name = 'one-record array'; Body = '[{"CVE":"CVE-2026-99999"}]'; WantStatus = 'Reachable'; WantKind = 'JsonArray'; WantProperties = '' }
        @{ Name = 'single record'; Body = '{"CVE":"CVE-2026-99999"}'; WantStatus = 'Reachable'; WantKind = 'JsonObject'; WantProperties = 'CVE' }
        @{ Name = 'empty array'; Body = '[]'; WantStatus = 'Reachable'; WantKind = 'JsonArray'; WantProperties = '' }
        @{ Name = 'unknown object'; Body = '{"error":"synthetic-private-response"}'; WantStatus = 'Failed'; WantKind = 'JsonObject'; WantProperties = 'error' }
        @{ Name = 'empty object'; Body = '{}'; WantStatus = 'Failed'; WantKind = 'JsonObject'; WantProperties = '' }
        @{ Name = 'unknown envelope'; Body = '{"data":[{"CVE":"CVE-2026-99999"}]}'; WantStatus = 'Failed'; WantKind = 'JsonObject'; WantProperties = 'data' }
        @{ Name = 'error array'; Body = '[{"error":"synthetic-private-response"}]'; WantStatus = 'Failed'; WantKind = 'JsonArray'; WantProperties = '' }
        @{ Name = 'mixed array'; Body = '[{"CVE":"CVE-2026-99999"},{"error":"synthetic-private-response"}]'; WantStatus = 'Failed'; WantKind = 'JsonArray'; WantProperties = '' }
        @{ Name = 'null row'; Body = '[null]'; WantStatus = 'Failed'; WantKind = 'JsonArray'; WantProperties = '' }
        @{ Name = 'nested array'; Body = '[[{"CVE":"CVE-2026-99999"}]]'; WantStatus = 'Failed'; WantKind = 'JsonArray'; WantProperties = '' }
        @{ Name = 'invalid CVE'; Body = '[{"CVE":"invalid"}]'; WantStatus = 'Failed'; WantKind = 'JsonArray'; WantProperties = '' }
        @{ Name = 'JSON string'; Body = '"synthetic-private-response"'; WantStatus = 'Failed'; WantKind = 'JsonScalar'; WantProperties = '' }
        @{ Name = 'array encoded as JSON string'; Body = '"[{\"CVE\":\"CVE-2026-99999\"}]"'; WantStatus = 'Reachable'; WantKind = 'JsonArray'; WantProperties = '' }
        @{ Name = 'error array encoded as JSON string'; Body = '"[{\"error\":\"synthetic-private-response\"}]"'; WantStatus = 'Failed'; WantKind = 'JsonArray'; WantProperties = '' }
        @{ Name = 'JSON null'; Body = 'null'; WantStatus = 'Failed'; WantKind = 'JsonScalar'; WantProperties = '' }
        @{ Name = 'empty body'; Body = ''; WantStatus = 'Failed'; WantKind = 'Empty'; WantProperties = '' }
        @{ Name = 'invalid JSON'; Body = '<html>synthetic-private-response</html>'; WantStatus = 'Failed'; WantKind = 'InvalidJson'; WantProperties = '' }
    )
    foreach ($case in $cases) {
        $script:environmentRedHatContent = $case.Body
        $redHat = @(Get-CWEnvironmentConnectivity -TimeoutSeconds 5 | Where-Object Source -EQ 'RedHat')[0]
        Assert-Environment ($redHat.Status -ceq $case.WantStatus) ("Red Hat must classify the {0} fixture correctly" -f $case.Name)
        Assert-Environment ($redHat.PSObject.Properties['ContentKind']) 'Probe must include response-shape diagnostics'
        Assert-Environment ($redHat.ContentKind -ceq $case.WantKind) ("Red Hat must explain the {0} response shape" -f $case.Name)
        Assert-Environment (($redHat.JsonRootProperties -join ',') -ceq $case.WantProperties) ("Red Hat must report only root property names for {0}" -f $case.Name)
        if ($case.WantStatus -eq 'Failed' -and $case.WantKind -ne 'InvalidJson') {
            Assert-Environment ($redHat.Error -ceq 'The endpoint response had an unexpected format.') 'Unexpected parseable JSON must be reported as a format mismatch without a diagnostic implementation error'
        }
        Assert-Environment ($redHat.ContentType -ceq 'application/json; charset=utf-8' -and $redHat.ContentEncoding -ceq 'identity') 'Probe diagnostics must retain only the response content headers needed to interpret its format'
        Assert-Environment ($redHat.ContentLength -eq $case.Body.Length -and $redHat.ContentLengthUnit -ceq 'Characters') 'Probe diagnostics must report the decoded response character count and its unit'
        Assert-Environment ((ConvertTo-Json -InputObject $redHat -Depth 10) -notmatch 'synthetic-private-response') 'Probe diagnostics must not include response-body values'
        Assert-Environment ($redHat.JsonEncodedAsString -eq ($case.Name -like '*encoded as JSON string')) ("Red Hat must report whether the {0} response was a JSON-encoded string" -f $case.Name)
    }

    $script:environmentRedHatContent = [Text.Encoding]::UTF8.GetBytes(([string][char]0xFEFF + '[{"CVE":"CVE-2026-99999"}]'))
    $redHat = @(Get-CWEnvironmentConnectivity -TimeoutSeconds 5 | Where-Object Source -EQ 'RedHat')[0]
    Assert-Environment ($redHat.Status -ceq 'Reachable' -and $redHat.ContentKind -ceq 'JsonArray') 'Probe must decode a byte-array response and strip its UTF-8 BOM through the shared HTTP helper'

    if ((Get-Command 'Microsoft.PowerShell.Utility\ConvertFrom-Json').Parameters.ContainsKey('NoEnumerate')) {
        & {
            # Windows PowerShell 5.1 emits a JSON array as one pipeline object.
            # The current cmdlet's NoEnumerate switch models that documented boundary.
            function ConvertFrom-Json {
                [CmdletBinding()]
                param([string]$InputObject)
                Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $InputObject -NoEnumerate -ErrorAction Stop
            }
            foreach ($case in $cases) {
                $script:environmentRedHatContent = $case.Body
                $redHat = @(Get-CWEnvironmentConnectivity -TimeoutSeconds 5 | Where-Object Source -EQ 'RedHat')[0]
                Assert-Environment ($redHat.Status -ceq $case.WantStatus -and $redHat.ContentKind -ceq $case.WantKind) ("Legacy JSON enumeration must preserve the {0} classification" -f $case.Name)
            }
        }
    }
}

& {
    function Get-ScheduledTask { [CmdletBinding()] param($TaskName,$TaskPath) }
    $diagnosticDir=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('cw-diagnostic-'+[guid]::NewGuid().ToString('N')))).FullName
    $notificationPath=Join-Path $diagnosticDir 'notify-state.json'
    $lastReportPath=Join-Path $diagnosticDir 'status.json'
    try {
        [IO.File]::WriteAllText($notificationPath,'{"SchemaVersion":1,"HandledRuns":null,"LastResult":null}')
        $probe=& (Join-Path $PSScriptRoot '../Test-CriticalEnvironment.ps1') -OutputDirectory $diagnosticDir -SkipNetwork | ConvertFrom-Json
        Assert-Environment ($probe.ExitCode -eq 1 -and -not $probe.Notification.RequirementMet) 'A damaged notification ledger must fail the environment check.'
        [IO.File]::Delete($notificationPath)
        $markerPath = Join-Path $diagnosticDir 'notify-start.json'
        [IO.File]::WriteAllText($markerPath,'{"SchemaVersion":1,"Phase":"Active","StartRunId":"R01","CreatedAtUtc":"2026-12-04T00:00:00Z"}')
        $probe=& (Join-Path $PSScriptRoot '../Test-CriticalEnvironment.ps1') -OutputDirectory $diagnosticDir -SkipNetwork | ConvertFrom-Json
        Assert-Environment ($probe.ExitCode -eq 1 -and $probe.Notification.StateError -like '*Missing notify-state.json*' -and -not [IO.File]::Exists($notificationPath)) 'Diagnostics must identify active ledger loss without resetting notifications.'
        [IO.File]::Delete($markerPath)
        [IO.File]::WriteAllText($lastReportPath,'{"RunId":"older","Status":"Success","ExitCode":0,"Sources":[]}')
        $probe=& (Join-Path $PSScriptRoot '../Test-CriticalEnvironment.ps1') -OutputDirectory $diagnosticDir -SkipNetwork | ConvertFrom-Json
        Assert-Environment ($probe.ExitCode -eq 1 -and $probe.LastCollection.Status -eq 'Unreadable') 'An unreadable previous collection report must fail the environment check.'
    }
    finally {
        [IO.File]::Delete((Join-Path $diagnosticDir 'notify-start.json'))
        [IO.File]::Delete($lastReportPath)
        [IO.File]::Delete($notificationPath)
        [IO.Directory]::Delete($diagnosticDir)
    }
}
Write-Host 'PASS: environment assessment, stored collection errors, response diagnostics, and platform guards'
