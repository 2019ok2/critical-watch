. (Join-Path $PSScriptRoot 'Http.ps1')

. (Join-Path $PSScriptRoot 'Paths.ps1')
. (Join-Path $PSScriptRoot 'CisaKev.ps1')
. (Join-Path $PSScriptRoot 'Nvd.ps1')
. (Join-Path $PSScriptRoot 'Alas.ps1')
. (Join-Path $PSScriptRoot 'Oracle.ps1')

function New-CWTaskArguments {
    param([string]$CollectorPath, [string]$OutputDirectory, [Parameter(Mandatory=$true)][string]$ScheduledTaskPath)

    # Windows native argument parsing halves an even run of backslashes before a closing quote.
    $escapedCollector = $CollectorPath -replace '(\\+)$', '$1$1'
    $escapedOutput = $OutputDirectory -replace '(\\+)$', '$1$1'
    # A task path never ends with a backslash, so it needs no escaping.
    return ('-NoProfile -NonInteractive -File "{0}" -OutputDirectory "{1}" -ScheduledTaskPath "{2}"' -f $escapedCollector,$escapedOutput,$ScheduledTaskPath)
}

function Format-CWTaskStartBoundary {
    param([datetime]$StartAt)

    if ($StartAt.Kind -eq [DateTimeKind]::Utc) { $StartAt = $StartAt.ToLocalTime() }
    return $StartAt.ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
}

function Get-CWCollectorSchedule {
    # The collector runs on weekdays at these local times, one weekly trigger per time.
    # Registration and the task check both read this. DaysOfWeek is Task Scheduler's mask
    # (Sunday 1, Monday 2 ... Saturday 64): 62 is Monday to Friday.
    return [pscustomobject]@{ DaysOfWeek = 62; Times = @('10:00', '12:00', '17:00') }
}

function Get-CWRegisteredTask {
    param([string]$TaskName)

    try { Get-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction Stop }
    catch {
        if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { throw }
    }
}

function ConvertTo-CWTaskLogonTypeName {
    param([int]$Value)
    switch ($Value) {
        1 { return 'Password' }
        2 { return 'S4U' }
        3 { return 'Interactive' }
        4 { return 'Group' }
        5 { return 'ServiceAccount' }
        6 { return 'InteractiveOrPassword' }
        default { return 'None' }
    }
}

function Get-CWScheduledTaskSnapshot {
    # Task Scheduler COM tells a missing task (0x80070002) from one this account may not
    # read (0x80070005); the CIM cmdlets report both as not found. The task is returned
    # in the shape Get-CWTaskAssessment reads.
    param([Parameter(Mandatory = $true)][string]$TaskPath)
    $index = $TaskPath.LastIndexOf('\')
    $folderPath = '\'
    if ($index -gt 0) { $folderPath = $TaskPath.Substring(0, $index) }
    $name = $TaskPath.Substring($index + 1)
    try {
        $service = New-Object -ComObject 'Schedule.Service'
        $service.Connect()
        $registered = $service.GetFolder($folderPath).GetTask($name)
    }
    catch {
        $code = $_.Exception.GetBaseException().HResult
        if ($code -in @(0x80070002, 0x80070003)) { return @{ Status = 'Missing' } }
        if ($code -eq 0x80070005) { return @{ Status = 'AccessDenied' } }
        return @{ Status = 'Error'; ErrorCode = ('0x{0:X8}' -f $code) }
    }
    $definition = $registered.Definition
    $stateName = switch ([int]$registered.State) { 1 { 'Disabled' } 2 { 'Queued' } 3 { 'Ready' } 4 { 'Running' } default { 'Unknown' } }
    $triggers = @(foreach ($trigger in $definition.Triggers) {
        $className = 'MSFT_TaskTrigger' + [int]$trigger.Type
        if ([int]$trigger.Type -eq 1) { $className = 'MSFT_TaskTimeTrigger' }
        # A weekly trigger carries its days; the names match what Get-ScheduledTask returns.
        $daysOfWeek = $null; $weeksInterval = $null
        if ([int]$trigger.Type -eq 3) { $className = 'MSFT_TaskWeeklyTrigger'; $daysOfWeek = [int]$trigger.DaysOfWeek; $weeksInterval = [int]$trigger.WeeksInterval }
        $randomDelay = $null
        try { $randomDelay = [string]$trigger.RandomDelay } catch { $randomDelay = $null }
        [pscustomobject]@{
            CimClass = [pscustomobject]@{ CimClassName = $className }; Enabled = [bool]$trigger.Enabled
            DaysOfWeek = $daysOfWeek; WeeksInterval = $weeksInterval
            StartBoundary = [string]$trigger.StartBoundary; EndBoundary = [string]$trigger.EndBoundary; RandomDelay = $randomDelay
            Repetition = [pscustomobject]@{ Interval = [string]$trigger.Repetition.Interval; Duration = [string]$trigger.Repetition.Duration }
        }
    })
    $actions = @(foreach ($action in $definition.Actions) {
        $execute = $null; $arguments = $null; $workingDirectory = $null
        if ([int]$action.Type -eq 0) { $execute = [string]$action.Path; $arguments = [string]$action.Arguments; $workingDirectory = [string]$action.WorkingDirectory }
        [pscustomobject]@{ Execute = $execute; Arguments = $arguments; WorkingDirectory = $workingDirectory }
    })
    $settings = $definition.Settings
    $taskFolder = $folderPath.TrimEnd('\') + '\'
    $task = [pscustomobject]@{
        TaskPath = $taskFolder; TaskName = $name; State = $stateName
        Principal = [pscustomobject]@{ UserId = [string]$definition.Principal.UserId; LogonType = (ConvertTo-CWTaskLogonTypeName ([int]$definition.Principal.LogonType)); RunLevel = [string]$definition.Principal.RunLevel }
        Settings = [pscustomobject]@{
            Enabled = [bool]$settings.Enabled; StartWhenAvailable = [bool]$settings.StartWhenAvailable; MultipleInstances = $settings.MultipleInstances
            ExecutionTimeLimit = [string]$settings.ExecutionTimeLimit; WakeToRun = [bool]$settings.WakeToRun
            DisallowStartIfOnBatteries = [bool]$settings.DisallowStartIfOnBatteries; StopIfGoingOnBatteries = [bool]$settings.StopIfGoingOnBatteries
            RunOnlyIfIdle = [bool]$settings.RunOnlyIfIdle; RunOnlyIfNetworkAvailable = [bool]$settings.RunOnlyIfNetworkAvailable
        }
        Triggers = $triggers; Actions = $actions
    }
    # A task that never ran reports 1899-12-30 (the OLE zero date).
    $lastRun = $null
    try {
        $value = [datetime]$registered.LastRunTime
        if ($value.Year -ge 2000) { $lastRun = ([DateTimeOffset]$value).ToUniversalTime().ToString('o') }
    }
    catch { $lastRun = $null }
    return @{
        Status = 'Present'; Task = $task; Enabled = ([bool]$registered.Enabled -and $stateName -ne 'Disabled'); Running = ($stateName -eq 'Running')
        LastRunUtc = $lastRun; LastTaskResult = [long]$registered.LastTaskResult
    }
}

function Test-CWEnvironmentOutput {
    # Writes .write-check in the output directory. The file is kept rather than removed:
    # a removal fails while another process (a virus scanner, a sync client) has it open,
    # and would then report a writable directory as not writable.
    param([string]$Path)

    try {
        [void][IO.Directory]::CreateDirectory($Path)
        $probe = [IO.File]::Open([IO.Path]::Combine($Path, '.write-check'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
        try { $probe.SetLength(0); $probe.WriteByte(1); $probe.Flush() }
        finally { $probe.Dispose() }
        [pscustomobject]@{ Path = $Path; Status = 'Writable'; Error = $null }
    }
    catch { [pscustomobject]@{ Path = $Path; Status = 'NotWritable'; Error = $_.Exception.Message } }
}

function Get-CWTaskAssessment {
    param(
        [bool]$WindowsPlatform,
        $Task,
        [string]$CollectorPath,
        [string]$OutputDirectory,
        [bool]$EngineExists,
        [switch]$RequireTask,
        [switch]$RequireUnattended
    )

    $assessment = [pscustomobject][ordered]@{
        Status = 'UnsupportedPlatform'; RequirementMet = $false; State = $null
        UserId = $null; LogonType = $null; RunLevel = $null
        Settings = $null; Triggers = @(); Actions = @(); Issues = @(); LastRunVerified = $false
    }
    if (-not $WindowsPlatform) { return $assessment }
    if ($null -eq $Task) {
        $assessment.Status = 'Unregistered'
        $assessment.RequirementMet = -not ($RequireTask -or $RequireUnattended)
        return $assessment
    }

    $assessment.State = [string]$Task.State
    $assessment.UserId = [string]$Task.Principal.UserId
    $assessment.LogonType = [string]$Task.Principal.LogonType
    $assessment.RunLevel = [string]$Task.Principal.RunLevel
    $assessment.Settings = $Task.Settings | Select-Object Enabled, StartWhenAvailable, MultipleInstances, ExecutionTimeLimit, WakeToRun, DisallowStartIfOnBatteries, StopIfGoingOnBatteries, RunOnlyIfIdle, RunOnlyIfNetworkAvailable
    $issues = New-Object 'Collections.Generic.List[string]'
    if ($assessment.State -eq 'Disabled' -or $Task.Settings.Enabled -eq $false) { $issues.Add('TaskDisabled') }
    if ([string]::IsNullOrWhiteSpace($assessment.UserId)) { $issues.Add('MissingUserId') }
    if ($assessment.LogonType -notin @('Interactive', 'InteractiveToken', 'Password')) { $issues.Add('UnsupportedLogonType') }

    $assessment.Triggers = @(foreach ($trigger in $Task.Triggers) {
        $delayProperty = $trigger.PSObject.Properties['RandomDelay']
        $daysProperty = $trigger.PSObject.Properties['DaysOfWeek']
        $weeksProperty = $trigger.PSObject.Properties['WeeksInterval']
        $repetition = $trigger.Repetition
        # Windows PowerShell 5.1 does not accept an if statement as a hashtable value.
        $randomDelay = $null; $interval = $null; $duration = $null; $daysOfWeek = $null; $weeksInterval = $null
        if ($delayProperty) { $randomDelay = $delayProperty.Value }
        if ($daysProperty) { $daysOfWeek = $daysProperty.Value }
        if ($weeksProperty) { $weeksInterval = $weeksProperty.Value }
        if ($repetition) { $interval = $repetition.Interval; $duration = $repetition.Duration }
        [pscustomobject]@{
            Type = $trigger.CimClass.CimClassName; Enabled = $trigger.Enabled
            DaysOfWeek = $daysOfWeek; WeeksInterval = $weeksInterval
            StartBoundary = $trigger.StartBoundary; EndBoundary = $trigger.EndBoundary
            RandomDelay = $randomDelay
            Interval = $interval
            Duration = $duration
        }
    })
    # One weekly trigger per time of Get-CWCollectorSchedule, each on the same weekdays
    # every week, with no repetition, end or random delay.
    $schedule = Get-CWCollectorSchedule
    $times = @(foreach ($trigger in $assessment.Triggers) {
        $delay = [TimeSpan]::Zero
        if ($trigger.RandomDelay) {
            try { $delay = [Xml.XmlConvert]::ToTimeSpan([string]$trigger.RandomDelay) } catch [FormatException] { $delay = $null }
        }
        $start = [datetime]::MinValue
        $parsed = [datetime]::TryParse([string]$trigger.StartBoundary, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$start)
        if ($parsed -and $trigger.Type -eq 'MSFT_TaskWeeklyTrigger' -and $trigger.Enabled -and [int]$trigger.DaysOfWeek -eq $schedule.DaysOfWeek -and
            [int]$trigger.WeeksInterval -eq 1 -and -not $trigger.EndBoundary -and -not $trigger.Interval -and -not $trigger.Duration -and $delay -eq [TimeSpan]::Zero) {
            $start.ToString('HH:mm', [Globalization.CultureInfo]::InvariantCulture)
        }
        else { 'invalid' }
    })
    if ((@($times | Sort-Object) -join ',') -ne (@($schedule.Times | Sort-Object) -join ',')) { $issues.Add('WrongSchedule') }

    $assessment.Actions = @(foreach ($action in $Task.Actions) {
        $executeProperty = $action.PSObject.Properties['Execute']
        $workingDirectoryProperty = $action.PSObject.Properties['WorkingDirectory']
        $execute = $null; $workingDirectory = $null
        if ($executeProperty) { $execute = [string]$executeProperty.Value }
        if ($workingDirectoryProperty) { $workingDirectory = [string]$workingDirectoryProperty.Value }
        [pscustomobject]@{
            Execute = $execute
            WorkingDirectory = $workingDirectory
            CollectorPath = $null; OutputDirectory = $null
            ScheduledTaskPath = $null
        }
    })
    if ($assessment.Actions.Count -ne 1) { $issues.Add('ExpectedSingleAction') }
    else {
        $action = $assessment.Actions[0]
        if ($action.Execute -notmatch '^(?:[A-Za-z]:\\(?:.*\\)?|\\\\.+\\)(?:powershell|pwsh)\.exe$') { $issues.Add('UnexpectedPowerShellExecutable') }
        elseif (-not $EngineExists) { $issues.Add('MissingPowerShellExecutable') }
        $collectorDirectory = $CollectorPath -replace '\\[^\\]+$', ''
        if (([string]$action.WorkingDirectory).TrimEnd('\') -ine $collectorDirectory.TrimEnd('\')) { $issues.Add('WrongWorkingDirectory') }

        $arguments = $Task.Actions[0].PSObject.Properties['Arguments']
        # Only report the expected path arguments. Other text may contain secrets.
        if ($arguments -and $arguments.Value -match '^\s*-NoProfile\s+-NonInteractive\s+-File\s+"([^"]+)"\s+-OutputDirectory\s+"([^"]+)"\s+-ScheduledTaskPath\s+"([^"]+)"\s*$') {
            $action.CollectorPath = $Matches[1]
            $action.OutputDirectory = $Matches[2] -replace '(\\\\)+$', '\'
            $action.ScheduledTaskPath = $Matches[3]
            if ($action.CollectorPath -ine $CollectorPath) { $issues.Add('WrongCollectorPath') }
            if ($action.OutputDirectory.TrimEnd('\') -ine $OutputDirectory.TrimEnd('\')) { $issues.Add('WrongOutputDirectory') }
            if ($Matches[2] -match '(?<!\\)\\(?:\\\\)*$') { $issues.Add('UnexpectedActionArguments') }
            $pathProperty = $Task.PSObject.Properties['TaskPath']
            $nameProperty = $Task.PSObject.Properties['TaskName']
            if ($pathProperty -and $nameProperty -and ([string]$pathProperty.Value + [string]$nameProperty.Value) -ine $action.ScheduledTaskPath) {
                $issues.Add('WrongScheduledTaskPath')
            }
        }
        else { $issues.Add('UnexpectedActionArguments') }
    }

    $assessment.Issues = $issues.ToArray()
    if ($issues.Count -gt 0) { $assessment.Status = 'Invalid' }
    elseif ($assessment.LogonType -eq 'Password') {
        $assessment.Status = 'UnattendedConfigured'
        $assessment.RequirementMet = $true
    }
    else {
        $assessment.Status = 'InteractiveOnly'
        $assessment.RequirementMet = -not $RequireUnattended
    }
    return $assessment
}

function Get-CWEnvironmentConnectivity {
    param([switch]$SkipNetwork, [int]$TimeoutSeconds)

    $endpoints = [ordered]@{
        NVD = 'https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1'
        RedHat = 'https://access.redhat.com/hydra/rest/securitydata/cve.json?page=1&per_page=1&isCompressed=false'
        AmazonLinux2023 = 'https://alas.aws.amazon.com/alas2023.html'
        OracleMySQL = 'https://www.oracle.com/docs/tech/security-alerts/oracle-cpu-csaf-rss.xml'
        CISAKEV = Get-CisaKevCatalogUrl
    }
    foreach ($source in $endpoints.Keys) {
        $result = [pscustomobject][ordered]@{
            Source = $source; Url = $endpoints[$source]; Status = 'Skipped'; HttpStatusCode = $null; Error = $null
            ContentType = $null; ContentEncoding = $null; ContentKind = $null
            ContentLength = $null; ContentLengthUnit = 'Characters'; JsonRootProperties = @(); JsonEncodedAsString = $false
        }
        if (-not $SkipNetwork) {
            $headers = @{'Accept' = 'application/json, application/xml, text/html, */*'}
            $maximumRedirection = 3
            if ($source -eq 'NVD' -and $env:NVD_API_KEY) {
                $headers['apiKey'] = $env:NVD_API_KEY
                $maximumRedirection = 0
            }
            try {
                $response = Invoke-WebRequest -Uri $result.Url -Headers $headers -UserAgent 'CriticalWatch/2.0 (connectivity probe)' -UseBasicParsing -TimeoutSec $TimeoutSeconds -MaximumRedirection $maximumRedirection -ErrorAction Stop
                $result.HttpStatusCode = [int]$response.StatusCode
                $responseHeaders = $response.PSObject.Properties['Headers']
                if ($responseHeaders -and $null -ne $responseHeaders.Value) {
                    $contentType = $responseHeaders.Value['Content-Type']
                    $contentEncoding = $responseHeaders.Value['Content-Encoding']
                    if ($null -ne $contentType) { $result.ContentType = $contentType -join ', ' }
                    if ($null -ne $contentEncoding) { $result.ContentEncoding = $contentEncoding -join ', ' }
                }
                $content = ConvertFrom-CWHttpResponse -Response $response -Url $result.Url
                # This is the decoded response character count, not a compressed wire length.
                $result.ContentLength = $content.Length
                $jsonRows = @()
                if ([string]::IsNullOrWhiteSpace($content)) { $result.ContentKind = 'Empty' }
                elseif ($source -in @('NVD', 'RedHat', 'CISAKEV')) {
                    $result.ContentKind = 'InvalidJson'
                    # Windows PowerShell 5.1 already preserves a JSON array as one object.
                    # Request that behavior on newer engines, then enumerate one level here.
                    $jsonParameters = @{ InputObject = $content; ErrorAction = 'Stop' }
                    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('NoEnumerate')) { $jsonParameters['NoEnumerate'] = $true }
                    $jsonValue = ConvertFrom-Json @jsonParameters
                    if ($source -eq 'RedHat' -and $jsonValue -is [string] -and $jsonValue.TrimStart() -match '^[\[\{]') {
                        # With isCompressed=false Red Hat encodes the JSON document once more
                        # as a JSON string literal. The collector decodes that layer too.
                        $result.JsonEncodedAsString = $true
                        $content = $jsonValue
                        $jsonParameters['InputObject'] = $content
                        $jsonValue = ConvertFrom-Json @jsonParameters
                    }
                    $jsonRows = @($jsonValue)
                    if ($content -match '^\s*\[') { $result.ContentKind = 'JsonArray' }
                    elseif ($content -match '^\s*\{') {
                        $result.ContentKind = 'JsonObject'
                        $result.JsonRootProperties = @($jsonRows[0].PSObject.Properties | ForEach-Object { $_.Name })
                    }
                    else { $result.ContentKind = 'JsonScalar' }
                }
                elseif ($content -match '(?is)^\s*(?:<!doctype\s+html\b|<html\b)') { $result.ContentKind = 'Html' }
                elseif ($content -match '^\s*<') { $result.ContentKind = 'Xml' }
                else { $result.ContentKind = 'Text' }
                $matchesEndpoint = switch ($source) {
                    'NVD' {
                        $page = Get-NvdPage $jsonValue 0
                        foreach ($row in $page.Rows) { $null = ConvertTo-NvdCandidate (Get-NvdProperty $row 'cve') }
                        $result.ContentKind -eq 'JsonObject'
                    }
                    'RedHat' {
                        $valid = $result.ContentKind -in @('JsonArray', 'JsonObject')
                        foreach ($row in $jsonRows) {
                            if ($null -eq $row -or $row -isnot [pscustomobject]) { $valid = $false; break }
                            $id = $row.PSObject.Properties['CVE']
                            if ($null -eq $id -or [string]$id.Value -notmatch '^CVE-[0-9]{4}-[0-9]{4,}$') { $valid = $false; break }
                        }
                        $valid
                    }
                    'AmazonLinux2023' {
                        $null = Get-AlasCandidates -FetchText { $content }
                        $true
                    }
                    'CISAKEV' {
                        if ($result.ContentKind -ne 'JsonObject') { $false }
                        else {
                            try {
                                $null = Get-CisaKevCandidates -FetchJson { $jsonValue }
                                $true
                            }
                            catch { $false }
                        }
                    }
                    'OracleMySQL' {
                        $null = Get-OracleCsafLinks -XmlText $content -FeedUrl $result.Url
                        $true
                    }
                }
                if ($matchesEndpoint) { $result.Status = 'Reachable' }
                else { $result.Status = 'Failed'; $result.Error = 'The endpoint response had an unexpected format.' }
            }
            catch {
                $result.Status = 'Failed'
                $responseProperty = $_.Exception.PSObject.Properties['Response']
                if ($responseProperty -and $responseProperty.Value -and $responseProperty.Value.StatusCode) {
                    $result.HttpStatusCode = [int]$responseProperty.Value.StatusCode
                }
                # Avoid logging request headers, credentials, or server-supplied response text.
                $result.Error = $_.Exception.GetType().Name
            }
        }
        $result
    }
}

function Get-CWLastCollection {
    param([string]$Path)

    $statusPath = [IO.Path]::Combine($Path, 'status.json')
    try {
        if (-not (Test-Path -LiteralPath $statusPath -ErrorAction Stop)) {
            if (Test-Path -LiteralPath (Join-Path $Path 'history') -ErrorAction Stop) { throw 'The last collection report is missing.' }
            return [pscustomobject]@{ Status = 'Unavailable'; Path = $statusPath }
        }
        $status = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($statusPath))
        if ($status.SchemaVersion -ne 2 -or [string]::IsNullOrWhiteSpace($status.RunId) -or $status.Status -notin @('Success','Partial','Failed') -or $status.Sources -isnot [array] -or $status.Sources.Count -eq 0 -or
            ($status.Status -eq 'Success' -and $status.ExitCode -ne 0) -or ($status.Status -ne 'Success' -and $status.ExitCode -ne 2)) {
            throw 'The status report has an unexpected format.'
        }
        $sourceResults = @(foreach ($source in $status.Sources) {
            if ([string]::IsNullOrWhiteSpace($source.Source) -or $source.Status -notin @('Success','Failed') -or ($status.Status -eq 'Success' -and $source.Status -eq 'Failed')) {
                throw 'The status report has an invalid source outcome.'
            }
            $summary = [ordered]@{ Source = $source.Source; Status = $source.Status; Error = $null }
            if ($source.Status -eq 'Failed') {
                foreach ($name in @('Error', 'ErrorType', 'ErrorId', 'ErrorScript', 'ErrorLine')) {
                    if (-not $source.PSObject.Properties[$name]) { throw 'The source failure report is incomplete.' }
                    $value = $source.$name
                    if ($value -is [string] -and $env:NVD_API_KEY) {
                        $value = $value.Replace($env:NVD_API_KEY, '[REDACTED]')
                    }
                    $summary[$name] = $value
                }
            }
            [pscustomobject]$summary
        })
        $status | Select-Object @{Name='Path';Expression={$statusPath}}, RunId, StartedAt, FinishedAt, Status, ExitCode, @{Name='Sources';Expression={$sourceResults}}
    }
    catch { [pscustomobject]@{ Status = 'Unreadable'; Path = $statusPath; Error = $_.Exception.GetType().Name } }
}
