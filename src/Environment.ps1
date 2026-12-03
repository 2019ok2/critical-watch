. (Join-Path $PSScriptRoot 'Http.ps1')

function Resolve-CWEnvironmentOutputPath {
    param([string]$Path)

    $provider = $null
    $drive = $null
    $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$drive)
    if ($provider.Name -ne 'FileSystem') { throw 'The output directory must be a filesystem path.' }
    return [IO.Path]::GetFullPath($resolved)
}

function New-CWTaskArguments {
    param([string]$CollectorPath, [string]$OutputDirectory)

    # Windows native argument parsing halves an even run of backslashes before a closing quote.
    $escapedCollector = $CollectorPath -replace '(\\+)$', '$1$1'
    $escapedOutput = $OutputDirectory -replace '(\\+)$', '$1$1'
    return '-NoProfile -NonInteractive -File "{0}" -OutputDirectory "{1}"' -f $escapedCollector, $escapedOutput
}

function Format-CWTaskStartBoundary {
    param([datetime]$StartAt)

    if ($StartAt.Kind -eq [DateTimeKind]::Utc) { $StartAt = $StartAt.ToLocalTime() }
    return $StartAt.ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
}

function Get-CWRegisteredTask {
    param([string]$TaskName)

    try { Get-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction Stop }
    catch {
        if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { throw }
    }
}

function Test-CWEnvironmentOutput {
    param([string]$Path)

    $probe = $null
    try {
        [void][IO.Directory]::CreateDirectory($Path)
        $probePath = [IO.Path]::Combine($Path, ('.critical-watch-preflight-' + [guid]::NewGuid().ToString('N') + '.tmp'))
        $probe = [IO.File]::Open($probePath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $probe.WriteByte(1) }
        finally {
            $probe.Dispose()
            [IO.File]::Delete($probePath)
        }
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
        $repetition = $trigger.Repetition
        # Windows PowerShell 5.1 does not accept an if statement as a hashtable value.
        $randomDelay = $null; $interval = $null; $duration = $null
        if ($delayProperty) { $randomDelay = $delayProperty.Value }
        if ($repetition) { $interval = $repetition.Interval; $duration = $repetition.Duration }
        [pscustomobject]@{
            Type = $trigger.CimClass.CimClassName; Enabled = $trigger.Enabled
            StartBoundary = $trigger.StartBoundary; EndBoundary = $trigger.EndBoundary
            RandomDelay = $randomDelay
            Interval = $interval
            Duration = $duration
        }
    })
    if ($assessment.Triggers.Count -ne 1) { $issues.Add('ExpectedSingleTrigger') }
    else {
        $trigger = $assessment.Triggers[0]
        $interval = $null
        try { $interval = [Xml.XmlConvert]::ToTimeSpan([string]$trigger.Interval) } catch [FormatException] {}
        $delay = [TimeSpan]::Zero
        if ($trigger.RandomDelay) {
            try { $delay = [Xml.XmlConvert]::ToTimeSpan([string]$trigger.RandomDelay) } catch [FormatException] { $delay = $null }
        }
        if ($trigger.Type -ne 'MSFT_TaskTimeTrigger' -or -not $trigger.Enabled -or -not $trigger.StartBoundary -or
            $trigger.EndBoundary -or $trigger.Duration -or $interval -ne [TimeSpan]::FromHours(12) -or $delay -ne [TimeSpan]::Zero) {
            $issues.Add('WrongRepetition')
        }
    }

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
        # Only report the two expected path arguments. Other text may contain secrets.
        if ($arguments -and $arguments.Value -match '^\s*-NoProfile\s+-NonInteractive\s+-File\s+"([^"]+)"\s+-OutputDirectory\s+"([^"]+)"\s*$') {
            $action.CollectorPath = $Matches[1]
            $action.OutputDirectory = $Matches[2] -replace '(\\\\)+$', '\'
            if ($action.CollectorPath -ine $CollectorPath) { $issues.Add('WrongCollectorPath') }
            if ($action.OutputDirectory.TrimEnd('\') -ine $OutputDirectory.TrimEnd('\')) { $issues.Add('WrongOutputDirectory') }
            if ($Matches[2] -match '(?<!\\)\\(?:\\\\)*$') { $issues.Add('UnexpectedActionArguments') }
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
                $content = ConvertFrom-CWHttpResponse -Response $response
                # This is the decoded response character count, not a compressed wire length.
                $result.ContentLength = $content.Length
                $jsonRows = @()
                if ([string]::IsNullOrWhiteSpace($content)) { $result.ContentKind = 'Empty' }
                elseif ($source -in @('NVD', 'RedHat')) {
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
                    'NVD' { $jsonRows.Count -eq 1 -and $null -ne $jsonRows[0] -and $null -ne $jsonRows[0].PSObject.Properties['vulnerabilities'] }
                    'RedHat' {
                        $valid = $result.ContentKind -in @('JsonArray', 'JsonObject')
                        foreach ($row in $jsonRows) {
                            if ($null -eq $row -or $row -isnot [pscustomobject]) { $valid = $false; break }
                            $id = $row.PSObject.Properties['CVE']
                            if ($null -eq $id -or [string]$id.Value -notmatch '^CVE-[0-9]{4}-[0-9]{4,}$') { $valid = $false; break }
                        }
                        $valid
                    }
                    'AmazonLinux2023' { $content -match '(?i)ALAS2023' }
                    'OracleMySQL' { ([xml]$content).DocumentElement.LocalName -eq 'rss' }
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
    if (-not [IO.File]::Exists($statusPath)) { return [pscustomobject]@{ Status = 'Unavailable'; Path = $statusPath } }
    try {
        $status = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($statusPath))
        if (-not $status.PSObject.Properties['RunId'] -or -not $status.PSObject.Properties['Sources']) {
            throw 'The status report has an unexpected format.'
        }
        $sourceResults = @(foreach ($source in $status.Sources) {
            $summary = [ordered]@{ Source = $source.Source; Status = $source.Status }
            foreach ($name in @('Error', 'ErrorType', 'ErrorId', 'ErrorScript', 'ErrorLine')) {
                $property = $source.PSObject.Properties[$name]
                if ($null -ne $property) {
                    $value = $property.Value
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
