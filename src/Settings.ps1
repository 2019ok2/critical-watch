# Settings (docs/design.md 7.3): what to watch and how to notify. Each save writes a whole new
# file in settings\ and the latest one is in force; until the first save, the defaults in
# config\settings.json are. Settings that cannot be read or break the rules below are never
# replaced by older or default ones: the caller stops and reports them (docs/design.md 9).
# Needs src/Store.ps1.

$script:CWDefaultSettingsPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'config\settings.json'
$script:CWSourceNames = @('NVD', 'RedHat', 'AmazonLinux2023', 'OracleMySQL', 'CISAKEV')

function Assert-CWSettingsObject {
    # A JSON object with exactly the given names. Names are case-sensitive.
    param($Value, [Parameter(Mandatory = $true)][string[]]$Names, [Parameter(Mandatory = $true)][string]$Where)
    if ($Value -isnot [Collections.IDictionary]) { throw ($Where + ' must be an object.') }
    $keys = @($Value.Keys)
    foreach ($key in $keys) { if ($Names -cnotcontains $key) { throw ($Where + ' has an unknown item: ' + $key) } }
    foreach ($name in $Names) { if ($keys -cnotcontains $name) { throw ($Where + ' is missing ' + $name) } }
}

function ConvertTo-CWSettingsText {
    param($Value, [Parameter(Mandatory = $true)][string]$Where)
    if ($Value -isnot [string] -or [string]::IsNullOrWhiteSpace($Value)) { throw ($Where + ' must be text that is not empty.') }
    return $Value
}

function ConvertTo-CWSettingsFlag {
    param($Value, [Parameter(Mandatory = $true)][string]$Where)
    if ($Value -isnot [bool]) { throw ($Where + ' must be true or false.') }
    return $Value
}

function ConvertTo-CWSettingsList {
    param($Value, [Parameter(Mandatory = $true)][string]$Where)
    if ($Value -isnot [Array]) { throw ($Where + ' must be a list.') }
    return , $Value
}

function ConvertTo-CWSourceNames {
    param($Value, [Parameter(Mandatory = $true)][string]$Where)
    $names = New-Object 'Collections.Generic.List[string]'
    foreach ($item in (ConvertTo-CWSettingsList $Value $Where)) {
        if ($item -isnot [string] -or $script:CWSourceNames -cnotcontains $item) { throw ($Where + ' has an unknown source: ' + $item + ' (the sources are ' + ($script:CWSourceNames -join ', ') + ')') }
        if ($names.Contains($item)) { throw ($Where + ' names ' + $item + ' twice') }
        $names.Add($item)
    }
    return , $names.ToArray()
}

function ConvertTo-CWSettings {
    # Checks settings read from JSON (ConvertFrom-CWJson) and returns them with the same types on
    # both engines. Throws at the first problem, naming Label and the item.
    param([AllowNull()]$Value, [Parameter(Mandatory = $true)][string]$Label)
    try {
        Assert-CWSettingsObject $Value @('Targets', 'Sources', 'ScoreChange', 'InitialLookbackDays') 'The settings'
        $targetList = ConvertTo-CWSettingsList $Value['Targets'] 'Targets'
        if ($targetList.Count -eq 0) { throw 'Targets must name at least one product.' }
        $targets = New-Object 'Collections.Generic.List[object]'
        $names = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        for ($i = 0; $i -lt $targetList.Count; $i++) {
            $where = 'Targets[' + $i + ']'
            $target = $targetList[$i]
            Assert-CWSettingsObject $target @('Name', 'Sources', 'Patterns') $where
            $name = ConvertTo-CWSettingsText $target['Name'] ($where + '.Name')
            if (-not $names.Add($name)) { throw ($where + '.Name repeats ' + $name) }
            $patterns = New-Object 'Collections.Generic.List[string]'
            foreach ($pattern in (ConvertTo-CWSettingsList $target['Patterns'] ($where + '.Patterns'))) {
                $text = ConvertTo-CWSettingsText $pattern ($where + '.Patterns')
                try { [void][regex]::new($text) }
                catch [ArgumentException] { throw ($where + '.Patterns has an invalid regular expression ' + $text + ' : ' + $_.Exception.Message) }
                $patterns.Add($text)
            }
            if ($patterns.Count -eq 0) { throw ($where + '.Patterns must have at least one pattern.') }
            $targets.Add([pscustomobject]@{ Name = $name; Sources = (ConvertTo-CWSourceNames $target['Sources'] ($where + '.Sources')); Patterns = $patterns.ToArray() })
        }
        $sources = ConvertTo-CWSourceNames $Value['Sources'] 'Sources'
        if ($sources.Length -eq 0) { throw 'Sources must name at least one source.' }
        $change = $Value['ScoreChange']
        Assert-CWSettingsObject $change @('Notify', 'Direction', 'MinimumDifference', 'NotifyNewScorer') 'ScoreChange'
        $notify = ConvertTo-CWSettingsFlag $change['Notify'] 'ScoreChange.Notify'
        if ($change['Direction'] -isnot [string] -or @('Both', 'Up') -cnotcontains $change['Direction']) { throw 'ScoreChange.Direction must be Both or Up.' }
        # Engines read JSON numbers as different types; a decimal keeps 0.1 exact.
        $difference = $change['MinimumDifference']
        if (-not ($difference -is [int] -or $difference -is [long] -or $difference -is [double] -or $difference -is [decimal])) { throw 'ScoreChange.MinimumDifference must be a number.' }
        $difference = [decimal]$difference
        if ($difference -lt 0.1 -or $difference -gt 10 -or $difference * 10 -ne [decimal]::Truncate($difference * 10)) { throw 'ScoreChange.MinimumDifference must be from 0.1 to 10 in steps of 0.1.' }
        $newScorer = ConvertTo-CWSettingsFlag $change['NotifyNewScorer'] 'ScoreChange.NotifyNewScorer'
        $days = $Value['InitialLookbackDays']
        if (-not ($days -is [int] -or $days -is [long]) -or $days -lt 1 -or $days -gt 365) { throw 'InitialLookbackDays must be a whole number from 1 to 365.' }
        return [pscustomobject]@{
            Targets             = $targets.ToArray()
            Sources             = $sources
            ScoreChange         = [pscustomobject]@{ Notify = $notify; Direction = $change['Direction']; MinimumDifference = $difference; NotifyNewScorer = $newScorer }
            InitialLookbackDays = [int]$days
        }
    }
    catch { throw ($Label + ': ' + $_.Exception.Message) }
}

function ConvertTo-CWSettingsData {
    # Settings as dictionaries and lists: the form that is saved and sent to the screen.
    param([Parameter(Mandatory = $true)]$Settings)
    $targets = New-Object 'Collections.Generic.List[object]'
    foreach ($target in $Settings.Targets) { $targets.Add([ordered]@{ Name = $target.Name; Sources = @($target.Sources); Patterns = @($target.Patterns) }) }
    $change = $Settings.ScoreChange
    return [ordered]@{
        Targets             = $targets.ToArray()
        Sources             = @($Settings.Sources)
        ScoreChange         = [ordered]@{ Notify = $change.Notify; Direction = $change.Direction; MinimumDifference = $change.MinimumDifference; NotifyNewScorer = $change.NotifyNewScorer }
        InitialLookbackDays = $Settings.InitialLookbackDays
    }
}

function ConvertFrom-CWSettingsFile {
    # A saved settings file: who saved it, and the settings.
    param([AllowNull()]$Value, [Parameter(Mandatory = $true)][string]$Label)
    try {
        Assert-CWSettingsObject $Value @('SavedBy', 'Settings') 'The file'
        $savedBy = ConvertTo-CWSettingsText $Value['SavedBy'] 'SavedBy'
    }
    catch { throw ($Label + ': ' + $_.Exception.Message) }
    return [pscustomobject]@{ SavedBy = $savedBy; Settings = (ConvertTo-CWSettings -Value $Value['Settings'] -Label $Label) }
}

function Read-CWSettings {
    # The settings in force: the latest saved settings, or the defaults until the first save.
    param([Parameter(Mandatory = $true)][string]$DataDirectory, [string]$DefaultPath = $script:CWDefaultSettingsPath)
    $folder = Join-Path $DataDirectory 'settings'
    $ids = Get-CWStoredIds -Folder $folder -Extension '.json' -Pattern $script:CWOperationIdPattern
    if ($ids.Length -eq 0) {
        $read = Read-CWJsonFile -Path $DefaultPath
        if (-not $read.Ok) { throw ($DefaultPath + ': the default settings cannot be read (' + $read.Reason + ').') }
        return [pscustomobject]@{ Id = $null; Path = $DefaultPath; SavedBy = $null; Settings = (ConvertTo-CWSettings -Value $read.Value -Label $DefaultPath) }
    }
    $id = $ids[$ids.Length - 1]
    $path = Join-Path $folder ($id + '.json')
    $read = Read-CWJsonFile -Path $path
    if (-not $read.Ok) { throw ($path + ': the latest settings cannot be read (' + $read.Reason + ').') }
    $file = ConvertFrom-CWSettingsFile -Value $read.Value -Label $path
    return [pscustomobject]@{ Id = $id; Path = $path; SavedBy = $file.SavedBy; Settings = $file.Settings }
}

function Save-CWSettings {
    # Saves Settings (as ConvertTo-CWSettings returns them) in a new file that comes after every
    # saved one, so that they are in force from the next collection. Settings that would not read
    # back as valid are not saved.
    param(
        [Parameter(Mandatory = $true)][string]$DataDirectory,
        [Parameter(Mandatory = $true)]$Settings,
        [Parameter(Mandatory = $true)][string]$By,
        [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
    )
    $text = ConvertTo-CWJson ([ordered]@{ SavedBy = $By; Settings = (ConvertTo-CWSettingsData $Settings) })
    [void](ConvertFrom-CWSettingsFile -Value (ConvertFrom-CWJson -Text $text) -Label 'The settings to save')
    $folder = Join-Path $DataDirectory 'settings'
    $id = New-CWOperationId -Folder $folder -Extension '.json' -NowUtc $NowUtc
    $path = Join-Path $folder ($id + '.json')
    Write-CWNewFile -Path $path -Text $text
    return [pscustomobject]@{ Id = $id; Path = $path }
}
