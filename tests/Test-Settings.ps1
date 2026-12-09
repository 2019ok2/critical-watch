#Requires -Version 5.1
# Settings (docs/design.md 7.3): the defaults, saving and reading the latest settings, and the
# checks that keep settings that break the rules from being used or saved.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $PSScriptRoot 'SourceRules.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Store.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Settings.ps1')

$invariant = [Globalization.CultureInfo]::InvariantCulture
$now = [DateTimeOffset]::Parse('2026-12-09T03:00:00.000Z', $invariant)
$defaultPath = Join-Path $script:CWRepositoryRoot 'config\settings.json'

function Get-CWTargetNames {
    param([Parameter(Mandatory = $true)]$Settings)
    return (@($Settings.Targets | ForEach-Object { $_.Name }) -join '|')
}

# The defaults are in force until the first save.
$data = New-CWTestFolder 'Settings'
$read = Read-CWSettings -DataDirectory $data
Assert-CWEqual $defaultPath $read.Path 'The defaults come from config\settings.json.'
Assert-CWTrue ($null -eq $read.Id -and $null -eq $read.SavedBy) 'No one saved the defaults.'
$settings = $read.Settings
Assert-CWEqual 'RHEL|Amazon Linux|MySQL' (Get-CWTargetNames $settings) 'The default products.'
Assert-CWEqual 0 $settings.Targets[0].Sources.Length 'RHEL is looked for in every source.'
Assert-CWEqual 'OracleMySQL' ($settings.Targets[2].Sources -join ',') 'MySQL is looked for in Oracle only.'
Assert-CWEqual 'NVD,RedHat,AmazonLinux2023,OracleMySQL,CISAKEV' ($settings.Sources -join ',') 'Every source is used.'
Assert-CWTrue ($settings.ScoreChange.Notify -is [bool] -and $settings.ScoreChange.Notify) 'Score changes are notified.'
Assert-CWEqual 'Both' $settings.ScoreChange.Direction 'Changes both up and down are notified.'
Assert-CWTrue ($settings.ScoreChange.MinimumDifference -is [decimal] -and $settings.ScoreChange.MinimumDifference -eq 0.1) 'The smallest difference is exactly 0.1 on both engines.'
Assert-CWTrue ($settings.ScoreChange.NotifyNewScorer -is [bool] -and $settings.ScoreChange.NotifyNewScorer) 'A score from a new scorer is notified.'
Assert-CWTrue ($settings.InitialLookbackDays -is [int] -and $settings.InitialLookbackDays -eq 1) 'The first collection looks back one day.'

# A save is in force from then on and says who saved it.
$settings.ScoreChange.Direction = 'Up'
$settings.ScoreChange.MinimumDifference = [decimal]0.5
$settings.Targets = @($settings.Targets | Where-Object { $_.Name -ne 'MySQL' })
$first = Save-CWSettings -DataDirectory $data -Settings $settings -By 'TEST\first' -NowUtc $now
Assert-CWTrue ($first.Id -cmatch '^20261209T030000000Z-[0-9a-f]{8}$') 'A save is named by its time.'
$read = Read-CWSettings -DataDirectory $data
Assert-CWEqual $first.Id $read.Id 'The saved settings are in force.'
Assert-CWEqual 'TEST\first' $read.SavedBy 'The settings say who saved them.'
Assert-CWEqual 'Up' $read.Settings.ScoreChange.Direction 'A changed choice is kept.'
Assert-CWTrue ($read.Settings.ScoreChange.MinimumDifference -eq 0.5) 'A changed number is kept.'
Assert-CWEqual 'RHEL|Amazon Linux' (Get-CWTargetNames $read.Settings) 'A removed product stays removed.'
Assert-CWEqual 'SavedBy,Settings' (@((ConvertFrom-CWJson -Text (Read-CWText -Path $first.Path)).Keys) -join ',') 'A saved file holds who saved it and the settings.'

# The last save is in force even if the clock went back.
$settings.ScoreChange.Direction = 'Both'
$second = Save-CWSettings -DataDirectory $data -Settings $settings -By 'TEST\second' -NowUtc $now.AddHours(-1)
Assert-CWTrue ([string]::CompareOrdinal($second.Id, $first.Id) -gt 0) 'A save comes after the last one even if the clock went back.'
Assert-CWEqual 'TEST\second' (Read-CWSettings -DataDirectory $data).SavedBy 'The last save is in force.'
Write-CWNewFile -Path (Join-Path $data 'settings\notes.json') -Text 'not settings'
Assert-CWEqual 'TEST\second' (Read-CWSettings -DataDirectory $data).SavedBy 'Other files in the folder are not settings.'

# Settings that break the rules are not saved.
$settings.ScoreChange.MinimumDifference = [decimal]0.05
$failure = Assert-CWThrows { Save-CWSettings -DataDirectory $data -Settings $settings -By 'TEST\third' -NowUtc $now } 'Settings that break the rules are not saved.'
Assert-CWTrue ($failure.Message.Contains('MinimumDifference')) ('The failure names the item: ' + $failure.Message)
$settings.ScoreChange.MinimumDifference = [decimal]0.1
[void](Assert-CWThrows { Save-CWSettings -DataDirectory $data -Settings $settings -By ' ' -NowUtc $now } 'Settings are not saved without who saves them.')
Assert-CWEqual 2 (Get-CWStoredIds -Folder (Join-Path $data 'settings') -Extension '.json' -Pattern $script:CWOperationIdPattern).Length 'No file was made for them.'

# Latest settings that cannot be read stop the reader: neither older settings nor the defaults
# are used instead. A new save puts settings in force again.
$data = New-CWTestFolder 'SettingsCut'
[void](Save-CWSettings -DataDirectory $data -Settings $settings -By 'TEST\good' -NowUtc $now)
Write-CWNewFile -Path (Join-Path $data 'settings\20261209T060000000Z-00000000.json') -Text '{"SavedBy":"TEST\\cut","Settings":{'
$failure = Assert-CWThrows { Read-CWSettings -DataDirectory $data } 'Settings that cannot be read stop the reader.'
Assert-CWTrue ($failure.Message.Contains('20261209T060000000Z-00000000.json') -and $failure.Message.Contains('InvalidJson')) ('The failure names the file and why: ' + $failure.Message)
$again = Save-CWSettings -DataDirectory $data -Settings $settings -By 'TEST\again' -NowUtc $now
Assert-CWTrue ($again.Id -cmatch '^20261209T060000001Z-') 'The new save comes after the file that cannot be read.'
Assert-CWEqual 'TEST\again' (Read-CWSettings -DataDirectory $data).SavedBy 'The new save is in force.'

$data = New-CWTestFolder 'SettingsWrong'
[void](Save-CWSettings -DataDirectory $data -Settings $settings -By 'TEST\good' -NowUtc $now)
Write-CWNewFile -Path (Join-Path $data 'settings\20261209T060000000Z-00000000.json') -Text (Read-CWText -Path $first.Path).Replace('"Up"', '"Down"')
$failure = Assert-CWThrows { Read-CWSettings -DataDirectory $data } 'Settings that break the rules stop the reader.'
Assert-CWTrue ($failure.Message.Contains('20261209T060000000Z-00000000.json') -and $failure.Message.Contains('Both or Up')) ('The failure names the file and the item: ' + $failure.Message)

$brokenDefault = Join-Path (New-CWTestFolder 'SettingsDefault') 'settings.json'
Write-CWNewFile -Path $brokenDefault -Text ''
$failure = Assert-CWThrows { Read-CWSettings -DataDirectory (New-CWTestFolder 'SettingsNone') -DefaultPath $brokenDefault } 'Defaults that cannot be read stop the reader.'
Assert-CWTrue ($failure.Message.Contains('Empty')) ('The failure says why: ' + $failure.Message)

# Each rule. The settings go through JSON, as files and the screen give them.
$defaultText = Read-CWText -Path $defaultPath
function Assert-CWRejected {
    param([Parameter(Mandatory = $true)][scriptblock]$Change, [Parameter(Mandatory = $true)][string]$Reason)
    $value = ConvertFrom-CWJson -Text $defaultText
    & $Change $value
    $value = ConvertFrom-CWJson -Text (ConvertTo-CWJson $value)
    $failure = Assert-CWThrows { ConvertTo-CWSettings -Value $value -Label 'case' } ('Settings are rejected: ' + $Reason)
    Assert-CWTrue ($failure.Message.StartsWith('case: ') -and $failure.Message.Contains($Reason)) ('The failure gives the reason "' + $Reason + '": ' + $failure.Message)
}
Assert-CWRejected { param($s) $s['Extra'] = 1 } 'unknown item: Extra'
Assert-CWRejected { param($s) [void]$s.Remove('Sources') } 'missing Sources'
Assert-CWRejected { param($s) $s['Targets'] = @() } 'at least one product'
Assert-CWRejected { param($s) $s['Targets'][1]['Name'] = 'rhel' } 'repeats rhel'
Assert-CWRejected { param($s) $s['Targets'][0]['Name'] = ' ' } 'Targets[0].Name must be text'
Assert-CWRejected { param($s) $s['Targets'][0]['Extra'] = 1 } 'Targets[0] has an unknown item: Extra'
Assert-CWRejected { param($s) $s['Targets'][0]['Sources'] = @('Nvd') } 'unknown source: Nvd'
Assert-CWRejected { param($s) $s['Targets'][0]['Patterns'] = @('(') } 'invalid regular expression ('
Assert-CWRejected { param($s) $s['Targets'][0]['Patterns'] = @() } 'at least one pattern'
Assert-CWRejected { param($s) $s['Targets'][0]['Patterns'] = '^RHEL' } 'Targets[0].Patterns must be a list'
Assert-CWRejected { param($s) $s['Sources'] = @() } 'at least one source'
Assert-CWRejected { param($s) $s['Sources'] = @('NVD', 'NVD') } 'names NVD twice'
Assert-CWRejected { param($s) $s['ScoreChange']['Direction'] = 'both' } 'Both or Up'
Assert-CWRejected { param($s) $s['ScoreChange']['MinimumDifference'] = 0.05 } 'steps of 0.1'
Assert-CWRejected { param($s) $s['ScoreChange']['MinimumDifference'] = 0 } 'from 0.1 to 10'
Assert-CWRejected { param($s) $s['ScoreChange']['MinimumDifference'] = 10.5 } 'from 0.1 to 10'
Assert-CWRejected { param($s) $s['ScoreChange']['MinimumDifference'] = '0.1' } 'must be a number'
Assert-CWRejected { param($s) $s['ScoreChange']['Notify'] = 'true' } 'true or false'
Assert-CWRejected { param($s) $s['ScoreChange']['Extra'] = $true } 'ScoreChange has an unknown item: Extra'
Assert-CWRejected { param($s) $s['InitialLookbackDays'] = 0 } 'from 1 to 365'
Assert-CWRejected { param($s) $s['InitialLookbackDays'] = 366 } 'from 1 to 365'
Assert-CWRejected { param($s) $s['InitialLookbackDays'] = 1.5 } 'from 1 to 365'
$failure = Assert-CWThrows { ConvertTo-CWSettings -Value (ConvertFrom-CWJson -Text $defaultText.Replace('"Targets"', '"targets"')) -Label 'case' } 'Names are case-sensitive.'
Assert-CWTrue ($failure.Message.Contains('unknown item: targets')) ('The failure names the item: ' + $failure.Message)
$rangeEnds = ConvertFrom-CWJson -Text $defaultText.Replace('"MinimumDifference": 0.1', '"MinimumDifference": 10').Replace('"InitialLookbackDays": 1', '"InitialLookbackDays": 365')
$ends = ConvertTo-CWSettings -Value $rangeEnds -Label 'case'
Assert-CWTrue ($ends.ScoreChange.MinimumDifference -eq 10 -and $ends.InitialLookbackDays -eq 365) 'The ends of the ranges are allowed.'

Assert-CWEqual '' ((Get-CWRuleViolations -Path (Join-Path $script:CWRepositoryRoot 'src\Settings.ps1')) -join [Environment]::NewLine) 'The settings keep the source rules.'

Write-Output ('PASS Test-Settings on PowerShell ' + $PSVersionTable.PSVersion)
