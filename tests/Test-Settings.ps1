#Requires -Version 5.1
# 設定（docs/design.md 7.3）: 既定の設定、保存と最新の設定の読み取り、規則に合わない設定を
# 使わず保存もしないための確かめ。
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

# 最初に保存するまでは、既定の設定が有効。
$data = New-CWTestFolder 'Settings'
$read = Read-CWSettings -DataDirectory $data
Assert-CWEqual $defaultPath $read.Path '既定の設定は config\settings.json から読む。'
Assert-CWTrue ($null -eq $read.Id -and $null -eq $read.SavedBy) '既定の設定には、保存した人がいない。'
$settings = $read.Settings
Assert-CWEqual 'RHEL|Amazon Linux|MySQL' (Get-CWTargetNames $settings) '既定の製品。'
Assert-CWEqual 0 $settings.Targets[0].Sources.Length 'RHEL は、すべての取得元で探す。'
Assert-CWEqual 'OracleMySQL' ($settings.Targets[2].Sources -join ',') 'MySQL は、Oracle だけで探す。'
Assert-CWEqual 'NVD,RedHat,AmazonLinux2023,OracleMySQL,CISAKEV' ($settings.Sources -join ',') 'すべての取得元を使う。'
Assert-CWTrue ($settings.ScoreChange.Notify -is [bool] -and $settings.ScoreChange.Notify) 'スコアの変化を通知する。'
Assert-CWEqual 'Both' $settings.ScoreChange.Direction '上がる変化も下がる変化も通知する。'
Assert-CWTrue ($settings.ScoreChange.MinimumDifference -is [decimal] -and $settings.ScoreChange.MinimumDifference -eq 0.1) '差の下限は、両方のエンジンでちょうど 0.1。'
Assert-CWTrue ($settings.ScoreChange.NotifyNewScorer -is [bool] -and $settings.ScoreChange.NotifyNewScorer) '新しい採点者のスコアを通知する。'
Assert-CWTrue ($settings.InitialLookbackDays -is [int] -and $settings.InitialLookbackDays -eq 1) '最初の収集は、1日さかのぼる。'

# 保存した設定は、そこから有効になり、保存した人が記録される。
$settings.ScoreChange.Direction = 'Up'
$settings.ScoreChange.MinimumDifference = [decimal]0.5
$settings.Targets = @($settings.Targets | Where-Object { $_.Name -ne 'MySQL' })
$first = Save-CWSettings -DataDirectory $data -Settings $settings -By 'TEST\first' -NowUtc $now
Assert-CWTrue ($first.Id -cmatch '^20261209T030000000Z-[0-9a-f]{8}$') '保存したファイルの名前は、その時刻になる。'
$read = Read-CWSettings -DataDirectory $data
Assert-CWEqual $first.Id $read.Id '保存した設定が有効になる。'
Assert-CWEqual 'TEST\first' $read.SavedBy '設定に、保存した人が記録される。'
Assert-CWEqual 'Up' $read.Settings.ScoreChange.Direction '変えた選択が保たれる。'
Assert-CWTrue ($read.Settings.ScoreChange.MinimumDifference -eq 0.5) '変えた数が保たれる。'
Assert-CWEqual 'RHEL|Amazon Linux' (Get-CWTargetNames $read.Settings) '外した製品は、外れたまま。'
Assert-CWEqual 'SavedBy,Settings' (@((ConvertFrom-CWJson -Text (Read-CWText -Path $first.Path)).Keys) -join ',') '保存したファイルは、保存した人と設定を持つ。'

# 時計が戻っても、最後の保存が有効。
$settings.ScoreChange.Direction = 'Both'
$second = Save-CWSettings -DataDirectory $data -Settings $settings -By 'TEST\second' -NowUtc $now.AddHours(-1)
Assert-CWTrue ([string]::CompareOrdinal($second.Id, $first.Id) -gt 0) '時計が戻っても、保存は前の保存の後になる。'
Assert-CWEqual 'TEST\second' (Read-CWSettings -DataDirectory $data).SavedBy '最後の保存が有効。'
Write-CWNewFile -Path (Join-Path $data 'settings\notes.json') -Text '設定ではない'
Assert-CWEqual 'TEST\second' (Read-CWSettings -DataDirectory $data).SavedBy 'フォルダーにあるほかのファイルは、設定ではない。'

# 規則に合わない設定は保存しない。
$settings.ScoreChange.MinimumDifference = [decimal]0.05
$failure = Assert-CWThrows { Save-CWSettings -DataDirectory $data -Settings $settings -By 'TEST\third' -NowUtc $now } '規則に合わない設定は保存しない。'
Assert-CWTrue ($failure.Message.Contains('MinimumDifference')) ('失敗は、項目の名前を示す: ' + $failure.Message)
$settings.ScoreChange.MinimumDifference = [decimal]0.1
[void](Assert-CWThrows { Save-CWSettings -DataDirectory $data -Settings $settings -By ' ' -NowUtc $now } '保存する人が無ければ、設定は保存しない。')
Assert-CWEqual 2 (Get-CWStoredIds -Folder (Join-Path $data 'settings') -Extension '.json' -Pattern $script:CWOperationIdPattern).Length 'そのためのファイルは作られない。'

# 最新の設定が読めなければ、読み取りは止まる。前の設定も既定の設定も、代わりには使わない。
# 新しく保存すれば、また設定が有効になる。
$data = New-CWTestFolder 'SettingsCut'
[void](Save-CWSettings -DataDirectory $data -Settings $settings -By 'TEST\good' -NowUtc $now)
Write-CWNewFile -Path (Join-Path $data 'settings\20261209T060000000Z-00000000.json') -Text '{"SavedBy":"TEST\\cut","Settings":{'
$failure = Assert-CWThrows { Read-CWSettings -DataDirectory $data } '読めない設定では、読み取りが止まる。'
Assert-CWTrue ($failure.Message.Contains('20261209T060000000Z-00000000.json') -and $failure.Message.Contains('InvalidJson')) ('失敗は、ファイルと理由を示す: ' + $failure.Message)
$again = Save-CWSettings -DataDirectory $data -Settings $settings -By 'TEST\again' -NowUtc $now
Assert-CWTrue ($again.Id -cmatch '^20261209T060000001Z-') '新しい保存は、読めないファイルの後になる。'
Assert-CWEqual 'TEST\again' (Read-CWSettings -DataDirectory $data).SavedBy '新しい保存が有効になる。'

$data = New-CWTestFolder 'SettingsWrong'
[void](Save-CWSettings -DataDirectory $data -Settings $settings -By 'TEST\good' -NowUtc $now)
Write-CWNewFile -Path (Join-Path $data 'settings\20261209T060000000Z-00000000.json') -Text (Read-CWText -Path $first.Path).Replace('"Up"', '"Down"')
$failure = Assert-CWThrows { Read-CWSettings -DataDirectory $data } '規則に合わない設定では、読み取りが止まる。'
Assert-CWTrue ($failure.Message.Contains('20261209T060000000Z-00000000.json') -and $failure.Message.Contains('Both か Up ではありません')) ('失敗は、ファイルと項目を示す: ' + $failure.Message)

$brokenDefault = Join-Path (New-CWTestFolder 'SettingsDefault') 'settings.json'
Write-CWNewFile -Path $brokenDefault -Text ''
$failure = Assert-CWThrows { Read-CWSettings -DataDirectory (New-CWTestFolder 'SettingsNone') -DefaultPath $brokenDefault } '既定の設定が読めなければ、読み取りが止まる。'
Assert-CWTrue ($failure.Message.Contains('Empty')) ('失敗は理由を示す: ' + $failure.Message)

# 規則ごとに確かめる。設定は、ファイルや画面から来るときと同じく、JSON を通す。
$defaultText = Read-CWText -Path $defaultPath
function Assert-CWRejected {
    param([Parameter(Mandatory = $true)][scriptblock]$Change, [Parameter(Mandatory = $true)][string]$Reason)
    $value = ConvertFrom-CWJson -Text $defaultText
    & $Change $value
    $value = ConvertFrom-CWJson -Text (ConvertTo-CWJson $value)
    $failure = Assert-CWThrows { ConvertTo-CWSettings -Value $value -Label '試す設定' } ('設定が拒まれる: ' + $Reason)
    Assert-CWTrue ($failure.Message.StartsWith('試す設定: ') -and $failure.Message.Contains($Reason)) ('失敗は理由「' + $Reason + '」を示す: ' + $failure.Message)
}
Assert-CWRejected { param($s) $s['Extra'] = 1 } '知らない項目があります: Extra'
Assert-CWRejected { param($s) [void]$s.Remove('Sources') } '項目がありません: Sources'
Assert-CWRejected { param($s) $s['Targets'] = @() } '製品が1つもありません'
Assert-CWRejected { param($s) $s['Targets'][1]['Name'] = 'rhel' } '重なっています: rhel'
Assert-CWRejected { param($s) $s['Targets'][0]['Name'] = ' ' } 'Targets[0].Name が文字列でないか、空です'
Assert-CWRejected { param($s) $s['Targets'][0]['Extra'] = 1 } 'Targets[0] に知らない項目があります: Extra'
Assert-CWRejected { param($s) $s['Targets'][0]['Sources'] = @('Nvd') } '知らない取得元があります: Nvd'
Assert-CWRejected { param($s) $s['Targets'][0]['Patterns'] = @('(') } '正しくない正規表現があります: ('
Assert-CWRejected { param($s) $s['Targets'][0]['Patterns'] = @() } 'パターンが1つもありません'
Assert-CWRejected { param($s) $s['Targets'][0]['Patterns'] = '^RHEL' } 'Targets[0].Patterns が一覧ではありません'
Assert-CWRejected { param($s) $s['Sources'] = @() } '取得元が1つもありません'
Assert-CWRejected { param($s) $s['Sources'] = @('NVD', 'NVD') } 'に NVD が2回あります'
Assert-CWRejected { param($s) $s['ScoreChange']['Direction'] = 'both' } 'Both か Up ではありません'
Assert-CWRejected { param($s) $s['ScoreChange']['MinimumDifference'] = 0.05 } '0.1 刻み'
Assert-CWRejected { param($s) $s['ScoreChange']['MinimumDifference'] = 0 } '0.1 から 10 まで'
Assert-CWRejected { param($s) $s['ScoreChange']['MinimumDifference'] = 10.5 } '0.1 から 10 まで'
Assert-CWRejected { param($s) $s['ScoreChange']['MinimumDifference'] = '0.1' } 'が数ではありません'
Assert-CWRejected { param($s) $s['ScoreChange']['Notify'] = 'true' } 'true か false ではありません'
Assert-CWRejected { param($s) $s['ScoreChange']['Extra'] = $true } 'ScoreChange に知らない項目があります: Extra'
Assert-CWRejected { param($s) $s['InitialLookbackDays'] = 0 } '1 から 365 までの整数ではありません'
Assert-CWRejected { param($s) $s['InitialLookbackDays'] = 366 } '1 から 365 までの整数ではありません'
Assert-CWRejected { param($s) $s['InitialLookbackDays'] = 1.5 } '1 から 365 までの整数ではありません'
$failure = Assert-CWThrows { ConvertTo-CWSettings -Value (ConvertFrom-CWJson -Text $defaultText.Replace('"Targets"', '"targets"')) -Label '試す設定' } '名前は大文字と小文字を区別する。'
Assert-CWTrue ($failure.Message.Contains('知らない項目があります: targets')) ('失敗は、項目の名前を示す: ' + $failure.Message)
$rangeEnds = ConvertFrom-CWJson -Text $defaultText.Replace('"MinimumDifference": 0.1', '"MinimumDifference": 10').Replace('"InitialLookbackDays": 1', '"InitialLookbackDays": 365')
$ends = ConvertTo-CWSettings -Value $rangeEnds -Label '試す設定'
Assert-CWTrue ($ends.ScoreChange.MinimumDifference -eq 10 -and $ends.InitialLookbackDays -eq 365) '範囲の両端の値は認める。'

Assert-CWEqual '' ((Get-CWRuleViolations -Path (Join-Path $script:CWRepositoryRoot 'src\Settings.ps1')) -join [Environment]::NewLine) '設定の部品は、ソースの規則を守る。'

Write-Output ('合格 Test-Settings（PowerShell ' + $PSVersionTable.PSVersion + '）')
