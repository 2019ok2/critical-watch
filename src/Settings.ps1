# 設定（docs/design.md 7.3）: 何を監視し、どう通知するか。保存のたびに、すべての項目を書いた
# 新しいファイルを settings\ に作り、最新のものが有効になる。最初に保存するまでは、
# config\settings.json の既定の設定が有効。読めない設定や、下の規則に合わない設定を、前の設定や
# 既定の設定に置き換えることはしない。呼び出し側が止まって知らせる（docs/design.md 9章）。
# src/Store.ps1 が要る。

$script:CWDefaultSettingsPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'config\settings.json'
$script:CWSourceNames = @('NVD', 'RedHat', 'AmazonLinux2023', 'OracleMySQL', 'CISAKEV')

function Assert-CWSettingsObject {
    # 決めた名前だけをちょうど持つ JSON のオブジェクト。名前は大文字と小文字を区別する。
    param($Value, [Parameter(Mandatory = $true)][string[]]$Names, [Parameter(Mandatory = $true)][string]$Where)
    if ($Value -isnot [Collections.IDictionary]) { throw ($Where + ' がオブジェクトではありません。') }
    $keys = @($Value.Keys)
    foreach ($key in $keys) { if ($Names -cnotcontains $key) { throw ($Where + ' に知らない項目があります: ' + $key) } }
    foreach ($name in $Names) { if ($keys -cnotcontains $name) { throw ($Where + ' に項目がありません: ' + $name) } }
}

function ConvertTo-CWSettingsText {
    param($Value, [Parameter(Mandatory = $true)][string]$Where)
    if ($Value -isnot [string] -or [string]::IsNullOrWhiteSpace($Value)) { throw ($Where + ' が文字列でないか、空です。') }
    return $Value
}

function ConvertTo-CWSettingsFlag {
    param($Value, [Parameter(Mandatory = $true)][string]$Where)
    if ($Value -isnot [bool]) { throw ($Where + ' が true か false ではありません。') }
    return $Value
}

function ConvertTo-CWSettingsList {
    param($Value, [Parameter(Mandatory = $true)][string]$Where)
    if ($Value -isnot [Array]) { throw ($Where + ' が一覧ではありません。') }
    return , $Value
}

function ConvertTo-CWSourceNames {
    param($Value, [Parameter(Mandatory = $true)][string]$Where)
    $names = New-Object 'Collections.Generic.List[string]'
    foreach ($item in (ConvertTo-CWSettingsList $Value $Where)) {
        if ($item -isnot [string] -or $script:CWSourceNames -cnotcontains $item) { throw ($Where + ' に知らない取得元があります: ' + $item + '（取得元は ' + ($script:CWSourceNames -join '、') + '）') }
        if ($names.Contains($item)) { throw ($Where + ' に ' + $item + ' が2回あります') }
        $names.Add($item)
    }
    return , $names.ToArray()
}

function ConvertTo-CWSettings {
    # JSON から読んだ設定（ConvertFrom-CWJson の結果）を確かめ、両方のエンジンで同じ型にして返す。
    # 最初に見つけた問題で例外を投げ、Label と項目の名前を示す。
    param([AllowNull()]$Value, [Parameter(Mandatory = $true)][string]$Label)
    try {
        Assert-CWSettingsObject $Value @('Targets', 'Sources', 'ScoreChange', 'InitialLookbackDays') '設定'
        $targetList = ConvertTo-CWSettingsList $Value['Targets'] 'Targets'
        if ($targetList.Count -eq 0) { throw 'Targets に製品が1つもありません。' }
        $targets = New-Object 'Collections.Generic.List[object]'
        $names = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        for ($i = 0; $i -lt $targetList.Count; $i++) {
            $where = 'Targets[' + $i + ']'
            $target = $targetList[$i]
            Assert-CWSettingsObject $target @('Name', 'Sources', 'Patterns') $where
            $name = ConvertTo-CWSettingsText $target['Name'] ($where + '.Name')
            if (-not $names.Add($name)) { throw ($where + '.Name が重なっています: ' + $name) }
            $patterns = New-Object 'Collections.Generic.List[string]'
            foreach ($pattern in (ConvertTo-CWSettingsList $target['Patterns'] ($where + '.Patterns'))) {
                $text = ConvertTo-CWSettingsText $pattern ($where + '.Patterns')
                try { [void][regex]::new($text) }
                catch [ArgumentException] { throw ($where + '.Patterns に正しくない正規表現があります: ' + $text + ' : ' + $_.Exception.Message) }
                $patterns.Add($text)
            }
            if ($patterns.Count -eq 0) { throw ($where + '.Patterns にパターンが1つもありません。') }
            $targets.Add([pscustomobject]@{ Name = $name; Sources = (ConvertTo-CWSourceNames $target['Sources'] ($where + '.Sources')); Patterns = $patterns.ToArray() })
        }
        $sources = ConvertTo-CWSourceNames $Value['Sources'] 'Sources'
        if ($sources.Length -eq 0) { throw 'Sources に取得元が1つもありません。' }
        $change = $Value['ScoreChange']
        Assert-CWSettingsObject $change @('Notify', 'Direction', 'MinimumDifference', 'NotifyNewScorer') 'ScoreChange'
        $notify = ConvertTo-CWSettingsFlag $change['Notify'] 'ScoreChange.Notify'
        if ($change['Direction'] -isnot [string] -or @('Both', 'Up') -cnotcontains $change['Direction']) { throw 'ScoreChange.Direction が Both か Up ではありません。' }
        # エンジンによって、JSON の数を読む型が違う。decimal にすれば 0.1 がずれない。
        $difference = $change['MinimumDifference']
        if (-not ($difference -is [int] -or $difference -is [long] -or $difference -is [double] -or $difference -is [decimal])) { throw 'ScoreChange.MinimumDifference が数ではありません。' }
        $difference = [decimal]$difference
        if ($difference -lt 0.1 -or $difference -gt 10 -or $difference * 10 -ne [decimal]::Truncate($difference * 10)) { throw 'ScoreChange.MinimumDifference が、0.1 から 10 までの 0.1 刻みの数ではありません。' }
        $newScorer = ConvertTo-CWSettingsFlag $change['NotifyNewScorer'] 'ScoreChange.NotifyNewScorer'
        $days = $Value['InitialLookbackDays']
        if (-not ($days -is [int] -or $days -is [long]) -or $days -lt 1 -or $days -gt 365) { throw 'InitialLookbackDays が、1 から 365 までの整数ではありません。' }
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
    # 辞書と一覧にした設定。保存し、画面に送る形。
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
    # 保存した設定のファイル: 保存した人と、設定。
    param([AllowNull()]$Value, [Parameter(Mandatory = $true)][string]$Label)
    try {
        Assert-CWSettingsObject $Value @('SavedBy', 'Settings') 'ファイル'
        $savedBy = ConvertTo-CWSettingsText $Value['SavedBy'] 'SavedBy'
    }
    catch { throw ($Label + ': ' + $_.Exception.Message) }
    return [pscustomobject]@{ SavedBy = $savedBy; Settings = (ConvertTo-CWSettings -Value $Value['Settings'] -Label $Label) }
}

function Read-CWSettings {
    # 有効な設定: 最新の保存した設定。最初に保存するまでは既定の設定。
    param([Parameter(Mandatory = $true)][string]$DataDirectory, [string]$DefaultPath = $script:CWDefaultSettingsPath)
    $folder = Join-Path $DataDirectory 'settings'
    $ids = Get-CWStoredIds -Folder $folder -Extension '.json' -Pattern $script:CWOperationIdPattern
    if ($ids.Length -eq 0) {
        $read = Read-CWJsonFile -Path $DefaultPath
        if (-not $read.Ok) { throw ($DefaultPath + ': 既定の設定を読めません（' + $read.Reason + '）。') }
        return [pscustomobject]@{ Id = $null; Path = $DefaultPath; SavedBy = $null; Settings = (ConvertTo-CWSettings -Value $read.Value -Label $DefaultPath) }
    }
    $id = $ids[$ids.Length - 1]
    $path = Join-Path $folder ($id + '.json')
    $read = Read-CWJsonFile -Path $path
    if (-not $read.Ok) { throw ($path + ': 最新の設定を読めません（' + $read.Reason + '）。') }
    $file = ConvertFrom-CWSettingsFile -Value $read.Value -Label $path
    return [pscustomobject]@{ Id = $id; Path = $path; SavedBy = $file.SavedBy; Settings = $file.Settings }
}

function Save-CWSettings {
    # Settings（ConvertTo-CWSettings が返す形）を、保存済みのどれよりも後になる新しいファイルに
    # 保存し、次の収集から有効にする。読み直したときに正しいと認められない設定は、保存しない。
    param(
        [Parameter(Mandatory = $true)][string]$DataDirectory,
        [Parameter(Mandatory = $true)]$Settings,
        [Parameter(Mandatory = $true)][string]$By,
        [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
    )
    $text = ConvertTo-CWJson ([ordered]@{ SavedBy = $By; Settings = (ConvertTo-CWSettingsData $Settings) })
    [void](ConvertFrom-CWSettingsFile -Value (ConvertFrom-CWJson -Text $text) -Label '保存する設定')
    $folder = Join-Path $DataDirectory 'settings'
    $id = New-CWOperationId -Folder $folder -Extension '.json' -NowUtc $NowUtc
    $path = Join-Path $folder ($id + '.json')
    Write-CWNewFile -Path $path -Text $text
    return [pscustomobject]@{ Id = $id; Path = $path }
}
