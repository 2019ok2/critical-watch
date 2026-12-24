# テストが共通に使う補助。部品のすべてを、入口のスクリプトと同じ順（src\Load.ps1）で読み込む。
# 置くもの: テスト用の設定、失敗の理由まで確かめる確かめ、収集と同じ形で判定を1回動かす補助、
# 観測、出来事、メッセージを1行の文にする補助。
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $PSScriptRoot 'SourceRules.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')

$tokyo = [TimeZoneInfo]::FindSystemTimeZoneById('Tokyo Standard Time')
$day1 = '20261208T010000000Z'
$day2 = '20261209T010000000Z'
$day3 = '20261210T010000000Z'

function New-TestSettings {
    # 設定ファイルを読んだときと同じ形の設定。Products と Software は、名前か、
    # @{ Name; Except } の一覧。ScoreChange は、変える項目だけを渡す。
    param(
        [AllowEmptyCollection()][object[]]$Products = @('RHEL 8', 'Amazon Linux 2023', 'MySQL'),
        [AllowEmptyCollection()][object[]]$Software = @(),
        [Collections.IDictionary]$ScoreChange = @{}
    )
    $data = [ordered]@{ Products = @(); Software = @(); ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true } }
    foreach ($part in @(@('Products', $Products), @('Software', $Software))) {
        $items = [Collections.Generic.List[object]]::new()
        foreach ($value in $part[1]) {
            if ($value -is [string]) { $items.Add([ordered]@{ Name = $value; Except = @() }) }
            else { $items.Add([ordered]@{ Name = [string]$value['Name']; Except = @($value['Except']) }) }
        }
        $data[$part[0]] = $items.ToArray()
    }
    foreach ($name in $ScoreChange.Keys) { $data['ScoreChange'][[string]$name] = $ScoreChange[$name] }
    return ConvertTo-CWSettings $data
}

# 基本の製品の3つと、個別に入れたソフトの2つを監視する設定。
$settings = New-TestSettings -Software @('nginx', 'Apache HTTP Server')

function Assert-ReadFails {
    # 読み取りが例外を投げ、その理由が、その場合に狙ったものであること。
    param([Parameter(Mandatory = $true)][scriptblock]$Script, [Parameter(Mandatory = $true)][string]$Expected, [Parameter(Mandatory = $true)][string]$Message)
    $caught = Assert-CWThrows $Script $Message
    if (-not $caught.Message.Contains($Expected)) { throw ('失敗（ほかの理由で例外が起きた: ' + $caught.Message + '）: ' + $Message) }
}

function Assert-Unread {
    # 読み取りは例外を投げず、読めない記録がちょうど1件あること。その ID と理由が、その場合に
    # 狙ったものであること。その ID の観測を作っていないこと（7.1）。Key は、ID を読めない記録なら $null。
    param([Parameter(Mandatory = $true)][scriptblock]$Script, [AllowNull()][AllowEmptyString()][string]$Key, [Parameter(Mandatory = $true)][string]$Expected, [Parameter(Mandatory = $true)][string]$Message)
    $result = & $Script
    $unread = @($result.Unread)
    if ($unread.Count -ne 1) { throw ('失敗（読めない記録が ' + $unread.Count + ' 件ある）: ' + $Message) }
    $detail = [string]$unread[0]['Detail']
    $found = [string]$unread[0]['Key']
    if (-not $detail.Contains($Expected)) { throw ('失敗（ほかの理由で読めなかった: ' + $detail + '）: ' + $Message) }
    if ($found -cne [string]$Key) { throw ('失敗（読めない記録の ID が ' + $found + ' になった）: ' + $Message) }
    if ($Key -and (Test-CWKey $result 'Records') -and $result.Records.Contains($Key)) { throw ('失敗（読めない記録の観測を作った）: ' + $Message) }
}

function New-Read {
    # 判定が使う調査の記録1つ（src/Judge.ps1 の Merge-CWObservations の形）。
    param([Parameter(Mandatory = $true)][string]$Id, [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Records, [AllowEmptyCollection()][object[]]$Unread = @(), [AllowEmptyCollection()][string[]]$Cleared = @())
    return [ordered]@{ Id = $Id; Records = $Records; Unread = $Unread; Cleared = $Cleared }
}

function Copy-State {
    # 判定の後の状態を、収集がするように、保存して読み直した形にする。設定は、判定の記録に
    # 残す形（辞書と一覧）を通して読み直す。
    param([Parameter(Mandatory = $true)]$State)
    $copy = New-CWJudgeState
    $copy.Records = ConvertFrom-CWJson -Text (ConvertTo-CWJson $State.Records)
    $copy.Completed = ConvertFrom-CWJson -Text (ConvertTo-CWJson $State.Completed)
    $copy.Since = ConvertFrom-CWJson -Text (ConvertTo-CWJson $State.Since)
    if ($null -ne $State.Settings) { $copy.Settings = ConvertTo-CWSettings (ConvertFrom-CWJson -Text (ConvertTo-CWJson (ConvertTo-CWSettingsData $State.Settings))) }
    return $copy
}

function Invoke-TestJudge {
    # 収集が判定に渡すのと同じ形で、判定を1回動かす。Reads は、取得元 -> その回に読んだ観測
    # （キー -> 観測）。New-Read の結果（か、その一覧）を渡せば、その調査の記録として使う（前の
    # 記録をもう一度使う回）。Failed は、その回に取得できなかった取得元。設定が使う、ほかの
    # 取得元は、最後まで取れたとする。NVD を取れた回は、ソフトの名前のすべてを、Since から
    # 確かめたとする（前から確かめている名前は、前の値のまま）。
    param(
        $Previous = (New-CWJudgeState), [Collections.IDictionary]$Reads = @{}, $Settings = $settings,
        [Parameter(Mandatory = $true)][string]$RunId, [string[]]$Failed = @(), [Collections.IDictionary]$Reviews = @{},
        [string]$Since = '2026-08-10T01:00:00.000Z'
    )
    $inputs = [ordered]@{}
    foreach ($source in $Reads.Keys) {
        $value = $Reads[$source]
        if ($value -is [Collections.IDictionary] -and -not (Test-CWKey $value 'Id')) { $inputs[[string]$source] = @((New-Read -Id $RunId -Records $value)) }
        else { $inputs[[string]$source] = @($value) }
    }
    $completed = [ordered]@{}
    foreach ($source in (Get-CWUsedSources $Settings)) {
        if ($Failed -cnotcontains $source) { $completed[$source] = $RunId }
        elseif (Test-CWKey $Previous.Completed $source) { $completed[$source] = [string]$Previous.Completed[$source] }
    }
    $covered = [ordered]@{}
    foreach ($target in $Settings.Software) {
        $key = [string]$target.Key
        if (Test-CWKey $Previous.Since $key) { $covered[$key] = [string]$Previous.Since[$key] }
        elseif ($Failed -cnotcontains 'NVD') { $covered[$key] = $Since }
    }
    return Invoke-CWJudge -Previous $Previous -Inputs $inputs -Settings $Settings -Completed $completed -Since $covered -RunId $RunId -Reviews $Reviews
}

function Get-Judged {
    # 状態にある1つの記録の、今の設定での判定。
    param([Parameter(Mandatory = $true)]$State, [Parameter(Mandatory = $true)][string]$Key, $Settings = $settings)
    return Get-CWRecordJudgment -Sources $State.Records[$Key]['Sources'] -Scope (Get-CWScope $Settings)
}

function Get-JudgedContent {
    # 1つの取得元の1つの観測だけがあるときの判定。Source は、その観測の取得元。
    param([Parameter(Mandatory = $true)][string]$Source, [Parameter(Mandatory = $true)]$Content, $Settings = $settings, [string]$Checked = $day1)
    return Get-CWRecordJudgment -Scope (Get-CWScope $Settings) -Sources ([ordered]@{ $Source = [ordered]@{ Content = $Content; FirstSeen = $Checked; LastChecked = $Checked; RowsChecked = $Checked } })
}

function Get-CardLines {
    # Teams のメッセージの行。送るときのとおりに、JSON から読み直す。
    param([Parameter(Mandatory = $true)]$Message)
    $lines = [Collections.Generic.List[string]]::new()
    foreach ($block in (ConvertFrom-CWJson -Text $Message.Text)['attachments'][0]['content']['body']) {
        if ([string]$block['type'] -ceq 'RichTextBlock') { $lines.Add([string]$block['inlines'][0]['text']) }
        else { $lines.Add([string]$block['text']) }
    }
    return , $lines.ToArray()
}

function Assert-Lines {
    # 行の並びが、期待したとおりであること。違う行があれば、実際の行をすべて示す。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Expected, [AllowEmptyCollection()][string[]]$Actual = @(), [Parameter(Mandatory = $true)][string]$Message)
    Assert-CWEqual ($Expected -join [Environment]::NewLine) ($Actual -join [Environment]::NewLine) $Message
}

function Get-Headlines {
    # 出来事ごとの Teams のメッセージの1行目。
    param([AllowEmptyCollection()][object[]]$Events = @())
    $lines = [Collections.Generic.List[string]]::new()
    foreach ($event in $Events) { $lines.Add((Get-CardLines (New-CWEventMessage -Event $event -Zone $tokyo))[0]) }
    return ($lines.ToArray() -join ',')
}

function Get-ScoreText($Observation) {
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($score in $Observation.Scores) { $parts.Add($score.Scorer + ' ' + $score.Version + ' ' + ([decimal]$score.Score).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture)) }
    return ($parts.ToArray() -join ' | ')
}

function Get-RowText($Observation) {
    # 行を「名前 <除くときの名前> [範囲] 状態」にして、| でつなぐ。
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($row in $Observation.Rows) { $parts.Add([string]$row['Name'] + ' <' + [string]$row['Item'] + '> [' + [string]$row['Scope'] + '] ' + [string]$row['Status']) }
    return ($parts.ToArray() -join '|')
}

function Get-EventText {
    # 出来事を「種類 キー 理由+理由」にして、, でつなぐ。
    param([AllowEmptyCollection()][object[]]$Events = @())
    return (@($Events | ForEach-Object { [string]$_.Kind + ' ' + $_.Key + ' ' + (@($_.Reasons | ForEach-Object { $_.Name }) -join '+') }) -join ',')
}

function Get-StartText {
    # 監視の開始を「始めた製品|件数|KEV の件数|キー,キー」にする。無ければ「なし」。
    param($Start)
    if ($null -eq $Start) { return 'なし' }
    return (@($Start.Products) -join ',') + '|' + [int]$Start.Count + '|' + [int]$Start.KevCount + '|' + (@($Start.Items | ForEach-Object { $_.Key }) -join ',')
}

function Confirm-SourceRules {
    # 部品のファイルが、ソースの規則（R1、R4）を守ること。
    param([Parameter(Mandatory = $true)][string]$RelativePath)
    Assert-CWEqual '' ((Get-CWRuleViolations -Path (Join-Path $script:CWRepositoryRoot $RelativePath)) -join [Environment]::NewLine) ('部品は、ソースの規則を守る: ' + $RelativePath)
}
