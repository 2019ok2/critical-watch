# 取得元の応答を読む部品（src/sources/ の、URL ごとのファイル）のテストが共通に使う補助。
# 部品を読み込み、失敗の理由まで確かめる確かめと、観測を1行の文にする補助を置く。
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $PSScriptRoot 'SourceRules.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Store.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Settings.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Judge.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Messages.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Observations.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Csaf.ps1')
foreach ($file in (Get-ChildItem -LiteralPath (Join-Path $script:CWRepositoryRoot 'src\sources') -Filter '*.ps1' -File | Sort-Object Name)) { . $file.FullName }

$settings = (Read-CWSettings -DataDirectory (New-CWTestFolder 'source-settings')).Settings
$tokyo = [TimeZoneInfo]::FindSystemTimeZoneById('Tokyo Standard Time')
$day1 = '20261208T010000000Z'
$day2 = '20261209T010000000Z'

function Assert-ReadFails {
    # 読み取りが例外を投げ、その理由が、その場合に狙ったものであること。
    param([Parameter(Mandatory = $true)][scriptblock]$Script, [Parameter(Mandatory = $true)][string]$Expected, [Parameter(Mandatory = $true)][string]$Message)
    $caught = Assert-CWThrows $Script $Message
    if (-not $caught.Message.Contains($Expected)) { throw ('失敗（ほかの理由で例外が起きた: ' + $caught.Message + '）: ' + $Message) }
}

function Get-Headlines {
    # 出来事ごとの Teams のメッセージの1行目。送るときのとおりに読む。
    param([AllowEmptyCollection()][object[]]$Events = @())
    $lines = [Collections.Generic.List[string]]::new()
    foreach ($event in $Events) {
        $card = (ConvertFrom-CWJson -Text (New-CWEventMessage -Event $event -Settings $settings -Zone $tokyo).Text)['attachments'][0]['content']
        $lines.Add([string]$card['body'][0]['inlines'][0]['text'])
    }
    return ($lines.ToArray() -join ',')
}

function Get-ScoreText($Observation) {
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($score in $Observation.Scores) { $parts.Add($score.Scorer + ' ' + $score.Version + ' ' + ([decimal]$score.Score).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture)) }
    return ($parts.ToArray() -join ' | ')
}

function Get-RowText($Observation) {
    # 行を「名前 [範囲] 状態」にして、| でつなぐ。
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($row in $Observation.Rows) { $parts.Add($row.Name + ' [' + [string]$row.Scope + '] ' + $row.Status) }
    return ($parts.ToArray() -join '|')
}

function New-Observed {
    # 収集が判定に渡すもの: Source は Records を最後まで読み、ほかの取得元は何も無く読めたとする。
    param([Parameter(Mandatory = $true)][string]$Source, [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Records)
    $observed = [ordered]@{}
    foreach ($name in $script:CWJudgeSources) { $observed[$name] = [ordered]@{ Complete = $true; Records = [ordered]@{} } }
    $observed[$Source] = [ordered]@{ Complete = $true; Records = $Records }
    return $observed
}

function Get-EventText {
    # 出来事を「種類 キー 理由+理由」にして、, でつなぐ。
    param([AllowEmptyCollection()][object[]]$Events = @())
    return (@($Events | ForEach-Object { [string]$_.Kind + ' ' + $_.Key + ' ' + (@($_.Reasons | ForEach-Object { $_.Name }) -join '+') }) -join ',')
}

function Confirm-SourceRules {
    # 部品のファイルが、ソースの規則（R1、R4）を守ること。
    param([Parameter(Mandatory = $true)][string]$RelativePath)
    Assert-CWEqual '' ((Get-CWRuleViolations -Path (Join-Path $script:CWRepositoryRoot $RelativePath)) -join [Environment]::NewLine) ('部品は、ソースの規則を守る: ' + $RelativePath)
}
