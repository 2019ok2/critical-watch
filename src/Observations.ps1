# 観測（docs/design.md 7.1 の「取得元の応答から観測を作る」）: 取得元の応答を読む部品
# （src/sources/ の、URL ごとのファイル）が共通に使う、観測の形と、JSON の項目の確かめ方。
# 読む部品は、取得元の応答1つを、判定（src/Judge.ps1）が読む形の観測（キー -> 観測）に変える。
# ファイルもネットワークも読まない。収集が、受け取った文字列を渡す。記録が想定した形で
# なければ、その記録を「読めない記録」として、ID と理由を返す（Unread）。1件のために、ほかの
# 記録を止めない。重大の根拠を黙って落とさない。記録の外側が想定した形でなければ例外を投げ、
# その回の取得元を失敗にする（5.6、7.1）。
# 読む項目は、取得元が公開している仕様に照らして確かめる。必須の項目が無いときと null は
# 失敗にする。省略できる項目が無いときは「記載なし」とし、観測の Scores、Ratings、Rows を
# $null にする（判定は、その取得元が前に記載したものを保つ。5.2）。
# 行は @{ Name; Item; Scope; Status }。Name は取得元が書いた製品名、Item は設定の Except と
# 比べる名前（パッケージ名など。7.1 の「除くときの名前」）、Scope は版やパッケージの範囲、Status は
# Affected、UnderInvestigation、NotAffected か、取得元が書いた知らない語。Red Hat の行は、行に
# 付いた評価を Level に持つことがある。
# src/Store.ps1（JSON）が要る。

$script:CWObservationInvariant = [Globalization.CultureInfo]::InvariantCulture
$script:CWCvePattern = '^CVE-[0-9]{4}-[0-9]{4,}$'
# 公開元の深刻度の語。取得元によって大文字と小文字の書き方が違うので、判定が知っている形にそろえる。
$script:CWLevelNames = @{ critical = 'Critical'; important = 'Important'; high = 'High'; moderate = 'Moderate'; medium = 'Medium'; low = 'Low' }

function New-CWObservation {
    # 応答に記載の無い Scores と Rows は $null にする。
    return [ordered]@{ Published = $null; Description = $null; Url = $null; Scores = @(); Ratings = @(); KevAdded = $null; Rejected = $false; Rows = @() }
}

function New-CWUnread {
    # 読めない記録（7.1）。Key = 記録の ID。読めなかったときは $null。Detail = 読めなかった理由。
    param([AllowNull()][AllowEmptyString()][string]$Key, [Parameter(Mandatory = $true)][string]$Detail)
    $id = $null
    if ($Key) { $id = $Key }
    return [ordered]@{ Key = $id; Detail = $Detail }
}

function Remove-CWUnreadRecords {
    # 読めない記録と同じ ID の観測を、Records から除く。同じ ID が2回あって片方だけ読めたときに、
    # 読めた方を正しいものとして使わないため（7.1）。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Records, [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Unread)
    foreach ($entry in $Unread) { if ($entry['Key'] -and $Records.Contains([string]$entry['Key'])) { $Records.Remove([string]$entry['Key']) } }
}

function ConvertTo-CWScore {
    # 基本スコアを、JSON の数か文字列から、0〜10 の数にする。
    param([AllowNull()]$Value, [Parameter(Mandatory = $true)][string]$Where)
    $text = [Convert]::ToString($Value, $script:CWObservationInvariant)
    $score = [decimal]0
    if ($null -eq $Value -or -not [decimal]::TryParse($text, [Globalization.NumberStyles]::Float, $script:CWObservationInvariant, [ref]$score) -or $score -lt 0 -or $score -gt 10) {
        throw ($Where + ': CVSS の基本スコアではありません: ' + $text)
    }
    return $score
}

function Get-CWJsonObject {
    # JSON のオブジェクト。違えば、応答が想定した形でなかった箇所を示して例外を投げる。
    param([AllowNull()]$Value, [Parameter(Mandatory = $true)][string]$Where)
    if ($Value -isnot [Collections.IDictionary]) { throw ('JSON のオブジェクトではありません: ' + $Where) }
    return , $Value
}

function Get-CWJsonList {
    # JSON の一覧。少なくとも Minimum 件ある。
    param([AllowNull()]$Value, [Parameter(Mandatory = $true)][string]$Where, [int]$Minimum = 0)
    if ($null -eq $Value -or $Value -is [string] -or $Value -is [Collections.IDictionary] -or $Value -isnot [Collections.IEnumerable]) { throw ('JSON の一覧ではありません: ' + $Where) }
    $items = @($Value)
    if ($items.Count -lt $Minimum) { throw ('項目が ' + $Minimum + ' 件未満です: ' + $Where) }
    return , $items
}

function Get-CWJsonValue {
    # Parent の Name を、取得元の仕様どおりに読む（7.1）。無いときは例外を投げる。ただし、仕様が
    # 省略を認めるとき（Optional）は $null を返す（「記載なし」）。null はどちらでも例外にする。
    # 読み取りが従う仕様は、どれも null を認めていない。Kind は List（少なくとも Minimum 件）、
    # Object、Text、Flag、Count のどれか。
    param(
        [Parameter(Mandatory = $true)][Collections.IDictionary]$Parent, [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][ValidateSet('List', 'Object', 'Text', 'Flag', 'Count')][string]$Kind,
        [Parameter(Mandatory = $true)][string]$Where, [switch]$Optional, [int]$Minimum = 0
    )
    # Windows PowerShell 5.1 が JSON から作る辞書は、IDictionary を通してしか Contains に答えない。
    if (-not ([Collections.IDictionary]$Parent).Contains($Name)) {
        if ($Optional) { return $null }
        throw ($Where + ': ' + $Name + ' がありません。')
    }
    $value = $Parent[$Name]
    if ($null -eq $value) { throw ($Where + ': ' + $Name + ' が null です。') }
    switch ($Kind) {
        'List' { return , (Get-CWJsonList $value ($Where + ': ' + $Name) -Minimum $Minimum) }
        'Object' { return , (Get-CWJsonObject $value ($Where + ': ' + $Name)) }
        'Text' { if ($value -isnot [string]) { throw ($Where + ': ' + $Name + ' が文字列ではありません。') } }
        'Flag' { if ($value -isnot [bool]) { throw ($Where + ': ' + $Name + ' が true か false ではありません。') } }
        'Count' { if (-not ($value -is [int] -or $value -is [long]) -or $value -lt 0) { throw ($Where + ': ' + $Name + ' が0以上の整数ではありません。') } }
    }
    return $value
}

function ConvertTo-CWLevel {
    # 公開元の深刻度の語を、判定が知っている形にする。知らない語は、そのまま返す。
    param([Parameter(Mandatory = $true)][string]$Text)
    $name = $Text.Trim().ToLowerInvariant()
    if ($script:CWLevelNames.ContainsKey($name)) { return $script:CWLevelNames[$name] }
    return $Text.Trim()
}

function Get-CWCvssVersion {
    # CVSS のベクトルの先頭（"CVSS:3.1/..."）が示す版。ベクトルが無いか、版を書いていなければ Default。
    param([AllowNull()][string]$Vector, [Parameter(Mandatory = $true)][string]$Default)
    if ($Vector -cmatch '^CVSS:([0-9]+\.[0-9]+)/') { return $Matches[1] }
    return $Default
}
