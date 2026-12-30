# 名前の比べ方（docs/design.md 7.1 の「個別に入れたソフト」、7.3）: 設定に人が書いた名前と、
# 取得元が書いた製品名を比べる、ただ1つの決まり。設定の読み取り、NVD の調査、判定が使う。
#   そろえ方: 英字を小文字にし、英数字でない文字を空白に変え、続いた空白を1つにする。
#   当て方:   設定の名前の語が、製品名の中に、同じ順に、続いて現れれば当たり。語の途中には
#             当たらない（git は gitlab に当たらない）。ただし、英字で終わる名前は、最後の語の
#             すぐ後に数字だけが続く語にも当たる（log4j は log4j2 に当たる）。
#   除き方:   そろえた名前の全体が同じときだけ（kernel は kernel-rt を除かない）。
# 追加の部品は要らない。

$script:CWNameSeparators = [regex]::new('[^a-z0-9]+', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:CWCpePrefix = 'cpe:2.3:'
# 製品の記載が無い記録を、説明文で当てたときの行の名前（7.1）。
$script:CWDescriptionRowName = '製品の記載なし（説明文に名前がある）'
# 行の名前 -> 名前を当てるときの文（Get-CWRowWords の結果）。行の名前だけで
# 決まり、変わらない値なので、一度そろえたら使い回す。同じ名前の行は何度も現れ、ソフトの数だけ
# 繰り返して当てるため。
$script:CWRowWordsByName = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)

function ConvertTo-CWNameWords {
    # そろえた名前。英数字が1つも無ければ、空の文字列。
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if (-not $Text) { return '' }
    return $script:CWNameSeparators.Replace($Text.ToLowerInvariant(), ' ').Trim()
}

function Test-CWNamePhrase {
    # Words（そろえた製品名）の中に、Phrase（そろえた設定の名前）が、語のまとまりとして入っているか。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Words, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Phrase)
    if ($Phrase.Length -eq 0 -or $Words.Length -lt $Phrase.Length) { return $false }
    $text = ' ' + $Words + ' '
    if ($text.Contains(' ' + $Phrase + ' ')) { return $true }
    # 英字で終わる名前は、すぐ後に続く数字を飛ばして、そこで語が終われば当たり。数字で終わる名前は、
    # 別の番号に当たるので（Foo 2 と Foo 21）、飛ばさない。
    if ([char]::IsDigit($Phrase[$Phrase.Length - 1])) { return $false }
    $at = $text.IndexOf(' ' + $Phrase, [StringComparison]::Ordinal)
    while ($at -ge 0) {
        $end = $at + 1 + $Phrase.Length
        while ([char]::IsDigit($text[$end])) { $end++ }
        if ($text[$end] -ceq ' ') { return $true }
        $at = $text.IndexOf(' ' + $Phrase, $at + 1, [StringComparison]::Ordinal)
    }
    return $false
}

function Get-CWCpeNames {
    # CPE 2.3 の文字列の、開発元の部分と製品の部分。CPE の形でなければ $null。
    # 版や動作環境の部分（target_sw の wordpress など）は、製品名ではないので返さない。
    param([AllowNull()][AllowEmptyString()][string]$Cpe)
    if (-not $Cpe -or -not $Cpe.StartsWith($script:CWCpePrefix, [StringComparison]::OrdinalIgnoreCase)) { return $null }
    $parts = $Cpe.Split(':')
    if ($parts.Length -lt 5) { return $null }
    return [ordered]@{ Vendor = $parts[3]; Product = $parts[4] }
}

function Get-CWRowWords {
    # 行の、名前を当てるときの文（そろえたもの）。開発元の名前と製品名を、空白でつないだもの。
    # CPE の行は、CPE の開発元の部分と製品の部分。ほかの行は、行の名前。
    param([Parameter(Mandatory = $true)]$Row)
    $name = [string]$Row['Name']
    $cpe = Get-CWCpeNames $name
    if ($null -ne $cpe) { return ConvertTo-CWNameWords ($cpe.Vendor + ' ' + $cpe.Product) }
    return ConvertTo-CWNameWords $name
}

function Get-CWNamedRows {
    # 観測の行のうち、Phrase（そろえたソフトの名前）に当たるもの。行の記載が無い観測（Rows が
    # 無いか空）は、説明文に当て、当たれば、その旨の行を1つ返す（7.1 の「個別に入れたソフト」）。
    param([AllowNull()]$Rows, [AllowNull()][AllowEmptyString()][string]$Description, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Phrase)
    $hits = [Collections.Generic.List[object]]::new()
    $any = $false
    foreach ($row in $Rows) {
        $any = $true
        $name = [string]$row['Name']
        $words = $null
        if (-not $script:CWRowWordsByName.TryGetValue($name, [ref]$words)) {
            $words = Get-CWRowWords $row
            $script:CWRowWordsByName[$name] = $words
        }
        if (Test-CWNamePhrase -Words $words -Phrase $Phrase) { $hits.Add($row) }
    }
    if (-not $any -and (Test-CWNamePhrase -Words (ConvertTo-CWNameWords $Description) -Phrase $Phrase)) {
        $hits.Add([ordered]@{ Name = $script:CWDescriptionRowName; Item = $null; Scope = $null; Status = 'Affected' })
    }
    return , $hits.ToArray()
}
