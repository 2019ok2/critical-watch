# Oracle の文書（docs/design.md 7.1）: Oracle の勧告の文書（CSAF 2.0）から、MySQL の系統の
# 製品についての記載だけを読む。
# 取得する URL: RSS（src/sources/OracleRss.ps1）に載っている https://www.oracle.com/…csaf.json
# 同じ CVE が複数の文書に載るので、その回に取ったすべての文書の記載を合わせる。
# src/Store.ps1（JSON）、src/Observations.ps1、src/Csaf.ps1 が要る。

# MySQL の系統を示す、product_family の名前。
$script:CWOracleMySqlFamily = '^(Oracle )?MySQL\b'
$script:CWOracleAdvisoryPattern = '^https://www\.oracle\.com/security-alerts/[A-Za-z0-9._-]+\.html$'

function ConvertTo-CWOracleTime {
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][string]$Where)
    $time = [DateTimeOffset]::MinValue
    # CSAF の日時は ISO 8601。.NET は "October 2026" のような文も日時として読むので、先に形を確かめる。
    if ($Text -cnotmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}' -or -not [DateTimeOffset]::TryParse($Text, $script:CWObservationInvariant, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$time)) { throw ($Where + ' が日時ではありません: ' + $Text) }
    return $time
}

function ConvertFrom-CWOracleCsaf {
    # 1つの文書: @{ Id; Released; Current; MySqlProducts = MySQL の系統の製品の数;
    # Records = CVE -> 観測 }。Url は、その文書を取った URL。
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][string]$Url)
    $where = 'Oracle の文書 ' + $Url
    $document = Get-CWJsonObject (ConvertFrom-CWJson -Text $Text) $where
    $meta = Get-CWJsonValue $document 'document' Object $where
    $tracking = Get-CWJsonValue $meta 'tracking' Object ($where + ': document')
    $id = Get-CWJsonValue $tracking 'id' Text ($where + ': tracking')
    $released = Get-CWJsonValue $tracking 'initial_release_date' Text ($where + ': tracking')
    $current = Get-CWJsonValue $tracking 'current_release_date' Text ($where + ': tracking')
    [void](ConvertTo-CWOracleTime $released ($where + ': initial_release_date'))
    [void](ConvertTo-CWOracleTime $current ($where + ': current_release_date'))
    # 人が読む勧告のページ。無ければ、文書そのものを示す。
    $link = $Url
    foreach ($reference in (Get-CWJsonValue $meta 'references' List ($where + ': document') -Optional -Minimum 1)) {
        $reference = Get-CWJsonObject $reference ($where + ': references の項目')
        $target = Get-CWJsonValue $reference 'url' Text ($where + ': references の項目')
        if ($target -cmatch $script:CWOracleAdvisoryPattern) { $link = $target; break }
    }

    $products = Get-CWCsafProducts -Document $document -Where $where
    # 製品の ID -> その ID が指す MySQL の系統の製品の名前。同じ ID に複数の製品が定義されている
    # ことがあるので、名前は一覧で持つ。
    $mysql = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach ($productId in $products.Keys) {
        foreach ($product in $products[$productId]) {
            foreach ($branch in $product.Path) {
                if ($branch.Category -cne 'product_family' -or -not [regex]::IsMatch($branch.Name, $script:CWOracleMySqlFamily, [Text.RegularExpressions.RegexOptions]::IgnoreCase)) { continue }
                if (-not $mysql.ContainsKey($productId)) { $mysql[$productId] = [Collections.Generic.List[string]]::new() }
                if (-not $mysql[$productId].Contains([string]$product.Name)) { $mysql[$productId].Add([string]$product.Name) }
            }
        }
    }

    $records = [ordered]@{}
    foreach ($vulnerability in (Get-CWCsafVulnerabilities -Document $document -Where $where)) {
        $rows = [Collections.Generic.List[object]]::new()
        $seen = [Collections.Generic.HashSet[string]]::new()
        foreach ($item in (Get-CWCsafStatuses -Vulnerability $vulnerability -Products $products -Where $where)) {
            if (-not $mysql.ContainsKey($item.Id)) { continue }
            foreach ($name in $mysql[$item.Id]) {
                if ($seen.Add($name + '|' + $item.Status)) { $rows.Add([ordered]@{ Name = $name; Scope = $null; Status = $item.Status }) }
            }
        }
        # スコアは製品ごとに違う。MySQL の系統の製品に付いたものだけを読む。
        $scores = [Collections.Generic.List[object]]::new()
        foreach ($entry in (Get-CWJsonValue $vulnerability 'scores' List $where -Optional -Minimum 1)) {
            $entry = Get-CWJsonObject $entry ($where + ': scores の項目')
            $applies = $false
            foreach ($productId in (Get-CWJsonValue $entry 'products' List ($where + ': scores の項目') -Minimum 1)) {
                [void](Get-CWCsafProduct -Products $products -Id $productId -Where ($where + ': scores の products'))
                if ($mysql.ContainsKey([string]$productId)) { $applies = $true }
            }
            if (-not $applies) { continue }
            foreach ($field in @($entry.Keys)) {
                $name = [string]$field
                if ($name -ceq 'products') { continue }
                # これを書いた時点の CSAF に無かった採点に、重大のスコアが入っているかもしれない。
                if ($script:CWCsafScoreFields -cnotcontains $name) { throw ($where + ': MySQL の scores に、知らない採点の項目があります: ' + $name) }
                $data = Get-CWJsonValue $entry $name Object ($where + ': scores の項目')
                $version = Get-CWJsonValue $data 'version' Text ($where + ': scores の ' + $name)
                if (-not $version) { throw ($where + ': scores の ' + $name + ' に、版がありません。') }
                $scores.Add([ordered]@{ Scorer = 'Oracle'; Version = $version; Score = (ConvertTo-CWScore $data['baseScore'] ($where + ': scores の ' + $name + ' baseScore')) })
            }
        }
        if ($rows.Count -eq 0 -and $scores.Count -eq 0) { continue }
        $cve = Get-CWJsonValue $vulnerability 'cve' Text ($where + ': MySQL の vulnerabilities の項目')
        if ($cve -cnotmatch $script:CWCvePattern) { throw ($where + ': MySQL の項目の cve が、CVE の ID ではありません: ' + $cve) }
        if ($records.Contains($cve)) { throw ($where + ': ' + $cve + ' が2回あります。') }
        $observation = New-CWObservation
        $observation.Published = $released
        $observation.Url = $link
        $observation.Scores = $scores.ToArray()
        $observation.Rows = $rows.ToArray()
        $first = $null
        foreach ($note in (Get-CWJsonValue $vulnerability 'notes' List ($where + ': ' + $cve) -Optional -Minimum 1)) {
            $note = Get-CWJsonObject $note ($where + ': ' + $cve + ' の notes の項目')
            if ((Get-CWJsonValue $note 'category' Text ($where + ': ' + $cve + ' の notes の項目')) -cne 'description') { continue }
            $text = Get-CWJsonValue $note 'text' Text ($where + ': ' + $cve + ' の notes の項目')
            if (-not $text) { continue }
            if ($null -eq $first) { $first = $text }
            # 説明は製品ごとに書かれている。MySQL のものを選ぶ。
            if ($text.IndexOf('MySQL', [StringComparison]::OrdinalIgnoreCase) -ge 0) { $observation.Description = $text; break }
        }
        if ($null -eq $observation.Description) { $observation.Description = $first }
        $records[$cve] = $observation
    }
    return [ordered]@{ Id = $id; Released = $released; Current = $current; MySqlProducts = $mysql.Count; Records = $records }
}

function Merge-CWOracleDocuments {
    # その回に取ったすべての文書（ConvertFrom-CWOracleCsaf の結果）の記載を、CVE ごとに合わせる
    # （7.1）。行とスコアはすべての文書のもの、公開日はいちばん古い文書の日、リンクと説明文は
    # いちばん新しい文書のもの。どの文書にも MySQL の系統の製品が無ければ、系統の名前が
    # 変わったとみなして例外を投げる（10章）。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Documents)
    $total = 0
    $keys = [string[]]::new($Documents.Length)
    for ($i = 0; $i -lt $Documents.Length; $i++) {
        $total += [int]$Documents[$i].MySqlProducts
        $time = ConvertTo-CWOracleTime ([string]$Documents[$i].Current) 'Oracle の文書の current_release_date'
        # 新しい文書を先にする。同じ日時なら、ID の順。
        $keys[$i] = ([long]::MaxValue - $time.UtcTicks).ToString('D19', $script:CWObservationInvariant) + '|' + [string]$Documents[$i].Id
    }
    if ($total -eq 0) { throw ('Oracle の ' + $Documents.Length + ' つの文書のどれにも、MySQL の系統の製品がありません。') }
    $sorted = [object[]]$Documents.Clone()
    # 型を変えないと、PowerShell は、キーだけを並べて項目を並べないオーバーロードを選ぶ。
    [Array]::Sort([Array]$keys, [Array]$sorted, [Collections.IComparer][StringComparer]::Ordinal)
    $records = [ordered]@{}
    $seen = @{}
    foreach ($document in $sorted) {
        foreach ($cve in $document.Records.Keys) {
            $content = $document.Records[$cve]
            if (-not $records.Contains($cve)) {
                $records[$cve] = New-CWObservation
                $records[$cve].Published = $content.Published
                $records[$cve].Url = $content.Url
                $seen[$cve] = [Collections.Generic.HashSet[string]]::new()
                $records[$cve].Scores = [Collections.Generic.List[object]]::new()
                $records[$cve].Rows = [Collections.Generic.List[object]]::new()
            }
            $merged = $records[$cve]
            if ($null -eq $merged.Description -and $content.Description) { $merged.Description = $content.Description }
            $published = ConvertTo-CWOracleTime ([string]$content.Published) 'Oracle の文書の initial_release_date'
            if ($published -lt (ConvertTo-CWOracleTime ([string]$merged.Published) 'Oracle の文書の initial_release_date')) { $merged.Published = $content.Published }
            foreach ($row in $content.Rows) { if ($seen[$cve].Add('R|' + $row.Name + '|' + $row.Status)) { $merged.Rows.Add($row) } }
            foreach ($score in $content.Scores) {
                $text = 'S|' + $score.Version + '|' + ([decimal]$score.Score).ToString($script:CWObservationInvariant)
                if ($seen[$cve].Add($text)) { $merged.Scores.Add($score) }
            }
        }
    }
    foreach ($cve in @($records.Keys)) {
        $records[$cve].Scores = $records[$cve].Scores.ToArray()
        $records[$cve].Rows = $records[$cve].Rows.ToArray()
    }
    return $records
}
