# 観測（docs/design.md 7.1 の「取得元の応答から観測を作る」）: 取得元の応答1つを、
# 判定（src/Judge.ps1）が読む形の観測（キー -> 観測）に変える。
# ファイルもネットワークも読まない。収集が、受け取った文字列を渡す。応答が想定した形で
# なければ例外を投げ、その回の取得元を失敗にする（5.6）。重大の根拠を黙って落とさない。
# 読む項目は、取得元が公開している仕様に照らして確かめる。必須の項目が無いときと null は
# 失敗にする。省略できる項目が無いときは「記載なし」とし、観測の Scores か Rows を $null に
# する（判定は、その取得元が前に記載したものを保つ。5.2）。
# src/Store.ps1（JSON）が要る。

$script:CWObservationInvariant = [Globalization.CultureInfo]::InvariantCulture
# NVD が返す CVSS の採点を、項目の名前で並べる。SSVC などのほかの採点は、CVSS のスコアではない。
$script:CWNvdCvssFields = @('cvssMetricV2', 'cvssMetricV30', 'cvssMetricV31', 'cvssMetricV40')
$script:CWNvdScorerNames = @{ 'nvd@nist.gov' = 'NVD' }
$script:CWRedHatLevels = @{ critical = 'Critical'; important = 'Important'; moderate = 'Moderate'; low = 'Low' }

function New-CWObservation {
    # 応答に記載の無い Scores と Rows は $null にする。
    return [ordered]@{ Published = $null; Description = $null; Url = $null; Scores = @(); Ratings = @(); KevAdded = $null; Rejected = $false; Rows = @() }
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

function Get-CWNvdScope {
    # CPE の照合が指す版の範囲（">= 2.4.0, < 2.4.63"）。範囲の記載が無ければ $null。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Match, [Parameter(Mandatory = $true)][string]$Where)
    $parts = New-Object 'Collections.Generic.List[string]'
    foreach ($field in @(@('versionStartIncluding', '>= '), @('versionStartExcluding', '> '), @('versionEndIncluding', '<= '), @('versionEndExcluding', '< '))) {
        $value = Get-CWJsonValue $Match $field[0] Text $Where -Optional
        if ($value) { $parts.Add($field[1] + $value) }
    }
    if ($parts.Count -eq 0) { return $null }
    return ($parts.ToArray() -join ', ')
}

function ConvertFrom-CWNvdCve {
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Cve)
    $key = Get-CWJsonValue $Cve 'id' Text 'NVD の CVE'
    if ($key -cnotmatch '^CVE-[0-9]{4}-[0-9]{4,}$') { throw ('NVD が、CVE の ID でない記録を返しました: ' + $key) }
    $where = 'NVD の ' + $key
    $observation = New-CWObservation
    $observation.Published = Get-CWJsonValue $Cve 'published' Text $where
    if (-not $observation.Published) { throw ($where + ': published が空です。') }
    $observation.Rejected = ((Get-CWJsonValue $Cve 'vulnStatus' Text $where -Optional) -ceq 'Rejected')
    foreach ($description in (Get-CWJsonValue $Cve 'descriptions' List $where -Minimum 1)) {
        $description = Get-CWJsonObject $description ($where + ': descriptions の項目')
        $lang = Get-CWJsonValue $description 'lang' Text ($where + ': descriptions の項目')
        $value = Get-CWJsonValue $description 'value' Text ($where + ': descriptions の項目')
        if ($null -eq $observation.Description -and $lang -ceq 'en' -and $value) { $observation.Description = $value }
    }
    # metrics が無い応答は、スコアについて何も記載していない。CVE にスコアが無いという意味ではない（7.1）。
    $metrics = Get-CWJsonValue $Cve 'metrics' Object $where -Optional
    $observation.Scores = $null
    if ($null -ne $metrics) {
        foreach ($field in @($metrics.Keys)) {
            $name = [string]$field
            if ($script:CWNvdCvssFields -ccontains $name) { continue }
            # これを書いた時点の NVD に無かった CVSS の項目に、重大のスコアが入っているかもしれない。
            if ($name.StartsWith('cvssMetric', [StringComparison]::Ordinal)) { throw ('NVD が返した ' + $key + ' に、知らない CVSS の項目があります: ' + $name) }
        }
        $scores = New-Object 'Collections.Generic.List[object]'
        # その版の項目が無い: その版のスコアは無い。
        foreach ($field in $script:CWNvdCvssFields) {
            foreach ($metric in (Get-CWJsonValue $metrics $field List ($where + ': metrics') -Optional)) {
                $metric = Get-CWJsonObject $metric ($where + ': ' + $field)
                $source = Get-CWJsonValue $metric 'source' Text ($where + ': ' + $field)
                $data = Get-CWJsonValue $metric 'cvssData' Object ($where + ': ' + $field)
                $version = Get-CWJsonValue $data 'version' Text ($where + ': ' + $field + ' cvssData')
                if (-not $version) { throw ('NVD が返した ' + $key + ' に、版の無い CVSS のスコアがあります。') }
                $scorer = $source
                if ($script:CWNvdScorerNames.ContainsKey($source)) { $scorer = $script:CWNvdScorerNames[$source] }
                $scores.Add([ordered]@{ Scorer = $scorer; Version = $version; Score = (ConvertTo-CWScore $data['baseScore'] ($where + ': ' + $field + ' baseScore')) })
            }
        }
        $observation.Scores = $scores.ToArray()
    }
    # configurations が無い応答は、製品について何も記載していない。その理由は応答に書かれていない。
    # まだ分析されていない CVE も、Deferred や Rejected の CVE も、この形で来る（7.1）。
    $configurations = Get-CWJsonValue $Cve 'configurations' List $where -Optional
    $observation.Rows = $null
    if ($null -ne $configurations) {
        $rows = New-Object 'Collections.Generic.List[object]'
        $seen = New-Object 'Collections.Generic.HashSet[string]'
        foreach ($configuration in $configurations) {
            $configuration = Get-CWJsonObject $configuration ($where + ': configurations の項目')
            foreach ($node in (Get-CWJsonValue $configuration 'nodes' List ($where + ': configurations の項目'))) {
                $node = Get-CWJsonObject $node ($where + ': nodes の項目')
                foreach ($match in (Get-CWJsonValue $node 'cpeMatch' List ($where + ': nodes の項目'))) {
                    $match = Get-CWJsonObject $match ($where + ': cpeMatch の項目')
                    $vulnerable = Get-CWJsonValue $match 'vulnerable' Flag ($where + ': cpeMatch の項目')
                    $name = Get-CWJsonValue $match 'criteria' Text ($where + ': cpeMatch の項目')
                    $scope = Get-CWNvdScope $match ($where + ': cpeMatch の項目')
                    # 影響を受けると記載された CPE だけを使う。ほかの CPE は、動く環境を示している（5.2）。
                    if (-not $vulnerable) { continue }
                    if ($seen.Add($name + '|' + [string]$scope)) { $rows.Add([ordered]@{ Name = $name; Scope = $scope; Status = 'Affected' }) }
                }
            }
        }
        $observation.Rows = $rows.ToArray()
    }
    return $observation
}

function ConvertFrom-CWNvdPage {
    # NVD CVE API 2.0 の1ページ: @{ Total; Start; Records = CVE -> 観測 }。
    param([Parameter(Mandatory = $true)][string]$Text)
    $page = Get-CWJsonObject (ConvertFrom-CWJson -Text $Text) 'NVD の応答'
    $items = Get-CWJsonValue $page 'vulnerabilities' List 'NVD の応答'
    $total = Get-CWJsonValue $page 'totalResults' Count 'NVD の応答'
    $start = Get-CWJsonValue $page 'startIndex' Count 'NVD の応答'
    $records = [ordered]@{}
    foreach ($item in $items) {
        $item = Get-CWJsonObject $item 'NVD の vulnerabilities の項目'
        $observation = ConvertFrom-CWNvdCve (Get-CWJsonValue $item 'cve' Object 'NVD の vulnerabilities の項目')
        $key = [string]$item['cve']['id']
        if ($records.Contains($key)) { throw ('NVD が、1ページに ' + $key + ' を2回返しました。') }
        $records[$key] = $observation
    }
    return [ordered]@{ Total = [int]$total; Start = [int]$start; Records = $records }
}

function ConvertFrom-CWKevCatalog {
    # CISA KEV のカタログ全体: CVE -> 観測。一覧があるときだけ、空でもカタログとして扱う。
    # 空の一覧は、すべての掲載の終わりになる（5.3）。
    param([Parameter(Mandatory = $true)][string]$Text)
    $catalog = Get-CWJsonObject (ConvertFrom-CWJson -Text $Text) 'CISA KEV のカタログ'
    $items = Get-CWJsonValue $catalog 'vulnerabilities' List 'CISA KEV のカタログ'
    $count = Get-CWJsonValue $catalog 'count' Count 'CISA KEV のカタログ'
    if ($count -ne $items.Count) { throw ('CISA KEV のカタログは ' + $count + ' 件と書いているのに、' + $items.Count + ' 件あります。') }
    $records = [ordered]@{}
    foreach ($item in $items) {
        $item = Get-CWJsonObject $item 'CISA KEV の項目'
        $key = Get-CWJsonValue $item 'cveID' Text 'CISA KEV の項目'
        if ($key -cnotmatch '^CVE-[0-9]{4}-[0-9]{4,}$') { throw ('CISA KEV に、CVE の ID でない項目があります: ' + $key) }
        $where = 'CISA KEV の ' + $key
        if ($records.Contains($key)) { throw ('CISA KEV に ' + $key + ' が2回載っています。') }
        $added = Get-CWJsonValue $item 'dateAdded' Text $where
        if (-not $added) { throw ($where + ': dateAdded が空です。') }
        $name = (Get-CWJsonValue $item 'vendorProject' Text $where) + ' ' + (Get-CWJsonValue $item 'product' Text $where)
        $description = Get-CWJsonValue $item 'shortDescription' Text $where
        $observation = New-CWObservation
        $observation.KevAdded = $added
        if ($description) { $observation.Description = $description }
        $observation.Rows = @([ordered]@{ Name = $name.Trim(); Scope = $null; Status = 'Affected' })
        $records[$key] = $observation
    }
    return $records
}

function ConvertFrom-CWRedHatListPage {
    # Red Hat の CVE 一覧の1ページ（isCompressed=false）: @{ End = 空のページか;
    # Records = CVE -> 観測 }。一覧には製品の記載が無いので、Rows は $null にし、CVE ごとの
    # 照会で得た行を保つ（7.1）。どの項目が省略や null になりうるかの仕様を、Red Hat は
    # 公開していない。そのため、必須は一覧そのものだけにする。項目が無いときと null のときは、
    # 値が無いとする。
    param([Parameter(Mandatory = $true)][string]$Text)
    $value = ConvertFrom-CWJson -Text $Text
    # 一覧は、JSON の文字列の中に、JSON の文字列として入っている。その層を一度だけ開く。
    if ($value -is [string]) { $value = ConvertFrom-CWJson -Text $value }
    # 空の一覧だけがページの終わりを示す。null で終えると、終わるのが早すぎる（7.1）。
    if ($null -eq $value) { throw 'Red Hat の CVE 一覧が null です。' }
    $items = Get-CWJsonList $value 'Red Hat の CVE 一覧'
    $records = [ordered]@{}
    foreach ($item in $items) {
        $item = Get-CWJsonObject $item 'Red Hat の CVE 一覧の項目'
        $key = [string]$item['CVE']
        if ($key -cnotmatch '^CVE-[0-9]{4}-[0-9]{4,}$') { throw ('Red Hat の CVE 一覧に、CVE の ID でない項目があります: ' + $key) }
        if ($records.Contains($key)) { throw ('Red Hat の CVE 一覧の1ページに、' + $key + ' が2回あります。') }
        $observation = New-CWObservation
        if ($item['public_date']) { $observation.Published = [string]$item['public_date'] }
        if ($item['bugzilla_description']) { $observation.Description = [string]$item['bugzilla_description'] }
        $severity = [string]$item['severity']
        if ($severity) {
            $level = $severity
            if ($script:CWRedHatLevels.ContainsKey($severity.ToLowerInvariant())) { $level = $script:CWRedHatLevels[$severity.ToLowerInvariant()] }
            $observation.Ratings = @([ordered]@{ Rater = 'Red Hat'; Level = $level })
        }
        $scores = New-Object 'Collections.Generic.List[object]'
        if ($null -ne $item['cvss3_score']) {
            # この項目は CVSS v3。3.0 か 3.1 かは、ベクトルの文字列が示す。
            $version = '3'
            if ([string]$item['cvss3_scoring_vector'] -cmatch '^CVSS:(3\.[0-9])/') { $version = $Matches[1] }
            $scores.Add([ordered]@{ Scorer = 'Red Hat'; Version = $version; Score = (ConvertTo-CWScore $item['cvss3_score'] ($key + ' cvss3_score')) })
        }
        if ($null -ne $item['cvss_score']) { $scores.Add([ordered]@{ Scorer = 'Red Hat'; Version = '2.0'; Score = (ConvertTo-CWScore $item['cvss_score'] ($key + ' cvss_score')) }) }
        $observation.Scores = $scores.ToArray()
        $observation.Rows = $null
        $records[$key] = $observation
    }
    return [ordered]@{ End = ($items.Count -eq 0); Records = $records }
}
