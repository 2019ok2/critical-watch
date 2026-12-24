# NVD（docs/design.md 7.1）: CVE API 2.0 の、変更された CVE の1ページを読む。
# 取得する URL: https://services.nvd.nist.gov/rest/json/cves/2.0
# 観測にするのは、個別に入れたソフトの名前（設定の Software）に当たった CVE だけ。名前は、
# 届け出た組織が書いた製品（affected）と、NVD が脆弱とした CPE の、開発元と製品の部分に当てる。
# どちらも無い記録は、説明文に当てる（7.1 の「個別に入れたソフト」）。
# src/Store.ps1（JSON）、src/Observations.ps1、src/Names.ps1 が要る。

$script:CWNvdUrl = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
$script:CWNvdPageSize = 2000
# NVD が返す CVSS の採点を、項目の名前で並べる。SSVC などのほかの採点は、CVSS のスコアではない。
$script:CWNvdCvssFields = @('cvssMetricV2', 'cvssMetricV30', 'cvssMetricV31', 'cvssMetricV40')
$script:CWNvdScorerNames = @{ 'nvd@nist.gov' = 'NVD' }

function Get-CWNvdUrl {
    # Start から End までに変更された CVE の、StartIndex 件目からの1ページ。
    param([Parameter(Mandatory = $true)][DateTimeOffset]$Start, [Parameter(Mandatory = $true)][DateTimeOffset]$End, [Parameter(Mandatory = $true)][ValidateRange(0, [int]::MaxValue)][int]$StartIndex)
    $format = 'yyyy-MM-ddTHH:mm:ss.fffZ'
    $from = [Uri]::EscapeDataString($Start.UtcDateTime.ToString($format, $script:CWObservationInvariant))
    $to = [Uri]::EscapeDataString($End.UtcDateTime.ToString($format, $script:CWObservationInvariant))
    return $script:CWNvdUrl + '?lastModStartDate=' + $from + '&lastModEndDate=' + $to + '&startIndex=' + $StartIndex + '&resultsPerPage=' + $script:CWNvdPageSize
}

function Get-CWNvdScope {
    # CPE の照合が指す版の範囲（">= 2.4.0, < 2.4.63"）。範囲の記載が無ければ $null。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Match, [Parameter(Mandatory = $true)][string]$Where)
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($field in @(@('versionStartIncluding', '>= '), @('versionStartExcluding', '> '), @('versionEndIncluding', '<= '), @('versionEndExcluding', '< '))) {
        $value = Get-CWJsonValue $Match $field[0] Text $Where -Optional
        if ($value) { $parts.Add($field[1] + $value) }
    }
    if ($parts.Count -eq 0) { return $null }
    return ($parts.ToArray() -join ', ')
}

function Get-CWNvdVersions {
    # 届け出た組織が書いた版の記載（versions）を、1つの文にする（">= 6.0.0, <= 6.0.46; 7.0.0"）。
    # 記載が無ければ $null。影響ありでない状態（unaffected など）は、語を添える。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Product, [Parameter(Mandatory = $true)][string]$Where)
    $versions = Get-CWJsonValue $Product 'versions' List $Where -Optional
    if ($null -eq $versions) { return $null }
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($entry in $versions) {
        $entry = Get-CWJsonObject $entry ($Where + ': versions の項目')
        $from = Get-CWJsonValue $entry 'version' Text ($Where + ': versions の項目') -Optional
        $below = Get-CWJsonValue $entry 'lessThan' Text ($Where + ': versions の項目') -Optional
        $upTo = Get-CWJsonValue $entry 'lessThanOrEqual' Text ($Where + ': versions の項目') -Optional
        $status = Get-CWJsonValue $entry 'status' Text ($Where + ': versions の項目') -Optional
        $text = ''
        if ($below -or $upTo) {
            $ends = [Collections.Generic.List[string]]::new()
            # 始めが 0 や * の範囲は、上の端だけを書く。
            if ($from -and @('0', '*') -cnotcontains $from) { $ends.Add('>= ' + $from) }
            if ($below) { $ends.Add('< ' + $below) }
            if ($upTo) { $ends.Add('<= ' + $upTo) }
            $text = $ends.ToArray() -join ', '
        }
        elseif ($from) { $text = $from }
        if (-not $text) { continue }
        if ($status -and $status -cne 'affected') { $text += '（' + $status + '）' }
        if (-not $parts.Contains($text)) { $parts.Add($text) }
    }
    if ($parts.Count -eq 0) { return $null }
    return ($parts.ToArray() -join '; ')
}

function Get-CWNvdNames {
    # CVE の記録の、名前を当てる文（そろえたもの）の一覧。届け出た組織が書いた製品と、NVD が脆弱
    # とした CPE の、開発元と製品の部分。どちらも無ければ、英語の説明文。採点などのほかの項目は
    # 読まない。たどる項目の形が想定と違えば、例外を投げる（呼び出し側が、記録の文の全体に当てる）。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Cve)
    $names = [Collections.Generic.List[string]]::new()
    $where = 'NVD の CVE'
    foreach ($source in (Get-CWJsonValue $Cve 'affected' List $where -Optional)) {
        $source = Get-CWJsonObject $source ($where + ': affected の項目')
        foreach ($product in (Get-CWJsonValue $source 'affectedData' List ($where + ': affected の項目') -Optional)) {
            $product = Get-CWJsonObject $product ($where + ': affectedData の項目')
            $text = ''
            foreach ($field in @('vendor', 'product', 'packageName')) {
                $value = Get-CWJsonValue $product $field Text ($where + ': affectedData の項目') -Optional
                if ($value) { $text += ' ' + $value }
            }
            $text = ConvertTo-CWNameWords $text
            if ($text) { $names.Add($text) }
        }
    }
    foreach ($configuration in (Get-CWJsonValue $Cve 'configurations' List $where -Optional)) {
        $configuration = Get-CWJsonObject $configuration ($where + ': configurations の項目')
        foreach ($node in (Get-CWJsonValue $configuration 'nodes' List ($where + ': configurations の項目') -Optional)) {
            $node = Get-CWJsonObject $node ($where + ': nodes の項目')
            foreach ($match in (Get-CWJsonValue $node 'cpeMatch' List ($where + ': nodes の項目'))) {
                $match = Get-CWJsonObject $match ($where + ': cpeMatch の項目')
                if (-not (Get-CWJsonValue $match 'vulnerable' Flag ($where + ': cpeMatch の項目'))) { continue }
                $cpe = Get-CWCpeNames (Get-CWJsonValue $match 'criteria' Text ($where + ': cpeMatch の項目'))
                if ($null -eq $cpe) { continue }
                $text = ConvertTo-CWNameWords ($cpe.Vendor + ' ' + $cpe.Product)
                if ($text) { $names.Add($text) }
            }
        }
    }
    if ($names.Count -eq 0) {
        foreach ($description in (Get-CWJsonValue $Cve 'descriptions' List $where)) {
            $description = Get-CWJsonObject $description ($where + ': descriptions の項目')
            if ((Get-CWJsonValue $description 'lang' Text ($where + ': descriptions の項目')) -cne 'en') { continue }
            $text = ConvertTo-CWNameWords (Get-CWJsonValue $description 'value' Text ($where + ': descriptions の項目'))
            if ($text) { $names.Add($text) }
        }
    }
    return , $names.ToArray()
}

function Test-CWNvdNames {
    # Names（そろえた文の一覧）のどれかに、Phrases（そろえたソフトの名前）のどれかが当たるか。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Names, [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Phrases)
    foreach ($name in $Names) { foreach ($phrase in $Phrases) { if (Test-CWNamePhrase -Words $name -Phrase $phrase) { return $true } } }
    return $false
}

function ConvertFrom-CWNvdCve {
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Cve)
    $key = Get-CWJsonValue $Cve 'id' Text 'NVD の CVE'
    if ($key -cnotmatch $script:CWCvePattern) { throw ('NVD が、CVE の ID でない記録を返しました: ' + $key) }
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
        $scores = [Collections.Generic.List[object]]::new()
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
    # 行は2種類。届け出た組織が書いた製品（affected）と、NVD が脆弱とした CPE（configurations）。
    # どちらも無い応答は、製品について何も記載していない。その理由は応答に書かれていない。
    # まだ分析されていない CVE も、Deferred や Rejected の CVE も、この形で来る（7.1）。
    $rows = [Collections.Generic.List[object]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new()
    $stated = $false
    $affected = Get-CWJsonValue $Cve 'affected' List $where -Optional
    if ($null -ne $affected) {
        foreach ($source in $affected) {
            $source = Get-CWJsonObject $source ($where + ': affected の項目')
            foreach ($product in (Get-CWJsonValue $source 'affectedData' List ($where + ': affected の項目') -Optional)) {
                $product = Get-CWJsonObject $product ($where + ': affectedData の項目')
                $parts = [Collections.Generic.List[string]]::new()
                $item = $null
                foreach ($field in @('vendor', 'product', 'packageName')) {
                    $value = Get-CWJsonValue $product $field Text ($where + ': affectedData の項目') -Optional
                    if (-not $value -or -not $value.Trim()) { continue }
                    $parts.Add($value.Trim())
                    # 除くときの名前は、製品名。開発元の名前は付けない（7.1）。
                    if ($field -cne 'vendor' -and $null -eq $item) { $item = $value.Trim() }
                }
                if ($null -eq $item) { continue }
                $stated = $true
                $name = $parts.ToArray() -join ' '
                $scope = Get-CWNvdVersions $product ($where + ': affectedData の項目')
                if ($seen.Add($name + '|' + [string]$scope)) { $rows.Add([ordered]@{ Name = $name; Item = $item; Scope = $scope; Status = 'Affected' }) }
            }
        }
    }
    $configurations = Get-CWJsonValue $Cve 'configurations' List $where -Optional
    $observation.Rows = $null
    if ($null -ne $configurations) {
        # nodes の無い項目は、製品について何も記載していない。仕様では必須だが、実際の応答に
        # 中身の無い項目（{}）がある（7.1）。nodes のある項目が1つも無ければ、記載なし。
        if ($configurations.Count -eq 0) { $stated = $true }
        foreach ($configuration in $configurations) {
            $configuration = Get-CWJsonObject $configuration ($where + ': configurations の項目')
            $nodes = Get-CWJsonValue $configuration 'nodes' List ($where + ': configurations の項目') -Optional
            if ($null -eq $nodes) { continue }
            $stated = $true
            foreach ($node in $nodes) {
                $node = Get-CWJsonObject $node ($where + ': nodes の項目')
                foreach ($match in (Get-CWJsonValue $node 'cpeMatch' List ($where + ': nodes の項目'))) {
                    $match = Get-CWJsonObject $match ($where + ': cpeMatch の項目')
                    $vulnerable = Get-CWJsonValue $match 'vulnerable' Flag ($where + ': cpeMatch の項目')
                    $name = Get-CWJsonValue $match 'criteria' Text ($where + ': cpeMatch の項目')
                    $scope = Get-CWNvdScope $match ($where + ': cpeMatch の項目')
                    # 影響を受けると記載された CPE だけを使う。ほかの CPE は、動く環境を示している（5.2）。
                    if (-not $vulnerable) { continue }
                    $item = $null
                    $cpe = Get-CWCpeNames $name
                    if ($null -ne $cpe) { $item = $cpe.Product }
                    if ($seen.Add($name + '|' + [string]$scope)) { $rows.Add([ordered]@{ Name = $name; Item = $item; Scope = $scope; Status = 'Affected' }) }
                }
            }
        }
    }
    if ($stated) { $observation.Rows = $rows.ToArray() }
    return $observation
}

function ConvertFrom-CWNvdPage {
    # NVD CVE API 2.0 の1ページ: @{ Total; Start; Count = ページの項目の数; Records = CVE -> 観測;
    # Unread = 読めない記録 }。Names は、個別に入れたソフトの名前。観測にするのは、どれかの名前に
    # 当たった CVE だけ（7.1）。項目は1つずつ読む。まず、名前を当てる項目だけを読み、当たった
    # 記録だけを、すべての項目を確かめて読む。読めない記録（Unread）にするのは、名前に当たった
    # ものだけ。名前を当てる項目の形が想定と違う記録は、記録の文の全体に名前を当て、当たれば
    # 読めない記録にする。関係の無い CVE の形の崩れで、NVD の続きの位置を止めないため。
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Names)
    $page = Get-CWJsonObject (ConvertFrom-CWJson -Text $Text) 'NVD の応答'
    $items = Get-CWJsonValue $page 'vulnerabilities' List 'NVD の応答'
    $total = Get-CWJsonValue $page 'totalResults' Count 'NVD の応答'
    $start = Get-CWJsonValue $page 'startIndex' Count 'NVD の応答'
    $phrases = [Collections.Generic.List[string]]::new()
    foreach ($name in $Names) { $phrase = ConvertTo-CWNameWords $name; if ($phrase -and -not $phrases.Contains($phrase)) { $phrases.Add($phrase) } }
    $phrases = $phrases.ToArray()
    $records = [ordered]@{}
    $unread = [Collections.Generic.List[object]]::new()
    foreach ($item in $items) {
        $key = $null
        $cve = $null
        $hit = $false
        try {
            $item = Get-CWJsonObject $item 'NVD の vulnerabilities の項目'
            $cve = Get-CWJsonValue $item 'cve' Object 'NVD の vulnerabilities の項目'
            $id = Get-CWJsonValue $cve 'id' Text 'NVD の CVE'
            if ($id -cmatch $script:CWCvePattern) { $key = $id }
            $hit = Test-CWNvdNames -Names (Get-CWNvdNames $cve) -Phrases $phrases
        }
        catch {
            # 名前を当てる項目を読めない。記録の文のどこかに名前が当たるときだけ、読めない記録にする。
            if (Test-CWNvdNames -Names @((ConvertTo-CWNameWords (ConvertTo-CWJson $item))) -Phrases $phrases) { $unread.Add((New-CWUnread $key $_.Exception.Message)) }
            continue
        }
        if (-not $hit) { continue }
        try {
            $observation = ConvertFrom-CWNvdCve $cve
            if ($records.Contains($key)) { throw ('NVD が、1ページに ' + $key + ' を2回返しました。') }
            $records[$key] = $observation
        }
        catch { $unread.Add((New-CWUnread $key $_.Exception.Message)) }
    }
    Remove-CWUnreadRecords $records $unread.ToArray()
    return [ordered]@{ Total = [int]$total; Start = [int]$start; Count = $items.Count; Records = $records; Unread = $unread.ToArray() }
}
