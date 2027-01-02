# NVD（docs/design.md 7.1）: CVE API 2.0 の、変更された CVE の1ページと、すべての CVE が載っている年ごとのファイルを読む。
# 取得する URL: https://services.nvd.nist.gov/rest/json/cves/2.0（年ごとのファイルは、NvdScores.ps1）
# 観測にするのは、個別に入れたソフトの名前（設定の Software）に当たった CVE だけ。名前は、
# 届け出た組織が書いた製品（affected）と、NVD が脆弱とした CPE の、開発元と製品の部分に当てる。
# どちらも無い記録は、説明文に当てる（7.1 の「個別に入れたソフト」）。
# src/Store.ps1（JSON）、src/Observations.ps1、src/Names.ps1、src/Cvss4.ps1 が要る。

$script:CWNvdUrl = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
$script:CWNvdPageSize = 2000
# 1つの CVE の記録の始まりと、記録の後に続く区切り（次の記録の前の「,」か、一覧の終わりの「]}」）、応答の終わり。
$script:CWNvdRecordStart = [regex]::new('\{\s*"cve"\s*:\s*\{\s*"id"\s*:\s*"(CVE-[0-9]{4}-[0-9]{4,})"', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:CWNvdRecordEnd = [regex]::new('(?:,|\]\s*\})\s*$', [Text.RegularExpressions.RegexOptions]'CultureInvariant, RightToLeft')
$script:CWNvdTextEnd = [regex]::new('\]\s*\}\s*$', [Text.RegularExpressions.RegexOptions]'CultureInvariant, RightToLeft')
# 1つの CVE の記録の始まりから、その更新日時まで。かっこは通らない。記録の中の、開発元のコメントにも、同じ名前の日時があるため。
$script:CWNvdRecordTime = [regex]::new($script:CWNvdRecordStart.ToString() + '[^{}\[\]]*?"lastModified"\s*:\s*"([^"]+)"', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# NVD が返す CVSS の採点を、項目の名前で並べる。SSVC などのほかの採点は、CVSS のスコアではない。
$script:CWNvdCvssFields = @('cvssMetricV2', 'cvssMetricV30', 'cvssMetricV31', 'cvssMetricV40')
$script:CWNvdScorerNames = @{ 'nvd@nist.gov' = 'NVD' }
# 記録の文から、名前を当てる項目の値だけを取り出す。1つ目は、届け出た組織が書いた製品の、開発元と製品。2つ目は、NVD の CPE の、開発元と
# 製品の部分（Get-CWCpeNames と同じ分け方。1つ目のかっこは、脆弱とした CPE なら true。項目の並びが変わって、それが分からなくなっても、
# CPE は取り出せる）。動く環境の部分は、取り出さない。WordPress のプラグインの記録は、どれも、そこに wordpress と書いてある。
# 名前の中の「:」は、CPE では「\:」、JSON の文では「\\:」と書いてある。区切りの「:」と間違えると、名前が途中で切れる。
$script:CWNvdNameField = [regex]::new('"(vendor|product|packageName)"\s*:\s*"((?:[^"\\]|\\.)*)"', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:CWNvdCpeField = [regex]::new('(?:"vulnerable"\s*:\s*(true|false)\s*,\s*)?"criteria"\s*:\s*"cpe:2\.3:[^:"\\]*:((?:[^:"\\]|\\\\(?:\\.|[^\\"])|\\.)*:(?:[^:"\\]|\\\\(?:\\.|[^\\"])|\\.)*)', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# 製品名などが「当てはまるものが無い」と書かれたもの。書かれていないのと同じに扱う（7.1）。
$script:CWNvdNoName = [regex]::new('^\s*(?:n\\?/a)?\s*$', [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
# CPE の照合の、版の範囲の項目と、文にするときの記号。
$script:CWNvdScopeFields = [ordered]@{ versionStartIncluding = '>= '; versionStartExcluding = '> '; versionEndIncluding = '<= '; versionEndExcluding = '< ' }
# CPE の、製品の部分まで（cpe:2.3:a:apache:tomcat）-> @{ Item = 製品の部分; Words = 名前を当てる文 }。文字列だけで決まる値なので、使い回す。
# 1つの記録に、版だけが違う CPE が、何百も並ぶことがあるため。
$script:CWNvdCpes = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
$script:CWNvdCpeHead = [regex]::new('^cpe:2\.3:(?:[^:\\]|\\.)*:(?:[^:\\]|\\.)*:((?:[^:\\]|\\.)*)', [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')

function Get-CWNvdUrl {
    # Start から End までに変更された CVE の、StartIndex 件目からの1ページ。
    param([Parameter(Mandatory = $true)][DateTimeOffset]$Start, [Parameter(Mandatory = $true)][DateTimeOffset]$End, [Parameter(Mandatory = $true)][ValidateRange(0, [int]::MaxValue)][int]$StartIndex)
    $format = 'yyyy-MM-ddTHH:mm:ss.fffZ'
    $from = [Uri]::EscapeDataString($Start.UtcDateTime.ToString($format, $script:CWObservationInvariant))
    $to = [Uri]::EscapeDataString($End.UtcDateTime.ToString($format, $script:CWObservationInvariant))
    return $script:CWNvdUrl + '?lastModStartDate=' + $from + '&lastModEndDate=' + $to + '&startIndex=' + $StartIndex + '&resultsPerPage=' + $script:CWNvdPageSize
}

function Read-CWNvdTimes {
    # API の応答（Text。記録は Count 件）の、CVE の ID と更新日時を読む。Start は、求めた期間の始め。ID は、Ids に加える。
    # 更新日時は、世界時で、要求の期間と同じ書き方なので、文字のまま比べる。
    # 返すもの: @{ Old = 更新日時が、期間の始めより前の記録の数。変わる前の中身で返ったもの; Newest = いちばん新しい更新日時（記録が無ければ $null） }
    # （7.1 の「NVD のページの読み方」）。
    param(
        [Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][int]$Count, [Parameter(Mandatory = $true)][DateTimeOffset]$Start,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.Generic.HashSet[string]]$Ids
    )
    $found = $script:CWNvdRecordTime.Matches($Text)
    if ($found.Count -ne $Count) { throw ('NVD の応答に、更新日時を読めない記録があります（' + $Count + ' 件のうち、読めたのは ' + $found.Count + ' 件）。') }
    $from = $Start.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fff', $script:CWObservationInvariant)
    $old = 0
    $newest = ''
    foreach ($one in $found) {
        [void]$Ids.Add($one.Groups[1].Value)
        $time = $one.Groups[2].Value
        if ([string]::CompareOrdinal($time, $from) -lt 0) { $old++ }
        if ([string]::CompareOrdinal($time, $newest) -gt 0) { $newest = $time }
    }
    $last = $null
    if ($newest) { $last = ConvertFrom-CWTimeText $newest }
    return [ordered]@{ Old = $old; Newest = $last }
}

function Read-CWNvdRecords {
    # Reader の応答を、JSON として読まずに、CVE ごとの記録の文に分け、CVE の ID の一覧と、記録の文の一覧を、Each に渡す。
    # API の1ページと、すべての CVE が載っている年ごとのファイル（NvdScores.ps1）は、同じ書き方で、空白の入れ方だけが違う。
    # 少しずつ読むのは、年ごとのファイルが、広げると合わせて約3.2 GB あり、全体を読むと、メモリーが足りなくなるため。
    # 返すもの: @{ Total; Start; Count = 読んだ CVE の数; Created = 応答が作られた時刻の文 }。書き方が変わって読み落とした
    # ことに気づけるように、呼び出し側は、Count を、返るはずの件数と比べる。
    param([Parameter(Mandatory = $true)][IO.TextReader]$Reader, [Parameter(Mandatory = $true)][scriptblock]$Each)
    $head = $null
    $rest = ''
    $count = 0
    $buffer = [char[]]::new(8388608)
    while ($true) {
        $size = $Reader.ReadBlock($buffer, 0, $buffer.Length)
        $text = $rest + [string]::new($buffer, 0, $size)
        $found = $script:CWNvdRecordStart.Matches($text)
        if ($null -eq $head) {
            $top = $text
            if ($found.Count -gt 0) { $top = $text.Substring(0, $found[0].Index) }
            $head = @{}
            foreach ($name in @('totalResults', 'startIndex')) {
                $value = [regex]::Match($top, '"' + $name + '"\s*:\s*([0-9]+)')
                if (-not $value.Success) { throw ('NVD の応答に、' + $name + ' がありません。') }
                $head[$name] = [int]$value.Groups[1].Value
            }
            $head['timestamp'] = [regex]::Match($top, '"timestamp"\s*:\s*"([^"]+)"').Groups[1].Value
        }
        # 最後の1件は、続きが次に読む分にあるかもしれないので、残す。
        $ready = $found.Count
        if ($size -gt 0) { $ready = [Math]::Max(0, $ready - 1) }
        if ($ready -gt 0) {
            $ids = [string[]]::new($ready)
            $bodies = [string[]]::new($ready)
            for ($i = 0; $i -lt $ready; $i++) {
                $end = $text.Length
                if ($i + 1 -lt $found.Count) { $end = $found[$i + 1].Index }
                $ids[$i] = $found[$i].Groups[1].Value
                $bodies[$i] = $text.Substring($found[$i].Index, $end - $found[$i].Index)
            }
            & $Each $ids $bodies
            $count += $ready
        }
        if ($size -eq 0) {
            if (-not $script:CWNvdTextEnd.IsMatch($text)) { throw 'NVD の応答の終わりが、想定した形ではありません（途中で切れているか、書き方が変わりました）。' }
            break
        }
        $rest = $text
        if ($found.Count -gt 0) { $rest = $text.Substring($found[$found.Count - 1].Index) }
    }
    return [ordered]@{ Total = $head['totalResults']; Start = $head['startIndex']; Count = $count; Created = $head['timestamp'] }
}

function Get-CWNvdScope {
    # CPE の照合が指す版の範囲（">= 2.4.0, < 2.4.63"）。範囲の記載が無ければ $null。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Match, [Parameter(Mandatory = $true)][string]$Where)
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($field in $script:CWNvdScopeFields.Keys) {
        $value = Get-CWJsonValue $Match $field Text $Where -Optional
        if ($value) { $parts.Add($script:CWNvdScopeFields[$field] + $value) }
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

function Get-CWNvdProduct {
    # 届け出た組織が書いた1つの製品（affectedData の項目）の、開発元（Vendor）、除くときの名前（Item。製品名。無ければパッケージの名前）、
    # 名前を当てる文（Name。書いてあるものを、空白でつないだもの）。製品名もパッケージの名前も無ければ $null。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Product, [Parameter(Mandatory = $true)][string]$Where)
    $parts = [Collections.Generic.List[string]]::new()
    $found = [ordered]@{ Vendor = $null; Item = $null; Name = $null }
    foreach ($field in @('vendor', 'product', 'packageName')) {
        $value = Get-CWJsonValue $Product $field Text $Where -Optional
        if (-not $value -or -not $value.Trim() -or $script:CWNvdNoName.IsMatch($value)) { continue }
        $parts.Add($value.Trim())
        # 除くときの名前には、開発元の名前を付けない（7.1）。
        if ($field -ceq 'vendor') { $found.Vendor = $value.Trim() } elseif ($null -eq $found.Item) { $found.Item = $value.Trim() }
    }
    if ($null -eq $found.Item) { return $null }
    $found.Name = $parts.ToArray() -join ' '
    return $found
}

function Get-CWNvdCpe {
    # NVD が脆弱とした CPE（cpeMatch の項目）の、CWNvdCpes の値。脆弱としていないか、CPE の形でなければ $null。項目の形が想定と違えば、例外を投げる。
    param([AllowNull()]$Match, [Parameter(Mandatory = $true)][string]$Where)
    $Match = Get-CWJsonObject $Match ($Where + ': cpeMatch の項目')
    $vulnerable = Get-CWJsonValue $Match 'vulnerable' Flag ($Where + ': cpeMatch の項目')
    $name = Get-CWJsonValue $Match 'criteria' Text ($Where + ': cpeMatch の項目')
    $names = Get-CWCpeNames $name
    if (-not $vulnerable -or $null -eq $names) { return $null }
    $found = @{ Item = $names.Product; Words = (ConvertTo-CWNameWords ($names.Vendor + ' ' + $names.Product)) }
    $script:CWNvdCpes[$script:CWNvdCpeHead.Match($name).Value] = $found
    return $found
}

function Get-CWNvdNames {
    # CVE の記録の、名前を当てる文（そろえたもの）の一覧。届け出た組織が書いた製品と、NVD が脆弱
    # とした CPE の、開発元と製品の部分。どちらも無ければ、英語の説明文。採点などのほかの項目は
    # 読まない。たどる項目の形が想定と違えば、例外を投げる（呼び出し側が、記録の文の全体に当てる）。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Cve)
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $stated = $false
    $where = 'NVD の CVE'
    foreach ($source in (Get-CWJsonValue $Cve 'affected' List $where -Optional)) {
        $source = Get-CWJsonObject $source ($where + ': affected の項目')
        foreach ($product in (Get-CWJsonValue $source 'affectedData' List ($where + ': affected の項目') -Optional)) {
            $product = Get-CWNvdProduct (Get-CWJsonObject $product ($where + ': affectedData の項目')) ($where + ': affectedData の項目')
            if ($null -eq $product) { continue }
            $stated = $true
            [void]$names.Add((ConvertTo-CWNameWords $product.Name))
        }
    }
    foreach ($configuration in (Get-CWJsonValue $Cve 'configurations' List $where -Optional)) {
        $configuration = Get-CWJsonObject $configuration ($where + ': configurations の項目')
        foreach ($node in (Get-CWJsonValue $configuration 'nodes' List ($where + ': configurations の項目') -Optional)) {
            $node = Get-CWJsonObject $node ($where + ': nodes の項目')
            foreach ($match in (Get-CWJsonValue $node 'cpeMatch' List ($where + ': nodes の項目'))) {
                # 前に読んだ製品の CPE は、関数を呼ばずに読む。何百もの CPE の1つずつで呼ぶと、1件の記録に、1秒近くかかる。
                $cpe = $null
                if ($match -is [Collections.IDictionary] -and $match['vulnerable'] -is [bool] -and $match['criteria'] -is [string]) {
                    if (-not $match['vulnerable']) { continue }
                    [void]$script:CWNvdCpes.TryGetValue($script:CWNvdCpeHead.Match($match['criteria']).Value, [ref]$cpe)
                }
                if ($null -eq $cpe) { $cpe = Get-CWNvdCpe $match $where }
                if ($null -eq $cpe) { continue }
                $stated = $true
                [void]$names.Add($cpe.Words)
            }
        }
    }
    if (-not $stated) {
        foreach ($description in (Get-CWJsonValue $Cve 'descriptions' List $where)) {
            $description = Get-CWJsonObject $description ($where + ': descriptions の項目')
            if ((Get-CWJsonValue $description 'lang' Text ($where + ': descriptions の項目')) -cne 'en') { continue }
            [void]$names.Add((ConvertTo-CWNameWords (Get-CWJsonValue $description 'value' Text ($where + ': descriptions の項目'))))
        }
    }
    return , [Linq.Enumerable]::ToArray($names)
}

function Get-CWNvdStatement {
    # 届け出た組織が書いた版の記載を、判定が使う形にする: @{ Default = 既定の状態（defaultStatus。書いていなければ $null）;
    # Versions = versions の項目（版と状態だけを、そのまま）; Status = 影響なしとだけ書いてあれば NotAffected。ほかは Affected }。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Product, [Parameter(Mandatory = $true)][string]$Where)
    $default = Get-CWJsonValue $Product 'defaultStatus' Text $Where -Optional
    $clear = $default -ceq 'unaffected'
    $versions = [Collections.Generic.List[object]]::new()
    foreach ($entry in (Get-CWJsonValue $Product 'versions' List $Where -Optional)) {
        $entry = Get-CWJsonObject $entry ($Where + ': versions の項目')
        $kept = [ordered]@{}
        foreach ($field in @('version', 'lessThan', 'lessThanOrEqual', 'status')) { $value = Get-CWJsonValue $entry $field Text ($Where + ': versions の項目') -Optional; if ($value) { $kept[$field] = $value } }
        if ($kept['status'] -cne 'unaffected') { $clear = $false }
        $changes = [Collections.Generic.List[object]]::new()
        foreach ($change in (Get-CWJsonValue $entry 'changes' List ($Where + ': versions の項目') -Optional)) {
            $change = Get-CWJsonObject $change ($Where + ': changes の項目')
            $status = Get-CWJsonValue $change 'status' Text ($Where + ': changes の項目') -Optional
            if ($status -cne 'unaffected') { $clear = $false }
            $changes.Add([ordered]@{ at = (Get-CWJsonValue $change 'at' Text ($Where + ': changes の項目') -Optional); status = $status })
        }
        if ($changes.Count -gt 0) { $kept['changes'] = $changes.ToArray() }
        $versions.Add($kept)
    }
    $status = 'Affected'
    if ($clear) { $status = 'NotAffected' }
    return [ordered]@{ Default = $default; Versions = $versions.ToArray(); Status = $status }
}

function Test-CWNvdNames {
    # Names（そろえた文の一覧）のどれかに、Phrases（そろえたソフトの名前）のどれかが当たるか。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Names, [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Phrases)
    foreach ($name in $Names) { foreach ($phrase in $Phrases) { if (Test-CWNamePhrase -Words $name -Phrase $phrase) { return $true } } }
    return $false
}

function ConvertFrom-CWNvdCve {
    # 1つの CVE の記録を、観測にする。名前を当てる項目の形は、先に Get-CWNvdNames が確かめてある。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Cve)
    $key = Get-CWJsonValue $Cve 'id' Text 'NVD の CVE'
    if ($key -cnotmatch $script:CWCvePattern) { throw ('NVD が、CVE の ID でない記録を返しました: ' + $key) }
    $where = 'NVD の ' + $key
    $observation = New-CWObservation
    $observation.Published = Get-CWJsonValue $Cve 'published' Text $where
    if (-not $observation.Published) { throw ($where + ': published が空です。') }
    # 変更日。最近のものだけを知らせるかを、判定が決めるのに使う（7.1）。
    $observation['Modified'] = Get-CWJsonValue $Cve 'lastModified' Text $where
    if (-not $observation['Modified']) { throw ($where + ': lastModified が空です。') }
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
                $score = ConvertTo-CWScore $data['baseScore'] ($where + ': ' + $field + ' baseScore')
                if ($field -ceq 'cvssMetricV40') { $score = Get-CWCvss4Score -Vector (Get-CWJsonValue $data 'vectorString' Text ($where + ': ' + $field + ' cvssData')) -Score $score -Where $where }
                $scores.Add([ordered]@{ Scorer = $scorer; Version = $version; Score = $score })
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
                $named = Get-CWNvdProduct $product ($where + ': affectedData の項目')
                if ($null -eq $named) { continue }
                $stated = $true
                $scope = Get-CWNvdVersions $product ($where + ': affectedData の項目')
                $statement = Get-CWNvdStatement $product ($where + ': affectedData の項目')
                if ($seen.Add($named.Name + '|' + [string]$scope + '|' + [string]$statement.Default + '|' + $statement.Status)) {
                    $rows.Add([ordered]@{ Name = $named.Name; Item = $named.Item; Scope = $scope; Status = $statement.Status; Vendor = $named.Vendor; Default = $statement.Default; Versions = $statement.Versions })
                }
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
                    # 影響を受けると記載された CPE だけを使う。ほかの CPE は、動く環境を示している（5.2）。形は、Get-CWNvdNames が確かめた。
                    if (-not $match['vulnerable']) { continue }
                    $name = [string]$match['criteria']
                    $item = $null
                    $head = $script:CWNvdCpeHead.Match($name)
                    if ($head.Success) { $item = $head.Groups[1].Value.Replace('\', '') }
                    $scope = $null
                    foreach ($field in $script:CWNvdScopeFields.Keys) { if ($match.ContainsKey($field)) { $scope = Get-CWNvdScope $match ($where + ': cpeMatch の項目'); break } }
                    if ($seen.Add($name + '|' + [string]$scope)) { $rows.Add([ordered]@{ Name = $name; Item = $item; Scope = $scope; Status = 'Affected' }) }
                }
            }
        }
    }
    if ($stated) { $observation.Rows = $rows.ToArray() }
    return $observation
}

function New-CWNvdSearch {
    # 個別に入れたソフトの名前（Names）の探し方: @{ Phrases = 当てる名前（公開元が書くほかの名前も。Get-CWNamePhrases）; Words = 名前ごとの、
    # 語の探し方 }。別の名前を含む名前（docker engine と docker）は、短いほうに当たるものだけに当たるので、省く。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Names)
    $all = [Collections.Generic.List[string]]::new()
    foreach ($name in $Names) { foreach ($phrase in (Get-CWNamePhrases (ConvertTo-CWNameWords $name))) { if (-not $all.Contains($phrase)) { $all.Add($phrase) } } }
    $phrases = [Collections.Generic.List[string]]::new()
    foreach ($phrase in $all) {
        $covered = $false
        foreach ($other in $all) { if ($other -cne $phrase -and (Test-CWNamePhrase -Words $phrase -Phrase $other)) { $covered = $true } }
        if (-not $covered) { $phrases.Add($phrase) }
    }
    # JSON の文では、改行などが「\n」や「\u000a」と書かれるので、その後も、語の切れ目にする。文の始めも、語の切れ目（Test-CWNvdBody は、
    # 項目の値だけをつないだ文に当てるので、開発元の名前が、文の始めに来る）。
    $searches = [Collections.Generic.List[regex[]]]::new()
    foreach ($phrase in $phrases) {
        $searches.Add([regex[]]@(foreach ($word in $phrase.Split(' ')) {
                    [regex]::new($word + '(?<=(?:^|[^a-z0-9]|\\[bfnrt]|\\u[0-9a-f]{4})' + $word + ')[0-9]*(?![a-z0-9])', [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
                }))
    }
    return @{ Phrases = $phrases.ToArray(); Words = $searches.ToArray() }
}

function Test-CWNvdText {
    # 文に、どれかの名前の語が、すべて、語のまとまりとして入っているか。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text, [Parameter(Mandatory = $true)]$Search)
    foreach ($words in $Search.Words) {
        $all = $true
        foreach ($word in $words) { if (-not $word.IsMatch($Text)) { $all = $false; break } }
        if ($all) { return $true }
    }
    return $false
}

function Test-CWNvdBody {
    # 文のどこかに名前の語がある記録（Body）を、JSON として読む要があるか。名前に当たる記録を落とすことは無い: 当たる記録の、名前を
    # 当てる項目には、名前の語がすべて入っている。製品名も、脆弱とした CPE も書かれていない記録は、説明文に当てるので、必ず読む。
    # PHP や Git のような名前では、説明文や URL にだけ語がある記録が多く、すべてを読むと、時間がかかる。
    param([Parameter(Mandatory = $true)][string]$Body, [Parameter(Mandatory = $true)]$Search)
    $values = [Collections.Generic.List[string]]::new()
    $stated = $false
    foreach ($field in $script:CWNvdNameField.Matches($Body)) {
        $values.Add($field.Groups[2].Value)
        if ($field.Groups[1].Value -cne 'vendor' -and -not $script:CWNvdNoName.IsMatch($field.Groups[2].Value)) { $stated = $true }
    }
    foreach ($field in $script:CWNvdCpeField.Matches($Body)) { $values.Add($field.Groups[2].Value); if ($field.Groups[1].Value -ceq 'true') { $stated = $true } }
    return -not $stated -or (Test-CWNvdText ($values.ToArray() -join "`n") $Search)
}

function Read-CWNvdNamed {
    # Bodies（CVE ごとの記録の文）から、名前に当たる CVE の観測を作り、Found の Records（CVE -> 観測）と Unread（読めない記録。
    # ID と理由 -> 記録）に入れる。Ids にある CVE の、前に入れたものは、後から読んだほうに置き換える。
    # JSON として読むのは、文のどこかに名前の語がすべてあり、Test-CWNvdBody が選んだ記録だけ。Windows PowerShell 5.1 は JSON を
    # 読むのが遅く、API の1ページ（2,000件）のすべてを読むと、約17秒かかる。
    # 選んだ記録は、まず、名前を当てる項目だけを読み、当たった記録だけを、すべての項目を確かめて
    # 読む。読めない記録（Unread）にするのは、名前に当たったものだけ。名前を当てる項目の形が想定と
    # 違う記録は、記録の文の全体に名前を当て、当たれば読めない記録にする。関係の無い CVE の形の
    # 崩れで、NVD の続きの位置を止めないため。
    param([Parameter(Mandatory = $true)][string[]]$Ids, [Parameter(Mandatory = $true)][string[]]$Bodies, [Parameter(Mandatory = $true)]$Search, [Parameter(Mandatory = $true)]$Found)
    if ($Search.Phrases.Length -eq 0) { return }
    $records = $Found.Records
    foreach ($id in $Ids) { if ($records.Contains($id)) { $records.Remove($id) } }
    foreach ($place in @($Found.Unread.Keys)) { if ($Ids -ccontains [string]$Found.Unread[$place]['Key']) { $Found.Unread.Remove($place) } }
    # 語を探す所を、関数にしない。すべての CVE（約45万件）で動くと、関数を呼ぶだけで、1分ほどかかるため。
    $picked = [Collections.Generic.List[string]]::new()
    foreach ($body in $Bodies) {
        $near = $false
        foreach ($words in $Search.Words) {
            $near = $true
            foreach ($word in $words) { if (-not $word.IsMatch($body)) { $near = $false; break } }
            if ($near) { break }
        }
        if ($near -and (Test-CWNvdBody $body $Search)) { $picked.Add($script:CWNvdRecordEnd.Replace($body, '')) }
    }
    if ($picked.Count -eq 0) { return }
    $phrases = $Search.Phrases
    $unread = [Collections.Generic.List[object]]::new()
    foreach ($item in (ConvertFrom-CWJson -Text ('[' + ($picked.ToArray() -join ',') + ']'))) {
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
    foreach ($entry in $unread) { $Found.Unread[[string]$entry['Key'] + ' ' + [string]$entry['Detail']] = $entry }
}

function ConvertFrom-CWNvdPage {
    # NVD CVE API 2.0 の1ページ: @{ Total; Start; Count = ページの CVE の数; Records = CVE -> 観測;
    # Unread = 読めない記録 }。Names は、個別に入れたソフトの名前。観測にするのは、どれかの名前に当たった CVE だけ（7.1）。
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Names)
    $pageSearch = New-CWNvdSearch $Names
    $pageFound = @{ Records = [ordered]@{}; Unread = [ordered]@{} }
    $read = Read-CWNvdRecords -Reader ([IO.StringReader]::new($Text)) -Each { param([string[]]$Ids, [string[]]$Bodies) Read-CWNvdNamed -Ids $Ids -Bodies $Bodies -Search $pageSearch -Found $pageFound }
    return [ordered]@{ Total = $read.Total; Start = $read.Start; Count = $read.Count; Records = $pageFound.Records; Unread = [object[]]@($pageFound.Unread.Values) }
}
