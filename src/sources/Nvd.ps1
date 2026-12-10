# NVD（docs/design.md 7.1）: CVE API 2.0 の、変更された CVE の1ページを読む。
# 取得する URL: https://services.nvd.nist.gov/rest/json/cves/2.0
# src/Store.ps1（JSON）と src/Observations.ps1 が要る。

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
    # configurations が無い応答は、製品について何も記載していない。その理由は応答に書かれていない。
    # まだ分析されていない CVE も、Deferred や Rejected の CVE も、この形で来る（7.1）。
    $configurations = Get-CWJsonValue $Cve 'configurations' List $where -Optional
    $observation.Rows = $null
    if ($null -ne $configurations) {
        $rows = [Collections.Generic.List[object]]::new()
        $seen = [Collections.Generic.HashSet[string]]::new()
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
