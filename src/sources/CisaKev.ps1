# CISA KEV（docs/design.md 7.1）: 悪用が確認された脆弱性のカタログ全体を読む。
# 取得する URL: https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json
# src/Store.ps1（JSON）と src/Observations.ps1 が要る。

$script:CWKevUrl = 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json'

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
        if ($key -cnotmatch $script:CWCvePattern) { throw ('CISA KEV に、CVE の ID でない項目があります: ' + $key) }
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
