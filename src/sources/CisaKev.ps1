# CISA KEV（docs/design.md 7.1）: 悪用が確認された脆弱性のカタログ全体を読む。
# 取得する URL: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
# CISA の公式サイトのファイル。GitHub の写しは、数時間から半日遅れるので、使わない（15章の実験 AE）。
# src/Store.ps1（JSON）と src/Observations.ps1 が要る。

$script:CWKevUrl = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'

function ConvertFrom-CWKevCatalog {
    # CISA KEV のカタログ全体: @{ Records = CVE -> 観測; Unread = 読めない記録 }。一覧があるとき
    # だけ、空でもカタログとして扱う。空の一覧は、すべての掲載の終わりになる（5.3）。項目は1つずつ
    # 読み、読めない項目は Unread に入れる。件数が合わないときも、どの CVE のものか分からない
    # 読めない記録が1件あるとして扱い、載っている項目は使う（7.1）。
    param([Parameter(Mandatory = $true)][string]$Text)
    $catalog = Get-CWJsonObject (ConvertFrom-CWJson -Text $Text) 'CISA KEV のカタログ'
    $items = Get-CWJsonValue $catalog 'vulnerabilities' List 'CISA KEV のカタログ'
    $count = Get-CWJsonValue $catalog 'count' Count 'CISA KEV のカタログ'
    $records = [ordered]@{}
    $unread = [Collections.Generic.List[object]]::new()
    if ($count -ne $items.Count) { $unread.Add((New-CWUnread $null ('CISA KEV のカタログは ' + $count + ' 件と書いているのに、' + $items.Count + ' 件あります。'))) }
    foreach ($item in $items) {
        $key = $null
        try {
            $item = Get-CWJsonObject $item 'CISA KEV の項目'
            $id = Get-CWJsonValue $item 'cveID' Text 'CISA KEV の項目'
            if ($id -cnotmatch $script:CWCvePattern) { throw ('CISA KEV に、CVE の ID でない項目があります: ' + $id) }
            $key = $id
            $where = 'CISA KEV の ' + $key
            if ($records.Contains($key)) { throw ('CISA KEV に ' + $key + ' が2回載っています。') }
            $added = Get-CWJsonValue $item 'dateAdded' Text $where
            if (-not $added) { throw ($where + ': dateAdded が空です。') }
            $product = (Get-CWJsonValue $item 'product' Text $where).Trim()
            $name = (Get-CWJsonValue $item 'vendorProject' Text $where) + ' ' + $product
            $description = Get-CWJsonValue $item 'shortDescription' Text $where
            $observation = New-CWObservation
            $observation.KevAdded = $added
            if ($description) { $observation.Description = $description }
            # 行の名前は、開発元の名前と製品名をつないだもの。除くときの名前は、製品名（7.1）。
            $observation.Rows = @([ordered]@{ Name = $name.Trim(); Item = $product; Scope = $null; Status = 'Affected' })
            $records[$key] = $observation
        }
        catch { $unread.Add((New-CWUnread $key $_.Exception.Message)) }
    }
    Remove-CWUnreadRecords $records $unread.ToArray()
    return [ordered]@{ Records = $records; Unread = $unread.ToArray() }
}
