# Red Hat の CVE の一覧（docs/design.md 7.1）: 条件で絞った一覧の1ページを読む。
# 取得する URL: https://access.redhat.com/hydra/rest/securitydata/cve.json
# src/Store.ps1（JSON）と src/Observations.ps1 が要る。

$script:CWRedHatListUrl = 'https://access.redhat.com/hydra/rest/securitydata/cve.json'
$script:CWRedHatListPageSize = 1000

function Get-CWRedHatListUrl {
    # Filter（"severity=critical" など、一覧を絞る条件）に当たる CVE の、Page ページ目（1から）。
    param([Parameter(Mandatory = $true)][string]$Filter, [Parameter(Mandatory = $true)][ValidateRange(1, [int]::MaxValue)][int]$Page)
    return $script:CWRedHatListUrl + '?' + $Filter + '&per_page=' + $script:CWRedHatListPageSize + '&page=' + $Page + '&isCompressed=false'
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
        if ($key -cnotmatch $script:CWCvePattern) { throw ('Red Hat の CVE 一覧に、CVE の ID でない項目があります: ' + $key) }
        if ($records.Contains($key)) { throw ('Red Hat の CVE 一覧の1ページに、' + $key + ' が2回あります。') }
        $observation = New-CWObservation
        if ($item['public_date']) { $observation.Published = [string]$item['public_date'] }
        if ($item['bugzilla_description']) { $observation.Description = [string]$item['bugzilla_description'] }
        $severity = [string]$item['severity']
        if ($severity) {
            $observation.Ratings = @([ordered]@{ Rater = 'Red Hat'; Level = (ConvertTo-CWLevel $severity) })
        }
        $scores = [Collections.Generic.List[object]]::new()
        if ($null -ne $item['cvss3_score']) {
            # この項目は CVSS v3。3.0 か 3.1 かは、ベクトルの文字列が示す。
            $version = Get-CWCvssVersion -Vector ([string]$item['cvss3_scoring_vector']) -Default '3'
            $scores.Add([ordered]@{ Scorer = 'Red Hat'; Version = $version; Score = (ConvertTo-CWScore $item['cvss3_score'] ($key + ' cvss3_score')) })
        }
        if ($null -ne $item['cvss_score']) { $scores.Add([ordered]@{ Scorer = 'Red Hat'; Version = '2.0'; Score = (ConvertTo-CWScore $item['cvss_score'] ($key + ' cvss_score')) }) }
        $observation.Scores = $scores.ToArray()
        $observation.Rows = $null
        $records[$key] = $observation
    }
    return [ordered]@{ End = ($items.Count -eq 0); Records = $records }
}
