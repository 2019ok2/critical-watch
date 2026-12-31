# Amazon Linux の VEX（docs/design.md 5.1、7.1）: CVE ごとの文書（CSAF 2.0 の VEX）から、Amazon Linux 2023 の、
# 修正版がまだ無い脆弱性を読む。
# 取得する URL: https://alas.aws.amazon.com/data/csaf/v2/vex/ の下の changes.csv（文書の名前と、変わった時刻）と、文書。
# 1つの文書に、CVE は1つ。製品は「amzn2023:kernel」の形で、Amazon Linux 2023 のものだけを読む。
# src/Observations.ps1 が要る。

$script:CWAlasVexUrl = 'https://alas.aws.amazon.com/data/csaf/v2/vex/'
# 人が読む、CVE ごとのページ。
$script:CWAlasCveUrl = 'https://explore.alas.aws.amazon.com/'
$script:CWAlasVexProduct = 'amzn2023:'

function ConvertFrom-CWAlasVexChanges {
    # changes.csv: 文書の名前 -> 変わった時刻。1行でも想定した形でなければ、例外を投げる。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $documents = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($line in $Text.Split([char[]]@("`r", "`n"), [StringSplitOptions]::RemoveEmptyEntries)) {
        if ($line -cnotmatch '^"([0-9]{4}/cve-[0-9]{4}-[0-9]{4,}\.json)","([0-9TZ:.+-]+)"$') { throw ('Amazon Linux の VEX の changes.csv に、想定した形でない行があります: ' + $line) }
        $documents[$Matches[1]] = $Matches[2]
    }
    if ($documents.Count -eq 0) { throw 'Amazon Linux の VEX の changes.csv に、文書が1つもありません。' }
    return , $documents
}

function ConvertFrom-CWAlasVex {
    # 1つの文書。Cve は、文書の名前から分かる CVE の ID。返すもの: @{ Observation = 観測。行は、影響ありか調査中のものだけ;
    # Clear = 影響なしと書かれたパッケージの名前 }。想定した形でなければ、例外を投げる。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text, [Parameter(Mandatory = $true)][string]$Cve)
    $root = Get-CWJsonObject (ConvertFrom-CWJson -Text $Text) $Cve
    $tracking = Get-CWJsonValue (Get-CWJsonValue $root 'document' 'Object' $Cve) 'tracking' 'Object' $Cve
    $list = Get-CWJsonValue $root 'vulnerabilities' 'List' $Cve -Minimum 1
    $item = Get-CWJsonObject $list[0] $Cve
    if ($list.Length -ne 1 -or (Get-CWJsonValue $item 'cve' 'Text' $Cve) -cne $Cve) { throw ($Cve + ': 文書の中身が、この CVE の1件ではありません。') }

    $names = @{ known_affected = [Collections.Generic.List[string]]::new(); under_investigation = [Collections.Generic.List[string]]::new(); known_not_affected = [Collections.Generic.List[string]]::new(); fixed = [Collections.Generic.List[string]]::new() }
    $status = Get-CWJsonValue $item 'product_status' 'Object' $Cve
    foreach ($word in $status.Keys) {
        foreach ($product in (Get-CWJsonValue $status $word 'List' $Cve)) {
            if (-not ([string]$product).StartsWith($script:CWAlasVexProduct, [StringComparison]::Ordinal)) { continue }
            # 影響ありを表す新しい語かもしれないので、黙って飛ばさない。
            if (-not $names.ContainsKey([string]$word)) { throw ($Cve + ': 知らない状態です: ' + $word) }
            $names[[string]$word].Add(([string]$product).Substring($script:CWAlasVexProduct.Length))
        }
    }

    $observation = New-CWObservation
    $rows = [Collections.Generic.List[object]]::new()
    if ($names['known_affected'].Count -gt 0) {
        # 対応の語。修正版を待っているか、直す予定が無いか。どちらでもなければ、不明（Fix を付けない）。
        $plans = @{}
        foreach ($entry in (Get-CWItems (Get-CWJsonValue $item 'remediations' 'List' $Cve -Optional))) {
            $fix = @{ none_available = 'Pending'; no_fix_planned = 'NoPlan' }[[string]$entry['category']]
            if ($fix) { foreach ($product in (Get-CWItems $entry['product_ids'])) { $plans[[string]$product] = $fix } }
        }
        foreach ($name in $names['known_affected']) {
            $row = [ordered]@{ Name = 'Amazon Linux 2023 ' + $name; Item = $name; Scope = $null; Status = 'Affected' }
            if ($plans.ContainsKey($script:CWAlasVexProduct + $name)) { $row['Fix'] = $plans[$script:CWAlasVexProduct + $name] }
            $rows.Add($row)
        }
    }
    foreach ($name in $names['under_investigation']) { $rows.Add([ordered]@{ Name = 'Amazon Linux 2023 ' + $name; Item = $name; Scope = $null; Status = 'UnderInvestigation'; Fix = 'Pending' }) }
    $observation.Rows = $rows.ToArray()
    if ($rows.Count -gt 0) {
        $observation.Published = Get-CWJsonValue $tracking 'initial_release_date' 'Text' $Cve
        $observation.Url = $script:CWAlasCveUrl + $Cve + '.html'
        foreach ($note in (Get-CWItems (Get-CWJsonValue $item 'notes' 'List' $Cve -Optional))) { if ([string]$note['category'] -ceq 'description') { $observation.Description = [string]$note['text'] } }
        # スコアは、文書の製品に共通の1つ。無ければ「記載なし」。
        $observation.Scores = $null
        $scores = [Collections.Generic.List[object]]::new()
        foreach ($entry in (Get-CWItems (Get-CWJsonValue $item 'scores' 'List' $Cve -Optional))) {
            if (-not (Test-CWKey $entry 'cvss_v3')) { throw ($Cve + ': 知らない形のスコアです。') }
            $cvss = Get-CWJsonObject $entry['cvss_v3'] $Cve
            $scores.Add([ordered]@{ Scorer = 'Amazon Linux'; Version = (Get-CWCvssVersion ([string]$cvss['vectorString']) ([string]$cvss['version'])); Score = (ConvertTo-CWScore $cvss['baseScore'] $Cve) })
        }
        if ($scores.Count -gt 0) { $observation.Scores = $scores.ToArray() }
    }
    return [ordered]@{ Observation = $observation; Clear = $names['known_not_affected'].ToArray() }
}
