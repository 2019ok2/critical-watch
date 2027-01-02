# AWS が公開している、Amazon Linux 2023 の、修正版がまだ無い脆弱性を読む部品です。
#
# 勧告の一覧（ALAS）に載るのは、修正版が出た脆弱性だけです。修正版がまだ無いものは、悪用されていても、
# そこには出てきません。そこで、AWS が CVE ごとに1つずつ公開している文書（CSAF 2.0 の VEX という形）を読みます。
# 影響のあるパッケージと、修正版が出る見込みが書いてあります。知らせの文では「AWS の未修正の一覧」と呼びます。
#
# このファイルが受け持つのは、受け取った中身のどこを読むかです。いつ、何を受け取り、どう記録するかは、
# 調査の部品（src\investigations\AlasVex.ps1）が受け持ちます。
#
# 読むものは、2種類あります。どちらも https://alas.aws.amazon.com/data/csaf/v2/vex/ の下にあります。
# - changes.csv: すべての文書の名前と、それぞれが変わった時刻の一覧です。
# - 文書: 1つの文書に、CVE が1件だけ書いてあります。製品は「amzn2023:kernel」のような形で、「amzn2023:」
#   で始まるもの（Amazon Linux 2023）だけを読みます。
#
# 想定した形でない文書は、中身を推測で補わず、エラーとして止めます。調査の部品が、
# その文書だけを「読めない記録」にします。
#
# この部品が使う、ほかの部品は、次のとおりです。
# - src\Store.ps1: JSON の読み解き
# - src\Judge.ps1: 表と一覧の読み方
# - src\Observations.ps1: 観測の形と、項目の確かめ方
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 5.1 と 7.1 の「Amazon Linux の VEX」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# changes.csv と、文書が置いてある場所です。
$script:CWAlasVexUrl = 'https://alas.aws.amazon.com/data/csaf/v2/vex/'
# 人が読む、CVE ごとのページが並ぶ場所です。知らせに付けるリンクに使います。
$script:CWAlasCveUrl = 'https://explore.alas.aws.amazon.com/'
# Amazon Linux 2023 の製品だと見分けるための、名前の初めの部分です。例: amzn2023:kernel
$script:CWAlasVexProduct = 'amzn2023:'

function ConvertFrom-CWAlasVexChanges {
    # changes.csv を読んで、文書の名前と、それが変わった時刻の表にします。
    #
    # 1行が、1つの文書です。たとえば、次の形です。
    # 例: "2026/cve-2026-12345.json","2026-12-30T00:00:00Z"
    # 1行でも想定した形でなければ、エラーとして止めます。その行の文書を、確かめないまま飛ばさないためです。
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
    # CVE 1件分の文書を読んで、観測（脆弱性1件分の情報）にします。
    #
    # 文書は JSON という形です。たとえば、次のような項目があります。
    # 例: "product_status": { "known_affected": ["amzn2023:kernel"] }
    # 例: "remediations": [ { "category": "none_available", "product_ids": ["amzn2023:kernel"] } ]
    #
    # 受け取る値
    #   Text: 文書の中身
    #   Cve: 文書の名前から分かる CVE の番号。中身が、この CVE のものかを確かめるのに使う
    # 返す値（表）
    #   Observation: 観測。行は、影響ありか、調査中のパッケージだけ
    #   Clear: 影響なしと書いてあるパッケージの名前の一覧。前に影響ありだったパッケージを、調査の部品が、
    #     影響なしに直すときに使う
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text, [Parameter(Mandatory = $true)][string]$Cve)
    # 文書の全体を読み解き、この CVE の1件だけが書いてあることを確かめます。
    $root = Get-CWJsonObject (ConvertFrom-CWJson -Text $Text) $Cve
    $tracking = Get-CWJsonValue (Get-CWJsonValue $root 'document' 'Object' $Cve) 'tracking' 'Object' $Cve
    $list = Get-CWJsonValue $root 'vulnerabilities' 'List' $Cve -Minimum 1
    $item = Get-CWJsonObject $list[0] $Cve
    if ($list.Length -ne 1 -or (Get-CWJsonValue $item 'cve' 'Text' $Cve) -cne $Cve) { throw ($Cve + ': 文書の中身が、この CVE の1件ではありません。') }

    # 状態ごとに、パッケージの名前を集めます。状態の語は、known_affected（影響あり）、
    # under_investigation（調査中）、known_not_affected（影響なし）、fixed（直った）の4つです。
    # fixed は、集めるだけで使いません。直ったかどうかは、ALAS の勧告で決めるためです。
    # fixed のパッケージの名前は、known_affected と書き方が違い、そのままでは同じものだと
    # 分かりません（設計書 7.1）。
    $names = @{ known_affected = [Collections.Generic.List[string]]::new(); under_investigation = [Collections.Generic.List[string]]::new(); known_not_affected = [Collections.Generic.List[string]]::new(); fixed = [Collections.Generic.List[string]]::new() }
    $status = Get-CWJsonValue $item 'product_status' 'Object' $Cve
    foreach ($word in $status.Keys) {
        foreach ($product in (Get-CWJsonValue $status $word 'List' $Cve)) {
            if (-not ([string]$product).StartsWith($script:CWAlasVexProduct, [StringComparison]::Ordinal)) { continue }
            # 4つのほかの語が Amazon Linux 2023 の製品に付いていれば、止めます。影響ありを表す新しい
            # 語かもしれないので、黙って飛ばさないためです。
            if (-not $names.ContainsKey([string]$word)) { throw ($Cve + ': 知らない状態です: ' + $word) }
            $names[[string]$word].Add(([string]$product).Substring($script:CWAlasVexProduct.Length))
        }
    }

    # 影響ありのパッケージを、1つずつ行にします。
    $observation = New-CWObservation
    $rows = [Collections.Generic.List[object]]::new()
    if ($names['known_affected'].Count -gt 0) {
        # 先に、修正版が出る見込みを集めます。none_available は「まだ無い」（修正待ち）、
        # no_fix_planned は「直す予定が無い」です。どちらの語も無いパッケージには Fix を付けず、「不明」
        # とします（設計書 5.1）。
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
    # 調査中のパッケージも、行にします。修正版は、まだ無いものとします。
    foreach ($name in $names['under_investigation']) { $rows.Add([ordered]@{ Name = 'Amazon Linux 2023 ' + $name; Item = $name; Scope = $null; Status = 'UnderInvestigation'; Fix = 'Pending' }) }
    $observation.Rows = $rows.ToArray()
    # 行が1つでもあれば、公開日、リンク、説明、スコアを読みます。行の無い文書では読みません。その文書は、
    # 調査の部品が、記録に加えないか、前の観測の説明とスコアを使うためです。
    if ($rows.Count -gt 0) {
        $observation.Published = Get-CWJsonValue $tracking 'initial_release_date' 'Text' $Cve
        $observation.Url = $script:CWAlasCveUrl + $Cve + '.html'
        foreach ($note in (Get-CWItems (Get-CWJsonValue $item 'notes' 'List' $Cve -Optional))) { if ([string]$note['category'] -ceq 'description') { $observation.Description = [string]$note['text'] } }
        # スコアを読みます。文書の中の製品に共通の、1つのスコアが付いています。付いていなければ「記載なし」
        # とし、値なし（$null）のままにします。読むのは CVSS 3.x の形（cvss_v3）です。
        # この形の無いスコアがあれば、読み落とさないように止めます。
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
