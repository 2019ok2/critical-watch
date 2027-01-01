# Oracle の文書（docs/design.md 7.1）: Oracle の勧告の文書（CSAF 2.0）から、MySQL の系統の製品のうち、
# サーバー本体と接続部品についての記載だけを読む。下で「MySQL の系統の製品」と書くのは、この2つ。
# 取得する URL: RSS（src/sources/OracleRss.ps1）に載っている https://www.oracle.com/…csaf.json
# 同じ CVE が複数の文書に載るので、その回に取ったすべての文書の記載を合わせる。
# CSAF の文書の読み方（製品の一覧と状態の語）も、ここに置く。使うのが、Oracle の文書だけのため。
# 項目の必須と省略は、CSAF 2.0 の仕様（https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html）に
# 照らして確かめる。
# src/Store.ps1（JSON）、src/Observations.ps1、src/MySqlVersion.ps1（版の範囲）が要る。

# product_status の区分を、判定が知っている関係の語に当てる（7.1 の表）。
$script:CWCsafStatuses = @{
    known_affected = 'Affected'; first_affected = 'Affected'; last_affected = 'Affected'; fixed = 'Affected'; first_fixed = 'Affected'
    under_investigation = 'UnderInvestigation'; known_not_affected = 'NotAffected'
}
# 推奨する版の案内で、影響の有無を述べていない区分。行にしない。
$script:CWCsafSkippedStatuses = @('recommended')
$script:CWCsafScoreFields = @('cvss_v2', 'cvss_v3', 'cvss_v4')

function Add-CWCsafBranches {
    # branches の木をたどり、製品を Products に加える。Path は、根からその枝までの
    # @{ Category; Name } の一覧。
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Branches, [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Path,
        [Parameter(Mandatory = $true)][Collections.IDictionary]$Products, [Parameter(Mandatory = $true)][string]$Where
    )
    foreach ($branch in $Branches) {
        $branch = Get-CWJsonObject $branch ($Where + ': branches の項目')
        $category = Get-CWJsonValue $branch 'category' Text ($Where + ': branches の項目')
        $name = Get-CWJsonValue $branch 'name' Text ($Where + ': branches の項目')
        $here = $Path + @([ordered]@{ Category = $category; Name = $name })
        $product = Get-CWJsonValue $branch 'product' Object ($Where + ': branches の項目') -Optional
        if ($null -ne $product) { Add-CWCsafProduct -Product $product -Path $here -Products $Products -Where $Where }
        $children = Get-CWJsonValue $branch 'branches' List ($Where + ': branches の項目') -Optional -Minimum 1
        if ($null -ne $children) { Add-CWCsafBranches -Branches $children -Path $here -Products $Products -Where $Where }
    }
}

function Add-CWCsafProduct {
    param(
        [Parameter(Mandatory = $true)][Collections.IDictionary]$Product, [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Path,
        [Parameter(Mandatory = $true)][Collections.IDictionary]$Products, [Parameter(Mandatory = $true)][string]$Where,
        [AllowNull()][string]$Component, [AllowNull()][string]$Parent
    )
    $id = Get-CWJsonValue $Product 'product_id' Text ($Where + ': 製品')
    $name = Get-CWJsonValue $Product 'name' Text ($Where + ': 製品 ' + $id)
    if (-not $id) { throw ($Where + ': product_id が空の製品があります。') }
    # Oracle の文書には、同じ ID に複数の製品を定義したものがある。その ID は、定義された
    # すべての製品を指すものとして読む（7.1）。
    if (-not $Products.ContainsKey($id)) { $Products[$id] = [Collections.Generic.List[object]]::new() }
    $Products[$id].Add([ordered]@{ Name = $name; Path = $Path; Component = $Component; Parent = $Parent })
}

function Get-CWCsafProducts {
    # 文書の製品の一覧: 製品の ID -> @{ Name; Path; Component; Parent } の一覧（ふつうは1つ）。
    # Path は、branches の根からの枝。Component と Parent は、部品と製品の組（relationships）の
    # ときの、部品の ID と製品の ID（そうでなければ $null）。ID は、大文字と小文字を区別する。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Document, [Parameter(Mandatory = $true)][string]$Where)
    $tree = Get-CWJsonValue $Document 'product_tree' Object $Where
    $place = $Where + ': product_tree'
    $products = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $branches = Get-CWJsonValue $tree 'branches' List $place -Optional -Minimum 1
    if ($null -ne $branches) { Add-CWCsafBranches -Branches $branches -Path @() -Products $products -Where $place }
    $named = Get-CWJsonValue $tree 'full_product_names' List $place -Optional -Minimum 1
    foreach ($product in $named) { Add-CWCsafProduct -Product (Get-CWJsonObject $product ($place + ': full_product_names の項目')) -Path @() -Products $products -Where $place }
    $relationships = Get-CWJsonValue $tree 'relationships' List $place -Optional -Minimum 1
    foreach ($relationship in $relationships) {
        $relationship = Get-CWJsonObject $relationship ($place + ': relationships の項目')
        $component = Get-CWJsonValue $relationship 'product_reference' Text ($place + ': relationships の項目')
        $parent = Get-CWJsonValue $relationship 'relates_to_product_reference' Text ($place + ': relationships の項目')
        $product = Get-CWJsonValue $relationship 'full_product_name' Object ($place + ': relationships の項目')
        Add-CWCsafProduct -Product $product -Path @() -Products $products -Where $place -Component $component -Parent $parent
    }
    return , $products
}

function Get-CWCsafProduct {
    # Id が指す製品の一覧。製品の一覧に無ければ、文書が想定した形でないので例外を投げる。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Products, [AllowNull()]$Id, [Parameter(Mandatory = $true)][string]$Where)
    if ($Id -isnot [string] -or -not $Products.ContainsKey($Id)) { throw ($Where + ': 製品の一覧に無い製品の ID です: ' + [string]$Id) }
    return , $Products[$Id].ToArray()
}

function Get-CWCsafStatuses {
    # 1つの脆弱性の product_status: @{ Id = 製品の ID; Status = 関係の語 } の一覧。知らない区分は、
    # 区分の名前をそのまま Status にする（判定が調査中として扱い、警告にする。5.2）。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Vulnerability, [Parameter(Mandatory = $true)][Collections.IDictionary]$Products, [Parameter(Mandatory = $true)][string]$Where)
    $items = [Collections.Generic.List[object]]::new()
    $statuses = Get-CWJsonValue $Vulnerability 'product_status' Object $Where -Optional
    if ($null -eq $statuses) { return , $items.ToArray() }
    foreach ($category in @($statuses.Keys)) {
        $name = [string]$category
        $ids = Get-CWJsonValue $statuses $name List ($Where + ': product_status') -Minimum 1
        foreach ($id in $ids) { [void](Get-CWCsafProduct -Products $Products -Id $id -Where ($Where + ': product_status の ' + $name)) }
        if ($script:CWCsafSkippedStatuses -ccontains $name) { continue }
        $status = $name
        if ($script:CWCsafStatuses.ContainsKey($name)) { $status = $script:CWCsafStatuses[$name] }
        foreach ($id in $ids) { $items.Add([ordered]@{ Id = [string]$id; Status = $status }) }
    }
    return , $items.ToArray()
}

function Get-CWCsafVulnerabilities {
    # 文書の vulnerabilities。CSAF は、あるなら1件以上を求める。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Document, [Parameter(Mandatory = $true)][string]$Where)
    $items = [Collections.Generic.List[object]]::new()
    foreach ($item in (Get-CWJsonValue $Document 'vulnerabilities' List $Where -Minimum 1)) { $items.Add((Get-CWJsonObject $item ($Where + ': vulnerabilities の項目'))) }
    return , $items.ToArray()
}

# MySQL の系統を示す、product_family の名前。
$script:CWOracleMySqlFamily = '^(Oracle )?MySQL\b'
# 読む製品。スコアは製品ごとに違うので、対象にしない製品（MySQL Workbench など）のスコアが混じらないように、ここで選ぶ。
$script:CWOracleMySqlItems = @('MySQL Server', 'MySQL Connectors')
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
    # Records = CVE -> 観測; Unread = 読めない項目 }。Url は、その文書を取った URL。
    # vulnerabilities の項目は1つずつ読む。読めない項目は、CVE を読めたものだけを Unread に入れる。
    # どの CVE のものか分からない項目が読めないときは、例外を投げる。記載を文書をまたいで合わせる
    # ので、どの CVE の記載が欠けたかを決められないため（7.1）。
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
    # 製品の ID -> その ID が指す MySQL の系統の製品（名前と、除くときの名前）。同じ ID に複数の
    # 製品が定義されていることがあるので、一覧で持つ。除くときの名前は、その製品の上にある
    # product_name の枝の名前（MySQL Server など。版は入らない）。枝が無ければ、製品の名前（7.1）。
    $mysql = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach ($productId in $products.Keys) {
        foreach ($product in $products[$productId]) {
            foreach ($branch in $product.Path) {
                if ($branch.Category -cne 'product_family' -or -not [regex]::IsMatch($branch.Name, $script:CWOracleMySqlFamily, [Text.RegularExpressions.RegexOptions]::IgnoreCase)) { continue }
                $item = [string]$product.Name
                foreach ($step in $product.Path) { if ($step.Category -ceq 'product_name') { $item = [string]$step.Name } }
                if ($script:CWOracleMySqlItems -cnotcontains $item) { continue }
                if (-not $mysql.ContainsKey($productId)) { $mysql[$productId] = [ordered]@{} }
                if (-not $mysql[$productId].Contains([string]$product.Name)) { $mysql[$productId][[string]$product.Name] = $item }
            }
        }
    }

    # この文書の製品の一覧にある、サーバー本体の系列。書いていない系列は、サポートが終わったか、まだ無い（7.1）。
    $listed = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
    foreach ($productId in $mysql.Keys) {
        foreach ($name in $mysql[$productId].Keys) {
            if ($mysql[$productId][$name] -cne 'MySQL Server') { continue }
            $range = ConvertTo-CWMySqlRange $name
            if ($null -ne $range) { [void]$listed.Add($range.From[0..1] -join '.') }
        }
    }

    $records = [ordered]@{}
    $unread = [Collections.Generic.List[object]]::new()
    foreach ($vulnerability in (Get-CWCsafVulnerabilities -Document $document -Where $where)) {
        $key = $null
        $named = $vulnerability['cve']
        if ($named -is [string] -and $named -cmatch $script:CWCvePattern) { $key = $named }
        try {
            $rows = [Collections.Generic.List[object]]::new()
            $seen = [Collections.Generic.HashSet[string]]::new()
            foreach ($item in (Get-CWCsafStatuses -Vulnerability $vulnerability -Products $products -Where $where)) {
                if (-not $mysql.ContainsKey($item.Id)) { continue }
                foreach ($name in $mysql[$item.Id].Keys) {
                    if ($seen.Add($name + '|' + $item.Status)) { $rows.Add([ordered]@{ Name = $name; Item = $mysql[$item.Id][$name]; Scope = $null; Status = $item.Status }) }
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
            foreach ($row in $rows) { if ($row.Item -ceq 'MySQL Server') { $observation['Series'] = [string[]]@($listed); break } }
            $first = $null
            foreach ($note in (Get-CWJsonValue $vulnerability 'notes' List ($where + ': ' + $cve) -Optional -Minimum 1)) {
                $note = Get-CWJsonObject $note ($where + ': ' + $cve + ' の notes の項目')
                if ((Get-CWJsonValue $note 'category' Text ($where + ': ' + $cve + ' の notes の項目')) -cne 'description') { continue }
                $description = Get-CWJsonValue $note 'text' Text ($where + ': ' + $cve + ' の notes の項目')
                if (-not $description) { continue }
                if ($null -eq $first) { $first = $description }
                # 説明は製品ごとに書かれている。MySQL のものを選ぶ。
                if ($description.IndexOf('MySQL', [StringComparison]::OrdinalIgnoreCase) -ge 0) { $observation.Description = $description; break }
            }
            if ($null -eq $observation.Description) { $observation.Description = $first }
            $records[$cve] = $observation
        }
        catch {
            if ($null -eq $key) { throw }
            $unread.Add((New-CWUnread $key $_.Exception.Message))
        }
    }
    Remove-CWUnreadRecords $records $unread.ToArray()
    return [ordered]@{ Id = $id; Released = $released; Current = $current; MySqlProducts = $mysql.Count; Records = $records; Unread = $unread.ToArray() }
}

function Merge-CWOracleDocuments {
    # その回に取ったすべての文書（ConvertFrom-CWOracleCsaf の結果）の記載を、CVE ごとに合わせる
    # （7.1）。返すもの: @{ Records = CVE -> 観測; Unread = 読めない項目 }。どれかの文書で読めな
    # かった CVE は、ほかの文書に記載があっても、観測を作らない。欠けた記載を合わせると、スコアや
    # 製品が減ったように見えるため。行とスコアと、サーバー本体の系列（Series）はすべての文書のもの、公開日はいちばん古い文書の日、リンクと説明文は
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
            if (Test-CWKey $content 'Series') {
                $all = [Collections.Generic.SortedSet[string]]::new([string[]]@($content['Series']), [StringComparer]::Ordinal)
                if ($merged.Contains('Series')) { $all.UnionWith([string[]]@($merged['Series'])) }
                $merged['Series'] = [string[]]@($all)
            }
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
    $unread = [Collections.Generic.List[object]]::new()
    foreach ($document in $sorted) { foreach ($entry in @($document.Unread)) { $unread.Add($entry) } }
    Remove-CWUnreadRecords $records $unread.ToArray()
    return [ordered]@{ Records = $records; Unread = $unread.ToArray() }
}
