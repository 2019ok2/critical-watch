# Oracle が出す勧告の文書を読み、MySQL の脆弱性だけを取り出す部品です。
#
# Oracle は、自社のいろいろな製品の脆弱性を、四半期ごとなどに、勧告にまとめて出します。その内容を、
# CSAF 2.0 という決まった形で書いたファイルが「文書」です。中身は JSON で書いてあります。
# この部品は、文書を、判定で使う形（観測）に直して返します。読むのは、MySQL のサーバー本体（MySQL Server）と、
# 接続部品（MySQL Connectors）についての記載だけです。このファイルで「MySQL の系統の製品」と書くときは、
# この2つを指します。
#
# 使うのは、Oracle の調査（src\investigations\OracleMySql.ps1）です。調査が文書を受け取り、
# この部品が中身を読みます。この部品は通信をせず、ファイルにも書きません。
# 文書の場所は、文書の一覧（RSS。src\sources\OracleRss.ps1 が読む）に載っています。
# 文書の場所の例: https://www.oracle.com/…csaf.json
#
# 調査は、この部品を次の順に使います。
# 1. ConvertFrom-CWOracleCsaf: 文書を1つずつ読み、CVE ごとの観測にする。
# 2. Merge-CWOracleDocuments: すべての文書の観測を、CVE ごとに1つに合わせる。同じ CVE が、
#    いくつもの文書に載ることがあるため（設計書 7.1）。
#
# 項目が必ず要るか、省いてよいかは、CSAF 2.0 の仕様に照らして確かめます。
# 仕様の場所: https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html
# CSAF の文書の読み方（製品の一覧と、状態の区分）も、このファイルに置いています。使うのが、
# Oracle の文書だけだからです。
#
# この部品が使う、ほかの部品は、次のとおりです。
#   src\Store.ps1: JSON を読み解く
#   src\Observations.ps1: 観測の形と、項目の確かめ方
#   src\MySqlVersion.ps1: 製品の名前にある、版の範囲の読み方
#   src\Judge.ps1: 表に、その名前の値があるかの確かめ方（Test-CWKey）
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.1 の「取得元の応答から観測を作る」
# と「MySQL の版の比べ方」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 文書は、製品ごとの影響を、決まった区分（product_status の中の名前）で書いています。次の表は、その区分を、
# このシステムで使う状態に直すためのものです（設計書 7.1）。
# - 影響あり（Affected）: known_affected、first_affected、last_affected（影響を受ける版）と、fixed、
#   first_fixed（修正された版）。修正された版があるのは、その製品が影響を受けたということなので、
#   これも影響ありにする
# - 調査中（UnderInvestigation）: under_investigation
# - 影響なし（NotAffected）: known_not_affected
$script:CWCsafStatuses = @{
    known_affected = 'Affected'; first_affected = 'Affected'; last_affected = 'Affected'; fixed = 'Affected'; first_fixed = 'Affected'
    under_investigation = 'UnderInvestigation'; known_not_affected = 'NotAffected'
}
# どの版を入れるとよいかを案内するだけの区分です。影響があるかどうかは述べていないので、行にしません。
$script:CWCsafSkippedStatuses = @('recommended')
# スコアの欄の中で、CVSS の採点が入っている所の名前です。CVSS の版（2.0、3.x、4.0）ごとに分かれています。
$script:CWCsafScoreFields = @('cvss_v2', 'cvss_v3', 'cvss_v4')

function Add-CWCsafBranches {
    # 文書に載っている製品を、分類をたどって集めます。
    #
    # 文書の製品の一覧は、フォルダーの中にフォルダーが入るように、分類の中に分類が入った形をしています。
    # 分類1つを「枝」（branches の項目）と呼びます。枝は、種類（category）と名前（name）を持ちます。枝の中には、
    # さらに細かい枝か、製品（product）が入っています。
    # 例: 系統（product_family）「Oracle MySQL」の中に、製品名（product_name）「MySQL Server」の枝がある。
    #     その中に、製品「MySQL Server Version 8.4.0-8.4.12」がある
    #
    # この関数は、枝を1つずつ見て、製品があれば、製品の表に加えます。中にさらに枝があれば、
    # この関数自身をもう一度使って、同じことをします。こうすると、何段あっても、最後までたどれます。
    #
    # 受け取る値
    #   Branches: 見ていく枝の一覧
    #   Path: いちばん外から、ここまでに通ってきた枝の並び。1つは、種類（Category）と名前（Name）を持つ
    #   Products: 見つけた製品を加える表
    #   Where: どこを読んでいるか。エラーの文の初めに付ける
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Branches, [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Path,
        [Parameter(Mandatory = $true)][Collections.IDictionary]$Products, [Parameter(Mandatory = $true)][string]$Where
    )
    foreach ($branch in $Branches) {
        # 枝の種類と名前を読み、通ってきた枝の並びに、この枝を加えます。
        $branch = Get-CWJsonObject $branch ($Where + ': branches の項目')
        $category = Get-CWJsonValue $branch 'category' Text ($Where + ': branches の項目')
        $name = Get-CWJsonValue $branch 'name' Text ($Where + ': branches の項目')
        $here = $Path + @([ordered]@{ Category = $category; Name = $name })
        # この枝に製品があれば、表に加えます。さらに細かい枝があれば、その中も見ます。
        # どちらも無くてよい項目です。
        $product = Get-CWJsonValue $branch 'product' Object ($Where + ': branches の項目') -Optional
        if ($null -ne $product) { Add-CWCsafProduct -Product $product -Path $here -Products $Products -Where $Where }
        $children = Get-CWJsonValue $branch 'branches' List ($Where + ': branches の項目') -Optional -Minimum 1
        if ($null -ne $children) { Add-CWCsafBranches -Branches $children -Path $here -Products $Products -Where $Where }
    }
}

function Add-CWCsafProduct {
    # 製品1つを、製品の表に加えます。
    #
    # 受け取る値
    #   Product: 文書に書いてある、製品1つ分の情報
    #   Path: いちばん外から、その製品までの枝の並び
    #   Products: 加える先の表。製品の ID から、その ID が指す製品の一覧を引ける
    #   Where: どこを読んでいるか。エラーの文の初めに付ける
    #   Component、Parent: 部品と製品の組のときだけ渡す、部品の ID と製品の ID
    param(
        [Parameter(Mandatory = $true)][Collections.IDictionary]$Product, [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Path,
        [Parameter(Mandatory = $true)][Collections.IDictionary]$Products, [Parameter(Mandatory = $true)][string]$Where,
        [AllowNull()][string]$Component, [AllowNull()][string]$Parent
    )
    # 製品の ID と名前を読みます。文書のほかの所では、製品を、この ID で指します。
    $id = Get-CWJsonValue $Product 'product_id' Text ($Where + ': 製品')
    $name = Get-CWJsonValue $Product 'name' Text ($Where + ': 製品 ' + $id)
    if (-not $id) { throw ($Where + ': product_id が空の製品があります。') }
    # Oracle の文書には、同じ ID に、いくつもの製品を付けたものがあります。保存した文書のうち、4つがそうでした。
    # その ID は、付けられた製品のすべてを指すものとして読みます（設計書 7.1）。そこで、ID ごとに、
    # 製品を一覧で持ちます。
    if (-not $Products.ContainsKey($id)) { $Products[$id] = [Collections.Generic.List[object]]::new() }
    $Products[$id].Add([ordered]@{ Name = $name; Path = $Path; Component = $Component; Parent = $Parent })
}

function Get-CWCsafProducts {
    # 文書に載っている製品をすべて集め、製品の ID で引ける表にして返します。
    #
    # 製品は、文書の product_tree という欄の中の、次の3か所に書いてあります。どれも、無いことがあります。
    # - branches: 分類の枝に入れて書いた製品
    # - full_product_names: 分類に入れずに、そのまま並べた製品
    # - relationships: 「この製品の中の、この部品」という組を、1つの製品として名前を付けたもの
    #
    # 受け取る値
    #   Document: 文書の全体
    #   Where: どこを読んでいるか。エラーの文の初めに付ける
    # 返す値: 製品の ID -> その ID が指す製品の一覧（ふつうは1つ）の表。製品1つは、次の値を持つ
    #   Name: 製品の名前
    #   Path: いちばん外から、その製品までの枝の並び。枝に入れずに書いた製品では、空
    #   Component、Parent: 組のときの、部品の ID と製品の ID。組でなければ、空。今は、この2つを使う所は無い
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Document, [Parameter(Mandatory = $true)][string]$Where)
    $tree = Get-CWJsonValue $Document 'product_tree' Object $Where
    $place = $Where + ': product_tree'
    # 製品の ID は、大文字と小文字を区別します。ふつうの表（@{ }）は区別しないので、区別する表を使います。
    $products = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    # 1か所目の、分類の枝に入れて書いた製品です。
    $branches = Get-CWJsonValue $tree 'branches' List $place -Optional -Minimum 1
    if ($null -ne $branches) { Add-CWCsafBranches -Branches $branches -Path @() -Products $products -Where $place }
    # 2か所目の、分類に入れずに並べた製品です。
    $named = Get-CWJsonValue $tree 'full_product_names' List $place -Optional -Minimum 1
    foreach ($product in $named) { Add-CWCsafProduct -Product (Get-CWJsonObject $product ($place + ': full_product_names の項目')) -Path @() -Products $products -Where $place }
    # 3か所目の、部品と製品の組です。部品の ID と、その部品が入っている製品の ID も読みます。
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
    # 製品の ID（Id）が指す製品の一覧を、製品の表（Products）から取り出して返します。
    # 文書のほかの所に書いてある ID は、どれも、製品の一覧にあるはずです。無ければ、文書が想定した形でないので、
    # エラーとして止めます。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Products, [AllowNull()]$Id, [Parameter(Mandatory = $true)][string]$Where)
    if ($Id -isnot [string] -or -not $Products.ContainsKey($Id)) { throw ($Where + ': 製品の一覧に無い製品の ID です: ' + [string]$Id) }
    return , $Products[$Id].ToArray()
}

function Get-CWCsafStatuses {
    # 脆弱性1件について、どの製品に、どう影響するかを取り出します。
    #
    # 文書の product_status という欄には、「影響あり」などの区分ごとに、製品の ID が並んでいます。これを、
    # 製品1つごとの状態に直します。
    # 例: known_affected の下に ID が3つあれば、「影響あり」の製品が3つできる
    #
    # 知らない区分があれば、区分の名前を、そのまま状態にします。判定は、それを調査中として扱い、
    # 警告で知らせます（設計書 5.2）。
    #
    # 受け取る値
    #   Vulnerability: 文書に書いてある、脆弱性1件分の情報
    #   Products: Get-CWCsafProducts が作った、製品の表
    #   Where: どこを読んでいるか。エラーの文の初めに付ける
    # 返す値: 製品の ID（Id）と状態（Status）の組の一覧。product_status が無ければ、空の一覧
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Vulnerability, [Parameter(Mandatory = $true)][Collections.IDictionary]$Products, [Parameter(Mandatory = $true)][string]$Where)
    $items = [Collections.Generic.List[object]]::new()
    $statuses = Get-CWJsonValue $Vulnerability 'product_status' Object $Where -Optional
    if ($null -eq $statuses) { return , $items.ToArray() }
    foreach ($category in @($statuses.Keys)) {
        # この区分に並んでいる製品の ID を読み、どれも製品の一覧にあるかを確かめます。
        # 行にしない区分でも、確かめます。
        $name = [string]$category
        $ids = Get-CWJsonValue $statuses $name List ($Where + ': product_status') -Minimum 1
        foreach ($id in $ids) { [void](Get-CWCsafProduct -Products $Products -Id $id -Where ($Where + ': product_status の ' + $name)) }
        # 案内だけの区分は、とばします。ほかの区分は、初めの表で状態に直し、製品1つごとに結果に加えます。
        if ($script:CWCsafSkippedStatuses -ccontains $name) { continue }
        $status = $name
        if ($script:CWCsafStatuses.ContainsKey($name)) { $status = $script:CWCsafStatuses[$name] }
        foreach ($id in $ids) { $items.Add([ordered]@{ Id = [string]$id; Status = $status }) }
    }
    return , $items.ToArray()
}

function Get-CWCsafVulnerabilities {
    # 文書に書いてある脆弱性（vulnerabilities の項目）を、一覧にして返します。
    # この欄が無いか、1件も無ければ、エラーとして止めます。CSAF の仕様も、
    # この欄を書くなら1件以上と決めています。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Document, [Parameter(Mandatory = $true)][string]$Where)
    $items = [Collections.Generic.List[object]]::new()
    foreach ($item in (Get-CWJsonValue $Document 'vulnerabilities' List $Where -Minimum 1)) { $items.Add((Get-CWJsonObject $item ($Where + ': vulnerabilities の項目'))) }
    return , $items.ToArray()
}

# 製品の分類のうち、MySQL の系統を見分けるための、文字の並びの型（正規表現）です。種類が product_family の枝の
# 名前に当てます。「\b」は、語の切れ目という意味です。
# - 当たる例: 「Oracle MySQL」「MySQL」
# - 当たらない例: 「Oracle Database Server」（ほかの系統）、「MySQLdb」（後ろに文字が続く、別の名前）
$script:CWOracleMySqlFamily = '^(Oracle )?MySQL\b'
# MySQL の系統の中で、読む製品です。スコアは製品ごとに違います。対象にしない製品（MySQL Workbench など）
# のスコアが混ざらないように、ここで選びます。
$script:CWOracleMySqlItems = @('MySQL Server', 'MySQL Connectors')
# 人が読む勧告のページの、場所の型です。知らせに載せるリンクを選ぶのに使います。
# - 当たる例: 「https://www.oracle.com/security-alerts/cpuoct2026.html」
# - 当たらない例: 「https://www.oracle.com/docs/tech/security-alerts/cpuoct2026csaf.json」
#   （プログラムが読む、文書そのもの）
$script:CWOracleAdvisoryPattern = '^https://www\.oracle\.com/security-alerts/[A-Za-z0-9._-]+\.html$'

function ConvertTo-CWOracleTime {
    # 文書に書いてある日時の文（Text）を、前後を比べられる日時に直して返します。時差が書いていなければ、
    # UTC（世界で共通の時刻）として読みます。日時でなければ、エラーとして止めます。
    # Where は、どこの日時かです。エラーの文の初めに付けます。
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][string]$Where)
    $time = [DateTimeOffset]::MinValue
    # CSAF の日時は、ISO 8601 という決まった書き方です。日時に直す命令（TryParse）は、
    # "October 2026" のような文も日時として読んでしまうので、先に文字の並びで形を確かめます。
    # - 当たる例: 「2026-10-20T20:00:00Z」「2026-10-20T13:00:00-07:00」
    # - 当たらない例: 「October 2026」、「2026-10-20」（時刻が無い）
    if ($Text -cnotmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}' -or -not [DateTimeOffset]::TryParse($Text, $script:CWObservationInvariant, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$time)) { throw ($Where + ' が日時ではありません: ' + $Text) }
    return $time
}

function ConvertFrom-CWOracleCsaf {
    # 文書を1つ読み、その文書に載っている MySQL の CVE を、観測に直して返します。
    #
    # この関数は、次の順に進みます。
    # 1. 文書の番号、公開日、改訂日と、人が読む勧告のページを読む。
    # 2. 文書に載っている製品の中から、MySQL の系統の製品を選ぶ。
    # 3. 文書に載っているサーバー本体の、系列（8.4 など）を集める。
    # 4. 脆弱性を1件ずつ読む。1件ごとに、次の5から8を行う。
    # 5. MySQL の系統の製品の行（どの製品に、どう影響するか）を集める。
    # 6. MySQL の系統の製品に付いたスコアを集める。
    # 7. CVE の番号を確かめ、観測にまとめる。
    # 8. 説明の文を選ぶ。
    # 9. 読めなかった CVE を観測から外して、返す。
    #
    # 脆弱性の1件が読めないときは、CVE の番号が分かるかどうかで分けます。
    # - 番号が分かる: その1件だけを「読めない項目」（Unread）に入れて、ほかを読み続ける
    # - 番号が分からない: 文書の全体を、エラーとして止める。この後で、すべての文書の記載を CVE ごとに合わせる。
    #   どの CVE の記載が欠けたかが分からないと、正しく合わせられないため（設計書 7.1）
    #
    # 受け取る値
    #   Text: 文書の中身
    #   Url: その文書を受け取った場所
    # 返す値（表）
    #   Id: 文書の番号
    #   Released、Current: 公開日と改訂日。文書に書いてあるまま
    #   MySqlProducts: MySQL の系統の製品の数。製品の ID で数える
    #   Records: CVE の番号 -> 観測 の表
    #   Unread: 読めない項目の一覧。CVE の番号と、読めなかった理由を持つ
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][string]$Url)
    # 1. 文書を読み解き、文書の番号、公開日、改訂日を取り出します。
    $where = 'Oracle の文書 ' + $Url
    $document = Get-CWJsonObject (ConvertFrom-CWJson -Text $Text) $where
    $meta = Get-CWJsonValue $document 'document' Object $where
    $tracking = Get-CWJsonValue $meta 'tracking' Object ($where + ': document')
    $id = Get-CWJsonValue $tracking 'id' Text ($where + ': tracking')
    $released = Get-CWJsonValue $tracking 'initial_release_date' Text ($where + ': tracking')
    $current = Get-CWJsonValue $tracking 'current_release_date' Text ($where + ': tracking')
    # 公開日と改訂日が、日時として正しいかを確かめます。どちらが先かは確かめません。2025年10月の文書は、
    # 改訂日が公開日より前だったためです（設計書 7.1）。
    [void](ConvertTo-CWOracleTime $released ($where + ': initial_release_date'))
    [void](ConvertTo-CWOracleTime $current ($where + ': current_release_date'))
    # 人が読む勧告のページを、文書の参照先の一覧（references）から探します。無ければ、
    # 文書そのものの場所を使います。
    $link = $Url
    foreach ($reference in (Get-CWJsonValue $meta 'references' List ($where + ': document') -Optional -Minimum 1)) {
        $reference = Get-CWJsonObject $reference ($where + ': references の項目')
        $target = Get-CWJsonValue $reference 'url' Text ($where + ': references の項目')
        if ($target -cmatch $script:CWOracleAdvisoryPattern) { $link = $target; break }
    }

    # 2. 文書に載っている製品をすべて集め、その中から、MySQL の系統の製品を選びます。
    $products = Get-CWCsafProducts -Document $document -Where $where
    # mysql は、選んだ製品の表です。製品の ID から、その ID が指す製品を引けます。同じ ID に、
    # いくつもの製品が付いていることがあるので、1つの ID に、製品を一覧で持たせます。
    # 製品1つは、製品の名前と「除くときの名前」を持ちます。除くときの名前は、設定の Except（知らせから除く名前）
    # と比べるためのものです。その製品の上にある、種類が product_name の枝の名前を使います（「MySQL Server」
    # など。版は入らない）。その枝が無ければ、製品の名前を使います（設計書 7.1）。
    $mysql = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach ($productId in $products.Keys) {
        foreach ($product in $products[$productId]) {
            # 製品までの枝の中に、MySQL の系統（product_family）の枝があるかを見ます。あれば、
            # 除くときの名前（item）を決めます。それが、サーバー本体か接続部品のときだけ、表に加えます。
            # 例: 「Oracle MySQL」の下の「MySQL Workbench」は、ここで外れる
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

    # 3. この文書に載っているサーバー本体の、系列の一覧（listed）を作ります。系列は、版の始めの2つの数です。
    # 例: 「MySQL Server Version 8.4.0-8.4.12」の系列は「8.4」
    # ここに無い系列は、サポートが終わったか、まだ出ていない系列です。判定は、設定に書いた版の系列が、
    # ある CVE に書いていないときに、この一覧を見ます。影響が無いと読めるのか、「影響するかは確かめられない」
    # のかを、見分けるためです（設計書 7.1 の「MySQL の版の比べ方」）。
    $listed = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
    foreach ($productId in $mysql.Keys) {
        foreach ($name in $mysql[$productId].Keys) {
            if ($mysql[$productId][$name] -cne 'MySQL Server') { continue }
            $range = ConvertTo-CWMySqlRange $name
            # 版の範囲を読めない名前は、とばします。「From[0..1]」は、範囲の始めの版の、1つ目と2つ目の数です。
            if ($null -ne $range) { [void]$listed.Add($range.From[0..1] -join '.') }
        }
    }

    $records = [ordered]@{}
    $unread = [Collections.Generic.List[object]]::new()
    # 4. 脆弱性を1件ずつ読みます。
    foreach ($vulnerability in (Get-CWCsafVulnerabilities -Document $document -Where $where)) {
        # key は、読めなかったときに付ける、CVE の番号です。番号が書いていないか、番号の形でなければ、
        # 値なし（$null）のままです。
        $key = $null
        $named = $vulnerability['cve']
        if ($named -is [string] -and $named -cmatch $script:CWCvePattern) { $key = $named }
        try {
            # 5. この脆弱性の、製品ごとの状態を順に見て、MySQL の系統の製品だけを行にします。seen は、
            #    同じ行を2回入れないための控えです。
            $rows = [Collections.Generic.List[object]]::new()
            $seen = [Collections.Generic.HashSet[string]]::new()
            foreach ($item in (Get-CWCsafStatuses -Vulnerability $vulnerability -Products $products -Where $where)) {
                if (-not $mysql.ContainsKey($item.Id)) { continue }
                foreach ($name in $mysql[$item.Id].Keys) {
                    # Scope（影響する版の範囲を書く所）は、値なしにします。Oracle は、製品の名前の中に、
                    # 版の範囲を書いているためです。
                    if ($seen.Add($name + '|' + $item.Status)) { $rows.Add([ordered]@{ Name = $name; Item = $mysql[$item.Id][$name]; Scope = $null; Status = $item.Status }) }
                }
            }
            # 6. スコアを集めます。スコアは製品ごとに違うので、MySQL の系統の製品に付いたものだけを読みます。
            $scores = [Collections.Generic.List[object]]::new()
            foreach ($entry in (Get-CWJsonValue $vulnerability 'scores' List $where -Optional -Minimum 1)) {
                # 文書のスコア1つは、どの製品のスコアか（products）と、採点を持っています。products の中に、
                # MySQL の系統の製品が1つでもあれば読みます。無ければ、とばします。
                $entry = Get-CWJsonObject $entry ($where + ': scores の項目')
                $applies = $false
                foreach ($productId in (Get-CWJsonValue $entry 'products' List ($where + ': scores の項目') -Minimum 1)) {
                    [void](Get-CWCsafProduct -Products $products -Id $productId -Where ($where + ': scores の products'))
                    if ($mysql.ContainsKey([string]$productId)) { $applies = $true }
                }
                if (-not $applies) { continue }
                # products のほかの項目が、採点です。CVSS の版ごとに、別の項目になっています。
                foreach ($field in @($entry.Keys)) {
                    $name = [string]$field
                    if ($name -ceq 'products') { continue }
                    # 知らない名前の採点があれば、エラーにします。この部品を書いた時点の CSAF に無かった採点に、
                    # 重大のスコアが入っているかもしれないためです。
                    if ($script:CWCsafScoreFields -cnotcontains $name) { throw ($where + ': MySQL の scores に、知らない採点の項目があります: ' + $name) }
                    # 採点から、CVSS の版（version）と基本値（baseScore）を読みます。付けた組織（Scorer）は、
                    # いつも Oracle です。
                    $data = Get-CWJsonValue $entry $name Object ($where + ': scores の項目')
                    $version = Get-CWJsonValue $data 'version' Text ($where + ': scores の ' + $name)
                    if (-not $version) { throw ($where + ': scores の ' + $name + ' に、版がありません。') }
                    $scores.Add([ordered]@{ Scorer = 'Oracle'; Version = $version; Score = (ConvertTo-CWScore $data['baseScore'] ($where + ': scores の ' + $name + ' baseScore')) })
                }
            }
            # 行もスコアも無ければ、ほかの製品だけの脆弱性です。何も残さずに、次へ進みます。
            if ($rows.Count -eq 0 -and $scores.Count -eq 0) { continue }
            # 7. CVE の番号を確かめます。番号が無い、番号の形でない、同じ文書に2回ある、のどれかなら、
            #    エラーにします。MySQL に関係のある項目だけで確かめます。読まない項目の形の違いで、
            #    読めない記録を作らないためです（設計書 7.1）。
            $cve = Get-CWJsonValue $vulnerability 'cve' Text ($where + ': MySQL の vulnerabilities の項目')
            if ($cve -cnotmatch $script:CWCvePattern) { throw ($where + ': MySQL の項目の cve が、CVE の ID ではありません: ' + $cve) }
            if ($records.Contains($cve)) { throw ($where + ': ' + $cve + ' が2回あります。') }
            # 読んだものを、観測にまとめます。サーバー本体の行があれば、3で作った系列の一覧も、
            # Series という名前で持たせます。
            $observation = New-CWObservation
            $observation.Published = $released
            $observation.Url = $link
            $observation.Scores = $scores.ToArray()
            $observation.Rows = $rows.ToArray()
            foreach ($row in $rows) { if ($row.Item -ceq 'MySQL Server') { $observation['Series'] = [string[]]@($listed); break } }
            # 8. 説明の文を選びます。文書の注記（notes）のうち、区分（category）
            #    が description のものが、説明です。
            $first = $null
            foreach ($note in (Get-CWJsonValue $vulnerability 'notes' List ($where + ': ' + $cve) -Optional -Minimum 1)) {
                $note = Get-CWJsonObject $note ($where + ': ' + $cve + ' の notes の項目')
                if ((Get-CWJsonValue $note 'category' Text ($where + ': ' + $cve + ' の notes の項目')) -cne 'description') { continue }
                $description = Get-CWJsonValue $note 'text' Text ($where + ': ' + $cve + ' の notes の項目')
                if (-not $description) { continue }
                if ($null -eq $first) { $first = $description }
                # 説明は、製品ごとに書いてあります。MySQL と書いてある、最初のものを選びます。
                if ($description.IndexOf('MySQL', [StringComparison]::OrdinalIgnoreCase) -ge 0) { $observation.Description = $description; break }
            }
            # MySQL と書いてある説明が無ければ、最初の説明を使います。
            if ($null -eq $observation.Description) { $observation.Description = $first }
            $records[$cve] = $observation
        }
        catch {
            # この1件の中に、想定と違うものがありました。CVE の番号が分からなければ、文書の全体をエラーとして
            # 止めます。分かれば、番号と理由を読めない項目に入れて、次の1件へ進みます。
            if ($null -eq $key) { throw }
            $unread.Add((New-CWUnread $key $_.Exception.Message))
        }
    }
    # 9. 読めない項目と同じ番号の CVE を、観測から外します。1つの文書に同じ番号が2回あったときは、
    #    どちらが正しいか分からないので、読めた方も使いません（設計書 7.1）。
    Remove-CWUnreadRecords $records $unread.ToArray()
    return [ordered]@{ Id = $id; Released = $released; Current = $current; MySqlProducts = $mysql.Count; Records = $records; Unread = $unread.ToArray() }
}

function Merge-CWOracleDocuments {
    # その回に受け取ったすべての文書の記載を、CVE ごとに1つに合わせます（設計書 7.1）。
    #
    # この関数は、次の順に進みます。
    # 1. 文書を、改訂日の新しい順に並べる。
    # 2. 新しい文書から順に見て、CVE ごとに記載を合わせる。
    # 3. どれかの文書で読めなかった CVE を外して、返す。
    #
    # 合わせ方は、次のとおりです。
    # - 行、スコア、サーバー本体の系列（Series）: すべての文書のもの。同じものは1つにする
    # - 公開日: いちばん古い文書の日
    # - リンクと説明の文: いちばん新しい文書のもの
    #
    # どれかの文書で読めなかった CVE は、ほかの文書に記載があっても、観測を作りません。欠けたまま合わせると、
    # スコアや製品が減ったように見えるためです。
    # どの文書にも MySQL の系統の製品が無ければ、エラーとして止めます。Oracle が系統の名前を
    # 変えたとみなすためです（設計書 10章）。
    #
    # 受け取る値
    #   Documents: ConvertFrom-CWOracleCsaf が返したものの一覧。読めない文書があった回は、調査が、
    #     前の記録の記載も、いちばん古い文書の形にして加える
    # 返す値（表）
    #   Records: CVE の番号 -> 観測 の表
    #   Unread: 読めない項目の一覧。すべての文書のもの
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Documents)
    # 1. 文書を新しい順に並べるための文字（keys）を、文書ごとに作ります。MySQL の系統の製品の数も、
    #    合わせて数えます。
    $total = 0
    $keys = [string[]]::new($Documents.Length)
    for ($i = 0; $i -lt $Documents.Length; $i++) {
        $total += [int]$Documents[$i].MySqlProducts
        $time = ConvertTo-CWOracleTime ([string]$Documents[$i].Current) 'Oracle の文書の current_release_date'
        # 新しい文書ほど、前に来るようにします。とても大きい数から、改訂日を表す数を引くと、
        # 新しい日ほど小さい数になります。文字として並べても順が変わらないように、19けたにそろえます。
        # 後ろに文書の番号を付けるので、改訂日が同じなら、番号の順になります。
        $keys[$i] = ([long]::MaxValue - $time.UtcTicks).ToString('D19', $script:CWObservationInvariant) + '|' + [string]$Documents[$i].Id
    }
    # MySQL の系統の製品が、どの文書にも1つも無ければ、ここで止めます。
    if ($total -eq 0) { throw ('Oracle の ' + $Documents.Length + ' つの文書のどれにも、MySQL の系統の製品がありません。') }
    $sorted = [object[]]$Documents.Clone()
    # keys を小さい順に並べ、文書も同じ順に並べ替えます。[Array] などは、値の種類を示す印です。これが無いと、
    # PowerShell は、keys だけを並べて文書を並べない命令のほうを選んでしまいます。
    [Array]::Sort([Array]$keys, [Array]$sorted, [Collections.IComparer][StringComparer]::Ordinal)
    # 2. 新しい文書から順に見て、CVE ごとに記載を合わせます。seen は、同じ行やスコアを2回入れないための
    #    控えです。CVE ごとに持ちます。
    $records = [ordered]@{}
    $seen = @{}
    foreach ($document in $sorted) {
        foreach ($cve in $document.Records.Keys) {
            $content = $document.Records[$cve]
            # 初めて出てきた CVE なら、合わせたものを入れる場所を作ります。新しい文書から見ているので、
            # リンクは、ここで決まります。
            if (-not $records.Contains($cve)) {
                $records[$cve] = New-CWObservation
                $records[$cve].Published = $content.Published
                $records[$cve].Url = $content.Url
                $seen[$cve] = [Collections.Generic.HashSet[string]]::new()
                $records[$cve].Scores = [Collections.Generic.List[object]]::new()
                $records[$cve].Rows = [Collections.Generic.List[object]]::new()
            }
            $merged = $records[$cve]
            # 説明の文は、まだ無いときだけ入れます。公開日は、もっと古い日があれば、そちらに替えます。
            if ($null -eq $merged.Description -and $content.Description) { $merged.Description = $content.Description }
            $published = ConvertTo-CWOracleTime ([string]$content.Published) 'Oracle の文書の initial_release_date'
            if ($published -lt (ConvertTo-CWOracleTime ([string]$merged.Published) 'Oracle の文書の initial_release_date')) { $merged.Published = $content.Published }
            # 行を加えます。名前と状態が同じ行は、1つにします。
            foreach ($row in $content.Rows) { if ($seen[$cve].Add('R|' + $row.Name + '|' + $row.Status)) { $merged.Rows.Add($row) } }
            # サーバー本体の系列を加えます。「SortedSet」は、同じものを1つにして、順に並べておく一覧です。
            if (Test-CWKey $content 'Series') {
                $all = [Collections.Generic.SortedSet[string]]::new([string[]]@($content['Series']), [StringComparer]::Ordinal)
                if ($merged.Contains('Series')) { $all.UnionWith([string[]]@($merged['Series'])) }
                $merged['Series'] = [string[]]@($all)
            }
            # スコアを加えます。CVSS の版と値が同じスコアは、1つにします。
            foreach ($score in $content.Scores) {
                $text = 'S|' + $score.Version + '|' + ([decimal]$score.Score).ToString($script:CWObservationInvariant)
                if ($seen[$cve].Add($text)) { $merged.Scores.Add($score) }
            }
        }
    }
    # 行とスコアを、書き足すための形から、ふつうの一覧に直します。
    foreach ($cve in @($records.Keys)) {
        $records[$cve].Scores = $records[$cve].Scores.ToArray()
        $records[$cve].Rows = $records[$cve].Rows.ToArray()
    }
    # 3. すべての文書の、読めない項目を集めます。その CVE を、合わせたものから外して返します。
    $unread = [Collections.Generic.List[object]]::new()
    foreach ($document in $sorted) { foreach ($entry in @($document.Unread)) { $unread.Add($entry) } }
    Remove-CWUnreadRecords $records $unread.ToArray()
    return [ordered]@{ Records = $records; Unread = $unread.ToArray() }
}
