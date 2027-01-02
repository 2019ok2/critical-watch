# 実際に悪用されたことが確認された脆弱性の一覧（KEV）を読む部品です。
#
# KEV は、アメリカの政府機関 CISA が出しています。CVE の番号、載った日、製品の開発元と名前、
# 説明が書いてあります。ここに載った脆弱性は、もう攻撃に使われています。そこで、監視製品に関係すれば、
# 評価やスコアにかかわらず、すぐに知らせます（設計書 5.1）。
# 一覧の場所: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
#
# このファイルが受け持つのは、受け取った中身のどこを読むかです。いつ受け取り、どう記録するかは、
# 調査の部品（src\investigations\CisaKev.ps1）が受け持ちます。
#
# 形の崩れた項目は、中身を推測で補わず、読めない記録にします。ほかの項目は、そのまま使います。
#
# この部品は、src\Store.ps1（JSON の読み解き）と src\Observations.ps1（観測と、読めない記録の形）を使います。
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.1 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 一覧のファイルの場所です。CISA の公式サイトから受け取ります。GitHub にも写しがありますが、
# 数時間から半日（最大 13.8時間）遅れるので、使いません（実験 AE）。
$script:CWKevUrl = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'

function ConvertFrom-CWKevCatalog {
    # KEV の一覧の全体を読んで、観測（脆弱性1件分の情報）にします。
    #
    # 一覧は JSON という形です。たとえば、次のように書いてあります。
    # 例: "count": 1826
    # 例: "vulnerabilities": [ { "cveID": "CVE-2026-12345", "dateAdded": "2026-12-09", … } ]
    #
    # 中身が空の一覧も、正しい一覧として扱います。「すべての CVE の掲載が終わった」という意味になります
    # （設計書 5.3）。一覧（vulnerabilities）そのものが無いときは、エラーとして止めます。
    # 別のものを受け取ったのに、空の一覧と取り違えて、「掲載が終わった」と知らせないためです。
    #
    # 返す値（表）
    #   Records: CVE の番号を見出しにした、観測の表
    #   Unread: 読めない記録の一覧
    param([Parameter(Mandatory = $true)][string]$Text)
    # 全体を読み解いて、脆弱性の一覧と、CISA が書いた件数を取り出します。
    $catalog = Get-CWJsonObject (ConvertFrom-CWJson -Text $Text) 'CISA KEV のカタログ'
    $items = Get-CWJsonValue $catalog 'vulnerabilities' List 'CISA KEV のカタログ'
    $count = Get-CWJsonValue $catalog 'count' Count 'CISA KEV のカタログ'
    # CISA が書いた件数と、並んでいる数が違えば、一部が欠けているおそれがあります。どの CVE が欠けたかは
    # 分からないので、番号の無い読めない記録を1件加えます。載っている項目は、そのまま使います（設計書 7.1）。
    $records = [ordered]@{}
    $unread = [Collections.Generic.List[object]]::new()
    if ($count -ne $items.Count) { $unread.Add((New-CWUnread $null ('CISA KEV のカタログは ' + $count + ' 件と書いているのに、' + $items.Count + ' 件あります。'))) }
    # 1件ずつ読みます。想定と違う所があれば、その1件を読めない記録に入れて、次へ進みます。key は、
    # いま読んでいる CVE の番号です。番号が読めないうちは、値なしです。
    foreach ($item in $items) {
        $key = $null
        try {
            $item = Get-CWJsonObject $item 'CISA KEV の項目'
            $id = Get-CWJsonValue $item 'cveID' Text 'CISA KEV の項目'
            if ($id -cnotmatch $script:CWCvePattern) { throw ('CISA KEV に、CVE の ID でない項目があります: ' + $id) }
            $key = $id
            $where = 'CISA KEV の ' + $key
            if ($records.Contains($key)) { throw ('CISA KEV に ' + $key + ' が2回載っています。') }
            # 載った日、製品の開発元と名前、説明を取り出します。載った日が空なら、読めないものとします。判定は、
            # 載った日があることで、KEV に載っていると見分けるためです。
            $added = Get-CWJsonValue $item 'dateAdded' Text $where
            if (-not $added) { throw ($where + ': dateAdded が空です。') }
            $product = (Get-CWJsonValue $item 'product' Text $where).Trim()
            $name = (Get-CWJsonValue $item 'vendorProject' Text $where) + ' ' + $product
            $description = Get-CWJsonValue $item 'shortDescription' Text $where
            $observation = New-CWObservation
            $observation.KevAdded = $added
            if ($description) { $observation.Description = $description }
            # 行の名前は、開発元と製品名をつないだものです。例: Linux Kernel
            # 設定の Except で除くかを決めるときの名前（Item）は、製品名だけです（設計書 7.1）。
            $observation.Rows = @([ordered]@{ Name = $name.Trim(); Item = $product; Scope = $null; Status = 'Affected' })
            $records[$key] = $observation
        }
        catch { $unread.Add((New-CWUnread $key $_.Exception.Message)) }
    }
    # 2回載っていた CVE は、どちらが正しいか分からないので、読めたほうも外してから返します。
    Remove-CWUnreadRecords $records $unread.ToArray()
    return [ordered]@{ Records = $records; Unread = $unread.ToArray() }
}
