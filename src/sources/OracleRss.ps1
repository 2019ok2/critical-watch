# Oracle が公開している、脆弱性の勧告の文書の一覧を読む部品です。
#
# Oracle は、製品の脆弱性の勧告を、CSAF という形の文書で出しています。MySQL の脆弱性も、
# その中に書いてあります。この一覧（RSS）には、それぞれの文書の場所（URL）が並んでいます。ここから、
# 受け取りに行く文書の場所を取り出します。
# 一覧の場所: https://www.oracle.com/docs/tech/security-alerts/oracle-cpu-csaf-rss.xml
#
# このファイルが受け持つのは、一覧の読み方だけです。文書の中身のどこを読むかは、
# src\sources\OracleCsaf.ps1 が受け持ちます。いつ、何を受け取り、どう記録するかは、
# 調査の部品（src\investigations\OracleMySql.ps1）が受け持ちます。
#
# 一覧にある日付と題名は、読みません。文書が後から直されても、一覧の日付は変わらないことがあるためです。
# たとえば、2026年11月の文書は、一覧では 11-17 のままで、文書の中では 12-04 に直されていました。題名にも、
# 月の誤りがありました。
#
# 1つの項目でも読めなければ、エラーとして止めます。どの文書が欠けたか分からないためです。
# その回の Oracle の調査は「取得できず」になります。
#
# この部品は、ほかの部品を使いません。
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.1 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 文書の一覧（RSS）の場所です。
$script:CWOracleRssUrl = 'https://www.oracle.com/docs/tech/security-alerts/oracle-cpu-csaf-rss.xml'
# 正しい文書の場所かを見分けるための、文字の並びの型（正規表現）です。Oracle のサイトの、「.json」
# で終わる場所に当たります。例: https://www.oracle.com/…/cspudec2026csaf.json
$script:CWOracleDocumentPattern = '^https://www\.oracle\.com/[A-Za-z0-9/._-]+\.json$'

function ConvertFrom-CWOracleRss {
    # 文書の一覧（RSS）を読んで、文書の場所を、載っている順に並べて返します。
    #
    # RSS には、文書が1つずつ、item という区切りで並んでいます。読むのは、その中の link の欄だけです。
    # たとえば、次の形です。
    # 例: <item> … <link>https://www.oracle.com/…/cspudec2026csaf.json</link> … </item>
    # 想定した形でなければ、エラーとして止めます。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $settings = New-Object Xml.XmlReaderSettings
    # 外から受け取った XML なので、中身を読む以外のことはさせません。XML には、ほかのファイルやインターネットの
    # 場所を読み込ませる書き方（DTD と、外部の参照）があります。ここでは、それを受け付けません。
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    # 全体を XML として読み解き、項目を取り出します。1つも無ければ、想定した形ではないので、
    # エラーとして止めます。
    $xml = New-Object Xml.XmlDocument
    $xml.XmlResolver = $null
    $reader = [Xml.XmlReader]::Create((New-Object IO.StringReader($Text.TrimStart([char]0xFEFF))), $settings)
    try { $xml.Load($reader) }
    catch [Xml.XmlException] { throw ('Oracle の文書の一覧が、XML として読めません: ' + $_.Exception.Message) }
    finally { $reader.Dispose() }
    $items = $xml.SelectNodes('/rss/channel/item')
    if ($items.Count -eq 0) { throw 'Oracle の文書の一覧に、項目（item）が1つもありません。' }
    # 項目を1つずつ見て、文書の場所を集めます。
    $urls = [Collections.Generic.List[string]]::new()
    foreach ($item in $items) {
        $link = $item.SelectSingleNode('link')
        if ($null -eq $link) { throw 'Oracle の文書の一覧に、link の無い項目があります。' }
        # link の欄には、場所の前後に、改行と空白が入っていることがあります。除いてから、正しい場所の形か、
        # 2回目でないかを確かめます。
        $url = $link.InnerText.Trim()
        if ($url -cnotmatch $script:CWOracleDocumentPattern) { throw ('Oracle の文書の一覧の link が、Oracle のサイトの JSON ではありません: ' + $url) }
        if ($urls.Contains($url)) { throw ('Oracle の文書の一覧に、同じ link が2回あります: ' + $url) }
        $urls.Add($url)
    }
    return , $urls.ToArray()
}
