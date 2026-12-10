# Oracle の文書の一覧（docs/design.md 7.1）: 勧告の文書（CSAF）の場所を並べた RSS を読む。
# 取得する URL: https://www.oracle.com/docs/tech/security-alerts/oracle-cpu-csaf-rss.xml
# RSS の日付と題名は読まない。文書の改訂が日付に表れず、題名には月の誤りがあったため。
# 追加の部品は要らない。

$script:CWOracleRssUrl = 'https://www.oracle.com/docs/tech/security-alerts/oracle-cpu-csaf-rss.xml'
$script:CWOracleDocumentPattern = '^https://www\.oracle\.com/[A-Za-z0-9/._-]+\.json$'

function ConvertFrom-CWOracleRss {
    # RSS: 文書の URL の一覧（RSS に載っている順）。想定した形でなければ例外を投げる。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $settings = New-Object Xml.XmlReaderSettings
    # 外の定義を読みに行かない。
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $xml = New-Object Xml.XmlDocument
    $xml.XmlResolver = $null
    $reader = [Xml.XmlReader]::Create((New-Object IO.StringReader($Text.TrimStart([char]0xFEFF))), $settings)
    try { $xml.Load($reader) }
    catch [Xml.XmlException] { throw ('Oracle の文書の一覧が、XML として読めません: ' + $_.Exception.Message) }
    finally { $reader.Dispose() }
    $items = $xml.SelectNodes('/rss/channel/item')
    if ($items.Count -eq 0) { throw 'Oracle の文書の一覧に、項目（item）が1つもありません。' }
    $urls = [Collections.Generic.List[string]]::new()
    foreach ($item in $items) {
        $link = $item.SelectSingleNode('link')
        if ($null -eq $link) { throw 'Oracle の文書の一覧に、link の無い項目があります。' }
        # link の中に、改行と空白が入っていることがある。
        $url = $link.InnerText.Trim()
        if ($url -cnotmatch $script:CWOracleDocumentPattern) { throw ('Oracle の文書の一覧の link が、Oracle のサイトの JSON ではありません: ' + $url) }
        if ($urls.Contains($url)) { throw ('Oracle の文書の一覧に、同じ link が2回あります: ' + $url) }
        $urls.Add($url)
    }
    return , $urls.ToArray()
}
