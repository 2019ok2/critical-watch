# ALAS（docs/design.md 5.1、7.1）: Amazon Linux 2023 の勧告の一覧（AWS の RSS。すべての勧告が載っている）を読む。
# 取得する URL: https://alas.aws.amazon.com/AL2023/alas.rss
# 深刻度は勧告に付いていて、CVE ごとの評価ではない。そのため、勧告の記録（深刻度を持つ）と、
# CVE の記録（Amazon Linux との関係の行だけを持つ）を作る。
# 勧告は、修正版が出たときに公開される。どの行も、修正版の有無（Fix）は Fixed（5.1）。
# RSS には、修正版の版が無い。更新済みの判定（7.4）に使う版は、AWS がパッケージの置き場に置いている更新情報
# （updateinfo.xml.gz。勧告ごとの、パッケージの名前と版）から取る。
# src/Observations.ps1 が要る。

$script:CWAlasUrl = 'https://alas.aws.amazon.com/AL2023/alas.rss'
$script:CWAlasAdvisoryUrl = 'https://alas.aws.amazon.com/AL2023/'
# パッケージの置き場の、今の場所を書いた1行。場所は、中身が変わると変わる。
$script:CWAlasMirrorUrl = 'https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/mirror.list'
$script:CWAlasMirrorPattern = '^https://cdn\.amazonlinux\.com/al2023/core/guids/[0-9a-f]{64}/x86_64/?$'
$script:CWAlasIdPattern = '^ALAS2023[A-Z0-9]*-[0-9]{4}-[0-9]+$'
# いちばん古い公開日と、その日の勧告の数（2027-01-01 に数えた）。RSS にこれより少なければ、古い勧告が省かれている（7.1）。
$script:CWAlasOldestDay = 'Wed, 22 Mar 2023 '
$script:CWAlasOldestCount = 143
# RSS が使う深刻度の語と、記録に書く語。大文字と小文字は区別しない（「Important」と書いた勧告が、前にあった）。
# 知らない語は、Critical に当たる新しい語かもしれないので、読めない記録にする。
$script:CWAlasLevels = @{ critical = 'Critical'; important = 'Important'; medium = 'Medium'; low = 'Low' }

function ConvertFrom-CWAlasUpdates {
    # 更新情報（gzip のままのバイト列）: 勧告の ID -> 修正版の名前（「名前-エポック:版-リリース」の、名前を除いた部分）を
    # 決めるための値 @{ Own = パッケージの名前 -> 版; Only = 版が1種類だけなら、その版 }。形が違えば、例外を投げる。
    param([Parameter(Mandatory = $true)][byte[]]$Bytes)
    $found = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $settings = [Xml.XmlReaderSettings]::new()
    # 外から受け取った XML なので、DTD と外部の参照は読まない。
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $stream = [IO.MemoryStream]::new($Bytes, $false)
    $gzip = $null
    $reader = $null
    try {
        $gzip = [IO.Compression.GZipStream]::new($stream, [IO.Compression.CompressionMode]::Decompress)
        $reader = [Xml.XmlReader]::Create($gzip, $settings)
        $entry = $null
        while ($reader.Read()) {
            if ($reader.NodeType -ne [Xml.XmlNodeType]::Element) { continue }
            if ($reader.LocalName -ceq 'id') {
                $id = $reader.ReadString()
                if ($id -cnotmatch $script:CWAlasIdPattern -or $found.ContainsKey($id)) { throw ('Amazon の更新情報に、勧告の ID の形でないか、2回目の ID があります: ' + $id) }
                $entry = @{ Own = @{}; Only = $null; Same = $true }
                $found[$id] = $entry
            }
            elseif ($reader.LocalName -ceq 'package') {
                $version = $reader.GetAttribute('epoch') + ':' + $reader.GetAttribute('version') + '-' + $reader.GetAttribute('release')
                $name = $reader.GetAttribute('name')
                if (-not $name -or $version -cnotmatch '^[0-9]+:[^:/ -]+-[^:/ -]+$') { throw ('Amazon の更新情報の、パッケージの版の形が違います: ' + $name + ' ' + $version) }
                # 同じ名前は、CPU の種類ごとにある。違う版があれば、使わない。
                if ($entry.Own.ContainsKey($name) -and $entry.Own[$name] -cne $version) { $entry.Own[$name] = '' } else { $entry.Own[$name] = $version }
                if ($null -eq $entry.Only) { $entry.Only = $version } elseif ($entry.Only -cne $version) { $entry.Same = $false }
            }
        }
    }
    finally {
        if ($null -ne $reader) { $reader.Dispose() }
        if ($null -ne $gzip) { $gzip.Dispose() }
        $stream.Dispose()
    }
    if ($found.Count -eq 0) { throw 'Amazon の更新情報に、勧告が1つもありません。' }
    foreach ($entry in $found.Values) { if (-not $entry.Same) { $entry.Only = $null } }
    return $found
}

function Get-CWAlasFixText {
    # 勧告の修正版の名前（「openssl-1:3.0.8-1.amzn2023.0.5」）。Package は、勧告のパッケージの欄（元のパッケージの名前）。
    # 同じ名前のパッケージの版を使う。無ければ、勧告のすべてのパッケージが同じ版のときだけ、その版を使う。決まらなければ $null。
    param([Parameter(Mandatory = $true)]$Updates, [Parameter(Mandatory = $true)][string]$Advisory, [Parameter(Mandatory = $true)][string]$Package)
    if (-not $Updates.ContainsKey($Advisory)) { return $null }
    $version = $Updates[$Advisory].Own[$Package]
    if (-not $version) { $version = $Updates[$Advisory].Only }
    if (-not $version) { return $null }
    return $Package + '-' + $version
}

function Add-CWAlasFixes {
    # 観測（Records）の、勧告を持つ行に、修正版の名前を加える。Texts は、勧告の ID -> 修正版の名前。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Records, [Parameter(Mandatory = $true)][Collections.IDictionary]$Texts)
    foreach ($record in $Records.Values) { foreach ($row in $record['Rows']) { if ($Texts.ContainsKey([string]$row['Scope'])) { $row['Scope'] = $Texts[[string]$row['Scope']] + '、' + $row['Scope'] } } }
}

function Get-CWAlasField {
    # RSS の1つの勧告（item）の、1つの欄の文。前後の空白と改行は除く。欄が無ければ、例外を投げる。
    param([Parameter(Mandatory = $true)]$Item, [Parameter(Mandatory = $true)][string]$Name)
    $node = $Item.SelectSingleNode($Name)
    if ($null -eq $node) { throw ('ALAS の RSS に、' + $Name + ' の無い勧告があります。') }
    return $node.InnerText.Trim()
}

function ConvertFrom-CWAlasList {
    # 勧告の一覧（RSS）: @{ Advisories = 勧告の数; Records = キー -> 観測; Unread = 読めない勧告 }。キーは、
    # 勧告の ID と、勧告に載っている CVE。AWS は RSS の書き方を公開していないので、想定した形かを確かめる。勧告は
    # 1つずつ読み、読めない勧告は Unread に入れる。XML として読めないか、勧告が1つも無ければ、例外を投げる（7.1）。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $settings = [Xml.XmlReaderSettings]::new()
    # 外から受け取った XML なので、DTD と外部の参照は読まない。
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $xml = [Xml.XmlDocument]::new()
    $xml.XmlResolver = $null
    $reader = [Xml.XmlReader]::Create([IO.StringReader]::new($Text), $settings)
    try { $xml.Load($reader) }
    catch [Xml.XmlException] { throw ('ALAS の RSS が、XML として読めません: ' + $_.Exception.GetBaseException().Message) }
    finally { $reader.Dispose() }
    $items = $xml.SelectNodes('/rss/channel/item')
    if ($items.Count -eq 0) { throw 'ALAS の RSS に、勧告（item）が1つもありません。' }

    $records = [ordered]@{}
    $unread = [Collections.Generic.List[object]]::new()
    foreach ($item in $items) {
        $key = $null
        try {
            $title = Get-CWAlasField $item 'title'
            $id = $title.Split(' ')[0]
            if ($id -cnotmatch $script:CWAlasIdPattern) { throw ('ALAS の RSS に、勧告の ID で始まらない題名があります: ' + $title) }
            $key = $id
            $where = 'ALAS の RSS の ' + $id
            if ($title -cnotmatch '^[^ ]+ \(([^()]*)\): ([^ ].*)$') { throw ($where + ': 題名が「ID (深刻度): パッケージ」の形ではありません: ' + $title) }
            $word = $Matches[1]
            $package = $Matches[2]
            if (-not $script:CWAlasLevels.ContainsKey($word)) { throw ($where + ': 知らない深刻度です: ' + $word) }
            if ($records.Contains($id)) { throw ($where + ': 同じ勧告が2回あります。') }
            $url = $script:CWAlasAdvisoryUrl + $id + '.html'
            if ((Get-CWAlasField $item 'link') -cne $url) { throw ($where + ': リンクが、その勧告のページではありません。') }
            # 公開日時は「Sat, 19 Dec 2026 19:14:00 GMT」の形（世界時）。
            $date = Get-CWAlasField $item 'pubDate'
            $released = [DateTimeOffset]::MinValue
            if (-not [DateTimeOffset]::TryParseExact($date, 'r', $script:CWObservationInvariant, [Globalization.DateTimeStyles]::None, [ref]$released)) { throw ($where + ': 公開日時の形が違います: ' + $date) }
            $cves = [Collections.Generic.List[string]]::new()
            foreach ($found in [regex]::Matches((Get-CWAlasField $item 'description'), '[^\s,]+')) {
                if ($found.Value -cnotmatch $script:CWCvePattern) { throw ($where + ': CVE の欄に、CVE の ID でない語があります: ' + $found.Value) }
                if (-not $cves.Contains($found.Value)) { $cves.Add($found.Value) }
            }

            # 勧告の記録: 深刻度は勧告のもの。
            $observation = New-CWObservation
            $observation.Published = $released.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ', $script:CWObservationInvariant)
            $observation.Url = $url
            $observation.Ratings = @([ordered]@{ Rater = 'Amazon Linux'; Level = $script:CWAlasLevels[$word] })
            # 除くときの名前は、題名のパッケージの名前（7.1）。
            $observation.Rows = @([ordered]@{ Name = ('Amazon Linux 2023 ' + $package); Item = $package; Scope = $id; Status = 'Affected'; Fix = 'Fixed' })
            $observation.Description = $package
            if ($cves.Count -gt 0) { $observation.Description = $package + ': ' + ($cves.ToArray() -join ', ') }
            # 勧告のスコアは、載っている CVE の NVD のスコアから決める（5.1）。
            $observation.Cves = $cves.ToArray()
            $records[$id] = $observation
        }
        catch { $unread.Add((New-CWUnread $key $_.Exception.Message)) }
    }
    $oldest = [regex]::Matches($Text, '<pubDate>\s*' + $script:CWAlasOldestDay).Count
    if ($oldest -lt $script:CWAlasOldestCount) { $unread.Add((New-CWUnread $null ('ALAS の RSS に、2023-03-22 の勧告が ' + $oldest + ' 件しかありません（' + $script:CWAlasOldestCount + ' 件のはず）。古い勧告が省かれています。'))) }
    # CVE の記録に入れる行（その勧告で、そのパッケージの修正版が出た）を、公開日時の新しい勧告から順に集める。リンクは、いちばん
    # 新しい勧告のページ。公開日時が同じ勧告は、RSS が作り直されると、並びが入れ替わることがある。載っている順のままだと、
    # 中身が同じでも「変わった」になるので、勧告の ID の順にする（7.1）。
    $cveRows = [ordered]@{}
    $cveUrls = @{}
    # Sort-Object が返す文字列は、そのままでは JSON に書けない（循環参照になる）ので、普通の文字列に直す。
    $order = [string[]]@($records.Keys | Sort-Object -Property @{ Expression = { $records[$_].Published }; Descending = $true }, @{ Expression = { $_ } })
    foreach ($id in $order) {
        $row = $records[$id].Rows[0]
        foreach ($cve in $records[$id].Cves) {
            if (-not $cveRows.Contains($cve)) { $cveRows[$cve] = [Collections.Generic.List[object]]::new(); $cveUrls[$cve] = $records[$id].Url }
            $cveRows[$cve].Add([ordered]@{ Name = $row.Name; Item = $row.Item; Scope = $id; Status = 'Affected'; Fix = 'Fixed' })
        }
    }
    Remove-CWUnreadRecords $records $unread.ToArray()
    $advisories = $records.Count
    foreach ($cve in $cveRows.Keys) {
        $observation = New-CWObservation
        $observation.Url = $cveUrls[$cve]
        $observation.Rows = $cveRows[$cve].ToArray()
        $records[$cve] = $observation
    }
    return [ordered]@{ Advisories = $advisories; Records = $records; Unread = $unread.ToArray() }
}
