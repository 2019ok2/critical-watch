# AWS が公開している、Amazon Linux 2023 の勧告の一覧を読む部品です。
#
# 勧告（ALAS）は、AWS が修正版を出したときのお知らせです。どのパッケージの修正版が、いつ出たかが分かります。
# それで直る CVE と、深刻度も書いてあります。AWS は、すべての勧告を載せた一覧を、RSS という形の1つのファイルで
# 配っています（https://alas.aws.amazon.com/AL2023/alas.rss）。
#
# このファイルが受け持つのは、受け取った中身のどこを読むかです。いつ、何を受け取り、どう記録するかは、
# 調査の部品（src\investigations\Alas.ps1）が受け持ちます。
#
# 読んだ結果は、2種類の観測（脆弱性1件分の情報）にします。
# - 勧告の観測: 修正版の出たパッケージと、深刻度を持ちます。深刻度をここに持たせるのは、CVE ごとではなく、
#   勧告に付いているためです。
# - CVE の観測: その CVE が、Amazon Linux のどのパッケージに影響するかと、勧告のページの URL だけを持ちます。
# 勧告は、修正版が出たときに公開されます。そこで、どの行も、修正版の有無は「出ている」（Fixed）
# とします（設計書 5.1）。
#
# RSS には、修正版の版（3.0.8-1.amzn2023.0.5 など）が書いてありません。サーバーが更新済みかを決める
# （設計書 7.4）には、この版が要ります。そこで、AWS がパッケージの置き場に置いている「更新情報」
# （updateinfo.xml.gz）も読みます。勧告ごとに、パッケージの名前と版が書いてあるファイルです。
#
# 形の崩れた勧告は、中身を推測で補わず、読めない記録にします。ほかの勧告は、そのまま使います。
# 一覧の全体が読めないときは、エラーとして止めます。その回の調査は「取得できず」になります。
# 更新情報だけが読めないときは、調査の部品が、それを読めない記録にして、勧告の調査を続けます。
#
# この部品は、src\Observations.ps1（観測と、読めない記録の形）を使います。
# 「設計書」は docs/design.md です。くわしい決まりは、その 5.1 と 7.1 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 1つ目は、勧告の一覧（RSS）の場所です。
# 2つ目は、勧告1件ずつのページが並ぶ場所です。後ろに「<勧告の ID>.html」を付けると、
# その勧告のページの場所になります。
$script:CWAlasUrl = 'https://alas.aws.amazon.com/AL2023/alas.rss'
$script:CWAlasAdvisoryUrl = 'https://alas.aws.amazon.com/AL2023/'
# パッケージの置き場の、今の場所を書いた1行だけのファイルです。置き場の場所は、中身が変わるたびに変わるので、
# 先にこの1行を読みます。
$script:CWAlasMirrorUrl = 'https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/mirror.list'
# その1行が、正しい場所の形かを見分けるための、文字の並びの型（正規表現）です。
# 「https://cdn.amazonlinux.com/al2023/core/guids/」の後に、数字か a から f の英字が64文字と、「/x86_64」
# が続くものに当たります。終わりの「/」は、あっても無くてもかまいません。
$script:CWAlasMirrorPattern = '^https://cdn\.amazonlinux\.com/al2023/core/guids/[0-9a-f]{64}/x86_64/?$'
# 勧告の ID の形です。例: ALAS2023-2026-1234。kernel を動かしたまま直す修正（ALAS2023LIVEPATCH-…）と、
# NVIDIA の部品（ALAS2023NVIDIA-…）の勧告にも当たります。
$script:CWAlasIdPattern = '^ALAS2023[A-Z0-9]*-[0-9]{4}-[0-9]+$'
# いちばん古い公開日の書き方と、その日に公開された勧告の数です（2027-01-01 に数えた値）。
# RSS に載っているこの日の勧告が、これより少なければ、古い勧告が省かれるようになったと分かります（設計書 7.1）。
$script:CWAlasOldestDay = 'Wed, 22 Mar 2023 '
$script:CWAlasOldestCount = 143
# 深刻度の語の対応の表です。左が RSS の語、右が記録に書く語です。大文字と小文字は区別しません。「Important」
# と大文字で始めた勧告が、前にあったためです。
# 表に無い語の勧告は、読めない記録にします。Critical に当たる新しい語かもしれないので、
# 黙って低く扱わないためです。
$script:CWAlasLevels = @{ critical = 'Critical'; important = 'Important'; medium = 'Medium'; low = 'Low' }

function ConvertFrom-CWAlasUpdates {
    # 更新情報（updateinfo.xml.gz）を読んで、勧告ごとに、パッケージの名前と、修正版の版を取り出します。
    #
    # 更新情報は、XML という形の文字を、gzip で小さく縮めたファイルです。勧告の ID の後に、
    # その勧告で直ったパッケージが並びます。たとえば、次の形です。
    # 例: <id>ALAS2023-2026-1234</id>
    # 例: <package name="openssl" epoch="1" version="3.0.8" release="1.amzn2023.0.5" arch="x86_64">
    #
    # 受け取る値
    #   Bytes: 更新情報のファイル。縮めたままのデータ
    # 返す値: 勧告の ID を見出しにした表。1つの勧告は、次の2つを持つ。下の Get-CWAlasFixText が使う
    #   Own: パッケージの名前を見出しにした、版の表。版は「エポック:版-リリース」の形。
    #     例: 1:3.0.8-1.amzn2023.0.5
    #   Only: その勧告のすべてのパッケージが同じ版なら、その版。違う版があれば値なし（$null）
    # 形が想定と違えば、エラーとして止めます。
    param([Parameter(Mandatory = $true)][byte[]]$Bytes)
    $found = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $settings = [Xml.XmlReaderSettings]::new()
    # 外から受け取った XML なので、中身を読む以外のことはさせません。XML には、ほかのファイルやインターネットの
    # 場所を読み込ませる書き方（DTD と、外部の参照）があります。ここでは、それを受け付けません。
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $stream = [IO.MemoryStream]::new($Bytes, $false)
    $gzip = $null
    $reader = $null
    # 縮めたものを元に戻しながら、初めから順に読んでいきます。entry は、いま読んでいる勧告の入れ物です。
    try {
        $gzip = [IO.Compression.GZipStream]::new($stream, [IO.Compression.CompressionMode]::Decompress)
        $reader = [Xml.XmlReader]::Create($gzip, $settings)
        $entry = $null
        while ($reader.Read()) {
            if ($reader.NodeType -ne [Xml.XmlNodeType]::Element) { continue }
            # 勧告の ID が出てきたら、その勧告の入れ物を作ります。ID の形でないときと、同じ ID が2回目のときは、
            # 想定した形のファイルではないので止めます。
            if ($reader.LocalName -ceq 'id') {
                $id = $reader.ReadString()
                if ($id -cnotmatch $script:CWAlasIdPattern -or $found.ContainsKey($id)) { throw ('Amazon の更新情報に、勧告の ID の形でないか、2回目の ID があります: ' + $id) }
                $entry = @{ Own = @{}; Only = $null; Same = $true }
                $found[$id] = $entry
            }
            # パッケージが出てきたら、エポック、版、リリースをつないで、1つの文にします。
            # 例: 1:3.0.8-1.amzn2023.0.5。つないだ結果がこの形でないときと、名前が無いときは、止めます。
            elseif ($reader.LocalName -ceq 'package') {
                $version = $reader.GetAttribute('epoch') + ':' + $reader.GetAttribute('version') + '-' + $reader.GetAttribute('release')
                $name = $reader.GetAttribute('name')
                if (-not $name -or $version -cnotmatch '^[0-9]+:[^:/ -]+-[^:/ -]+$') { throw ('Amazon の更新情報の、パッケージの版の形が違います: ' + $name + ' ' + $version) }
                # 同じ名前のパッケージは、CPU の種類ごとに1つずつ出てきます。版が違っていれば、
                # どちらか決められないので、空の文字にして「使わない」とします。その下の行では、
                # 勧告のすべてのパッケージが同じ版かを見ています。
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
    # 勧告が1つも無ければ、想定した形のファイルではないので止めます。あれば、違う版が混ざっていた勧告の Only
    # を、値なしに直してから返します。
    if ($found.Count -eq 0) { throw 'Amazon の更新情報に、勧告が1つもありません。' }
    foreach ($entry in $found.Values) { if (-not $entry.Same) { $entry.Only = $null } }
    return $found
}

function Get-CWAlasFixText {
    # 1つの勧告の、修正版の名前を作って返します。例: openssl-1:3.0.8-1.amzn2023.0.5
    #
    # 勧告に書いてあるのは、元のパッケージの名前（openssl）です。AWS は、1つの元のパッケージを、
    # いくつかのパッケージ（openssl と openssl-libs など）に分けて配ります。どれの版を使うかは、
    # 次の順に決めます。
    # - 元のパッケージと同じ名前のパッケージがあれば、その版を使う
    # - 無ければ、勧告のすべてのパッケージが同じ版のときだけ、その版を使う
    # - どちらでもなければ、決めずに、値なし（$null）を返す
    # 更新情報に載っていない勧告（ALAS2023LIVEPATCH-… など）も、値なしです。版が決まらない勧告は、
    # 更新済みとは見なされず、いつも知らせるものに残ります（設計書 7.1）。
    #
    # 受け取る値
    #   Updates: 上の ConvertFrom-CWAlasUpdates が返した表
    #   Advisory: 勧告の ID
    #   Package: 勧告に書いてある、元のパッケージの名前
    param([Parameter(Mandatory = $true)]$Updates, [Parameter(Mandatory = $true)][string]$Advisory, [Parameter(Mandatory = $true)][string]$Package)
    if (-not $Updates.ContainsKey($Advisory)) { return $null }
    $version = $Updates[$Advisory].Own[$Package]
    if (-not $version) { $version = $Updates[$Advisory].Only }
    if (-not $version) { return $null }
    return $Package + '-' + $version
}

function Add-CWAlasFixes {
    # 観測の行に、修正版の名前を書き加えます。
    #
    # 行の Scope には、初めは勧告の ID だけが入っています。その前に、修正版の名前を付けます。
    # 例: 「ALAS2023-2026-1234」を「openssl-1:3.0.8-1.amzn2023.0.5、ALAS2023-2026-1234」にします。
    # 修正版の名前が分からない勧告の行は、そのままにします。
    #
    # 受け取る値
    #   Records: 観測の表
    #   Texts: 勧告の ID を見出しにした、修正版の名前の表
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Records, [Parameter(Mandatory = $true)][Collections.IDictionary]$Texts)
    foreach ($record in $Records.Values) { foreach ($row in $record['Rows']) { if ($Texts.ContainsKey([string]$row['Scope'])) { $row['Scope'] = $Texts[[string]$row['Scope']] + '、' + $row['Scope'] } } }
}

function Get-CWAlasField {
    # RSS の1つの勧告から、名前で指定した欄（title など）の文を取り出します。前後の空白と改行は除きます。
    # 欄が無ければ、エラーとして止めます。その勧告だけが、読めない記録になります。
    param([Parameter(Mandatory = $true)]$Item, [Parameter(Mandatory = $true)][string]$Name)
    $node = $Item.SelectSingleNode($Name)
    if ($null -eq $node) { throw ('ALAS の RSS に、' + $Name + ' の無い勧告があります。') }
    return $node.InnerText.Trim()
}

function ConvertFrom-CWAlasList {
    # 勧告の一覧（RSS）を読んで、観測を作ります。このファイルの中心の仕事です。
    #
    # RSS には、勧告が1件ずつ、item という区切りで並んでいます。読むのは、次の4つの欄です。
    # たとえば、次の形です。
    # 例: <title>ALAS2023-2026-1234 (important): openssl</title>
    # 例: <description>CVE-2026-12345, CVE-2026-12346</description>
    # 例: <pubDate>Sat, 19 Dec 2026 19:14:00 GMT</pubDate>
    # 例: <link>https://alas.aws.amazon.com/AL2023/ALAS2023-2026-1234.html</link>
    #
    # AWS は、この書き方の説明を公開していません。そこで、想定した形かどうかを、欄ごとに確かめながら読みます。
    # 形の違う勧告は、読めない記録に入れて、次の勧告へ進みます。XML として読めないときと、
    # 勧告が1件も無いときは、エラーとして止めます（設計書 7.1）。
    #
    # 返す値（表）
    #   Advisories: 読めた勧告の数
    #   Records: 観測の表。見出しは、勧告の ID か、CVE の番号
    #   Unread: 読めない記録の一覧
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $settings = [Xml.XmlReaderSettings]::new()
    # 上の更新情報と同じく、ほかの場所を読み込ませる書き方は、受け付けません。
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    # 全体を XML として読み解き、勧告を取り出します。途中で切れた RSS は、ここで XML として読めずに止まります。
    $xml = [Xml.XmlDocument]::new()
    $xml.XmlResolver = $null
    $reader = [Xml.XmlReader]::Create([IO.StringReader]::new($Text), $settings)
    try { $xml.Load($reader) }
    catch [Xml.XmlException] { throw ('ALAS の RSS が、XML として読めません: ' + $_.Exception.GetBaseException().Message) }
    finally { $reader.Dispose() }
    $items = $xml.SelectNodes('/rss/channel/item')
    if ($items.Count -eq 0) { throw 'ALAS の RSS に、勧告（item）が1つもありません。' }

    # 勧告を1件ずつ読みます。想定と違う所があれば、その勧告を unread（読めない記録）に入れて、次へ進みます。
    # key は、いま読んでいる勧告の ID です。ID が読めないうちは、値なしです。
    $records = [ordered]@{}
    $unread = [Collections.Generic.List[object]]::new()
    foreach ($item in $items) {
        $key = $null
        try {
            # 題名から、勧告の ID、深刻度、パッケージの名前を取り出します（上に書いた title の形）。
            $title = Get-CWAlasField $item 'title'
            $id = $title.Split(' ')[0]
            if ($id -cnotmatch $script:CWAlasIdPattern) { throw ('ALAS の RSS に、勧告の ID で始まらない題名があります: ' + $title) }
            $key = $id
            $where = 'ALAS の RSS の ' + $id
            if ($title -cnotmatch '^[^ ]+ \(([^()]*)\): ([^ ].*)$') { throw ($where + ': 題名が「ID (深刻度): パッケージ」の形ではありません: ' + $title) }
            $word = $Matches[1]
            $package = $Matches[2]
            # 知っている深刻度の語か、同じ勧告が2回出ていないか、リンクがその勧告のページかを確かめます。
            if (-not $script:CWAlasLevels.ContainsKey($word)) { throw ($where + ': 知らない深刻度です: ' + $word) }
            if ($records.Contains($id)) { throw ($where + ': 同じ勧告が2回あります。') }
            $url = $script:CWAlasAdvisoryUrl + $id + '.html'
            if ((Get-CWAlasField $item 'link') -cne $url) { throw ($where + ': リンクが、その勧告のページではありません。') }
            # 公開日時を読みます。世界で共通の時刻（UTC）で、「Sat, 19 Dec 2026 19:14:00 GMT」の形です。
            $date = Get-CWAlasField $item 'pubDate'
            $released = [DateTimeOffset]::MinValue
            if (-not [DateTimeOffset]::TryParseExact($date, 'r', $script:CWObservationInvariant, [Globalization.DateTimeStyles]::None, [ref]$released)) { throw ($where + ': 公開日時の形が違います: ' + $date) }
            # 勧告に載っている CVE の番号を集めます。欄には「CVE-2026-12345, CVE-2026-12346」
            # のように並んでいます。CVE の番号でない語があれば、読めないものとします。
            # CVE の載っていない勧告もあり、その欄は空白だけです。
            $cves = [Collections.Generic.List[string]]::new()
            foreach ($found in [regex]::Matches((Get-CWAlasField $item 'description'), '[^\s,]+')) {
                if ($found.Value -cnotmatch $script:CWCvePattern) { throw ($where + ': CVE の欄に、CVE の ID でない語があります: ' + $found.Value) }
                if (-not $cves.Contains($found.Value)) { $cves.Add($found.Value) }
            }

            # 勧告の観測を作ります。深刻度は、勧告に付いているものなので、ここに持たせます。公開日は、
            # 時刻まで残します。AWS の時刻は UTC で、日本の日付に直すと翌日になることが多いためです
            # （設計書 5.3、実験 BL）。
            $observation = New-CWObservation
            $observation.Published = $released.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ', $script:CWObservationInvariant)
            $observation.Url = $url
            $observation.Ratings = @([ordered]@{ Rater = 'Amazon Linux'; Level = $script:CWAlasLevels[$word] })
            # 設定の Except で除くかを決めるときの名前（Item）は、題名にあるパッケージの名前です（設計書 7.1）。
            $observation.Rows = @([ordered]@{ Name = ('Amazon Linux 2023 ' + $package); Item = $package; Scope = $id; Status = 'Affected'; Fix = 'Fixed' })
            $observation.Description = $package
            if ($cves.Count -gt 0) { $observation.Description = $package + ': ' + ($cves.ToArray() -join ', ') }
            # 載っている CVE の番号も持たせます。勧告にはスコアが無いので、載っている CVE の NVD のスコアから
            # 決めるためです（設計書 5.1）。
            $observation.Cves = $cves.ToArray()
            $records[$id] = $observation
        }
        catch { $unread.Add((New-CWUnread $key $_.Exception.Message)) }
    }
    # 古い勧告が省かれていないかを確かめます。いちばん古い公開日（2023-03-22）の勧告を数え、
    # 決めた数より少なければ、読めない記録に1件加えて知らせます。AWS が、新しいものだけを載せる形に変えても、
    # RSS の書き方は同じままで、読めてしまいます。気づかないと、初めて収集する回などに、
    # まだ直していない古い勧告を見逃します。
    $oldest = [regex]::Matches($Text, '<pubDate>\s*' + $script:CWAlasOldestDay).Count
    if ($oldest -lt $script:CWAlasOldestCount) { $unread.Add((New-CWUnread $null ('ALAS の RSS に、2023-03-22 の勧告が ' + $oldest + ' 件しかありません（' + $script:CWAlasOldestCount + ' 件のはず）。古い勧告が省かれています。'))) }
    # 次に、CVE の観測に入れる行を集めます。1つの行は「その勧告で、そのパッケージの修正版が出た」
    # という意味です。1つの CVE が、いくつもの勧告に載っていることがあります。リンクは、
    # いちばん新しい勧告のページにします。
    #
    # 勧告は、公開日時の新しいものから順に並べます。公開日時が同じなら、勧告の ID の順です。
    # RSS に載っている順は使いません。AWS が RSS を作り直すと、公開日時が同じ勧告の並びだけが、
    # 変わることがあるためです。載っている順のままだと、中身が同じでも「変わった」
    # と見えてしまいます（設計書 7.1）。
    $cveRows = [ordered]@{}
    $cveUrls = @{}
    # 並べ替えの命令（Sort-Object）を通した文字は、目に見えない入れ物に包まれて返ってきます。包まれたままでは、
    # JSON に書くときに、中身をたどり終えられずにエラーになります（循環参照）。そこで、
    # ふつうの文字に直しておきます。
    $order = [string[]]@($records.Keys | Sort-Object -Property @{ Expression = { $records[$_].Published }; Descending = $true }, @{ Expression = { $_ } })
    # 並べた順に、CVE ごとの入れ物へ行を足します。初めて出てきた CVE なら、先に入れ物を作ります。
    # このとき見ている勧告がいちばん新しいので、リンクもここで決めます。
    foreach ($id in $order) {
        $row = $records[$id].Rows[0]
        foreach ($cve in $records[$id].Cves) {
            if (-not $cveRows.Contains($cve)) { $cveRows[$cve] = [Collections.Generic.List[object]]::new(); $cveUrls[$cve] = $records[$id].Url }
            $cveRows[$cve].Add([ordered]@{ Name = $row.Name; Item = $row.Item; Scope = $id; Status = 'Affected'; Fix = 'Fixed' })
        }
    }
    # 読めない記録と同じ ID の勧告を外してから、勧告の数を数えます。その後で、CVE の観測を作って、
    # 同じ表に加えます。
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
