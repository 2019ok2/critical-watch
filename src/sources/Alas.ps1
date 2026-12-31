# ALAS（docs/design.md 5.1、7.1）: Amazon Linux 2023 の勧告の一覧（HTML の1ページ）を読む。
# 取得する URL: https://alas.aws.amazon.com/alas2023.html
# 深刻度は勧告に付いていて、CVE ごとの評価ではない。そのため、勧告の記録（深刻度を持つ）と、
# CVE の記録（Amazon Linux との関係の行だけを持つ）を作る。
# 勧告は、修正版が出たときに公開される。どの行も、修正版の有無（Fix）は Fixed（5.1）。
# この一覧には、修正版の版が無い。更新済みの判定（7.4）に使う版は、AWS がパッケージの置き場に置いている更新情報
# （updateinfo.xml.gz。勧告ごとの、パッケージの名前と版）から取る。
# src/Observations.ps1 が要る。

$script:CWAlasUrl = 'https://alas.aws.amazon.com/alas2023.html'
$script:CWAlasAdvisoryUrl = 'https://alas.aws.amazon.com/AL2023/'
# パッケージの置き場の、今の場所を書いた1行。場所は、中身が変わると変わる。
$script:CWAlasMirrorUrl = 'https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/mirror.list'
$script:CWAlasMirrorPattern = '^https://cdn\.amazonlinux\.com/al2023/core/guids/[0-9a-f]{64}/x86_64/?$'
$script:CWAlasIdPattern = '^ALAS2023[A-Z0-9]*-[0-9]{4}-[0-9]+$'
# 一覧が使う深刻度の語。知らない語は、Critical に当たる新しい語かもしれないので失敗にする。
$script:CWAlasLevels = @('Critical', 'Important', 'Medium', 'Low')
$script:CWAlasRegexOptions = [Text.RegularExpressions.RegexOptions]'IgnoreCase, Singleline, CultureInvariant'

function ConvertFrom-CWAlasCell {
    # 欄の HTML を、タグを除いた1行の文にする。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Html)
    $text = [Net.WebUtility]::HtmlDecode([regex]::Replace($Html, '<[^>]+>', ' '))
    return ([regex]::Replace($text, '\s+', ' ')).Trim()
}

function Get-CWAlasCount {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Html, [Parameter(Mandatory = $true)][string]$Pattern)
    return [regex]::Matches($Html, $Pattern, $script:CWAlasRegexOptions).Count
}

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

function ConvertFrom-CWAlasList {
    # 勧告の一覧: @{ Advisories = 勧告の数; Records = キー -> 観測; Unread = 読めない行 }。キーは、
    # 勧告の ID と、勧告に載っている CVE。HTML には仕様が無いので、想定した形かを確かめる。行は
    # 1つずつ読み、読めない行は Unread に入れる。表の全体が想定した形でなければ例外を投げる（7.1）。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    if (-not $Text.TrimEnd().EndsWith('</html>', [StringComparison]::OrdinalIgnoreCase)) { throw 'ALAS の一覧が </html> で終わっていません。途中で切れています。' }
    $tables = [regex]::Matches($Text, '<table\b[^>]*\bid\s*=\s*[''"]ALAStable[''"][^>]*>(.*?)</table\s*>', $script:CWAlasRegexOptions)
    if ($tables.Count -ne 1) { throw ('ALAS の一覧に、勧告の表（ALAStable）が ' + $tables.Count + ' つあります。') }
    $table = $tables[0].Groups[1].Value
    $bodies = [regex]::Matches($table, '<tbody\b[^>]*>(.*?)</tbody\s*>', $script:CWAlasRegexOptions)
    if ($bodies.Count -ne 1 -or (Get-CWAlasCount $table '<tbody\b') -ne 1) { throw 'ALAS の一覧の表に、本体（tbody）がちょうど1つありません。' }
    $body = $bodies[0].Groups[1].Value
    $rows = [regex]::Matches($body, '<tr\b([^>]*)>(.*?)</tr\s*>', $script:CWAlasRegexOptions)
    if ($rows.Count -eq 0) { throw 'ALAS の一覧に、勧告の行が1つもありません。' }
    if ((Get-CWAlasCount $body '<tr\b') -ne $rows.Count) { throw 'ALAS の一覧に、閉じていない行があります。' }

    $records = [ordered]@{}
    $cveRows = [ordered]@{}
    $cveUrls = @{}
    $unread = [Collections.Generic.List[object]]::new()
    foreach ($row in $rows) {
        $key = $null
        try {
            $attributes = $row.Groups[1].Value
            $inner = $row.Groups[2].Value
            $cells = [regex]::Matches($inner, '<td\b[^>]*>(.*?)</td\s*>', $script:CWAlasRegexOptions)
            $id = ConvertFrom-CWAlasCell $(if ($cells.Count -ge 3) { $cells[2].Groups[1].Value } else { '' })
            if ($id -cmatch $script:CWAlasIdPattern) { $key = $id }
            $where = 'ALAS の一覧の ' + $id
            if ($cells.Count -ne 6 -or (Get-CWAlasCount $inner '<td\b') -ne 6) { throw ($where + ': 行の欄が6つではありません。') }
            if ($id -cnotmatch $script:CWAlasIdPattern) { throw ('ALAS の一覧に、勧告の ID の形でない行があります: ' + $id) }
            $rowId = [regex]::Match($attributes, '\bid\s*=\s*[''"]([^''"]*)[''"]', $script:CWAlasRegexOptions)
            if (-not $rowId.Success -or $rowId.Groups[1].Value -cne $id) { throw ($where + ': 行の id が勧告の ID と違います。') }
            if ($records.Contains($id)) { throw ($where + ': 同じ勧告が2回あります。') }
            $released = ConvertFrom-CWAlasCell $cells[0].Groups[1].Value
            if ($released -cnotmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}$') { throw ($where + ': 公開日が yyyy-MM-dd の形ではありません: ' + $released) }
            $link = [regex]::Match($cells[2].Groups[1].Value, '<a\b[^>]*\bhref\s*=\s*[''"]([^''"]*)[''"]', $script:CWAlasRegexOptions)
            $url = $script:CWAlasAdvisoryUrl + $id + '.html'
            if (-not $link.Success -or @(('AL2023/' + $id + '.html'), $url) -cnotcontains $link.Groups[1].Value) { throw ($where + ': リンクが、その勧告のページではありません。') }
            $level = ConvertFrom-CWAlasCell $cells[3].Groups[1].Value
            if ($script:CWAlasLevels -cnotcontains $level) { throw ($where + ': 知らない深刻度です: ' + $level) }
            $package = ConvertFrom-CWAlasCell $cells[4].Groups[1].Value
            $product = ('Amazon Linux 2023 ' + $package).Trim()
            $cves = [Collections.Generic.List[string]]::new()
            foreach ($word in (ConvertFrom-CWAlasCell $cells[5].Groups[1].Value).Split(@(' '), [StringSplitOptions]::RemoveEmptyEntries)) {
                if ($word -cnotmatch $script:CWCvePattern) { throw ($where + ': CVE の欄に、CVE の ID でない語があります: ' + $word) }
                if (-not $cves.Contains($word)) { $cves.Add($word) }
            }

            # 勧告の記録: 深刻度は勧告のもの。
            $observation = New-CWObservation
            $observation.Published = $released
            $observation.Url = $url
            $observation.Ratings = @([ordered]@{ Rater = 'Amazon Linux'; Level = $level })
            # 除くときの名前は、勧告のパッケージの欄（7.1）。
            $observation.Rows = @([ordered]@{ Name = $product; Item = $package; Scope = $id; Status = 'Affected'; Fix = 'Fixed' })
            $observation.Description = $package
            if ($cves.Count -gt 0) { $observation.Description = ($package + ': ' + ($cves.ToArray() -join ', ')).TrimStart(':', ' ') }
            # 勧告のスコアは、載っている CVE の NVD のスコアから決める（5.1）。
            $observation.Cves = $cves.ToArray()
            $records[$id] = $observation
            # CVE の記録に入れる行: その勧告で、そのパッケージの修正版が出た。
            foreach ($cve in $cves) {
                if (-not $cveRows.Contains($cve)) {
                    $cveRows[$cve] = [Collections.Generic.List[object]]::new()
                    # 一覧は新しい勧告が上なので、最初に見た勧告がいちばん新しい。
                    $cveUrls[$cve] = $url
                }
                $cveRows[$cve].Add([ordered]@{ Name = $product; Item = $package; Scope = $id; Status = 'Affected'; Fix = 'Fixed' })
            }
        }
        catch { $unread.Add((New-CWUnread $key $_.Exception.Message)) }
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
