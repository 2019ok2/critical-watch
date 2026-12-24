#Requires -Version 5.1
# Red Hat のファイル（docs/design.md 7.1 の「Red Hat のファイル」）: gzip で圧縮された XML から、
# 監視製品の行がある CVE だけが、観測か、影響なしだけの一覧になる。ファイルの外側が想定と
# 違えば例外を投げ、CVE の項目が想定と違えば、その CVE だけを読めない記録にする。失敗は、
# 狙った項目で起きたかまで確かめ、ほかの項目が無いことで合格にならないようにする。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'SourceTests.ps1')

Assert-CWEqual 'https://security.access.redhat.com/data/meta/v1/cvemap.xml' $script:CWRedHatCveMapUrl '取得する URL。'

function ConvertTo-Gzip {
    # 文字列を UTF-8 にして、gzip で圧縮したバイト列。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $buffer = [IO.MemoryStream]::new()
    $gzip = [IO.Compression.GZipStream]::new($buffer, [IO.Compression.CompressionMode]::Compress, $true)
    $bytes = [Text.Encoding]::UTF8.GetBytes($Text)
    $gzip.Write($bytes, 0, $bytes.Length)
    $gzip.Dispose()
    return , $buffer.ToArray()
}

function Read-Bytes {
    # 受け取った応答のバイト列を、読み取りの部品に渡す。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][byte[]]$Bytes)
    $stream = [IO.MemoryStream]::new($Bytes, $false)
    try { return ConvertFrom-CWRedHatCveMap -Stream $stream }
    finally { $stream.Dispose() }
}

function Read-Map {
    # CVE の項目を並べたファイルを作り、圧縮して読む。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Items, [string]$Root = '<cvemap updated="2026-12-12T08:43:38" license="CC BY 4.0">')
    $xml = '<?xml version="1.0" encoding="utf-8"?>' + "`n" + $Root + "`n`n" + ($Items -join "`n") + "`n</cvemap>`n"
    return Read-Bytes (ConvertTo-Gzip $xml)
}

function New-Fixed {
    # 修正版の行。
    param([string]$Product, [string]$Package, [string]$Advisory, [string]$Cpe = 'cpe:/o:redhat:enterprise_linux:8', [string]$Impact)
    $attribute = ''
    if ($Impact) { $attribute = ' impact="' + $Impact + '"' }
    return '<AffectedRelease cpe="' + $Cpe + '"' + $attribute + '><ProductName>' + $Product + '</ProductName><ReleaseDate>2026-12-10T00:00:00</ReleaseDate><Advisory type="RHSA" url="https://access.redhat.com/errata/' + $Advisory + '">' + $Advisory + '</Advisory><Package name="x">' + $Package + '</Package></AffectedRelease>'
}

function New-State {
    # パッケージの状態の行。
    param([string]$Product, [string]$Package, [string]$State, [string]$Impact)
    $attribute = ''
    if ($Impact) { $attribute = ' impact="' + $Impact + '"' }
    return '<PackageState cpe="cpe:/o:redhat:enterprise_linux:8"' + $attribute + '><ProductName>' + $Product + '</ProductName><FixState>' + $State + '</FixState><PackageName>' + $Package + '</PackageName></PackageState>'
}

function New-Item8 {
    # RHEL 8 の httpd が影響ありの CVE。Head は評価やスコアの欄、Rows は行。
    param([string]$Name, [string]$Head = '<ThreatSeverity>Moderate</ThreatSeverity>', [string]$Rows = (New-State 'Red Hat Enterprise Linux 8' 'httpd' 'Affected'))
    return '<Vulnerability name="' + $Name + '">' + $Head + $Rows + '</Vulnerability>'
}

function Get-RowLevels($Observation) {
    # 行の評価を、行の順に | でつなぐ。評価の無い行は - にする。
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($row in $Observation.Rows) { if (([Collections.IDictionary]$row).Contains('Level')) { $parts.Add([string]$row['Level']) } else { $parts.Add('-') } }
    return ($parts.ToArray() -join '|')
}

# 1. 実際のファイルと同じ形。監視製品（RHEL 8）の行がある CVE だけを読む。
$items = @(
    # 行が無い CVE。
    '<Vulnerability name="CVE-1999-0002">
    <Details source="Mitre" xml:lang="en:us">
Buffer overflow in NFS mountd.
    </Details>
    <References xml:lang="en:us">
https://www.cve.org/CVERecord?id=CVE-1999-0002
    </References>
</Vulnerability>'
    # RHEL 8 に修正版が出た CVE。別のパッケージは影響なし。ほかの製品の行もある。
    ('<Vulnerability name="CVE-2026-0101">
    <ThreatSeverity>Critical</ThreatSeverity>
    <PublicDate>2026-12-08T14:00:00</PublicDate>
    <Bugzilla id="2400001" url="https://bugzilla.redhat.com/show_bug.cgi?id=2400001" xml:lang="en:us">
httpd: authentication bypass via crafted request
    </Bugzilla>
    <CVSS3 status="verified">
        <CVSS3BaseScore>9.8</CVSS3BaseScore>
        <CVSS3ScoringVector>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</CVSS3ScoringVector>
    </CVSS3>
    <CWE>CWE-287</CWE>
    <Details source="Mitre" xml:lang="en:us">
A flaw in httpd.
    </Details>
    ' + (New-Fixed 'Red Hat Enterprise Linux 8' 'httpd:2.4-8100020261210' 'RHSA-2026:113680' 'cpe:/a:redhat:enterprise_linux:8') + '
    ' + (New-Fixed 'Red Hat Enterprise Linux 8' 'httpd:2.4-8100020261210' 'RHSA-2026:113680' 'cpe:/o:redhat:enterprise_linux:8') + '
    ' + (New-Fixed 'Red Hat Enterprise Linux 8.8 Extended Update Support' 'httpd:2.4-8080020261210' 'RHSA-2026:113681') + '
    ' + (New-Fixed 'Red Hat Enterprise Linux 9' 'httpd-0:2.4.62-5.el9' 'RHSA-2026:113682' 'cpe:/a:redhat:enterprise_linux:9') + '
    ' + (New-State 'Red Hat Enterprise Linux 8' 'mod_http2' 'Not affected') + '
    ' + (New-State 'Red Hat Enterprise Linux 7' 'httpd' 'Out of support scope') + '
</Vulnerability>')
    # RHEL 8 の行が、影響なしだけの CVE。
    ('<Vulnerability name="CVE-2026-0102"><ThreatSeverity>Important</ThreatSeverity>' + (New-State 'Red Hat Enterprise Linux 8' 'kernel' 'Not affected') + (New-State 'Red Hat Enterprise Linux 8' 'kernel-rt' 'Not affected') + (New-State 'Red Hat Enterprise Linux 9' 'kernel' 'Affected') + '</Vulnerability>')
    # RHEL 8 の行が無い CVE。
    ('<Vulnerability name="CVE-2026-0103"><ThreatSeverity>Critical</ThreatSeverity>' + (New-State 'Red Hat Enterprise Linux 9' 'kernel' 'Affected') + (New-State 'Red Hat OpenShift Container Platform 4' 'rhcos' 'Affected') + '</Vulnerability>')
    # 評価、スコア、公開日、Bugzilla の文が無い、調査中の CVE。
    ('<Vulnerability name="CVE-2026-0104">
    <Details source="Mitre" xml:lang="en:us">
A flaw in glibc.
    </Details>
    <Details source="Red Hat" xml:lang="en:us">
Second text.
    </Details>' + (New-State 'Red Hat Enterprise Linux 8' 'glibc' 'Under investigation') + '</Vulnerability>')
    # 行に、製品ごとの評価（impact）が付いた CVE。
    ('<Vulnerability name="CVE-2026-0105"><ThreatSeverity>Important</ThreatSeverity><PublicDate>2026-12-09T00:00:00</PublicDate>' + (New-Fixed 'Red Hat Enterprise Linux 8' 'tomcat-1:9.0.87-1.el8_10.3' 'RHSA-2026:113700' 'cpe:/a:redhat:enterprise_linux:8' 'critical') + (New-State 'Red Hat Enterprise Linux 8' 'pki-servlet-engine' 'Will not fix' 'moderate') + (New-State 'Red Hat Enterprise Linux 8' 'tomcat-native' 'Not affected') + '</Vulnerability>')
)
$read = Read-Map $items
Assert-CWEqual '2026-12-12T08:43:38Z|6' ($read.Updated + '|' + $read.Total) 'ファイルが作られた時刻は UTC として読む。CVE の項目の数は、書かない CVE も数える。'
Assert-CWEqual 'CVE-2026-0101,CVE-2026-0104,CVE-2026-0105' (@($read.Records.Keys) -join ',') '観測にするのは、RHEL 8 の行に、影響ありか調査中のものがある CVE だけ。'
Assert-CWEqual 'CVE-2026-0102' (@($read.Cleared) -join ',') 'RHEL 8 の行が影響なしだけの CVE は、ID だけを書く。ほかの製品が影響ありでも変わらない。'
Assert-CWEqual 0 (@($read.Unread).Count) '読めない記録は無い。'
$one = $read.Records['CVE-2026-0101']
Assert-CWEqual 'Red Hat Critical|Red Hat 3.1 9.8|2026-12-08T14:00:00|httpd: authentication bypass via crafted request' ($one.Ratings[0].Rater + ' ' + $one.Ratings[0].Level + '|' + (Get-ScoreText $one) + '|' + $one.Published + '|' + $one.Description) '評価、スコア、公開日、説明文（Bugzilla の文。前後の空白は除く）。'
Assert-CWEqual 'Red Hat Enterprise Linux 8 <httpd:2.4> [httpd:2.4-8100020261210、RHSA-2026:113680] Affected|Red Hat Enterprise Linux 8.8 Extended Update Support <httpd:2.4> [httpd:2.4-8080020261210、RHSA-2026:113681] Affected|Red Hat Enterprise Linux 8 <mod_http2> [mod_http2] NotAffected' (Get-RowText $one) '行は、RHEL 8 の行のすべて（延長サポートと、影響なしの行を含む）。CPE だけが違う同じ行は1回。ほかの製品の行は書かない。'
Assert-CWEqual '-|-|-' (Get-RowLevels $one) '評価の付いていない行には、Level を作らない。'
Assert-CWTrue ($null -eq $one.Url -and $null -eq $one.KevAdded -and -not $one.Rejected) 'リンク、KEV の掲載日、取り下げは、Red Hat のファイルからは作らない。'
$two = $read.Records['CVE-2026-0104']
Assert-CWTrue ($null -eq $two.Ratings -and $null -eq $two.Scores -and $null -eq $two.Published) '評価、スコア、公開日の欄が無ければ、記載なし。'
Assert-CWEqual 'A flaw in glibc.|Red Hat Enterprise Linux 8 <glibc> [glibc] UnderInvestigation' ($two.Description + '|' + (Get-RowText $two)) 'Bugzilla の文が無ければ、最初の Details の文。調査中の行。'
$three = $read.Records['CVE-2026-0105']
Assert-CWEqual 'Red Hat Enterprise Linux 8 <tomcat> [tomcat-1:9.0.87-1.el8_10.3、RHSA-2026:113700、impact: critical] Affected|Red Hat Enterprise Linux 8 <pki-servlet-engine> [pki-servlet-engine、Will not fix、impact: moderate] Affected|Red Hat Enterprise Linux 8 <tomcat-native> [tomcat-native] NotAffected' (Get-RowText $three) '行の評価は、範囲に原文を添える。除くときの名前は、版を除いたパッケージ名。'
Assert-CWEqual 'Critical|Moderate|-|Important' ((Get-RowLevels $three) + '|' + $three.Ratings[0].Level) '行の評価は、行の Level に入る。CVE の評価（ThreatSeverity）は、そのまま読む。'
# 保存して読み直しても、同じ観測になる。
$stored = ConvertFrom-CWJson -Text (ConvertTo-CWJson $read)
Assert-CWEqual ((Get-RowText $three) + '|' + (Get-RowLevels $three) + '|' + (Get-ScoreText $one)) ((Get-RowText $stored['Records']['CVE-2026-0105']) + '|' + (Get-RowLevels $stored['Records']['CVE-2026-0105']) + '|' + (Get-ScoreText $stored['Records']['CVE-2026-0101'])) '保存して読み直した観測は、読んだときと同じ。'
Assert-CWTrue ($null -eq $stored['Records']['CVE-2026-0104']['Scores'] -and $null -eq $stored['Records']['CVE-2026-0104']['Ratings']) '記載なしは、保存して読み直しても記載なし。'

# 2. 状態の語（7.1 の表）。知らない語はそのまま残す（判定が調査中として扱い、警告にする）。
foreach ($case in @(
        @('Affected', 'Affected', 'pkg'), @('Will not fix', 'Affected', 'pkg、Will not fix'), @('Fix deferred', 'Affected', 'pkg、Fix deferred'),
        @('Out of support scope', 'Affected', 'pkg、Out of support scope'), @('Under investigation', 'UnderInvestigation', 'pkg'),
        @('New', 'UnderInvestigation', 'pkg、New'), @('Unsupported', 'Unsupported', 'pkg')
    )) {
    $read = Read-Map @((New-Item8 'CVE-2026-0110' -Rows (New-State 'Red Hat Enterprise Linux 8' 'pkg' $case[0])))
    Assert-CWEqual ('Red Hat Enterprise Linux 8 <pkg> [' + $case[2] + '] ' + $case[1]) (Get-RowText $read.Records['CVE-2026-0110']) ('状態の語: ' + $case[0])
}
$read = Read-Map @((New-Item8 'CVE-2026-0110' -Rows (New-State 'Red Hat Enterprise Linux 8' 'pkg' 'Not affected')))
Assert-CWEqual '0|CVE-2026-0110' ([string]$read.Records.Count + '|' + (@($read.Cleared) -join ',')) '状態の語 Not affected だけなら、観測にせず、ID だけを書く。'

# 3. スコアの欄。CVSS v2、v3、v4。ベクトルが版を書いていなければ、欄の版。
$read = Read-Map @((New-Item8 'CVE-2026-0120' -Head '<CVSS status="verified"><CVSSBaseScore>9.3</CVSSBaseScore><CVSSScoringVector>AV:N/AC:M/Au:N/C:C/I:C/A:C</CVSSScoringVector></CVSS>'))
Assert-CWEqual 'Red Hat 2.0 9.3' (Get-ScoreText $read.Records['CVE-2026-0120']) 'CVSS v2 のスコア。'
Assert-CWTrue ($null -eq $read.Records['CVE-2026-0120'].Ratings) 'スコアだけがあれば、評価は記載なし。'
$read = Read-Map @((New-Item8 'CVE-2026-0120' -Head '<CVSS3><CVSS3BaseScore>7.5</CVSS3BaseScore></CVSS3><CVSS><CVSSBaseScore>5.0</CVSSBaseScore></CVSS><CVSS4 status="verified"><CVSS4BaseScore>9.3</CVSS4BaseScore><CVSS4ScoringVector>CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N</CVSS4ScoringVector></CVSS4>'))
Assert-CWEqual 'Red Hat 3 7.5 | Red Hat 2.0 5.0 | Red Hat 4.0 9.3' (Get-ScoreText $read.Records['CVE-2026-0120']) 'ベクトルが無ければ、版は 3。3つの版のスコアを、すべて読む。'
$read = Read-Map @((New-Item8 'CVE-2026-0120' -Head '<CVSS3><CVSS3BaseScore>8.1</CVSS3BaseScore><CVSS3ScoringVector>CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H</CVSS3ScoringVector></CVSS3>'))
Assert-CWEqual 'Red Hat 3.0 8.1' (Get-ScoreText $read.Records['CVE-2026-0120']) '版は、ベクトルが示す。'

# 4. 読めない記録。その CVE だけを読めない記録にして、ほかの CVE は読む。
$good = New-Item8 'CVE-2026-0200'
function Read-WithGood([string]$Item) { return Read-Map @($good, $Item) }
function Assert-OnlyGood($Result, [string]$Message) { Assert-CWEqual 'CVE-2026-0200|2' ((@($Result.Records.Keys) -join ',') + '|' + $Result.Total) $Message }
$where = 'Red Hat の CVE-2026-0201'
$cases = @(
    @((New-Item8 'RHSA-2026:0001'), $null, 'Red Hat のファイルに、CVE の ID でない項目があります: RHSA-2026:0001', 'CVE の ID でない name は、どの CVE のものか分からない読めない記録にする。'),
    @(('<Vulnerability>' + (New-State 'Red Hat Enterprise Linux 8' 'httpd' 'Affected') + '</Vulnerability>'), $null, 'Red Hat のファイルに、CVE の ID でない項目があります: ', 'name の無い項目は、読めない記録にする。'),
    @((New-Item8 'CVE-2026-0201' -Head '<ThreatSeverity>Urgent</ThreatSeverity>'), 'CVE-2026-0201', ($where + ': 評価（ThreatSeverity）が、決まった語ではありません: Urgent'), '知らない評価の語は、重大でないとして読まずに、読めない記録にする。'),
    @((New-Item8 'CVE-2026-0201' -Rows (New-Fixed 'Red Hat Enterprise Linux 8' 'pkg-1.0' 'RHSA-2026:1' -Impact 'urgent')), 'CVE-2026-0201', ($where + ': AffectedRelease の行の評価（impact）が、決まった語ではありません: urgent'), '知らない行の評価の語は、読めない記録にする。'),
    @((New-Item8 'CVE-2026-0201' -Head '<CVSS3><CVSS3BaseScore>high</CVSS3BaseScore></CVSS3>'), 'CVE-2026-0201', ($where + ': CVSS3BaseScore: CVSS の基本スコアではありません: high'), '数でないスコアは、読めない記録にする。'),
    @((New-Item8 'CVE-2026-0201' -Head '<CVSS3 status="draft"><CVSS3ScoringVector>CVSS:3.1/AV:N</CVSS3ScoringVector></CVSS3>'), 'CVE-2026-0201', ($where + ': CVSS3 に CVSS3BaseScore がありません。'), 'スコアの欄に基本スコアが無ければ、読めない記録にする。'),
    @((New-Item8 'CVE-2026-0201' -Rows ((New-State 'Red Hat Enterprise Linux 8' 'httpd' 'Affected') + '<PackageState><FixState>Affected</FixState><PackageName>pkg</PackageName></PackageState>')), 'CVE-2026-0201', ($where + ': PackageState の行に、製品名（ProductName）も CPE もありません。'), '製品名も CPE も無い行は、監視製品の行かどうかを決められないので、読めない記録にする。'),
    @((New-Item8 'CVE-2026-0201' -Rows '<AffectedRelease cpe=" "><ProductName> </ProductName><Package name="x">pkg-1.0</Package></AffectedRelease>'), 'CVE-2026-0201', ($where + ': AffectedRelease の行に、製品名（ProductName）も CPE もありません。'), '製品名も CPE も空の行は、読めない記録にする。'),
    @((New-Item8 'CVE-2026-0201' -Rows '<PackageState cpe="x"><ProductName>Red Hat Enterprise Linux 8</ProductName><PackageName>pkg</PackageName></PackageState>'), 'CVE-2026-0201', ($where + ': PackageState の行に FixState がありません。'), '状態の無い行は、読めない記録にする。影響ありの行かもしれない。'),
    @((New-Item8 'CVE-2026-0201' -Rows '<PackageState cpe="x"><ProductName>Red Hat Enterprise Linux 8</ProductName><FixState></FixState><PackageName>pkg</PackageName></PackageState>'), 'CVE-2026-0201', ($where + ': PackageState の行の FixState が空です。'), '状態が空の行は、読めない記録にする。')
)
foreach ($case in $cases) {
    $item = $case[0]
    Assert-Unread { Read-WithGood $item } $case[1] $case[2] $case[3]
    Assert-OnlyGood (Read-WithGood $item) ('読めない記録があっても、ほかの CVE は読む: ' + $case[3])
}
# 同じ ID が2回あれば、どちらが正しいか分からないので、観測からも、影響なしだけの一覧からも除く。
$twice = Read-Map @($good, (New-Item8 'CVE-2026-0201'), (New-Item8 'CVE-2026-0201' -Rows (New-State 'Red Hat Enterprise Linux 8' 'httpd' 'Not affected')))
Assert-CWEqual 'CVE-2026-0200||CVE-2026-0201|Red Hat のファイルに、CVE-2026-0201 が2回あります。|3' ((@($twice.Records.Keys) -join ',') + '|' + (@($twice.Cleared) -join ',') + '|' + $twice.Unread[0]['Key'] + '|' + $twice.Unread[0]['Detail'] + '|' + $twice.Total) '同じ ID が2回あれば、先に読めた観測も使わない。'
$twice = Read-Map @($good, (New-Item8 'CVE-2026-0201' -Rows (New-State 'Red Hat Enterprise Linux 8' 'httpd' 'Not affected')), (New-Item8 'CVE-2026-0201'))
Assert-CWEqual 'CVE-2026-0200||CVE-2026-0201' ((@($twice.Records.Keys) -join ',') + '|' + (@($twice.Cleared) -join ',') + '|' + $twice.Unread[0]['Key']) '同じ ID が2回あれば、先に書いた影響なしだけの ID も除く。'
# 読むのは、監視製品の行と、観測にする CVE の欄だけ。ほかは、形が違っても読めない記録にしない。
$read = Read-Map @(
    $good
    ('<Vulnerability name="CVE-2026-0202"><ThreatSeverity>Urgent</ThreatSeverity><CVSS3><CVSS3BaseScore>high</CVSS3BaseScore></CVSS3><PackageState cpe="x" impact="urgent"><ProductName>Red Hat Enterprise Linux 9</ProductName><PackageName>pkg</PackageName></PackageState></Vulnerability>')
    (New-Item8 'CVE-2026-0203' -Head '<ThreatSeverity>Urgent</ThreatSeverity>' -Rows (New-State 'Red Hat Enterprise Linux 8' 'pkg' 'Not affected'))
)
Assert-CWEqual 'CVE-2026-0200|CVE-2026-0203|0' ((@($read.Records.Keys) -join ',') + '|' + (@($read.Cleared) -join ',') + '|' + @($read.Unread).Count) 'ほかの製品の行の中身と、観測にしない CVE の評価やスコアは、読まない。'

# 5. ファイルの外側が想定と違えば、例外を投げる（取得できず）。途中まで読めた分は返さない。
$whole = '<?xml version="1.0" encoding="utf-8"?><cvemap updated="2026-12-12T08:43:38">' + $good + (New-Item8 'CVE-2026-0201') + '</cvemap>'
Assert-CWEqual 2 (Read-Bytes (ConvertTo-Gzip $whole)).Records.Count '正しいファイルは読める（下の失敗の元にするファイル）。'
Assert-ReadFails { Read-Bytes ([Text.Encoding]::UTF8.GetBytes($whole)) } 'Red Hat のファイルを、gzip として読めません: ' '圧縮されていない応答は失敗にする。'
Assert-ReadFails { Read-Bytes ([byte[]]@()) } 'Red Hat のファイルを、' '空の応答は失敗にする。'
$packed = ConvertTo-Gzip $whole
$cut = [byte[]]::new([int]($packed.Length / 2))
[Array]::Copy($packed, $cut, $cut.Length)
Assert-ReadFails { Read-Bytes $cut } 'Red Hat のファイルを、' '圧縮の途中で切れた応答は失敗にする。'
Assert-ReadFails { Read-Bytes (ConvertTo-Gzip $whole.Substring(0, $whole.Length - '</cvemap>'.Length)) } 'Red Hat のファイルを、XML として読めません: ' '閉じのタグ（</cvemap>）の前で終わるファイルは失敗にする。'
Assert-ReadFails { Read-Bytes (ConvertTo-Gzip $whole.Substring(0, $whole.IndexOf('CVE-2026-0201'))) } 'Red Hat のファイルを、XML として読めません: ' 'CVE の項目の途中で終わるファイルは失敗にする。先に読めた CVE も返さない。'
Assert-ReadFails { Read-Bytes (ConvertTo-Gzip $whole.Replace('</FixState><PackageName>httpd</PackageName></PackageState></Vulnerability></cvemap>', '</PackageState></Vulnerability></cvemap>')) } 'Red Hat のファイルを、XML として読めません: ' '閉じていない要素のあるファイルは失敗にする。'
Assert-ReadFails { Read-Bytes (ConvertTo-Gzip ('<!DOCTYPE cvemap [<!ENTITY e "x">]>' + $whole.Substring($whole.IndexOf('<cvemap')))) } 'Red Hat のファイルを、XML として読めません: ' 'DTD のあるファイルは読まない。'
Assert-ReadFails { Read-Bytes (ConvertTo-Gzip '<html><body>Service Unavailable</body></html>') } 'Red Hat のファイルの、いちばん外の要素が cvemap ではありません: html' 'いちばん外が cvemap でないファイルは失敗にする。'
Assert-ReadFails { Read-Map @() } 'Red Hat のファイルに、CVE の項目（Vulnerability）が1つもありません。' 'CVE の項目が1つも無いファイルは失敗にする。'
Assert-ReadFails { Read-Bytes (ConvertTo-Gzip '<cvemap updated="2026-12-12T08:43:38"/>') } 'Red Hat のファイルに、CVE の項目（Vulnerability）が1つもありません。' '中身の無い cvemap は失敗にする。'
Assert-ReadFails { Read-Bytes (ConvertTo-Gzip ($whole + '<cvemap/>')) } 'Red Hat のファイルを、XML として読めません: ' '閉じのタグの後ろに別の要素があるファイルは失敗にする。'
$read = Read-Bytes (ConvertTo-Gzip ('<cvemap updated="2026-12-12T08:43:38"><Notice>text</Notice>text' + $good + '<!-- note --></cvemap>'))
Assert-CWEqual 'CVE-2026-0200|1' ((@($read.Records.Keys) -join ',') + '|' + $read.Total) 'cvemap の直下の、CVE の項目でないものは読み飛ばす。'

# 6. ファイルが作られた時刻。読めなければ $null にして、中身は読む（調査が警告にする）。
foreach ($case in @(
        @('<cvemap updated="2026-12-12T08:43:38Z">', '2026-12-12T08:43:38Z'), @('<cvemap updated="2026-12-12T17:43:38+09:00">', '2026-12-12T08:43:38Z'),
        @('<cvemap updated="2026-12-12T08:43:38.123456">', '2026-12-12T08:43:38Z'), @('<cvemap>', ''), @('<cvemap updated="">', ''), @('<cvemap updated="12/12/2026">', ''), @('<cvemap updated="yesterday">', '')
    )) {
    $read = Read-Map @($good) -Root $case[0]
    Assert-CWEqual ($case[1] + '|1') ([string]$read.Updated + '|' + $read.Records.Count) ('ファイルが作られた時刻: ' + $case[0])
    Assert-CWTrue (($case[1] -ne '') -or ($null -eq $read.Updated)) ('読めない時刻は $null: ' + $case[0])
}

# 7. RHEL 8 の行: 製品名が「Red Hat Enterprise Linux 8」で始まる行。ほかの製品の行は、影響ありでも読まない。
$both = '<Vulnerability name="CVE-2026-0300">' + (New-State 'Red Hat Enterprise Linux 8' 'eap' 'Not affected') + (New-State 'Red Hat JBoss Enterprise Application Platform 7' 'undertow' 'Affected') + (New-State 'Red Hat Enterprise Linux 80' 'pkg' 'Affected') + '</Vulnerability>'
$read = Read-Map @($both)
Assert-CWEqual '1|Red Hat Enterprise Linux 80 <pkg> [pkg] Affected' ([string]$read.Records.Count + '|' + (@($read.Records['CVE-2026-0300'].Rows | Where-Object { $_.Name -cne 'Red Hat Enterprise Linux 8' } | ForEach-Object { $_.Name + ' <' + $_.Item + '> [' + $_.Scope + '] ' + $_.Status }) -join '|')) '名前が「Red Hat Enterprise Linux 8」で始まる行は、すべて読む。見逃すより、余分に読む側に倒す。'
$read = Read-Map @(('<Vulnerability name="CVE-2026-0300">' + (New-State 'Red Hat Enterprise Linux 8' 'eap' 'Not affected') + (New-State 'Red Hat JBoss Enterprise Application Platform 7' 'undertow' 'Affected') + (New-State 'Red Hat Enterprise Linux 9' 'pkg' 'Affected') + '</Vulnerability>'))
Assert-CWEqual '0|CVE-2026-0300' ([string]$read.Records.Count + '|' + (@($read.Cleared) -join ',')) 'ほかの製品の行は、影響ありでも読まない。RHEL 8 の行が影響なしだけなら、ID だけを書く。'
$read = Read-Map @((New-Item8 'CVE-2026-0300' -Rows (New-State 'RED HAT ENTERPRISE LINUX 8 for SAP' 'pkg' 'Affected')))
Assert-CWEqual 1 $read.Records.Count '名前の大文字と小文字は区別しない。'
# 製品名が無いか空の行は、行の CPE を名前にする。実際のファイル（2026-12-12）に、製品名が空の行がある。
# CPE が RHEL 8 のものなら、RHEL 8 の行として読む。
$unnamed = '<AffectedRelease cpe="cpe:/a:redhat:apache_camel_hawtio:4.4::el9" impact="important"><ProductName></ProductName><Advisory type="RHSA" url="https://access.redhat.com/errata/RHSA-2026:66120">RHSA-2026:66120</Advisory><Package name="rhbac-4/hawtio-operator-bundle">rhbac-4/hawtio-operator-bundle:2.0.1-8</Package></AffectedRelease>'
$nameless = '<PackageState cpe="cpe:/o:redhat:enterprise_linux:8"><FixState>Affected</FixState><PackageName>pkg</PackageName></PackageState>'
$read = Read-Map @((New-Item8 'CVE-2026-0301' -Rows ((New-State 'Red Hat Enterprise Linux 8' 'httpd' 'Affected') + $unnamed)))
Assert-CWEqual 'Red Hat Enterprise Linux 8 <httpd> [httpd] Affected|0' ((Get-RowText $read.Records['CVE-2026-0301']) + '|' + @($read.Unread).Count) '製品名が空の行があっても、その CVE を読めない記録にしない。CPE が RHEL 8 のものでなければ、その行は読まない。'
$read = Read-Map @((New-Item8 'CVE-2026-0301' -Rows ($unnamed + $nameless)))
Assert-CWEqual 'cpe:/o:redhat:enterprise_linux:8 <pkg> [pkg] Affected' (Get-RowText $read.Records['CVE-2026-0301']) '製品名が無く、CPE が RHEL 8 の行は、CPE を名前にして、RHEL 8 の行として読む。'
foreach ($case in @(
        @('cpe:/a:redhat:enterprise_linux:8::appstream', $true), @('cpe:/o:redhat:rhel_eus:8.8::baseos', $true), @('cpe:/a:redhat:rhel_e4s:8.4', $true), @('cpe:/o:redhat:enterprise_linux:8', $true),
        @('cpe:/o:redhat:enterprise_linux:9', $false), @('cpe:/o:redhat:enterprise_linux:80', $false), @('cpe:/a:redhat:openshift:4.8', $false), @('cpe:/a:redhat:rhel_eus:9.8', $false)
    )) {
    $read = Read-Map @($good, ('<Vulnerability name="CVE-2026-0302"><PackageState cpe="' + $case[0] + '"><FixState>Affected</FixState><PackageName>pkg</PackageName></PackageState></Vulnerability>'))
    Assert-CWEqual $case[1] $read.Records.Contains('CVE-2026-0302') ('製品名の無い行の CPE が、RHEL 8 のものか: ' + $case[0])
}

# 8. 除くときの名前（7.1）: 修正版の行は、Package の名前の部分。モジュールは、ストリームまで。
# パッケージの状態の行は、PackageName。モジュールの中のパッケージは、「/」の手前まで。
foreach ($case in @(
        @('webkit2gtk3-0:2.46.5-1.el8_10', $true, 'webkit2gtk3'), @('kernel-rt-0:4.18.0-553.34.1.rt7.375.el8_10', $true, 'kernel-rt'),
        @('java-1.8.0-openjdk-1:1.8.0.432.b06-2.el8', $true, 'java-1.8.0-openjdk'), @('postgresql:15-8100020261210+abc', $true, 'postgresql:15'),
        @('container-tools:rhel8-8100020261210', $true, 'container-tools:rhel8'), @('odd name', $true, 'odd name'),
        @('kernel', $false, 'kernel'), @('postgresql:15/postgresql', $false, 'postgresql:15'), @('container-tools:rhel8/podman', $false, 'container-tools:rhel8'), @('openssl-libs', $false, 'openssl-libs')
    )) {
    Assert-CWEqual $case[2] (Get-CWRedHatCveMapItem $case[0] $case[1]) ('除くときの名前: ' + $case[0])
}
Assert-CWTrue ($null -eq (Get-CWRedHatCveMapItem '' $true) -and $null -eq (Get-CWRedHatCveMapItem $null $false)) 'パッケージの欄が空の行には、除くときの名前が無い。'

# 9. 読んだ観測の判定（5.1）: 製品の評価は、影響なしでない行の評価のうち、いちばん高いもの。評価の
# 付いていない行では、CVE の評価を使う。
$redhatSettings = New-TestSettings -Products @('RHEL 8')
$judged = Get-JudgedContent 'RedHat' $three $redhatSettings
Assert-CWEqual 'True|Critical Red Hat|Affected' ([string]$judged.Problem + '|' + $judged.Products['RHEL 8'].Rating + ' ' + $judged.Products['RHEL 8'].Rater + '|' + $judged.Products['RHEL 8'].Value) 'CVE の評価が Important でも、RHEL 8 の修正版の行の評価が critical なら、RHEL 8 では Critical。'
$judged = Get-JudgedContent 'RedHat' $three (New-TestSettings -Products @(@{ Name = 'RHEL 8'; Except = @('tomcat') }))
Assert-CWEqual 'False|False|Moderate|Affected|1' ([string]$judged.Problem + '|' + $judged.High + '|' + $judged.Products['RHEL 8'].Rating + '|' + $judged.Products['RHEL 8'].Value + '|' + $judged.Products['RHEL 8'].Excluded['tomcat']) '設定の Except で tomcat を除くと、残る行の評価（Moderate）で決まる。tomcat-native は除かない。'
$judged = Get-JudgedContent 'RedHat' $one $redhatSettings
Assert-CWEqual 'True|Critical|9.8|3' ([string]$judged.Critical + '|' + $judged.Products['RHEL 8'].Rating + '|' + (Format-CWScoreValue $judged.Products['RHEL 8'].MaxScore) + '|' + @($judged.Products['RHEL 8'].Rows).Count) '評価の付いていない行では、CVE の評価（Critical）を使う。行は、影響なしの行も持つ。'

Confirm-SourceRules 'src\sources\RedHatCveMap.ps1'

Write-Output ('合格 Test-RedHatCveMap（PowerShell ' + $PSVersionTable.PSVersion + '）')
