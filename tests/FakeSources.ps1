# 偽の取得元と、固定した時計（docs/design.md R8）。収集のテストが使う。取得元ごとに今の中身を持ち、
# 要求（URL と、前に受け取った応答の更新時刻か印）を受けて、実際の応答と同じ形の文を返す。
# 中身が変わっていなければ「変わっていない」（304）と答える。止まっている取得元は、例外を投げる
# （src/Http.ps1 の Invoke-CWHttpGet と同じ約束）。要求は、すべて記録する。
# 使い方: $world = New-FakeWorld の後、中身（Nvd、Kev、Alas、Oracle、RedHat）を変えたら、
# Update-FakeSource で、その取得元の更新時刻と印を進める。Invoke-FakeCollection で、収集を1回動かす。
. (Join-Path $PSScriptRoot 'SourceTests.ps1')

$fakeInvariant = [Globalization.CultureInfo]::InvariantCulture
$fakeRhel = 'Red Hat Enterprise Linux 8'

function ConvertTo-FakeGzip {
    # 文字列を UTF-8 にして、gzip で圧縮したバイト列。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $buffer = [IO.MemoryStream]::new()
    $gzip = [IO.Compression.GZipStream]::new($buffer, [IO.Compression.CompressionMode]::Compress, $true)
    $bytes = [Text.Encoding]::UTF8.GetBytes($Text)
    $gzip.Write($bytes, 0, $bytes.Length)
    $gzip.Dispose()
    return , $buffer.ToArray()
}

# ---- 取得元の応答と同じ形のデータ ----

function New-FakeNvdCve {
    # NVD の CVE。Affected は、届け出た組織が書いた製品（「開発元|製品名」）。Cpes は、NVD が脆弱と
    # した CPE。どちらも渡さなければ、製品の記載が無い記録になる。Modified は、NVD での変更の時刻。
    param(
        [Parameter(Mandatory = $true)][string]$Id, $Score, [string[]]$Affected = @(), [string[]]$Cpes = @(), [string]$Text = 'A flaw.',
        [string]$Published = '2026-11-01T00:00:00.000', [string]$Modified = '2026-12-01T00:00:00.000', [string]$Status = 'Analyzed'
    )
    $cve = [ordered]@{ id = $Id; published = $Published; lastModified = $Modified; vulnStatus = $Status; descriptions = @([ordered]@{ lang = 'en'; value = $Text }) }
    if ($null -ne $Score) { $cve.metrics = [ordered]@{ cvssMetricV31 = @([ordered]@{ source = 'nvd@nist.gov'; type = 'Primary'; cvssData = [ordered]@{ version = '3.1'; vectorString = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'; baseScore = [decimal]$Score } }) } }
    if ($Affected.Count -gt 0) {
        $data = [Collections.Generic.List[object]]::new()
        foreach ($name in $Affected) { $parts = $name.Split('|'); $data.Add([ordered]@{ vendor = $parts[0]; product = $parts[1] }) }
        $cve.affected = @([ordered]@{ source = 'cna@example.com'; affectedData = $data.ToArray() })
    }
    if ($Cpes.Count -gt 0) {
        $criteria = [Collections.Generic.List[object]]::new()
        foreach ($cpe in $Cpes) { $criteria.Add([ordered]@{ vulnerable = $true; criteria = $cpe; matchCriteriaId = '0' }) }
        $cve.configurations = @([ordered]@{ nodes = @([ordered]@{ operator = 'OR'; negate = $false; cpeMatch = $criteria.ToArray() }) })
    }
    return $cve
}

function New-FakeKevEntry {
    param([Parameter(Mandatory = $true)][string]$Id, [string]$Vendor = 'Linux', [string]$Product = 'Kernel', [string]$Added = '2026-12-05')
    return [ordered]@{ cveID = $Id; vendorProject = $Vendor; product = $Product; vulnerabilityName = ($Vendor + ' ' + $Product + ' Vulnerability'); dateAdded = $Added; shortDescription = ($Vendor + ' ' + $Product + ' contains a flaw.'); requiredAction = 'Apply mitigations.'; dueDate = '2026-12-26'; knownRansomwareCampaignUse = 'Unknown' }
}

function New-FakeAlasRow {
    # ALAS の一覧の1行（1つの勧告）。
    param([Parameter(Mandatory = $true)][string]$Id, [string]$Level = 'Important', [string]$Package = 'kernel', [string[]]$Cves = @(), [string]$Released = '2026-12-01')
    $links = [Collections.Generic.List[string]]::new()
    foreach ($cve in $Cves) { $links.Add("<a style='display:inline; white-space: nowrap;' href='https://explore.alas.aws.amazon.com/$cve.html'>$cve</a>") }
    return "<tr id='$Id'>`n  <td style='white-space: nowrap; text-align: center;'>$Released</td>`n  <td style='white-space: nowrap; text-align: center;'>$Released</td>`n  <td style='white-space: nowrap;'>`n    <a id='$Id-link' href='AL2023/$Id.html'>$Id</a>`n  </td>`n  <td style='white-space: nowrap;'>$Level</td>`n  <td>`n    <span style='display:inline; white-space: nowrap;'>$Package</span>`n  </td>`n  <td>`n    $($links.ToArray() -join "`n    ")`n  </td>`n</tr>"
}

function New-FakeOracleDocument {
    # Oracle の勧告の文書（CSAF 2.0）。Cves は、@{ Cve; Score; Products = MySQL の製品名 } の一覧。
    param([Parameter(Mandatory = $true)][string]$Id, [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Cves)
    $ids = [ordered]@{ 'MySQL Server' = 'P-8478V-8.4'; 'MySQL Cluster' = 'P-8479V-9.7'; 'MySQL Shell' = 'P-8480V-9.7' }
    $branches = [Collections.Generic.List[object]]::new()
    foreach ($name in $ids.Keys) {
        $branches.Add([ordered]@{ category = 'product_name'; name = $name; branches = @([ordered]@{ category = 'product_version'; name = ($name + ' Version 8.4.0'); product = [ordered]@{ name = ($name + ' Version 8.4.0'); product_id = $ids[$name] } }) })
    }
    $items = [Collections.Generic.List[object]]::new()
    foreach ($entry in $Cves) {
        $products = [Collections.Generic.List[string]]::new()
        $names = @('MySQL Server')
        if ($entry.Contains('Products')) { $names = @($entry['Products']) }
        foreach ($name in $names) { $products.Add($ids[[string]$name]) }
        $item = [ordered]@{
            cve = [string]$entry['Cve']; notes = @([ordered]@{ category = 'description'; text = 'Vulnerability in the MySQL Server product of Oracle MySQL.'; title = 'Vulnerability Description' })
            product_status = [ordered]@{ known_affected = $products.ToArray() }
        }
        if ($null -ne $entry['Score']) { $item.scores = @([ordered]@{ cvss_v3 = [ordered]@{ baseScore = [decimal]$entry['Score']; baseSeverity = 'x'; vectorString = 'CVSS:3.1/AV:N'; version = '3.1' }; products = $products.ToArray() }) }
        $items.Add($item)
    }
    return [ordered]@{
        document = [ordered]@{
            category = 'csaf_security_advisory'; csaf_version = '2.0'; title = 'Oracle Critical Patch Update Advisory'
            references = @([ordered]@{ url = ('https://www.oracle.com/security-alerts/' + $Id + '.html') })
            tracking = [ordered]@{ current_release_date = '2026-10-20T13:00:00-07:00'; id = ($Id + 'csaf'); initial_release_date = '2026-10-20T13:00:00-07:00'; status = 'final'; version = '1' }
        }
        product_tree = [ordered]@{ branches = @([ordered]@{ category = 'vendor'; name = 'Oracle'; branches = @([ordered]@{ category = 'product_family'; name = 'Oracle MySQL'; branches = $branches.ToArray() }) }) }
        vulnerabilities = $items.ToArray()
    }
}

function New-FakeRedHatItem {
    # Red Hat のファイルの、1つの CVE の項目。Packages は、RHEL 8 の行のパッケージ名。State は、その行の
    # 状態（FixState）。Fixed は、修正版の行の Package（「httpd-0:2.4.37-65.el8_10」など）。
    param(
        [Parameter(Mandatory = $true)][string]$Id, [string]$Severity, $Score, [string[]]$Packages = @(), [string]$State = 'Affected',
        [string[]]$Fixed = @(), [string]$Product = $script:fakeRhel, [string]$Published = '2026-11-20T00:00:00', [string]$Text
    )
    if (-not $Text) { $Text = 'pkg: a flaw in ' + $Id }
    $parts = [Collections.Generic.List[string]]::new()
    $parts.Add('<Vulnerability name="' + $Id + '">')
    if ($Severity) { $parts.Add('<ThreatSeverity>' + $Severity + '</ThreatSeverity>') }
    $parts.Add('<PublicDate>' + $Published + '</PublicDate>')
    $parts.Add('<Bugzilla id="1" url="https://bugzilla.redhat.com/show_bug.cgi?id=1" xml:lang="en:us">' + $Text + '</Bugzilla>')
    if ($null -ne $Score) { $parts.Add('<CVSS3 status="verified"><CVSS3BaseScore>' + ([decimal]$Score).ToString('0.0', $script:fakeInvariant) + '</CVSS3BaseScore><CVSS3ScoringVector>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</CVSS3ScoringVector></CVSS3>') }
    foreach ($package in $Fixed) { $parts.Add('<AffectedRelease cpe="cpe:/o:redhat:enterprise_linux:8"><ProductName>' + $Product + '</ProductName><ReleaseDate>2026-12-01T00:00:00</ReleaseDate><Advisory type="RHSA" url="https://access.redhat.com/errata/RHSA-2026:1234">RHSA-2026:1234</Advisory><Package name="x">' + $package + '</Package></AffectedRelease>') }
    foreach ($package in $Packages) { $parts.Add('<PackageState cpe="cpe:/o:redhat:enterprise_linux:8"><ProductName>' + $Product + '</ProductName><FixState>' + $State + '</FixState><PackageName>' + $package + '</PackageName></PackageState>') }
    $parts.Add('</Vulnerability>')
    return ($parts.ToArray() -join "`n")
}

# ---- 偽の取得元 ----

function New-FakeWorld {
    # 何も載っていない取得元と、2026-12-08 10:00（日本時間）の時計。
    $world = @{
        Now = [DateTimeOffset]'2026-12-08T01:00:00Z'; Cost = 1; Version = 0
        Requests = [Collections.Generic.List[string]]::new(); Waits = [Collections.Generic.List[double]]::new()
        Down = [Collections.Generic.List[string]]::new(); Stuck = [Collections.Generic.List[string]]::new()
        Nvd = [Collections.Generic.List[object]]::new(); NvdBroken = $null
        Kev = [Collections.Generic.List[object]]::new()
        Alas = [Collections.Generic.List[string]]::new()
        Oracle = [ordered]@{}
        RedHat = [Collections.Generic.List[string]]::new(); RedHatUpdated = '2026-12-08T00:12:00'; RedHatCut = $false
        Stamps = @{}
    }
    return $world
}

function Update-FakeSource {
    # 取得元の中身を変えたことにする。その取得元の URL の、更新時刻と印を進める。Source は、
    # CISAKEV、AmazonLinux2023、OracleMySQL（RSS と、すべての文書）、RedHat か、Oracle の文書の URL。
    # CISA KEV は印だけ、Red Hat と Oracle は更新時刻だけ、ALAS は両方を返す。
    param([Parameter(Mandatory = $true)]$World, [Parameter(Mandatory = $true)][string]$Source)
    $World.Version = [int]$World.Version + 1
    $modified = $World.Now.UtcDateTime.AddSeconds(-[int]$World.Version).ToString('r', $script:fakeInvariant)
    $etag = '"v' + $World.Version + '"'
    switch ($Source) {
        'CISAKEV' { $World.Stamps[$script:CWKevUrl] = @{ LastModified = $null; ETag = $etag } }
        'AmazonLinux2023' { $World.Stamps[$script:CWAlasUrl] = @{ LastModified = $modified; ETag = $etag } }
        'RedHat' { $World.Stamps[$script:CWRedHatCveMapUrl] = @{ LastModified = $modified; ETag = $null } }
        'OracleMySQL' {
            $World.Stamps[$script:CWOracleRssUrl] = @{ LastModified = $modified; ETag = $null }
            foreach ($url in $World.Oracle.Keys) { $World.Stamps[[string]$url] = @{ LastModified = $modified; ETag = $null } }
        }
        default { $World.Stamps[$Source] = @{ LastModified = $modified; ETag = $null } }
    }
}

function Get-FakeName {
    # 要求の記録に書く、URL の短い名前。
    param([Parameter(Mandatory = $true)][string]$Url)
    if ($Url.StartsWith($script:CWNvdUrl + '?', [StringComparison]::Ordinal)) { return 'NVD:' + [regex]::Match($Url, '&startIndex=([0-9]+)&').Groups[1].Value }
    if ($Url -ceq $script:CWKevUrl) { return 'KEV' }
    if ($Url -ceq $script:CWAlasUrl) { return 'ALAS' }
    if ($Url -ceq $script:CWOracleRssUrl) { return 'RSS' }
    if ($Url -ceq $script:CWRedHatCveMapUrl) { return 'RH' }
    return 'ORA:' + $Url.Substring($Url.LastIndexOf('/') + 1)
}

function Get-FakeBody {
    # URL の、今の中身。@{ Text } か @{ Bytes }。
    param([Parameter(Mandatory = $true)]$World, [Parameter(Mandatory = $true)][string]$Url)
    if ($Url.StartsWith($script:CWNvdUrl + '?', [StringComparison]::Ordinal)) {
        $query = @{}
        foreach ($pair in $Url.Substring($Url.IndexOf('?') + 1).Split('&')) { $parts = $pair.Split('='); $query[$parts[0]] = [Uri]::UnescapeDataString($parts[1]) }
        $from = [DateTimeOffset]::Parse($query['lastModStartDate'], $script:fakeInvariant, [Globalization.DateTimeStyles]::AssumeUniversal)
        $to = [DateTimeOffset]::Parse($query['lastModEndDate'], $script:fakeInvariant, [Globalization.DateTimeStyles]::AssumeUniversal)
        if (($to - $from).TotalDays -gt 120) { throw ($Url + ': HTTP 404（範囲が120日を超えている）') }
        $inRange = [Collections.Generic.List[object]]::new()
        foreach ($cve in $World.Nvd) {
            $modified = [DateTimeOffset]::Parse([string]$cve['lastModified'], $script:fakeInvariant, [Globalization.DateTimeStyles]::AssumeUniversal)
            if ($modified -ge $from -and $modified -le $to) { $inRange.Add($cve) }
        }
        $index = [int]$query['startIndex']
        $size = [int]$query['resultsPerPage']
        $items = [Collections.Generic.List[object]]::new()
        for ($i = $index; $i -lt [Math]::Min($inRange.Count, $index + $size); $i++) { $items.Add([ordered]@{ cve = $inRange[$i] }) }
        $text = ConvertTo-CWJson ([ordered]@{ resultsPerPage = $items.Count; startIndex = $index; totalResults = $inRange.Count; format = 'NVD_CVE'; version = '2.0'; timestamp = '2026-12-08T01:00:00.000'; vulnerabilities = $items.ToArray() })
        # NvdBroken: @{ Old; New }。応答の文の一部を置き換えて、形の崩れた記録を作る。
        if ($null -ne $World.NvdBroken) { $text = $text.Replace([string]$World.NvdBroken['Old'], [string]$World.NvdBroken['New']) }
        return @{ Text = $text }
    }
    if ($Url -ceq $script:CWKevUrl) { return @{ Text = (ConvertTo-CWJson ([ordered]@{ title = 'CISA Catalog of Known Exploited Vulnerabilities'; catalogVersion = '2026.12.08'; dateReleased = '2026-12-08T00:00:00.000Z'; count = $World.Kev.Count; vulnerabilities = $World.Kev.ToArray() })) } }
    if ($Url -ceq $script:CWAlasUrl) {
        return @{ Text = ("<!doctype html>`n<html>`n<head><title>Amazon Linux 2023 Security Advisories</title></head>`n<body>`n<table id='ALAStable' class='tablesorter' width='100%'>`n<thead>`n<tr><th>Date Released</th><th>Date Updated</th><th>ALAS</th><th>Severity</th><th>Package</th><th>CVE(s)</th></tr>`n</thead>`n<tbody>`n" + ($World.Alas.ToArray() -join "`n") + "`n</tbody>`n</table>`n</body>`n</html>`n") }
    }
    if ($Url -ceq $script:CWOracleRssUrl) {
        $items = [Collections.Generic.List[string]]::new()
        foreach ($link in $World.Oracle.Keys) { $items.Add("<item>`n  <title>Oracle Critical Patch Update Advisory</title>`n  <link>" + $link + " </link>`n  <guid isPermaLink=`"false`">x</guid>`n</item>") }
        return @{ Text = ('<?xml version="1.0" encoding="utf-8" standalone="no"?>' + "`n" + '<rss xmlns:atom="http://www.w3.org/2005/Atom" version="2.0"><channel><title>Oracle Security Alerts</title><link>http://www.oracle.com/technetwork/topics/security/alerts-086861.html</link>' + ($items.ToArray() -join "`n") + '</channel></rss>') }
    }
    if ($World.Oracle.Contains($Url)) { return @{ Text = (ConvertTo-CWJson $World.Oracle[$Url]) } }
    if ($Url -ceq $script:CWRedHatCveMapUrl) {
        $xml = '<?xml version="1.0" encoding="utf-8"?>' + "`n" + '<cvemap updated="' + $World.RedHatUpdated + '" license="CC BY 4.0">' + "`n`n" + ($World.RedHat.ToArray() -join "`n") + "`n</cvemap>`n"
        # RedHatCut: ファイルが、閉じのタグの前で終わっている。
        if ($World.RedHatCut) { $xml = $xml.Substring(0, $xml.Length - 12) }
        return @{ Bytes = (ConvertTo-FakeGzip $xml) }
    }
    throw ('偽の取得元に無い URL です: ' + $Url)
}

function Get-FakeResponse {
    # 1つの要求に答える。1つの要求は、Cost 秒かかる。
    param([Parameter(Mandatory = $true)]$World, [Parameter(Mandatory = $true)]$Request)
    $url = [string]$Request['Url']
    $name = Get-FakeName $url
    $asked = [bool]($Request['IfModifiedSince'] -or $Request['IfNoneMatch'])
    if ($asked) { $name += '*' }
    $World.Now = $World.Now.AddSeconds($World.Cost)
    foreach ($prefix in $World.Down) {
        if ($url.StartsWith($prefix, [StringComparison]::Ordinal)) {
            $World.Requests.Add($name + '=x')
            $failure = $url + ': HTTP 503、HTTP 503、HTTP 503'
            throw $failure
        }
    }
    $stamp = @{ LastModified = $null; ETag = $null }
    if ($World.Stamps.ContainsKey($url)) { $stamp = $World.Stamps[$url] }
    $same = ($Request['IfModifiedSince'] -and [string]$Request['IfModifiedSince'] -ceq [string]$stamp.LastModified) -or ($Request['IfNoneMatch'] -and [string]$Request['IfNoneMatch'] -ceq [string]$stamp.ETag)
    # Stuck: 内容が変わったのに、変わっていないと答え続ける取得元。
    if ($asked -and ($same -or $World.Stuck.Contains($url))) {
        $World.Requests.Add($name + '=304')
        return [ordered]@{ Status = 304 }
    }
    $body = Get-FakeBody -World $World -Url $url
    $World.Requests.Add($name)
    $response = [ordered]@{ Status = 200; LastModified = $stamp.LastModified; ETag = $stamp.ETag }
    if ($body.ContainsKey('Bytes')) {
        if (-not $Request['KeepGzip']) { throw ('偽の取得元: Red Hat のファイルを、圧縮を解いて受け取ろうとした: ' + $url) }
        $response['Bytes'] = $body.Bytes
    }
    else { $response['Text'] = $body.Text }
    return $response
}

function Set-FakeSettings {
    # 人が書く設定ファイルを、テストのフォルダーに書く。Products と Software は、名前か、
    # @{ Name; Except } の一覧。
    param([Parameter(Mandatory = $true)][string]$Path, [AllowEmptyCollection()][object[]]$Products = @('RHEL 8', 'Amazon Linux 2023', 'MySQL'), [AllowEmptyCollection()][object[]]$Software = @())
    $data = ConvertTo-CWSettingsData (New-TestSettings -Products $Products -Software $Software)
    [IO.File]::WriteAllText($Path, (ConvertTo-CWJson $data), [Text.UTF8Encoding]::new($false))
}

function Invoke-FakeCollection {
    # 偽の取得元と固定した時計で、収集を1回動かす。返すもの: 収集の結果に、その回の要求
    # （Requests。名前を , でつないだ文）、待った秒数（Waits）、判定の記録（Judgement）、収集の記録
    # （Run）、進行ログの行（Log）を加えたもの。
    param([Parameter(Mandatory = $true)]$World, [Parameter(Mandatory = $true)][string]$Data, [Parameter(Mandatory = $true)][string]$SettingsPath, [string]$Source = '')
    $script:fakeWorld = $World
    $World.Requests.Clear()
    $World.Waits.Clear()
    $result = Invoke-CWCollection -DataDirectory $Data -SettingsPath $SettingsPath -Source $Source -Zone $tokyo `
        -Fetch { param($Request) Get-FakeResponse -World $script:fakeWorld -Request $Request } `
        -Clock { $script:fakeWorld.Now } `
        -Wait { param($Seconds) $script:fakeWorld.Waits.Add([double]$Seconds); $script:fakeWorld.Now = $script:fakeWorld.Now.AddSeconds([double]$Seconds) }
    $judgement = (Read-CWJsonFile -Path (Join-Path (Join-Path $Data 'judgements') ($result.JudgementId + '.json'))).Value
    $run = (Read-CWJsonFile -Path $result.Path).Value
    $log = [IO.File]::ReadAllLines((Join-Path (Join-Path $Data 'logs') ($result.RunId + '.log')), [Text.Encoding]::UTF8)
    return [ordered]@{
        RunId = $result.RunId; ExitCode = $result.ExitCode; JudgementId = $result.JudgementId; Judged = $result.Judged
        Events = $result.Events; Start = $result.Start; Messages = $result.Messages; Problems = $result.Problems; Steps = $result.Steps
        Requests = ($World.Requests.ToArray() -join ','); Waits = $World.Waits.ToArray(); Judgement = $judgement; Run = $run; Log = $log
    }
}

function Get-FakeSteps {
    # その回の調査と判定の結果を「取得元=結果」にして、, でつなぐ。
    param([Parameter(Mandatory = $true)]$Result)
    return (@($Result.Steps | ForEach-Object { [string]$_.Kind + '=' + [string]$_.Result }) -join ',')
}

function Get-FakeMessages {
    # 判定の記録に保存したメッセージの、ID の後ろの部分（実行ID を除く）を、, でつなぐ。
    param([Parameter(Mandatory = $true)]$Result)
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($message in (Get-CWItems $Result.Judgement['Messages'])) { $id = [string]$message['Id']; $parts.Add($id.Substring($id.IndexOf('_') + 1)) }
    return ($parts.ToArray() -join ',')
}

function Get-FakeMessageLines {
    # 判定の記録に保存したメッセージのうち、ID が Suffix で終わるものの、カードの行。
    param([Parameter(Mandatory = $true)]$Result, [Parameter(Mandatory = $true)][string]$Suffix)
    foreach ($message in (Get-CWItems $Result.Judgement['Messages'])) {
        if (([string]$message['Id']).EndsWith($Suffix, [StringComparison]::Ordinal)) { return , (Get-CardLines $message) }
    }
    throw ('失敗: ' + $Suffix + ' で終わるメッセージがありません。あるのは: ' + (Get-FakeMessages $Result))
}

function Step-FakeClock {
    # 時計を、日本時間の Day 日の Time（HH:mm）にする。
    param([Parameter(Mandatory = $true)]$World, [Parameter(Mandatory = $true)][int]$Day, [string]$Time = '10:00')
    $World.Now = [DateTimeOffset]::Parse(('2026-12-{0:00}T{1}:00+09:00' -f $Day, $Time), $script:fakeInvariant)
}
