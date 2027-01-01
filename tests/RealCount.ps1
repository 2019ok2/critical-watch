# 実際の取得元でのテスト（Test-RealLevel.ps1、Test-RealFix.ps1）が共通に使う、テストの側の数え方。
# docs/design.md 5.1 の決まりを、収集と判定のコードを使わずに書いたもの。同じコードで2回数えても、
# 確かめにならないため。RHEL 8 は Red Hat のファイルの、Amazon Linux 2023 は ALAS の RSS の、KEV は CISA の、
# RDS は AWS のページの応答そのものから数える。MySQL の重さだけは、調査の記録から数える（Oracle の
# 応答の読み取りは、tests\Test-RealOracle.ps1 が確かめる）。
# 製品ごとの結果は、キー -> @{ Level = Critical、Important、None; Fix = Fixed、Pending、NoPlan、Unknown;
# Packages = 修正版の出ているパッケージの名前 -> 勧告の ID（RDS では版）の一覧 }。RHEL 8 には、Published = 公開日と、Rest = 修正版の無い
# パッケージの名前 -> Pending か NoPlan も付ける。MySQL では、Fix が Unsure（影響するかは確かめられない）のこともあり、
# Names = 知らせに書く名前 -> Sure か Unsure も付ける。
# NVD のスコアは、調査の記録から読む（NVD の応答の読み取りは、tests\Test-RealNvdScore.ps1 が確かめる）。
# MySQL の版は、このファイルの testVersion（暫定の版。13章の 2026-12-31 の行）で、接続部品は testConnectors で数える。

$script:testVersion = '8.4.13'
# 設定に書く、MySQL の接続部品。名前 -> 版（1つか、一覧）。空なら、書かない。
$script:testConnectors = [ordered]@{}
# すぐに知らせるスコアの下限（設定の UrgentScore）。
$script:testUrgent = 9.0
# CVE -> @{ Version; Score }。Read-TestNvd が入れる。空なら、公開元の値だけで数える。
$script:testNvd = @{}
$script:ranks = @{ Low = 1; Moderate = 2; Medium = 2; High = 3; Important = 3; Critical = 4 }

function Get-TestLevel([int]$Rank, [double]$Top) {
    # 5.1 の決まり。Rank は評価の段（付いていなければ 0）、Top はいちばん高いスコア（無ければ 0）。
    if ($Top -ge $script:testUrgent -or $Rank -eq 4) { return 'Critical' }
    if ($Rank -eq 3 -or $Top -ge 7) { return 'Important' }
    return 'None'
}

function Read-TestNvd([string]$Folder) {
    # NVD のスコアの調査の記録を、古い順に重ねて読む。
    $script:testNvd = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $paths = @([IO.Directory]::GetFiles((Join-Path $Folder 'sites\NVDScore'), '*.json'))
    [Array]::Sort($paths, [StringComparer]::Ordinal)
    foreach ($path in $paths) {
        $record = (Read-CWJsonFile -Path $path).Value
        if ([string]$record['Result'] -cne 'Complete') { continue }
        if ($record['Whole']) { $script:testNvd.Clear() }
        foreach ($line in ([string]$record['Table'] -split "`n")) {
            $parts = $line -split ' ', 4
            if ($parts.Count -eq 4) { $script:testNvd[$parts[0]] = @{ Score = [double]::Parse($parts[1], [Globalization.CultureInfo]::InvariantCulture); Version = $parts[2] } } else { [void]$script:testNvd.Remove($parts[0]) }
        }
    }
    Assert-CWTrue ($script:testNvd.Count -gt 300000) ('NVD のスコアを、テストが読めた: ' + $script:testNvd.Count + ' 件')
}

function Copy-TestNvd([string]$Folder) {
    # tests\Test-RealNvdScore.ps1 が実際に取った、NVD のスコアの調査の記録を、記録のフォルダーに写す。約300 MB を、
    # テストのたびに取り直さないため。その後の、NVD の API への要求には、変更の無い短い期間の、本物の「0件」の応答を使う。
    $found = @(Get-ChildItem -Path (Join-Path $script:CWTestRoot '*-real-nvd-score-*\data\sites\NVDScore\*.json') -File | Where-Object { $_.Length -gt 1MB } | Sort-Object Name -Descending)
    Assert-CWTrue ($found.Count -gt 0) 'NVD のスコアの調査の記録がある（無ければ、tests\Test-RealNvdScore.ps1 -Online を先に動かす）。'
    $target = Join-Path $Folder 'sites\NVDScore'
    [void][IO.Directory]::CreateDirectory($target)
    [IO.File]::Copy($found[0].FullName, (Join-Path $target $found[0].Name))
    $script:testQuiet = $true
}

function Copy-TestVex([string]$Folder) {
    # tests\Test-RealAlasVex.ps1 が実際に取った、Amazon Linux の VEX の調査の記録を、記録のフォルダーに写す。約4万個の文書を、
    # テストのたびに取り直さないため。その後に変わった文書は、収集が、実際の AWS から取る。
    $found = @(Get-ChildItem -Path (Join-Path $script:CWTestRoot '*-real-alas-vex-*\data\sites\AmazonLinuxVEX\*.json') -File | Where-Object { $_.Length -gt 3MB } | Sort-Object Name -Descending)
    Assert-CWTrue ($found.Count -gt 0) 'VEX の調査の記録がある（無ければ、tests\Test-RealAlasVex.ps1 -Online を先に動かす）。'
    $target = Join-Path $Folder 'sites\AmazonLinuxVEX'
    [void][IO.Directory]::CreateDirectory($target)
    [IO.File]::Copy($found[0].FullName, (Join-Path $target $found[0].Name))
}
$script:testQuiet = $false
$script:testEmpty = $null

function Get-TestNvdResponse([string]$Url) {
    # NVD の API への要求なら、変更の無い期間の、本物の応答。ほかの要求か、まだ記録を写していなければ、$null。
    if (-not $script:testQuiet -or $Url -cnotlike 'https://services.nvd.nist.gov/*') { return $null }
    if ($null -eq $script:testEmpty) {
        $script:testEmpty = Invoke-CWHttpGet -Url 'https://services.nvd.nist.gov/rest/json/cves/2.0?lastModStartDate=2026-12-30T03:00:00.000Z&lastModEndDate=2026-12-30T03:00:00.001Z&startIndex=0&resultsPerPage=2000'
        Assert-CWTrue ($script:testEmpty['Text'] -cmatch '"totalResults"\s*:\s*0\b') '変更の無い期間の、NVD の応答が、0件'
    }
    return $script:testEmpty
}

$script:testReceive = {
    # 実際の通信の部品と同じ。NVD の API への要求だけは、Get-TestNvdResponse の応答を使う。
    param($Request)
    if ($null -ne $Request['Urls']) { return (Invoke-CWHttpGetMany -Urls $Request['Urls']) }
    $quiet = Get-TestNvdResponse ([string]$Request['Url'])
    if ($null -ne $quiet) { return $quiet }
    $arguments = @{ Url = [string]$Request['Url']; LimitSeconds = [double]$Request['LimitSeconds']; KeepGzip = [bool]$Request['KeepGzip']; Packed = [bool]$Request['Packed'] }
    if ($Request['IfModifiedSince']) { $arguments['IfModifiedSince'] = [string]$Request['IfModifiedSince'] }
    if ($Request['IfNoneMatch']) { $arguments['IfNoneMatch'] = [string]$Request['IfNoneMatch'] }
    Invoke-CWHttpGet @arguments
}

function Get-TestTop($Scores, [string[]]$Keys = @()) {
    # いちばん高いスコア。Scores は @{ Version; Score } の一覧。CVSS 2.0 は、ほかの方式が無いときだけ使う。無ければ 0。
    # Keys の CVE の、NVD のスコアも加える。
    $Scores = @($Scores) + @(foreach ($key in $Keys) { if ($script:testNvd.ContainsKey($key)) { $script:testNvd[$key] } })
    $top = @{ Old = 0.0; New = -1.0 }
    foreach ($entry in $Scores) {
        if ($null -eq $entry) { continue }
        $kind = 'New'
        if (([string]$entry['Version'])[0] -eq '2') { $kind = 'Old' }
        $top[$kind] = [Math]::Max($top[$kind], [double]$entry['Score'])
    }
    if ($top['New'] -ge 0) { return $top['New'] }
    return $top['Old']
}

# CVSS 4.0 の、基本の指標の並び -> NVD が付けた値。悪用の状況などが書かれていない採点から集める。収集は、基本値を計算式で求めるので、
# 別の数え方になる。
$script:testBases = [Collections.Generic.Dictionary[string, double]]::new([StringComparer]::Ordinal)
$script:testVector = [regex]::new('"vectorString"\s*:\s*"CVSS:4\.0/((?:[A-Z]{2}:[A-Z]/){10}SA:[A-Z])([^"]*)"[^{}]*?"baseScore"\s*:\s*([0-9.]+)', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:testThreat = [regex]::new('/(?:E|CR|IR|AR|M[A-Z]+):[^X]', [Text.RegularExpressions.RegexOptions]::CultureInvariant)

function Add-TestBases([string]$Text) {
    # NVD の応答の原文から、悪用の状況などが書かれていない、CVSS 4.0 の採点を集める。
    foreach ($found in $script:testVector.Matches($Text)) {
        if (-not $script:testThreat.IsMatch($found.Groups[2].Value)) { $script:testBases[$found.Groups[1].Value] = [double]::Parse($found.Groups[3].Value, [Globalization.CultureInfo]::InvariantCulture) }
    }
}

function Get-TestBase($Data) {
    # 1つの採点（cvssData）の、判定に使う値。悪用の状況などが書かれた CVSS 4.0 では、NVD が同じ基本の指標に付けた値との、高いほう。
    # 同じ指標の採点が見つからなければ、-1（比べられない）。
    $score = [double]$Data['baseScore']
    if ([string]$Data['version'] -cne '4.0') { return $score }
    $text = [string]$Data['vectorString']
    $vector = [regex]::Match($text, '^CVSS:4\.0/((?:[A-Z]{2}:[A-Z]/){10}SA:[A-Z])(.*)$')
    Assert-CWTrue $vector.Success ('CVSS 4.0 のベクトルを、テストが読めた: ' + $text)
    if (-not $script:testThreat.IsMatch($vector.Groups[2].Value)) { return $score }
    $base = 0.0
    if (-not $script:testBases.TryGetValue($vector.Groups[1].Value, [ref]$base)) { return -1.0 }
    return [Math]::Max($score, $base)
}

function Read-TestRedHat([byte[]]$Bytes) {
    # Red Hat のファイルを、文字のまま CVE ごとに切り、正規表現で読む。収集は、XML として読む。
    # 返すもの: RHEL 8 に影響なしでない行のある CVE の、製品ごとの結果。延長サポートの行（8.8 など）は、数えない（5.1）。
    $found = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $options = [Text.RegularExpressions.RegexOptions]'Singleline, CultureInvariant'
    $named = [regex]::new('<(AffectedRelease|PackageState)\b([^>]*)>\s*<ProductName>\s*Red Hat Enterprise Linux 8([^<]*)</ProductName>(.*?)</\1>', $options)
    $nameless = [regex]::new('<(AffectedRelease|PackageState)\b([^>]*cpe="cpe:/[ao]:redhat:(?:enterprise_linux|rhel_[a-z0-9_]+):8[.:"][^>]*)>\s*(?:<ProductName\s*/>|<ProductName>\s*</ProductName>)()(.*?)</\1>', $options)
    $score = [regex]::new('<CVSS([34]?)BaseScore>\s*([0-9.]+)\s*<', $options)
    $severity = [regex]::new('<ThreatSeverity>\s*([A-Za-z]+)\s*<', $options)
    $public = [regex]::new('<PublicDate>\s*([^<\s]+)\s*</PublicDate>', $options)
    $gzip = [IO.Compression.GZipStream]::new([IO.MemoryStream]::new($Bytes, $false), [IO.Compression.CompressionMode]::Decompress)
    $reader = [IO.StreamReader]::new($gzip, [Text.Encoding]::UTF8)
    try {
        $buffer = [char[]]::new(8388608)
        $rest = ''
        while (($read = $reader.ReadBlock($buffer, 0, $buffer.Length)) -gt 0) {
            $text = $rest + [string]::new($buffer, 0, $read)
            $from = 0
            while ($true) {
                $end = $text.IndexOf('</Vulnerability>', $from, [StringComparison]::Ordinal)
                if ($end -lt 0) { break }
                $length = $end - $from
                $rhel = $text.IndexOf('Red Hat Enterprise Linux 8', $from, $length, [StringComparison]::Ordinal) -ge 0
                if ($rhel -or $text.IndexOf('<ProductName></ProductName>', $from, $length, [StringComparison]::Ordinal) -ge 0 -or $text.IndexOf('<ProductName/>', $from, $length, [StringComparison]::Ordinal) -ge 0) {
                    $block = $text.Substring($from, $length)
                    $general = 0
                    $word = $severity.Match($block)
                    if ($word.Success) { $general = $script:ranks[$word.Groups[1].Value] }
                    $rank = 0
                    $rows = 0
                    $noPlan = 0
                    $packages = [ordered]@{}
                    $rest8 = [ordered]@{}
                    foreach ($pattern in @($named, $nameless)) {
                        foreach ($row in $pattern.Matches($block)) {
                            if ($row.Groups[3].Value -cmatch '^\.[0-9]' -or ($pattern -eq $nameless -and $row.Groups[2].Value -cmatch 'redhat:rhel_|enterprise_linux:8\.[0-9]')) { continue }
                            $inner = $row.Groups[4].Value
                            if ($row.Groups[1].Value -ceq 'PackageState') {
                                if ($inner -cmatch '<FixState>\s*Not affected\s*</FixState>') { continue }
                                $state = 'Pending'
                                if ($inner -cmatch '<FixState>\s*(Will not fix|Out of support scope)\s*</FixState>') { $noPlan++; $state = 'NoPlan' }
                                $name = [regex]::Replace([regex]::Match($inner, '<PackageName\b[^>]*>\s*([^<\s]+)\s*</PackageName>').Groups[1].Value, '^([^:/]+:[^:/]+)/.*$', '$1')
                                if (-not $rest8.Contains($name) -or $state -ceq 'Pending') { $rest8[$name] = $state }
                            }
                            else {
                                $package = [regex]::Match($inner, '<Package\b[^>]*>\s*([^<\s]+)\s*</Package>').Groups[1].Value
                                # 書き方が変わって読めなくなったら、比べずに合格にしない。
                                if (-not $package) { throw ('Red Hat のファイルの、修正版の行のパッケージを、テストが読めない: ' + $inner) }
                                $name = $package
                                if ($package -cmatch '^(.+)-[0-9]+:[^:]+$') { $name = $Matches[1] } elseif ($package -cmatch '^([^:/]+:[^-/]+)-') { $name = $Matches[1] }
                                $advisory = [regex]::Match($inner, '<Advisory\b[^>]*>\s*([^<\s]+)\s*</Advisory>').Groups[1].Value
                                if (-not $advisory) { $advisory = $package }
                                if (-not $packages.Contains($name)) { $packages[$name] = @() }
                                if ($packages[$name] -cnotcontains $advisory) { $packages[$name] += $advisory }
                            }
                            $rows++
                            $own = $general
                            if ($row.Groups[2].Value -cmatch '\bimpact="([a-z]+)"') { $own = $script:ranks[$Matches[1]] }
                            if ($own -gt $rank) { $rank = $own }
                        }
                    }
                    if ($rows -gt 0) {
                        $top = Get-TestTop @(foreach ($value in $score.Matches($block)) { @{ Version = $(if ($value.Groups[1].Value) { $value.Groups[1].Value } else { '2' }); Score = [double]::Parse($value.Groups[2].Value, [Globalization.CultureInfo]::InvariantCulture) } }) @([regex]::Match($block, '<Vulnerability name="([^"]+)"').Groups[1].Value)
                        foreach ($name in $packages.Keys) { $rest8.Remove($name) }
                        $fix = 'Pending'
                        if ($packages.Count -gt 0) { $fix = 'Fixed' } elseif ($noPlan -eq $rows) { $fix = 'NoPlan' }
                        $found[[regex]::Match($block, '<Vulnerability name="([^"]+)"').Groups[1].Value] = @{ Level = (Get-TestLevel $rank $top); Fix = $fix; Packages = $packages; Rest = $rest8; Published = $public.Match($block).Groups[1].Value; Top = $top; Rank = $rank; OldOnly = ($score.Matches($block).Count -gt 0 -and $block -cnotmatch '<CVSS[34]BaseScore>') }
                    }
                }
                $from = $end + 16
            }
            $rest = $text.Substring($from)
        }
    }
    finally { $reader.Dispose() }
    return $found
}

function Read-TestAlas([string]$Text) {
    # ALAS の RSS を、文字のまま勧告ごとに切り、正規表現で、深刻度、パッケージ、CVE を読む。収集は、XML として読む。勧告は
    # 深刻度で、CVE は関係だけで決める。どちらも、勧告があるので「更新できる」。CVE の Packages は、パッケージ -> 勧告の ID の一覧。
    $found = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $items = @($Text -csplit '<item>' | Select-Object -Skip 1)
    Assert-CWTrue ($items.Count -gt 3000) ('ALAS の RSS を、テストが勧告ごとに切れた: ' + $items.Count + ' 件')
    foreach ($item in $items) {
        # 書き方が変わって読めなくなったら、比べずに合格にしない。
        if ($item -cnotmatch '<title>(ALAS2023[A-Z0-9]*-\d{4}-\d+) \((\w+)\): ([^<]+)</title>') { throw ('ALAS の RSS の勧告を、テストが読めない: ' + $item) }
        $id = $Matches[1]
        $word = $Matches[2]
        $package = $Matches[3]
        # Mark = 深刻度と、載っている CVE。前の RSS と今の RSS で、勧告の中身が変わったかを比べる。
        $cves = @([regex]::Matches($item, 'CVE-\d{4}-\d{4,}') | ForEach-Object { $_.Value })
        $found[$id] = @{ Level = (Get-TestLevel $script:ranks[$word] (Get-TestTop @() $cves)); Fix = 'Fixed'; Packages = [ordered]@{ $package = @($id) }; Mark = ($word + ' ' + ($cves -join ' ')) }
        foreach ($cve in $cves) {
            if (-not $found.ContainsKey($cve)) { $found[$cve] = @{ Level = 'None'; Fix = 'Fixed'; Packages = [ordered]@{} } }
            $own = $found[$cve].Packages
            if (-not $own.Contains($package)) { $own[$package] = @() }
            if ($own[$package] -cnotcontains $id) { $own[$package] += $id }
        }
    }
    return $found
}

function Read-TestKev([string]$Text) {
    $keys = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($item in ($Text | ConvertFrom-Json).vulnerabilities) { [void]$keys.Add([string]$item.cveID) }
    return , $keys
}

function Read-TestSite([string]$Folder, [string]$Source) {
    # 取得元の、観測のある、いちばん新しい調査の記録。
    $paths = @([IO.Directory]::GetFiles((Join-Path $Folder ('sites\' + $Source)), '*.json'))
    [Array]::Sort($paths, [StringComparer]::Ordinal)
    for ($i = $paths.Count - 1; $i -ge 0; $i--) {
        $record = (Read-CWJsonFile -Path $paths[$i]).Value
        if (Test-CWKey $record 'Records') { return $record }
    }
    throw ('調査の記録が無い: ' + $Source)
}

function Read-TestRdsPage([string]$Text) {
    # AWS のページの、CVE -> 直った版の一覧。版は、目印の名前から取る。延長サポートの節の目印には、
    # extended-support-releases-version- がある。古いものは、日付の前の「RDS.」が無いので、そろえる。
    $found = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    foreach ($part in ($Text -split '(?=<a name=")')) {
        if ($part -cnotmatch '^<a name="[^"]*(?:Supported\.Minor\.|extended-support-releases-version-)([0-9][0-9A-Za-z.-]*)"') { continue }
        $version = $Matches[1] -replace '-(?:RDS\.)?([0-9]{8})$', '-RDS.$1'
        foreach ($hit in [regex]::Matches($part, 'detail/(CVE-[0-9]+-[0-9]+)\)')) {
            if (-not $found.ContainsKey($hit.Groups[1].Value)) { $found[$hit.Groups[1].Value] = @() }
            $found[$hit.Groups[1].Value] += $version
        }
    }
    return , $found
}

function Read-TestConnector($Rows, [string]$Part, [string]$Version) {
    # 接続部品の1つの版が、その CVE の影響の範囲に入るか（In）、影響するかを確かめられないか（Unsure）、関係ないか（空）。
    $base = [version]$Version
    $series = [string]$base.Major + '.' + $base.Minor + '.'
    $texts = @(foreach ($row in $Rows) {
            if ($row['Item'] -cne 'MySQL Connectors' -or $row['Status'] -ceq 'NotAffected') { continue }
            if ([string]$row['Name'] -cnotmatch '^MySQL Connectors(?:\((?:[^()]*_)?(Connector/[A-Za-z.+]+)\))? Version ([^()]+)$') { throw ('接続部品の行の書き方を、テストが知らない: ' + $row.Name) }
            if (-not $Matches.ContainsKey(1) -or $Matches[1] -ieq $Part) { $Matches[2] }
        })
    $own = $false
    foreach ($text in $texts) { if (($text + '.').StartsWith($series)) { $own = $true } }
    $later = $false
    foreach ($text in $texts) {
        if ($text -cmatch '^([\d.]+)-([\d.]+)$') { if ($base -ge [version]$Matches[1] -and $base -le [version]$Matches[2]) { return 'In' }; if ($base -lt [version]$Matches[1]) { $later = $true } }
        elseif ($text -cmatch '^([\d.]+) and prior$') { if ($base -le [version]$Matches[1] -and (-not $own -or $text.StartsWith($series))) { return 'In' } }
        elseif ($text -cmatch '^[\d.]+$') { if (([string]$base + '.').StartsWith($text + '.')) { return 'In' }; if ($base -lt [version]$text) { $later = $true } }
        else { throw ('接続部品の範囲の書き方を、テストが知らない: ' + $text) }
    }
    if ($later -and -not $own) { return 'Unsure' }
    return ''
}

function Read-TestMySql($Record, [AllowNull()]$Fixed, [string]$Version = $script:testVersion, $Connectors = $script:testConnectors) {
    # MySQL の、製品ごとの結果（7.1 の「MySQL の版の比べ方」）。Fixed は、Read-TestRdsPage の結果。
    # Version は、ふつうの版か、R の付く版か、延長サポートの版。Connectors は、接続部品の名前 -> 版。
    $found = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $base = [version]($Version -replace '(\.R|-RDS\.)\d+$', '')
    $patch = 0
    if ($Version -cmatch '(?:\.R|-RDS\.)(\d+)$') { $patch = [int]$Matches[1] }
    $series = [string]$base.Major + '.' + $base.Minor + '.'
    # AWS のページに、この系列の延長サポートの版があるか。
    $extended = $false
    if ($null -ne $Fixed) { foreach ($list in $Fixed.Values) { foreach ($fix in $list) { if ($fix.StartsWith($series) -and $fix.Contains('-RDS.')) { $extended = $true } } } }
    foreach ($key in $Record['Records'].Keys) {
        $entry = $Record['Records'][$key]
        $server = $false
        $done = $false
        $ranges = @($entry['Rows'] | Where-Object { $_['Item'] -ceq 'MySQL Server' } | ForEach-Object { @{ Text = ([string]$_['Name'] -csplit ' Version ')[-1]; Status = [string]$_['Status'] } })
        $own = @($ranges | Where-Object { ($_.Text + '.').StartsWith($series) }).Count -gt 0
        foreach ($range in $ranges) {
            if ($range.Status -ceq 'NotAffected') { continue }
            if ($range.Text -cmatch '^([\d.]+)-([\d.]+)$') { $in = $base -ge [version]$Matches[1] -and $base -le [version]$Matches[2] }
            elseif ($range.Text -cmatch '^([\d.]+) and prior$') { $in = $base -le [version]$Matches[1] -and (-not $own -or $range.Text.StartsWith($series)) }
            elseif ($range.Text -cmatch '^[\d.]+$') { $in = ([string]$base + '.').StartsWith($range.Text + '.') }
            else { throw ('MySQL の範囲の書き方を、テストが知らない: ' + $range.Text) }
            if ($in) { $server = $true }
        }
        $packages = [ordered]@{}
        if ($null -ne $Fixed -and $Fixed.ContainsKey([string]$key)) {
            foreach ($fix in $Fixed[[string]$key]) {
                $other = [version]($fix -replace '(\.R|-RDS\.)\d+$', '')
                $number = 0
                if ($fix -cmatch '(?:\.R|-RDS\.)(\d+)$') { $number = [int]$Matches[1] }
                if ($other -eq $base -and $number -le $patch) { $done = $true }
                elseif ($fix.StartsWith($series) -and $other -ge $base) {
                    $packages['MySQL Server'] = @($packages['MySQL Server'] | Where-Object { $_ }) + $fix
                    # Oracle が、この系列を書いていない。AWS が、後の版で直したなら、この版には残っている。
                    if (-not $own -and @($ranges | Where-Object { $_.Status -cne 'NotAffected' }).Count -gt 0) { $server = $true }
                }
            }
            if ($done) { $server = $false }
        }
        if (-not $server) { $packages.Clear() }
        $names = [ordered]@{}
        if ($server) { $names['MySQL Server'] = 'Sure' }
        elseif ($extended -and -not $done -and -not $own -and @($ranges | Where-Object { $_.Status -cne 'NotAffected' }).Count -gt 0) {
            # この系列を、Oracle は書いておらず、AWS も直していない。勧告が、ほかの CVE では書いていれば、影響が無い。
            $listed = @()
            if (Test-CWKey $entry 'Series') { $listed = @($entry['Series']) }
            if ($listed -cnotcontains $series.TrimEnd('.')) { $names['MySQL Server ' + $series.TrimEnd('.') + ' 系'] = 'Unsure' }
        }
        foreach ($part in $Connectors.Keys) {
            foreach ($text in @($Connectors[$part])) {
                $state = Read-TestConnector $entry['Rows'] $part $text
                if ($state -ceq 'In') { $names[$part + ' ' + $text] = 'Sure' } elseif ($state) { $names[$part + ' ' + $text] = 'Unsure' }
            }
        }
        if ($names.Count -eq 0) { continue }
        $top = Get-TestTop $entry['Scores'] @([string]$key)
        $fix = 'Unsure'
        if (@($names.Values) -ccontains 'Sure') { $fix = 'Unknown' }
        if ($packages.Count -gt 0) { $fix = 'Fixed' }
        $found[[string]$key] = @{ Level = (Get-TestLevel 0 $top); Fix = $fix; Packages = $packages; Server = $server; Names = $names }
    }
    return , $found
}

function Get-TestAgeLabel([string]$Published, [DateTime]$Since) {
    # 5.3 の「新規」と「既公開・今回初検知」の分け方を、判定のコードを使わずに書いたもの。Since は、この日に公開されたものからを
    # 「新規」とする日。どちらも、この PC の日付で比べる。
    $shown = [DateTimeOffset]::Parse($Published, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).LocalDateTime
    if ([int]($shown.Date - $Since.Date).TotalDays -ge 0) { return 'New' }
    return 'FirstSeen'
}

function New-TestProduct([string]$Name) {
    # 設定に書く、基本の製品の1つ。
    $entry = [ordered]@{ Name = $Name }
    if ($Name -ceq 'MySQL') {
        $entry['Version'] = $script:testVersion
        if ($script:testConnectors.Count -gt 0) { $entry['Connectors'] = @(foreach ($part in $script:testConnectors.Keys) { [ordered]@{ Name = $part; Version = $script:testConnectors[$part] } }) }
    }
    return $entry
}

function Get-TestMySqlLabel($Entry, [string]$Name) {
    # Read-TestMySql の結果の1つの名前（Names）の、更新できるかの文。
    if ($Entry.Names[$Name] -ceq 'Unsure') { return '影響するかは確かめられない' }
    if ($Entry.Packages.Contains($Name)) { return '更新できる' }
    return '修正版の有無は不明'
}

function Assert-TestMySqlItem($Entry, $Product, [string]$Label) {
    # 監視の開始の1件か、出来事の、MySQL の値（Product）が、数えたもの（Entry）と同じか。
    Assert-CWEqual $Entry.Fix $Product['Fix'] ($Label + ' の、修正版の有無。')
    $value = 'UnderInvestigation'
    if (@($Entry.Names.Values) -ccontains 'Sure') { $value = 'Affected' }
    Assert-CWEqual $value $Product['Value'] ($Label + ' の、関係。')
    if (Test-CWKey $Product 'Names') { Assert-TestSame @($Entry.Names.Keys) ([string[]](Get-CWItems $Product['Names'])) ($Label + ' の、名前。') }
    $rest = @(foreach ($name in $Entry.Names.Keys) { if (-not $Entry.Packages.Contains($name)) { if ($Entry.Names[$name] -ceq 'Unsure') { $name + '|Unsure' } else { $name + '|Unknown' } } })
    Assert-TestSame $rest @((Get-CWItems $Product['Unfixed']) | ForEach-Object { [string]$_['Item'] + '|' + [string]$_['Fix'] }) ($Label + ' の、修正版の無いもの。')
}

function New-TestInstalled([string[]]$Names, [string[]]$Unused = @('コンテナー', 'Flatpak')) {
    # 入っている名前（dnf が数えたもの）から、公開元の名前を分けるための表。7.4 の「名前の合わせ方」を、部品を使わずに
    # 書いたもの。Names は、パッケージ、元のパッケージ、モジュールの「名前:ストリーム」。
    # Unused は、どのサーバーでも使っていないもの。
    $own = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($name in $Names) { [void]$own.Add([regex]::Replace($name.ToLowerInvariant(), '[^a-z0-9]+', ' ').Trim()) }
    return @{ Own = $own; Unused = $Unused; Kinds = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal) }
}

function Get-TestKind($Installed, [string]$Item) {
    # Installed（入っている）、Unsure（決められない）、Absent（入っていない）。
    if ($Installed.Kinds.ContainsKey($Item)) { return $Installed.Kinds[$Item] }
    # RPM の記録に出ない名前。
    $needs = @()
    if ($Item -clike '*:flatpak*') { $needs = @('Flatpak') }
    elseif ($Item -cmatch '/|-container$') { $needs = @('コンテナー'); if ($Item -clike '*flatpak*') { $needs += 'Flatpak' } }
    $parts = @($Item)
    if ($Item -cnotlike '*flatpak*' -and $Item -cmatch '^([^/]+:[^/]+)/(.+)$') { $parts += $Matches[1]; $parts += $Matches[2] }
    $kind = 'Absent'
    foreach ($part in $parts) {
        $words = [regex]::Replace($part.ToLowerInvariant(), '[^a-z0-9]+', ' ').Trim()
        if ($Installed.Own.Contains($words)) { if ($part -ceq $Item) { $kind = 'Installed'; break }; $kind = 'Unsure' }
        foreach ($name in $Installed.Own) { if ($name.StartsWith($words + ' ', [StringComparison]::Ordinal)) { $kind = 'Unsure'; break } }
    }
    if ($kind -ceq 'Absent') { foreach ($need in $needs) { if ($Installed.Unused -cnotcontains $need) { $kind = 'Unsure' } } }
    $Installed.Kinds[$Item] = $kind
    return $kind
}

function Read-TestNvdFiles([string]$Folder) {
    # NVD のスコアの調査の記録から、kernel の CVE の、直したファイルの名前。CVE -> 名前の一覧。中身は、tests\Test-RealNvdScore.ps1 が確かめる。
    $found = [Collections.Generic.Dictionary[string, string[]]]::new([StringComparer]::Ordinal)
    $paths = @([IO.Directory]::GetFiles((Join-Path $Folder 'sites\NVDScore'), '*.json'))
    [Array]::Sort($paths, [StringComparer]::Ordinal)
    foreach ($path in $paths) {
        $record = (Read-CWJsonFile -Path $path).Value
        if ([string]$record['Result'] -cne 'Complete') { continue }
        if ($record['Whole']) { $found.Clear() } else { foreach ($line in ([string]$record['Table'] -split "`n")) { [void]$found.Remove($line.Split(' ')[0]) } }
        foreach ($line in ([string]$record['Files'] -split "`n")) { $words = $line.Split(' '); if ($words.Length -gt 1) { $found[$words[0]] = [string[]]$words[1..($words.Length - 1)] } }
    }
    return , $found
}

function Get-TestIdle {
    # どのサーバーでも動くことの無い kernel の部品だけを直した CVE（7.4 の「kernel の部品」）。判定のコードは使わず、先に、すべてのソースの
    # ファイルを、動くことがあるものと無いものに分けて数える。いっしょに要る部品は、本物の modprobe の答え（.deps）を使う。Lists は、1つの
    # 製品のサーバーごとの、@{ List = 一覧のファイル（.txt。同じ名前の .deps が隣にある）; On = 動いている部品 }。Digit は、部品の表の、
    # kernel の系列の番号。Files は、Read-TestNvdFiles の結果。Kev は、悪用を確認済みのもの（部品では除かない）。
    param([Parameter(Mandatory = $true)][object[]]$Lists, [Parameter(Mandatory = $true)][string]$Digit, [Parameter(Mandatory = $true)]$Files, [Parameter(Mandatory = $true)]$Kev)
    $running = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $options = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($one in $Lists) {
        $starts = [Collections.Generic.HashSet[string]]::new([string[]]$one.On, [StringComparer]::Ordinal)
        foreach ($row in ((Read-CWText -Path $one.List) -split "`n# kernel`n")[1].Split("`n")) {
            $cells = $row.Split("`t")
            if ($cells[0] -ceq 'option') { [void]$options.Add($cells[1]) }
            if ($cells[0] -cne 'part') { continue }
            foreach ($name in ($cells[1] + ' ' + $cells[5].Replace('-', '_')).Split(' ')) { if ($script:CWKernelAsked.IsMatch($name)) { [void]$starts.Add($cells[1]) } }
        }
        foreach ($line in (Read-CWText -Path ([IO.Path]::ChangeExtension($one.List, '.deps'))).Trim().Split("`n")) {
            $words = $line.Replace('-', '_').Trim().Split(' ')
            if ($starts.Contains($words[0])) { foreach ($word in $words) { [void]$running.Add($word) } }
        }
    }
    # ファイル（拡張子なし）-> 動くことがあるか。「フォルダー/」は、そのフォルダーの、どれかのコードが動くことがあるか。
    $used = [Collections.Generic.Dictionary[string, bool]]::new([StringComparer]::Ordinal)
    $folder = ''
    foreach ($line in (Read-CWText -Path (Join-Path $script:CWRepositoryRoot 'src\KernelParts.txt')).Split("`n")) {
        if (-not $line -or $line[0] -ceq '#') { continue }
        if ($line[0] -cne ' ') { $folder = $line + '/'; continue }
        $words = $line.Split(' ')
        if (-not $words[1].Contains($Digit)) { continue }
        $is = $false
        foreach ($pair in $words[2].Split('|')) { if ($pair -ceq '-' -or $options.Contains($pair.Split(':')[0]) -or $running.Contains($pair.Split(':')[1])) { $is = $true } }
        $words[2] = ''
        for ($i = 2; $i -lt $words.Length; $i++) { $name = $folder + $words[$i]; $used[$name] = $is -or ($used.ContainsKey($name) -and $used[$name]) }
    }
    Assert-CWTrue ($running.Count -gt 300 -and $options.Count -gt 1000 -and $used.Count -gt 10000) ('部品と、組み込みの機能と、ソースのファイルを、テストが読めた: ' + $running.Count + '、' + $options.Count + '、' + $used.Count)
    $idle = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($key in $Files.Keys) {
        $code = 0
        $is = -not $Kev.Contains($key)
        foreach ($file in $Files[$key]) {
            if ($file -cmatch '^(tools|samples|scripts|Documentation)/' -or $file -cnotmatch '\.(c|S|rs|h)$') { continue }
            $header = $file.EndsWith('.h', [StringComparison]::Ordinal)
            if (-not $header -or $file -cmatch '^arch/(?!x86/)') { $code++ }
            if ($file -cmatch '^arch/(?!x86/)') { continue }
            $folder = $file.Substring(0, $file.LastIndexOf('/') + 1)
            $name = $folder
            if (-not $header) { $name = $file.Substring(0, $file.LastIndexOf('.')); if (-not $used.ContainsKey($name)) { $name = $folder + '*' } }
            if (-not $used.ContainsKey($name) -or $used[$name]) { $is = $false }
        }
        if ($is -and $code -gt 0) { [void]$idle.Add($key) }
    }
    return , $idle
}

function Read-TestRecords($Record, [AllowNull()]$Installed, [AllowNull()]$Idle = $null) {
    # 調査の記録から数えた、影響なしでない行のある記録の、製品ごとの結果。修正版の有無は、行の Fix から
    # 決める。 Installed（New-TestInstalled の表）を渡すと、「入っていない」名前の行を、無いものとする。Idle（Get-TestIdle の結果）を渡すと、
    # その CVE の、kernel の行を、無いものとする。
    $found = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    foreach ($key in $Record['Records'].Keys) {
        $entry = $Record['Records'][$key]
        $general = 0
        foreach ($rating in $entry['Ratings']) { $general = [Math]::Max($general, $script:ranks[[string]$rating['Level']]) }
        $rank = 0
        $words = [Collections.Generic.List[string]]::new()
        $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $rest = [ordered]@{}
        foreach ($row in $entry['Rows']) {
            if ($row['Status'] -ceq 'NotAffected') { continue }
            if ($null -ne $Installed -and $row['Item'] -and (Get-TestKind $Installed ([string]$row['Item'])) -ceq 'Absent') { continue }
            if ($null -ne $Idle -and $Idle.Contains([string]$key) -and [string]$row['Item'] -cmatch '^(kernel[0-9.]*|kernel-rt|kernel-livepatch-[0-9].*|kpatch-patch.*)$') { continue }
            $words.Add([string]$row['Fix'])
            [void]$names.Add([string]$row['Item'])
            if ($Record['Source'] -ceq 'AmazonLinuxVEX') { $rest[[string]$row['Item']] = [string]$row['Fix'] }
            $own = $general
            if ($row.ContainsKey('Level') -and $row['Level']) { $own = $script:ranks[[string]$row['Level']] }
            $rank = [Math]::Max($rank, $own)
        }
        if ($words.Count -eq 0) { continue }
        # Amazon Linux 2023 の CVE の行には、NVD のスコアを加えない。勧告には、載っている CVE のものを加える（5.1）。
        $keys = @([string]$key)
        if ($Record['Source'] -ceq 'AmazonLinux2023') { $keys = @(); if ([string]$key -clike 'ALAS*') { $keys = @([regex]::Matches([string]$entry['Description'], 'CVE-\d{4}-\d{4,}') | ForEach-Object { $_.Value }) } }
        $top = Get-TestTop $entry['Scores'] $keys
        $fix = 'NoPlan'
        foreach ($word in @('Pending', 'Fixed')) { if ($words -ccontains $word) { $fix = $word } }
        $found[[string]$key] = @{ Level = (Get-TestLevel $rank $top); Fix = $fix; Packages = [ordered]@{}; Rest = $rest; Names = $names; Published = [string]$entry['Published'] }
    }
    return $found
}

function Join-TestVex($Found, [string]$Folder, [AllowNull()]$Installed, [AllowNull()]$Idle = $null) {
    # Amazon Linux 2023 の、修正版の出た CVE（Found。Read-TestAlas か Read-TestRecords の結果）に、まだ無い CVE（VEX の調査の
    # 記録）を合わせる（5.1）。一部のパッケージだけ直った CVE は、「更新できる」で、直っていないパッケージを Rest に持つ。
    # VEX の応答の読み取りは、tests\Test-RealAlasVex.ps1 が確かめる。
    $open = Read-TestRecords (Read-TestSite $Folder 'AmazonLinuxVEX') $Installed $Idle
    foreach ($key in $open.Keys) {
        if ($Found.ContainsKey($key)) {
            foreach ($package in $Found[$key].Packages.Keys) { $open[$key].Rest.Remove($package) }
            $open[$key].Packages = $Found[$key].Packages
            $open[$key].Fix = 'Fixed'
            if ($Found[$key].ContainsKey('Names')) { $open[$key].Names.UnionWith($Found[$key].Names) }
        }
        $Found[$key] = $open[$key]
    }
    return $Found
}

function Get-TestExpected {
    # 5.1 の届け方。Products は、製品 -> 製品ごとの結果。Wide は、範囲が「重要まで」の製品の名前。
    # 返すもの: 知らせる記録 -> Kev、Critical、Important のどれか。Important は、定期報告に載るもの。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Products, [Parameter(Mandatory = $true)]$Kev, [AllowEmptyCollection()][string[]]$Wide = @())
    $told = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($name in $Products.Keys) {
        foreach ($key in $Products[$name].Keys) {
            $entry = $Products[$name][$key]
            if ($Kev.Contains($key)) { $told[$key] = 'Kev' }
            elseif ($entry.Level -ceq 'Critical') { $told[$key] = 'Critical' }
            elseif ($entry.Level -ceq 'Important' -and $Wide -ccontains $name -and -not $told.ContainsKey($key)) { $told[$key] = 'Important' }
        }
    }
    return $told
}

function Test-TestProblem($Entry, $Kev, [string]$Key, [bool]$Wide) {
    return ($Kev.Contains($Key) -or $Entry.Level -ceq 'Critical' -or ($Wide -and $Entry.Level -ceq 'Important'))
}

function Read-TestLines($Messages) {
    # メッセージ（分かれていれば、そのすべて）の、本文の行。
    $lines = [Collections.Generic.List[string]]::new()
    foreach ($message in $Messages) { foreach ($block in (ConvertFrom-CWJson -Text ([string]$message['Text']))['attachments'][0]['content']['body']) { if ($block.ContainsKey('inlines')) { $lines.Add([string]$block['inlines'][0]['text']) } } }
    return , $lines.ToArray()
}

function Read-TestPackages([string[]]$Lines) {
    # パッケージごとの行。返すもの: 「製品|パッケージ|更新できるか|CVE か勧告」の一覧。行に書いた件数が、並んだ数と同じことも確かめる。
    $found = [Collections.Generic.List[string]]::new()
    $counts = [ordered]@{}
    foreach ($line in $Lines) {
        if ($line -cnotmatch '^(.+)（(RHEL 8|Amazon Linux 2023|MySQL)）  (更新できる|修正待ち|予定なし|修正版の有無は不明|影響するかは確かめられない)(?:・(\d+)件|（続き）)(.*)$') { continue }
        $head = $Matches[2] + '|' + $Matches[1] + '|' + $Matches[3]
        $product = $Matches[2]
        $packages = $Matches[1].Split([char]'、')
        $fix = $Matches[3]
        $wanted = $Matches[4]
        $keys = [regex]::Matches($Matches[5], '(?:CVE-\d{4}-\d{4,}|ALAS2023[A-Z0-9]*-\d{4}-\d+)')
        if ($wanted) { $counts[$head] = @([int]$wanted, 0) }
        $counts[$head][1] += $keys.Count
        foreach ($package in $packages) { foreach ($key in $keys) { $found.Add($product + '|' + $package + '|' + $fix + '|' + $key.Value) } }
    }
    foreach ($head in $counts.Keys) { Assert-CWEqual $counts[$head][0] $counts[$head][1] ('行の件数と、並んだ数が同じ: ' + $head) }
    return , $found.ToArray()
}

function Get-TestPackages([Collections.IDictionary]$Products, [string]$Name, [string[]]$Keys) {
    # 数えた結果からの、「製品|パッケージ|更新できるか|CVE か勧告」の一覧（RHEL 8 と Amazon Linux 2023）。
    $labels = @{ Pending = '修正待ち'; NoPlan = '予定なし' }
    $found = [Collections.Generic.List[string]]::new()
    foreach ($key in $Keys) {
        if (-not $Products[$Name].ContainsKey($key)) { continue }
        $entry = $Products[$Name][$key]
        foreach ($package in $entry.Packages.Keys) { $found.Add($Name + '|' + $package + '|更新できる|' + $key) }
        if ($entry.ContainsKey('Rest')) { foreach ($package in $entry.Rest.Keys) { $found.Add($Name + '|' + $package + '|' + $labels[$entry.Rest[$package]] + '|' + $key) } }
    }
    return , $found.ToArray()
}

function Read-TestReportKeys([string[]]$Lines) {
    # 定期報告の、重要なもの。@{ New = 新しく増えた件数; Standing = 今も当たる件数; Keys = 本文に載った記録（1回ずつ） }。
    $result = @{ New = -1; Standing = -1; Keys = @() }
    $keys = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($line in $Lines) {
        if ($line -cmatch '^新しく増えた重要なもの: (\d+)件.*合わせて (\d+)件$') { $result.New = [int]$Matches[1]; $result.Standing = [int]$Matches[2] }
        elseif ($line -cmatch '^((?:CVE|ALAS)[A-Z0-9-]+)  ') { Assert-CWTrue $keys.Add($Matches[1]) ('同じものを、2回載せない: ' + $Matches[1]) }
    }
    foreach ($entry in (Read-TestPackages $Lines)) { [void]$keys.Add($entry.Split('|')[3]) }
    $result.Keys = [string[]]@($keys)
    return $result
}

function Assert-TestSame([string[]]$Expected, [string[]]$Actual, [string]$Message) {
    $left = [Collections.Generic.HashSet[string]]::new([string[]]@($Expected), [StringComparer]::Ordinal)
    $right = [Collections.Generic.HashSet[string]]::new([string[]]@($Actual), [StringComparer]::Ordinal)
    $missing = @($left | Where-Object { -not $right.Contains($_) })
    $extra = @($right | Where-Object { -not $left.Contains($_) })
    Assert-CWTrue ($missing.Count -eq 0 -and $extra.Count -eq 0) ($Message + ' 足りないもの ' + $missing.Count + ' 件: ' + (($missing | Select-Object -First 10) -join '、') + '。余分なもの ' + $extra.Count + ' 件: ' + (($extra | Select-Object -First 10) -join '、'))
}

function Get-TestCountText($Told, [string[]]$Keys) {
    # 「40件（KEV 12件、重大 8件、重要 20件）」。
    $count = @{ Kev = 0; Critical = 0; Important = 0 }
    foreach ($key in $Keys) { $count[$Told[$key]]++ }
    return ([string]$Keys.Count + '件（KEV ' + $count['Kev'] + '件、重大 ' + $count['Critical'] + '件、重要 ' + $count['Important'] + '件）')
}
