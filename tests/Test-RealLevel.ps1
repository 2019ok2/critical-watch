#Requires -Version 5.1
# 重要の通知と、通知の範囲（Level）の切り替えの、実際のデータでのテスト（docs/design.md 5.1、5.3、5.5、
# 5.8、7.3、11章の「実際の取得元でのテスト」）。
# 範囲の切り替え（-Part Level）: 3つの基本の製品を、実際の取得元から、収集のコードで取る。
#   (1) 範囲がすべて「重大だけ」のとき、監視の開始に載るのは、重大と KEV だけ。
#   (2) すべてを「重要まで」に広げると、新しく範囲に入った分だけが、監視の開始として1通で届く。
#   (3) RHEL 8 を「重大だけ」に狭めると、何も届かず、外れた件数が進行ログに出る。
#   (4) RHEL 8 の Level を消すと、「重要まで」に戻り、(3) で外れた分だけが、監視の開始として届く。
# 出来事（-Part Change -Past <前の記録のフォルダー>）: 前に実際の収集で作った記録の写しに、今の取得元
# から収集し、その間に実際に起きた変化を使う。
#   (5) 問題になったもの、問題でなくなったもの、重要から重大に上がったものが、テストが自分で決めた
#       ものと同じ。重大の出来事は1件に1通、重要の出来事は、まとめの中に1回ずつ載る。
# どちらも、テストは、5.1 の決まりを、判定のコードを使わずに書いたもので数える。RHEL 8 は Red Hat の
# ファイルの、Amazon Linux 2023 は ALAS の、KEV は CISA の応答そのものから数える。応答は、実際の通信の
# 部品で受け取って控えるだけで、変えない。MySQL は、調査の記録から数える（Oracle の応答の読み取りは、
# tests\Test-RealOracle.ps1 が確かめる）。
#   動かし方: tests\Test-RealLevel.ps1 -Online（-Past を渡さなければ、(5) は省く）
param([switch]$Online, [ValidateSet('All', 'Level', 'Change')][string]$Part = 'All', [string]$Past)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealLevel（実際の取得元につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
Assert-CWTrue ($Part -cne 'Change' -or $Past) '出来事の確かめには、前の記録のフォルダー（-Past）が要る。'

$script:ranks = @{ Low = 1; Moderate = 2; Medium = 2; High = 3; Important = 3; Critical = 4 }
$script:limit = 25600
# 受け取った応答。取得元の名前 -> 応答の本文（Red Hat は、gzip のままのバイト列）。
$script:kept = @{}
$fetch = {
    param($Request)
    $arguments = @{ Url = [string]$Request['Url']; LimitSeconds = [double]$Request['LimitSeconds']; KeepGzip = [bool]$Request['KeepGzip'] }
    if ($Request['IfModifiedSince']) { $arguments['IfModifiedSince'] = [string]$Request['IfModifiedSince'] }
    if ($Request['IfNoneMatch']) { $arguments['IfNoneMatch'] = [string]$Request['IfNoneMatch'] }
    $response = Invoke-CWHttpGet @arguments
    if ([int]$response['Status'] -ne 304) {
        if ([string]$Request['Url'] -clike '*cvemap.xml') { $script:kept['RedHat'] = $response['Bytes'] }
        if ([string]$Request['Url'] -clike '*alas2023.html') { $script:kept['AmazonLinux2023'] = $response['Text'] }
        if ([string]$Request['Url'] -clike '*known_exploited_vulnerabilities.json') { $script:kept['CISAKEV'] = $response['Text'] }
    }
    $response
}

function Get-TestLevel([int]$Rank, [double]$Top) {
    # 5.1 の決まり。Rank は評価の段（付いていなければ 0）、Top はいちばん高いスコア（無ければ 0）。
    if ($Rank -eq 4) { return 'Critical' }
    if ($Rank -eq 3) { if ($Top -ge 9) { return 'Critical' } else { return 'Important' } }
    if ($Rank -eq 0) { if ($Top -ge 9) { return 'Critical' } elseif ($Top -ge 7) { return 'Important' } }
    return 'None'
}

function Read-TestRedHat([byte[]]$Bytes) {
    # Red Hat のファイルを、文字のまま CVE ごとに切り、正規表現で読む。収集は、XML として読む。
    # 返すもの: RHEL 8 に影響なしでない行のある CVE -> 重さ。
    $levels = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $options = [Text.RegularExpressions.RegexOptions]'Singleline, CultureInvariant'
    $named = [regex]::new('<(AffectedRelease|PackageState)\b([^>]*)>\s*<ProductName>\s*Red Hat Enterprise Linux 8[^<]*</ProductName>(.*?)</\1>', $options)
    $nameless = [regex]::new('<(AffectedRelease|PackageState)\b([^>]*cpe="cpe:/[ao]:redhat:(?:enterprise_linux|rhel_[a-z0-9_]+):8[.:"][^>]*)>\s*(?:<ProductName\s*/>|<ProductName>\s*</ProductName>)(.*?)</\1>', $options)
    $score = [regex]::new('<CVSS[34]?BaseScore>\s*([0-9.]+)\s*<', $options)
    $severity = [regex]::new('<ThreatSeverity>\s*([A-Za-z]+)\s*<', $options)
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
                    $related = $false
                    foreach ($pattern in @($named, $nameless)) {
                        foreach ($row in $pattern.Matches($block)) {
                            if ($row.Groups[1].Value -ceq 'PackageState' -and $row.Groups[3].Value -cmatch '<FixState>\s*Not affected\s*</FixState>') { continue }
                            $related = $true
                            $own = $general
                            if ($row.Groups[2].Value -cmatch '\bimpact="([a-z]+)"') { $own = $script:ranks[$Matches[1]] }
                            if ($own -gt $rank) { $rank = $own }
                        }
                    }
                    if ($related) {
                        $top = 0.0
                        foreach ($value in $score.Matches($block)) { $top = [Math]::Max($top, [double]::Parse($value.Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture)) }
                        $name = [regex]::Match($block, '<Vulnerability name="([^"]+)"').Groups[1].Value
                        $levels[$name] = Get-TestLevel $rank $top
                    }
                }
                $from = $end + 16
            }
            $rest = $text.Substring($from)
        }
    }
    finally { $reader.Dispose() }
    return $levels
}

function Read-TestAlas([string]$Text) {
    # ALAS の一覧の、勧告の行ごとに、深刻度と CVE を読む。勧告は深刻度で、CVE は関係だけで決める。
    $levels = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($row in [regex]::Split($Text, "<tr id='")) {
        if ($row -cnotmatch "^(ALAS2023[A-Z0-9]*-\d{4}-\d+)'") { continue }
        $id = $Matches[1]
        $word = [regex]::Match($row, '<td[^>]*>\s*(Critical|Important|Medium|Low)\s*</td>').Groups[1].Value
        $levels[$id] = Get-TestLevel $script:ranks[$word] 0
        foreach ($cve in [regex]::Matches($row, 'CVE-\d{4}-\d{4,}')) { if (-not $levels.ContainsKey($cve.Value)) { $levels[$cve.Value] = 'None' } }
    }
    return $levels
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

function Read-TestRecords($Record) {
    # 調査の記録から数えた、影響なしでない行のある記録 -> 重さ。
    $levels = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($key in $Record['Records'].Keys) {
        $entry = $Record['Records'][$key]
        $general = 0
        foreach ($rating in $entry['Ratings']) { $general = [Math]::Max($general, $script:ranks[[string]$rating['Level']]) }
        $rank = 0
        $related = $false
        foreach ($row in $entry['Rows']) {
            if ($row['Status'] -ceq 'NotAffected') { continue }
            $related = $true
            $own = $general
            if ($row.ContainsKey('Level') -and $row['Level']) { $own = $script:ranks[[string]$row['Level']] }
            $rank = [Math]::Max($rank, $own)
        }
        if (-not $related) { continue }
        $top = 0.0
        foreach ($score in $entry['Scores']) { $top = [Math]::Max($top, [double]$score['Score']) }
        $levels[[string]$key] = Get-TestLevel $rank $top
    }
    return $levels
}

function Get-TestExpected {
    # 通知の条件に当たる記録 -> Kev、Critical、Important のどれか。Products は、製品 -> 記録 -> 重さ。
    # Wide は、範囲が「重要まで」の製品の名前。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Products, [Parameter(Mandatory = $true)]$Kev, [AllowEmptyCollection()][string[]]$Wide = @())
    $expected = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($name in $Products.Keys) {
        foreach ($key in $Products[$name].Keys) {
            $level = $Products[$name][$key]
            if ($Kev.Contains($key)) { $expected[$key] = 'Kev' }
            elseif ($level -ceq 'Critical') { $expected[$key] = 'Critical' }
            elseif ($level -ceq 'Important' -and $Wide -ccontains $name -and -not $expected.ContainsKey($key)) { $expected[$key] = 'Important' }
        }
    }
    return $expected
}

function Assert-TestSame([string[]]$Expected, [string[]]$Actual, [string]$Message) {
    $left = [Collections.Generic.HashSet[string]]::new([string[]]@($Expected), [StringComparer]::Ordinal)
    $right = [Collections.Generic.HashSet[string]]::new([string[]]@($Actual), [StringComparer]::Ordinal)
    $missing = @($left | Where-Object { -not $right.Contains($_) })
    $extra = @($right | Where-Object { -not $left.Contains($_) })
    Assert-CWTrue ($missing.Count -eq 0 -and $extra.Count -eq 0) ($Message + ' 足りないもの ' + $missing.Count + ' 件: ' + (($missing | Select-Object -First 10) -join '、') + '。余分なもの ' + $extra.Count + ' 件: ' + (($extra | Select-Object -First 10) -join '、'))
}

function Get-TestCountText($Expected, [string[]]$Keys) {
    # 「40件（KEV 12件、重大 8件、重要 20件）」。
    $count = @{ Kev = 0; Critical = 0; Important = 0 }
    foreach ($key in $Keys) { $count[$Expected[$key]]++ }
    return ([string]$Keys.Count + '件（KEV ' + $count['Kev'] + '件、重大 ' + $count['Critical'] + '件、重要 ' + $count['Important'] + '件）')
}

function New-TestSettings([string]$Name, [Collections.IDictionary]$Levels) {
    # Levels は、製品 -> 範囲。$null なら、Level を書かない。
    $products = [Collections.Generic.List[object]]::new()
    foreach ($product in $Levels.Keys) {
        $entry = [ordered]@{ Name = $product; Except = @() }
        if ($null -ne $Levels[$product]) { $entry['Level'] = $Levels[$product] }
        $products.Add($entry)
    }
    $path = Join-Path $root ($Name + '.json')
    Write-CWNewFile -Path $path -Text (ConvertTo-CWJson ([ordered]@{
                Products = $products.ToArray(); Software = @(); ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
            }))
    return $path
}

function Invoke-TestCollection([string]$SettingsPath) {
    # 収集し、その判定の記録を返す。範囲を切り替えている間に取得元が更新されたら、比べる相手が変わるので、止める。
    $first = -not [IO.Directory]::Exists((Join-Path $data 'judgements'))
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $SettingsPath -Fetch $fetch -Echo
    Assert-CWTrue $result.Judged '設定ファイルが通り、判定を行った。'
    foreach ($step in $result.Steps) {
        $kind = [string]$step['Kind']
        if ($kind -ceq 'Judgement') { continue }
        Assert-CWTrue ([string]$step['Result'] -cne 'Failed') ('取得元から取れた: ' + $kind)
        Assert-CWTrue ($first -or [string]$step['Result'] -ceq 'Same') ('テストの間に、取得元が更新された（' + $kind + '）。もう一度動かす。')
    }
    $path = Join-Path $data ('judgements\' + $result.JudgementId + '.json')
    $kilobytes = [int]((Get-Item -LiteralPath $path).Length / 1KB)
    Write-Host ('収集にかかった時間: ' + [int]$watch.Elapsed.TotalSeconds + ' 秒。判定の記録の大きさ: ' + $kilobytes + ' キロバイト')
    $record = (Read-CWJsonFile -Path $path).Value
    foreach ($message in $record['Messages']) {
        $id = [string]$message['Id']
        Assert-CWTrue ([Text.Encoding]::UTF8.GetByteCount([string]$message['Text']) -le $script:limit) ('メッセージの大きさが、上限までに収まる: ' + $id)
    }
    return $record
}

function Assert-TestStart($Record, $Expected, [string[]]$Keys, [string]$Text, [string]$Label) {
    # 監視の開始の知らせが、Keys のすべてを、1回ずつ、KEV、重大、重要に分けて数えている。
    Assert-CWTrue ($null -ne $Record['Start']) ($Label + ' 監視の開始を知らせる。')
    $told = @($Record['Start']['Items'] | ForEach-Object { [string]$_['Key'] })
    Assert-TestSame $Keys $told ($Label + ' 監視の開始に載るもの。')
    Assert-CWEqual $Keys.Count $told.Count ($Label + ' 同じものを、2回数えない。')
    Assert-CWEqual 0 @($Record['Events']).Count ($Label + ' 範囲を切り替えただけで、出来事を作らない。')
    $message = @($Record['Messages'] | Where-Object { $_['Kind'] -ceq 'Start' })
    Assert-CWEqual 1 $message.Count ($Label + ' 監視の開始は1通。')
    $wanted = $Text + (Get-TestCountText $Expected $Keys)
    Assert-CWTrue (([string]$message[0]['Text']).Contains($wanted)) ($Label + ' 見出しに「' + $wanted + '」がある。')
}

if ($Part -cne 'Change') {
    $root = New-CWTestFolder 'real-level'
    $data = Join-Path $root 'data'
    Write-Output ('範囲を「重大だけ」にして、実際の取得元から収集する（記録の場所: ' + $root + '）')
    $names = @('RHEL 8', 'Amazon Linux 2023', 'MySQL')
    $record = Invoke-TestCollection (New-TestSettings 'critical' ([ordered]@{ 'RHEL 8' = 'Critical'; 'Amazon Linux 2023' = 'Critical'; 'MySQL' = 'Critical' }))
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $products = [ordered]@{ 'RHEL 8' = (Read-TestRedHat $script:kept['RedHat']); 'Amazon Linux 2023' = (Read-TestAlas $script:kept['AmazonLinux2023']); 'MySQL' = (Read-TestRecords (Read-TestSite $data 'OracleMySQL')) }
    $kev = Read-TestKev $script:kept['CISAKEV']
    Write-Output ('テストが自分で数えるのにかかった時間: ' + [int]$watch.Elapsed.TotalSeconds + ' 秒')
    $narrow = Get-TestExpected -Products $products -Kev $kev
    $wide = Get-TestExpected -Products $products -Kev $kev -Wide $names
    $mixed = Get-TestExpected -Products $products -Kev $kev -Wide @('Amazon Linux 2023', 'MySQL')
    foreach ($name in $names) {
        $counts = @{ Critical = 0; Important = 0; None = 0 }
        foreach ($level in $products[$name].Values) { $counts[$level]++ }
        $heavy = $counts['Critical']
        $light = $counts['Important']
        Write-Output ('テストが数えた ' + $name + ': 関係あり ' + $products[$name].Count + ' 件、重大 ' + $heavy + ' 件、重要 ' + $light + ' 件')
    }
    # Red Hat のファイルの読み取り。収集の記録と、すべての CVE で同じ。
    $read = Read-TestRecords (Read-TestSite $data 'RedHat')
    $rhel = $products['RHEL 8']
    Assert-TestSame @($rhel.Keys) @($read.Keys) '(1) RHEL 8 に関係ありの CVE が、テストの数えたものと同じ。'
    foreach ($key in $read.Keys) { if ($read[$key] -cne $rhel[$key]) { throw ('失敗: (1) 重さが違う: ' + $key + ' は、収集の記録では ' + $read[$key] + '、テストでは ' + $rhel[$key]) } }

    Assert-TestStart $record $narrow @($narrow.Keys) '初めての収集で ' '(1)'
    Write-Output ('確かめた: (1) 重大だけ: ' + (Get-TestCountText $narrow @($narrow.Keys)))

    $record = Invoke-TestCollection (New-TestSettings 'important' ([ordered]@{ 'RHEL 8' = 'Important'; 'Amazon Linux 2023' = 'Important'; 'MySQL' = 'Important' }))
    $added = @($wide.Keys | Where-Object { -not $narrow.ContainsKey($_) })
    Assert-TestStart $record $wide $added 'RHEL 8、Amazon Linux 2023、MySQL の通知の範囲を、重要までに広げた。' '(2)'
    # 製品ごとの内訳。その製品で条件に当たるものだけを数える。
    foreach ($entry in $record['Start']['Breakdown']) {
        $name = [string]$entry['Product']
        $own = @($added | Where-Object { $products[$name].ContainsKey($_) -and $products[$name][$_] -ceq 'Important' })
        Assert-CWEqual $own.Count $entry['Problems'] ('(2) 内訳の件数は、その製品で条件に当たるものだけ: ' + $name)
    }
    Assert-CWEqual 3 @($record['Start']['Breakdown']).Count '(2) 広げた製品の内訳が出る。'
    Write-Output ('確かめた: (2) 重要まで広げた: ' + (Get-TestCountText $wide $added))

    $record = Invoke-TestCollection (New-TestSettings 'mixed' ([ordered]@{ 'RHEL 8' = 'Critical'; 'Amazon Linux 2023' = 'Important'; 'MySQL' = 'Important' }))
    $gone = @($wide.Keys | Where-Object { -not $mixed.ContainsKey($_) })
    Assert-CWTrue ($gone.Count -gt 0) '(3) RHEL 8 の範囲だけで当たるものがある（確かめが、意味を持つ）。'
    Assert-CWTrue ($null -eq $record['Start'] -and @($record['Events']).Count -eq 0) '(3) 狭めても、何も知らせない。'
    $log = Read-CWText -Path (Join-Path $data ('logs\' + $record['Collection'] + '.log'))
    foreach ($text in @('RHEL 8 の通知の範囲を、重要までから、重大だけに変えた', ('通知の対象でなくなった記録 ' + (Format-CWCount $gone.Count) + ' 件'))) { Assert-CWTrue ($log.Contains($text)) ('(3) 進行ログに「' + $text + '」が出る。') }
    Write-Output ('確かめた: (3) RHEL 8 を重大だけに狭めた。外れた ' + $gone.Count + ' 件は、進行ログに出た')

    $record = Invoke-TestCollection (New-TestSettings 'default' ([ordered]@{ 'RHEL 8' = $null; 'Amazon Linux 2023' = 'Important'; 'MySQL' = 'Important' }))
    Assert-TestStart $record $wide $gone 'RHEL 8 の通知の範囲を、重要までに広げた。' '(4)'
    Write-Output ('確かめた: (4) Level を消して、重要までに戻した: ' + (Get-TestCountText $wide $gone))
}

if ($Part -ceq 'Change' -or ($Part -ceq 'All' -and $Past)) {
    $root = New-CWTestFolder 'real-change'
    $data = Join-Path $root 'data'
    # 前の記録の写し。元の記録には書かない。
    $base = [IO.Path]::GetFullPath($Past).TrimEnd('\')
    foreach ($path in [IO.Directory]::GetFiles($base, '*', [IO.SearchOption]::AllDirectories)) {
        if ($path -cnotmatch '\\(sites\\[A-Za-z0-9]+|judgements|runs|logs)\\[^\\]+$') { continue }
        Write-CWNewFile -Path (Join-Path $data $path.Substring($base.Length + 1)) -Text (Read-CWText -Path $path)
    }
    $latest = (Read-CWLatestJudgement -DataDirectory $data).Value
    $settings = ConvertTo-CWSettings $latest['Settings']
    Assert-CWEqual 0 @($settings.Software).Count '(5) 前の記録の設定は、基本の製品だけ。'
    $settingsPath = Join-Path $root 'settings.json'
    Write-CWNewFile -Path $settingsPath -Text (Get-CWSettingsText $settings)
    $sources = [ordered]@{}
    $wideNames = [Collections.Generic.List[string]]::new()
    foreach ($target in $settings.Products) {
        $sources[[string]$target.Name] = [string]$target.Source
        Assert-CWEqual 0 @($target.Except).Count '(5) 前の記録の設定は、除く名前が無い。'
        if ([string]$target.Level -ceq 'Important') { $wideNames.Add([string]$target.Name) }
    }
    $since = [string]$latest['RunId']
    Write-Output ('前の記録（' + $since + '）から今までの変化を、実際の取得元から収集する（記録の場所: ' + $root + '）')
    $old = [ordered]@{}
    foreach ($name in $sources.Keys) { $old[$name] = Read-TestRecords (Read-TestSite $data $sources[$name]) }
    $oldKev = [Collections.Generic.HashSet[string]]::new([string[]]@((Read-TestSite $data 'CISAKEV')['Records'].Keys), [StringComparer]::Ordinal)
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $fetch -Echo
    $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value
    # 今の重さ。今の記録に無いものは、前のまま。影響なしだけになったもの（Cleared）と、行がすべて
    # 影響なしになったものは、関係なし。
    $new = [ordered]@{}
    foreach ($name in $sources.Keys) {
        $site = Read-TestSite $data $sources[$name]
        $new[$name] = Read-TestRecords $site
        $cleared = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        if (Test-CWKey $site 'Cleared') { foreach ($key in $site['Cleared']) { [void]$cleared.Add([string]$key) } }
        foreach ($key in $old[$name].Keys) { if (-not $new[$name].ContainsKey($key) -and -not (Test-CWKey $site['Records'] $key) -and -not $cleared.Contains($key)) { $new[$name][$key] = $old[$name][$key] } }
    }
    $newKev = [Collections.Generic.HashSet[string]]::new([string[]]@((Read-TestSite $data 'CISAKEV')['Records'].Keys), [StringComparer]::Ordinal)
    $before = Get-TestExpected -Products $old -Kev $oldKev -Wide $wideNames.ToArray()
    $after = Get-TestExpected -Products $new -Kev $newKev -Wide $wideNames.ToArray()
    $isCritical = { param($Products, [string]$Key) foreach ($name in $Products.Keys) { if ($Products[$name].ContainsKey($Key) -and $Products[$name][$Key] -ceq 'Critical') { return $true } }; return $false }
    $became = @($after.Keys | Where-Object { -not $before.ContainsKey($_) })
    $ended = @($before.Keys | Where-Object { -not $after.ContainsKey($_) })
    $raised = @($after.Keys | Where-Object { $before.ContainsKey($_) -and (& $isCritical $new $_) -and -not (& $isCritical $old $_) })
    $events = @($record['Events'])
    Assert-CWTrue ($null -eq $record['Start']) '(5) 範囲は同じなので、監視の開始は知らせない。'
    Assert-TestSame $became @($events | Where-Object { $_['Kind'] -ceq 'Became' } | ForEach-Object { [string]$_['Key'] }) '(5) 問題になったもの。'
    Assert-TestSame $ended @($events | Where-Object { $_['Kind'] -ceq 'Ended' } | ForEach-Object { [string]$_['Key'] }) '(5) 問題でなくなったもの。'
    $lifted = @($events | Where-Object { $_['Kind'] -ceq 'Changed' -and @($_['Reasons'] | ForEach-Object { [string]$_['Name'] }) -ccontains 'Critical' } | ForEach-Object { [string]$_['Key'] })
    Assert-TestSame $raised $lifted '(5) 重要（か KEV だけ）から、重大に上がったもの。'
    # 重要だけの記録で、「対象に加わった」と知らせる製品は、前はその製品の条件に当たらず、今は当たる製品と同じ。
    $isOwn = { param($Products, [string]$Name, [string]$Key) return ($Products[$Name].ContainsKey($Key) -and ($Products[$Name][$Key] -ceq 'Critical' -or ($Products[$Name][$Key] -ceq 'Important' -and $wideNames -ccontains $Name))) }
    $joined = @(foreach ($key in $after.Keys) {
            if (-not $before.ContainsKey($key) -or $oldKev.Contains($key) -or $newKev.Contains($key) -or (& $isCritical $old $key) -or (& $isCritical $new $key)) { continue }
            foreach ($name in $new.Keys) { if ((& $isOwn $new $name $key) -and -not (& $isOwn $old $name $key)) { $key + '|' + $name } }
        })
    $told = @(foreach ($event in $events) {
            if ($event['Kind'] -cne 'Changed' -or $event['Level'] -cne 'Important') { continue }
            foreach ($reason in $event['Reasons']) { if ($reason['Name'] -ceq 'Target') { foreach ($name in $reason['Products']) { [string]$event['Key'] + '|' + [string]$name } } }
        })
    Assert-TestSame $joined $told '(5) 重要だけの記録で、対象に加わった製品。'
    # 重さと、届け方。
    $texts = @{}
    foreach ($message in $record['Messages']) { $texts[[string]$message['Id']] = [string]$message['Text'] }
    $bundle = ''
    $bundles = @($record['Messages'] | Where-Object { $_['Kind'] -ceq 'Important' })
    foreach ($message in $bundles) { $bundle += [string]$message['Text'] }
    $heavy = 0
    foreach ($event in $events) {
        $key = [string]$event['Key']
        $level = 'Important'
        if ($newKev.Contains($key) -or $oldKev.Contains($key) -or (& $isCritical $new $key) -or (& $isCritical $old $key)) { $level = 'Critical' }
        Assert-CWEqual $level $event['Level'] ('(5) 出来事の重さ: ' + $key)
        $times = [regex]::Matches($bundle, '"text":"' + [regex]::Escape($key) + '  ').Count
        if ($level -ceq 'Critical') {
            $heavy++
            Assert-CWTrue ($texts.ContainsKey([string]$event['Id'])) ('(5) 重大の出来事は、1件に1通: ' + $key)
            Assert-CWEqual 0 $times ('(5) 重大の出来事は、まとめに載せない: ' + $key)
        }
        else {
            Assert-CWTrue (-not $texts.ContainsKey([string]$event['Id'])) ('(5) 重要の出来事は、1件に1通にしない: ' + $key)
            Assert-CWEqual 1 $times ('(5) 重要の出来事は、まとめに1回載る: ' + $key)
        }
    }
    Assert-CWTrue ($events.Count -gt $heavy) '(5) 重要の出来事が、実際に起きていた（確かめが、意味を持つ）。'
    foreach ($id in $texts.Keys) { Assert-CWTrue ([Text.Encoding]::UTF8.GetByteCount($texts[$id]) -le $script:limit) ('(5) メッセージの大きさが、上限までに収まる: ' + $id) }
    $changed = $events.Count - $became.Count - $ended.Count
    Write-Output ('確かめた: (5) 出来事 ' + $events.Count + ' 件（重大 ' + $heavy + ' 件、重要 ' + ($events.Count - $heavy) + ' 件）。問題になった ' + $became.Count + ' 件、問題でなくなった ' + $ended.Count + ' 件、中身が変わった ' + $changed + ' 件（うち、重大に上がった ' + $raised.Count + ' 件）。重要のまとめは ' + $bundles.Count + ' 通')
}
elseif ($Part -ceq 'All') { Write-Output '省いた: (5) 出来事（前の記録のフォルダーを -Past で渡すと確かめる）' }
Write-Output ('合格 Test-RealLevel（確かめた部分は ' + $Part + ' で、使った版は ' + $PSVersionTable.PSVersion + '）')
