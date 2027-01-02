#Requires -Version 5.1
# 実際の NVD でのテスト（docs/design.md 7.1 の「NVD のページの読み方」、11章の「実際の取得元でのテスト」）。
# 実際の NVD から、年ごとのファイルのすべてと、その後の変更分を、収集のコード（Invoke-CWCollection。取得元は NVD だけ）で
# 取り、次を確かめる。その後の変更分は、1月から10月は数日分、11月と12月は、11月1日からの分（7.1）。
#   (1) 期間の終わりが、調査を始めた時刻の5分前。
#   (2) 応答を受け取り終えてから次の要求まで、6.5秒以上空く。どの30秒の間にも、要求が5回まで。
#       ページを読むのにかかった時間は、重ねて待たない。
#   (3) NVD の調査が、「最後まで読めた」で終わる。総件数が途中で増えた回だけは、「取得できず」で
#       終わり、続きの位置が進まない。
#   (4) 取りこぼしが無い。収集が終わった後で、テストが、同じ期間を自分で取り直す。1つの応答に
#       収まる短い期間に分けるので、取っている間に NVD が更新されても、読み飛ばさない。そこに
#       ある CVE は、すべて、収集が受け取った応答にあり、中身も、変わる前のものではない（更新日時が同じ）。
#   (5) 収集にだけある CVE は、どれも、収集が読んだ後に更新されて、期間から出たもの。期間の
#       終わりより後の変更分を取って、確かめる。
#   (6) 名前に当たる CVE を、落としていない。収集は、名前の語がある記録だけを、JSON として読む。
#       10回に1回の応答のすべての記録と、年ごとのファイルのうち3つ（2012年、2021年、今の年）の10件に1件を、
#       JSON として読んで名前を当てたものと、調査の記録が同じ。
#   (7) 監視の開始の知らせで、同じ CVE を2回数えない。NVD の1つの CVE に、同じ製品が、大文字と小文字だけが
#       違う2つの名前（OpenSSL と openssl）で載ることがある（5.5）。
#   (8) そろっていない応答（件数が足りないか、変わる前の中身の記録があるもの。7.1）の次に、同じ位置を、もう一度求める。
#       NVD が、そういう応答を返した回だけ、確かめられる。
# 収集に渡す通信の部品は、実際の通信の部品（Invoke-CWHttpGet）を呼び、受け取った応答の CVE の ID、
# 更新日時、総件数、時刻と、(6) で使う応答の文を控えるだけで、応答は変えない。偽の取得元も、手で
# 作ったデータも使わない。
#   動かし方: tests\Test-RealNvd.ps1 -Online [-WaitMinute 10] [-ClockAheadMinute 5]
# WaitMinute: 毎時その分になるまで待ってから始める。NVD は、毎時16〜20分ごろに記録をまとめて
#             更新するので、それをまたいで取るため。
# ClockAheadMinute: 収集の時計だけを、この分数だけ進める。この PC の時計が進んでいるときと同じに
#             なる。5 なら、期間の終わりが「今」になり、更新されたばかりの記録が後から加わって、
#             総件数が増えることがある。(3) の、増えた回を確かめるため。増えなかった回は、(4) と
#             (5) を確かめずに終わる（時計が進んでいるときの取りこぼしは、設計の限界。10章）。
# Online が無いとき（オフラインの全テストから呼ばれたとき）は、省いたことを表示して終わる。
param([switch]$Online, [ValidateRange(-1, 59)][int]$WaitMinute = -1, [ValidateRange(0, 60)][int]$ClockAheadMinute = 0)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealNvd（実際の NVD に長くつなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
. (Join-Path $PSScriptRoot 'NvdAnswer.ps1')

# 個別に入れたソフトとして想定する、よく使われるソフト。
$softwareNames = @('Apache Tomcat', 'Apache HTTP Server', 'Jenkins', 'GitLab', 'Grafana', 'Redis', 'Docker', 'Elasticsearch', 'OpenSSL', 'WordPress', 'Log4j', 'Log4j2', 'Node.js')
# 設計（7.1）の値。収集のコードの変数は使わず、ここに書く。
$waitSeconds = 6.5
$lagSeconds = 300
$pageSize = 2000
# 確かめ用の取り直しの、1つの期間に入れる件数の目安。1ページ（2,000件）に、余裕を持って収める。
$sliceSize = 1700
$timeFormat = 'HH:mm:ss'
$invariant = [Globalization.CultureInfo]::InvariantCulture
# 時刻の差は、PC の時計が直されても変わらない時計で測る。
$script:watch = [Diagnostics.Stopwatch]::StartNew()
# 収集が受け取った、そろった応答にあった CVE の ID -> 更新日時（後に読んだほう）、そのすべての更新日時（重なりを含む）、そろった応答の数、
# 要求ごとの位置、件数、総件数、時刻、そろっていない理由。
$script:seen = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
$script:modified = [Collections.Generic.List[string]]::new()
$script:wholes = 0
$script:requests = [Collections.Generic.List[object]]::new()
$script:waits = [Collections.Generic.List[object]]::new()
$script:texts = [Collections.Generic.List[string]]::new()
# 年ごとのファイルを受け取った数と、(6) で使うファイルの中身。
$script:feeds = 0
$script:packed = [Collections.Generic.List[byte[]]]::new()
$keptYears = @('2012', '2021', [string][DateTime]::UtcNow.Year)
# 取り直しで読んだ、そろった応答の数。
$script:checks = 0

function Get-NvdFrom([string]$Url) {
    # 要求の URL の、期間の始め（2027-01-02T08:17:25.123 の形）。
    if ($Url -cnotmatch 'lastModStartDate=([^&]+)Z&') { throw ('要求の URL に、期間の始めがありません: ' + $Url) }
    return [Uri]::UnescapeDataString($Matches[1])
}

function Read-NvdPage {
    # テストが自分で読む1ページ。
    param([Parameter(Mandatory = $true)][DateTimeOffset]$Start, [Parameter(Mandatory = $true)][DateTimeOffset]$End, [int]$Index = 0)
    $url = Get-CWNvdUrl -Start $Start -End $End -StartIndex $Index
    $page = Get-TestNvdAnswer -Url $url -From (Get-NvdFrom $url)
    $script:checks++
    if ($page.Start -ne $Index) { throw ('NVD が、' + $Index + ' 件目からのページとして、' + $page.Start + ' 件目からのページを返しました。') }
    return $page
}

function Add-NvdPage($Page, [Collections.Generic.Dictionary[string, string]]$Found) {
    for ($at = 0; $at -lt $Page.Count; $at++) { $Found[$Page.Ids[$at]] = $Page.Times[$at] }
}

function Add-NvdSlice {
    # Start から End までに変更された CVE の、ID と更新日時を、Found に加える。1つの応答に収まれば、それで全部。
    # 収まらなければ、期間を半分に分ける。1ミリ秒に 2,000件を超えていて、分けられなければ、前から
    # 読み、総件数が最後まで変わらなかった回だけを使う（3回まで）。
    param([Parameter(Mandatory = $true)][DateTimeOffset]$Start, [Parameter(Mandatory = $true)][DateTimeOffset]$End, [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.Generic.Dictionary[string, string]]$Found)
    $page = Read-NvdPage -Start $Start -End $End
    if ($page.Total -le $pageSize) { Add-NvdPage $page $Found; return }
    $span = [long][Math]::Floor(($End - $Start).TotalMilliseconds)
    if ($span -ge 2) {
        $middle = $Start.AddMilliseconds([Math]::Floor($span / 2))
        Add-NvdSlice -Start $Start -End $middle -Found $Found
        Add-NvdSlice -Start $middle -End $End -Found $Found
        return
    }
    for ($try = 1; $try -le 3; $try++) {
        $all = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
        $first = $page.Total
        while ($true) {
            Add-NvdPage $page $all
            $next = $page.Start + $page.Count
            if ($page.Total -ne $first -or $page.Count -eq 0 -or $next -ge $first) { break }
            $page = Read-NvdPage -Start $Start -End $End -Index $next
        }
        if ($page.Total -eq $first -and $all.Count -eq $first) { foreach ($id in $all.Keys) { $Found[$id] = $all[$id] }; return }
        $page = Read-NvdPage -Start $Start -End $End
    }
    throw '1ミリ秒に集まった記録の読み取りが、3回とも、NVD の更新に重なりました。確かめられませんでした。'
}

function Read-NvdReference {
    # 確かめ用の取り直し。収集が受け取った記録の更新日時から、1つの応答に収まりそうな区切りを
    # 決め、Start から End までを、すき間なく取る。区切りは、件数をならすためだけに使う。更新日時を
    # 読み違えていても、取る範囲は変わらない。同じ時刻に多くの記録が集まっているところは、その
    # 時刻の前後で区切る。その時刻を含む長い期間を、半分ずつ何十回も分けないため。
    param([Parameter(Mandatory = $true)][DateTimeOffset]$Start, [Parameter(Mandatory = $true)][DateTimeOffset]$End)
    $times = $script:modified.ToArray()
    [Array]::Sort($times, [StringComparer]::Ordinal)
    $whole = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $from = $Start
    $room = $pageSize - $sliceSize
    for ($i = $sliceSize; $i -lt $times.Length; $i += $sliceSize) {
        $time = [DateTimeOffset]::Parse($times[$i], $invariant, [Globalization.DateTimeStyles]::AssumeUniversal)
        $edges = @($time)
        if ($times[$i] -ceq $times[$i - $room] -or $times[$i] -ceq $times[[Math]::Min($i + $room, $times.Length - 1)]) { $edges = @($time.AddMilliseconds(-1), $time.AddMilliseconds(2)) }
        foreach ($edge in $edges) {
            if ($edge -le $from.AddMilliseconds(1) -or $edge -ge $End) { continue }
            Add-NvdSlice -Start $from -End $edge -Found $whole
            # 区切りの時刻ちょうどの記録を落とさないように、1ミリ秒重ねる。
            $from = $edge.AddMilliseconds(-1)
        }
    }
    Add-NvdSlice -Start $from -End $End -Found $whole
    return , $whole
}

# 収集に渡す通信の部品。実際の通信の部品を呼び、応答をそのまま返す。
$fetch = {
    param($Request)
    $arguments = @{ Url = [string]$Request['Url']; LimitSeconds = [double]$Request['LimitSeconds']; KeepGzip = [bool]$Request['KeepGzip']; Packed = [bool]$Request['Packed'] }
    if ($Request['IfModifiedSince']) { $arguments['IfModifiedSince'] = [string]$Request['IfModifiedSince'] }
    if ($Request['IfNoneMatch']) { $arguments['IfNoneMatch'] = [string]$Request['IfNoneMatch'] }
    $sent = $script:watch.Elapsed.TotalSeconds
    $response = Invoke-CWHttpGet @arguments
    $arrived = $script:watch.Elapsed.TotalSeconds
    # 年ごとのファイルは、要求の間隔の決まりが無い。数だけを数え、(6) で使うものを控える。
    if ($arguments['Url'] -cmatch '-([0-9]{4})\.json\.gz$') { $script:feeds++; if ($keptYears -ccontains $Matches[1]) { $script:packed.Add($response['Bytes']) }; return $response }
    $page = Read-TestNvdAnswer ([string]$response['Text'])
    $fault = Get-TestNvdFault $page (Get-NvdFrom $arguments['Url'])
    $again = 0
    if (-not $fault) {
        # すべてを控えると、メモリーが足りなくなる。
        if ($script:wholes % 10 -eq 0) { $script:texts.Add([string]$response['Text']) }
        $script:wholes++
        foreach ($id in $page.Ids) { if ($script:seen.ContainsKey($id)) { $again++ } }
        Add-NvdPage $page $script:seen
        $script:modified.AddRange($page.Times)
    }
    $script:requests.Add([pscustomobject]@{ Sent = $sent; Received = $arrived; Returned = $script:watch.Elapsed.TotalSeconds; Start = $page.Start; Count = $page.Count; Total = $page.Total; Again = $again; Fault = $fault })
    $response
}
# 収集に渡す待ち方。頼まれた秒数を控えて、そのとおりに待つ。
$pause = {
    param($Seconds)
    $script:waits.Add([pscustomobject]@{ At = $script:watch.Elapsed.TotalSeconds; Seconds = [double]$Seconds; After = $script:requests.Count })
    Start-Sleep -Milliseconds ([int][Math]::Ceiling([double]$Seconds * 1000))
}
$script:ahead = $ClockAheadMinute
$shifted = { [DateTimeOffset]::UtcNow.AddMinutes($script:ahead) }

if ($WaitMinute -ge 0) {
    $clock = [DateTimeOffset]::UtcNow.ToString($timeFormat)
    Write-Output ('毎時 ' + $WaitMinute + ' 分になるまで待つ（いまは、世界時の ' + $clock + '）')
    while ([DateTimeOffset]::UtcNow.Minute -ne $WaitMinute) { Start-Sleep -Seconds 1 }
}

$root = New-CWTestFolder 'real-nvd'
$data = Join-Path $root 'data'
[void][IO.Directory]::CreateDirectory($data)
$settingsPath = Join-Path $root 'settings.json'
$software = [Collections.Generic.List[object]]::new()
foreach ($name in $softwareNames) { $software.Add([ordered]@{ Name = $name; Except = @() }) }
Write-CWNewFile -Path $settingsPath -Text (ConvertTo-CWJson ([ordered]@{
            Products = @(); Software = $software.ToArray()
            ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
        }))
$clock = [DateTimeOffset]::UtcNow.ToString($timeFormat)
Write-Output ('実際の NVD から、年ごとのファイルと、その後の変更分を、収集のコードで取る（世界時の ' + $clock + ' に開始。収集の時計を進めた分数 ' + $ClockAheadMinute + '。記録の場所: ' + $root + '）')

# 収集（取得元は NVD だけ）。
$result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'NVD' -Fetch $fetch -Wait $pause -Clock $shifted -Echo
$step = $null
foreach ($entry in $result.Steps) { if ([string]$entry.Kind -ceq 'NVD') { $step = $entry } }
Assert-CWTrue ($null -ne $step) '収集が、NVD の調査を行った。'
$site = (Read-CWJsonFile -Path (Join-Path (Get-CWSiteFolder $data 'NVD') ([string]$step.RunId + '.json'))).Value
$outcome = [string]$site['Result']
$failure = '無い'
if (Test-CWKey $site 'Failure') { $failure = [string]$site['Failure'] }

# 収集の要求のまとめ。
$again = 0
$fewer = 0
$more = 0
for ($i = 0; $i -lt $script:requests.Count; $i++) {
    $again += $script:requests[$i].Again
    if ($i -eq 0) { continue }
    if ($script:requests[$i].Total -lt $script:requests[$i - 1].Total) { $fewer++ }
    if ($script:requests[$i].Total -gt $script:requests[$i - 1].Total) { $more++ }
}
Assert-CWTrue ($script:requests.Count -gt 0) '収集が、NVD の応答を受け取った。'
Assert-CWTrue ($script:feeds -ge [DateTime]::UtcNow.Year - 2002) ('年ごとのファイルを、1回ずつ取った。取った数: ' + $script:feeds)
$last = $script:requests[$script:requests.Count - 1]
$minutes = ($last.Returned - $script:requests[0].Sent) / 60
Write-Output ('年ごとのファイル ' + $script:feeds + ' 個。その後の変更分の要求 ' + $script:requests.Count + ' 回、' + $minutes.ToString('0.0', $invariant) + ' 分。総件数は、最初 ' + $script:requests[0].Total + '、最後 ' + $last.Total + '（減った回数 ' + $fewer + '、増えた回数 ' + $more + '）。受け取った CVE ' + $script:seen.Count + ' 件（重ねて返った ' + $again + ' 件）')
if ($fewer + $more -eq 0) { Write-Output '注意: 収集の間に、総件数が変わらなかった。NVD の更新を、またいでいない' }

# (2) 要求の間。
$least = [double]::MaxValue
$most = 0
$extras = [Collections.Generic.List[double]]::new()
$reads = [Collections.Generic.List[double]]::new()
for ($i = 0; $i -lt $script:requests.Count; $i++) {
    if ($i -gt 0) { $least = [Math]::Min($least, $script:requests[$i].Sent - $script:requests[$i - 1].Received) }
    $inside = 0
    for ($j = $i; $j -lt $script:requests.Count -and $script:requests[$j].Sent -lt $script:requests[$i].Sent + 30; $j++) { $inside++ }
    $most = [Math]::Max($most, $inside)
}
foreach ($wait in $script:waits) {
    # 応答を受け取ってから待つまでに過ぎた時間は、待つ時間に含める。
    $before = $script:requests[$wait.After - 1]
    $extras.Add($wait.Seconds - [Math]::Max(0, $waitSeconds - ($wait.At - $before.Returned)))
    $reads.Add($wait.At - $before.Returned)
}
$extras.Sort()
$reads.Sort()
if ($script:requests.Count -gt 1) {
    $shown = $least.ToString('0.00', $invariant)
    Assert-CWTrue ($least -ge $waitSeconds - 0.05) ('(2) 応答を受け取り終えてから次の要求まで、' + $waitSeconds + ' 秒以上空く。いちばん短い間: ' + $shown + ' 秒')
    Assert-CWTrue ($most -le 5) ('(2) どの30秒の間にも、要求が5回まで。いちばん多いとき: ' + $most + ' 回')
    # 重ねて待つ誤りがあれば、どの回も、ページを読む時間だけ余分に待つ。そこで、余分に待った時間が、読む時間の半分より短いことを、
    # 真ん中の値で見る。決まった秒数では見ない。PC が混んでいると、正しく動いていても、0.1秒を超えて遅れるため（2027-01-01 に 0.16秒）。
    Assert-CWTrue ($extras.Count -gt 0) '(2) 待った回がある（確かめが、意味を持つ）。'
    $over = $extras[[int][Math]::Floor($extras.Count / 2)]
    $worst = $extras[$extras.Count - 1].ToString('0.00', $invariant)
    $spent = $reads[[int][Math]::Floor($reads.Count / 2)]
    Assert-CWTrue ($over -lt $spent / 2) ('(2) ページを読むのにかかった時間を、重ねて待たない。真ん中の値で、余分に待った秒数: ' + $over.ToString('0.00', $invariant) + '、読んだ秒数: ' + $spent.ToString('0.00', $invariant) + '。余分に待った、いちばん長い回: ' + $worst)
    Write-Output ('確かめた: (2) 要求の間は、いちばん短くて ' + $shown + ' 秒。30秒の間の要求は、いちばん多くて ' + $most + ' 回。余分に待ったのは、' + $extras.Count + ' 回の真ん中の値で ' + $over.ToString('0.00', $invariant) + ' 秒（ページを読んだ時間は ' + $spent.ToString('0.00', $invariant) + ' 秒）、いちばん長い回で ' + $worst + ' 秒')
}
else { Write-Output '確かめていない: (2) 要求の間と、2つ以上の応答に分かれた一覧の読み取り。変更分が1つの応答に収まり、要求が1回だった（1月から10月は、ふつう、こうなる）' }

# (8) そろっていない応答の後。
$partial = [Collections.Generic.List[string]]::new()
for ($i = 0; $i -lt $script:requests.Count; $i++) {
    if (-not $script:requests[$i].Fault) { continue }
    $partial.Add($script:requests[$i].Fault)
    Assert-CWTrue ($i + 1 -lt $script:requests.Count -and $script:requests[$i + 1].Start -eq $script:requests[$i].Start) ('(8) そろっていない応答の次に、同じ位置を、もう一度求める。' + ($i + 1) + ' 回目の要求: ' + $script:requests[$i].Fault + '。調査の失敗の理由: ' + $failure)
}
if ($partial.Count -eq 0) { Write-Output '確かめていない: (8) そろっていない応答の後の、聞き直し。NVD の応答は、どれも、そろっていた' }
else { Write-Output ('確かめた: (8) そろっていない応答 ' + $partial.Count + ' 回の後に、同じ位置を、もう一度求めた（' + ($partial.ToArray() -join '、') + '）') }

# (1) 期間の終わり。失敗した調査の記録には、期間が無い。
if ($outcome -cne 'Failed') {
    $start = ConvertFrom-CWTimeText ([string]$site['Start'])
    $end = ConvertFrom-CWTimeText ([string]$site['End'])
    $gap = ((ConvertFrom-CWTimeText ([string]$site['Started'])) - $end).TotalSeconds
    Assert-CWEqual $lagSeconds $gap '(1) 期間の終わりが、調査を始めた時刻の5分前。'
    Assert-CWEqual ([string]$site['End']) ([string]$site['Position']) '(1) 続きの位置が、期間の終わり。'
    Write-Output '確かめた: (1) 期間の終わりと続きの位置'
}

# (3) 結果。
if ($more -gt 0) {
    Assert-CWEqual 'Failed' $outcome '(3) 総件数が途中で増えた回は、「取得できず」で終わる。'
    Assert-CWTrue ($failure.Contains('増えました')) ('(3) 失敗の理由が、総件数が増えたこと。実際: ' + $failure)
    Assert-CWTrue (-not (Test-CWKey $site 'Position')) '(3) 続きの位置を進めない。'
    # 時計を進めていない回は、(4) から後を確かめるためのもの。確かめずに終わったので、合格とは書かない。
    $head = '終わり Test-RealNvd（PowerShell '
    if ($ClockAheadMinute -gt 0) { $head = '合格 Test-RealNvd（PowerShell ' }
    Write-Output ($head + $PSVersionTable.PSVersion + '）: 総件数が増えた回。「取得できず」で終わり、続きの位置を進めない。(4) から (7) は、確かめていない。理由: ' + $failure)
    return
}
Assert-CWEqual 'Complete' $outcome ('(3) NVD の調査が、最後まで読めた。失敗の理由: ' + $failure)
if ($ClockAheadMinute -gt 0) {
    Write-Output ('終わり Test-RealNvd（PowerShell ' + $PSVersionTable.PSVersion + '）: 時計を進めた回だが、総件数は増えなかった。増えた回の動きは、確かめていない')
    return
}

# (6) 名前に当たる CVE を、落としていない。
# 公開元が書く、ほかの名前（docs/design.md 7.1 の表）と、終わりの「Server」を除いた名前も足す。Docker は Moby、Node.js は、開発元 nodejs の node。
$phrases = [string[]]@(@(foreach ($name in $softwareNames) { ConvertTo-CWNameWords $name }) + @('moby', 'nodejs node', 'apache http'))
$whole = 0
$hits = 0
$wrong = [Collections.Generic.List[string]]::new()
foreach ($text in $script:texts) {
    foreach ($item in (ConvertFrom-CWJson -Text $text)['vulnerabilities']) {
        $whole++
        $hit = Test-CWNvdNames -Names (Get-CWNvdNames $item['cve']) -Phrases $phrases
        if ($hit) { $hits++ }
        if ($hit -ne $site['Records'].ContainsKey([string]$item['cve']['id'])) { $wrong.Add([string]$item['cve']['id']) }
    }
}
$script:turn = 0
$script:picked = [Collections.Generic.List[string]]::new()
foreach ($bytes in $script:packed) {
    $reader = [IO.StreamReader]::new([IO.Compression.GZipStream]::new([IO.MemoryStream]::new([byte[]]$bytes, $false), [IO.Compression.CompressionMode]::Decompress), [Text.Encoding]::UTF8)
    # 後の変更分にある CVE は、そちらの中身が使われるので、比べない。
    [void](Read-CWNvdRecords -Reader $reader -Each { param([string[]]$Ids, [string[]]$Bodies) for ($at = 0; $at -lt $Ids.Length; $at++) { $script:turn++; if ($script:turn % 10 -eq 0 -and -not $script:seen.ContainsKey($Ids[$at])) { $script:picked.Add($Bodies[$at]) } } })
    $reader.Dispose()
}
foreach ($body in $script:picked) {
    $cve = (ConvertFrom-CWJson -Text ([regex]::Replace($body, '(?:,|\]\s*\})\s*$', '')))['cve']
    $whole++
    $hit = Test-CWNvdNames -Names (Get-CWNvdNames $cve) -Phrases $phrases
    if ($hit) { $hits++ }
    if ($hit -ne $site['Records'].ContainsKey([string]$cve['id'])) { $wrong.Add([string]$cve['id']) }
}
$shown = ($wrong | Select-Object -First 10) -join '、'
Assert-CWEqual 0 $wrong.Count ('(6) 控えた応答の CVE は、名前に当たるものだけが、調査の記録にある。違うもの: ' + $shown)
if ($hits -eq 0) { Write-Output '確かめていない: (6) 控えた応答に、名前に当たる CVE が無かった' }
else { Write-Output ('確かめた: (6) 控えた応答 ' + $script:texts.Count + ' 個と、年ごとのファイル ' + $script:packed.Count + ' 個から選んだ、合わせて ' + $whole + ' 件のうち、名前に当たる ' + $hits + ' 件が、調査の記録と同じ') }

# (7) 同じ CVE を2回数えない。
$begun = @((Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value['Start']['Items'])
$twice = 0
foreach ($item in $begun) {
    $spelled = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($row in $site['Records'][[string]$item['Key']]['Rows']) { if ($row['Item']) { [void]$spelled.Add([string]$row['Item']) } }
    if (@($spelled | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique).Count -lt $spelled.Count) { $twice++ }
}
foreach ($group in (Get-CWPackageGroups $begun)) {
    $keys = @($group.Kev) + @($group.Keys)
    Assert-CWEqual @($keys | Select-Object -Unique).Count $keys.Count ('(7) 同じ CVE を2回数えない: ' + $group.Package)
}
if ($twice -eq 0) { Write-Output '確かめていない: (7) 大文字と小文字だけが違う名前で載る CVE が無かった' }
else { Write-Output ('確かめた: (7) 監視の開始の ' + $begun.Count + ' 件のうち、2つの書き方で載る ' + $twice + ' 件も、1回ずつ数えた') }

# (4) 取りこぼしが無い。
$reference = Read-NvdReference -Start $start -End $end
$used = $script:checks
$missing = [Collections.Generic.List[string]]::new()
$stale = [Collections.Generic.List[string]]::new()
$named = 0
foreach ($id in $reference.Keys) {
    if (-not $script:seen.ContainsKey($id)) { $missing.Add($id); continue }
    # いまも期間にある CVE は、収集の後に変わっていない。更新日時が違えば、変わる前の中身を読んだもの。
    if ($script:seen[$id] -cne $reference[$id]) { $stale.Add($id) }
    if ($site['Records'].ContainsKey($id)) { $named++; if ([string]$site['Records'][$id]['Modified'] -cne $reference[$id]) { $stale.Add($id) } }
}
$shown = ($missing | Select-Object -First 10) -join '、'
Write-Output ('確かめ用の取り直し: そろった応答 ' + $used + ' 個、いま期間にある CVE ' + $reference.Count + ' 件')
Assert-CWTrue ($reference.Count -gt 0) '(4) 確かめ用の取り直しに、CVE がある。'
Assert-CWEqual 0 $missing.Count ('(4) 取りこぼしが無い。いま期間にある CVE は、すべて、収集が受け取った応答にある。無かったもの: ' + $shown)
$shown = ($stale | Select-Object -First 10) -join '、'
Assert-CWEqual 0 $stale.Count ('(4) 変わる前の中身を、読んでいない。収集が受け取った応答と、名前に当たった CVE の調査の記録の、更新日時が、取り直したものと同じ。違うもの: ' + $shown)
Write-Output ('確かめた: (3) 最後まで読めた、(4) 取りこぼしが無く、変わる前の中身も読んでいない。更新日時が同じもの ' + $reference.Count + ' 件（うち、名前に当たって、調査の記録にあるもの ' + $named + ' 件）')

# (5) 収集にだけある CVE は、読んだ後に更新されて、期間から出たもの。更新されたばかりの記録は、
# NVD の応答に遅れて現れるので、1分空けて、3回まで取り直す。
$extra = [Collections.Generic.List[string]]::new()
foreach ($id in $script:seen.Keys) { if (-not $reference.ContainsKey($id)) { $extra.Add($id) } }
$unexplained = $extra
$later = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
for ($try = 1; $try -le 3 -and $unexplained.Count -gt 0; $try++) {
    Start-Sleep -Seconds 60
    Add-NvdSlice -Start $end -End ([DateTimeOffset]::UtcNow) -Found $later
    $unexplained = [Collections.Generic.List[string]]::new()
    foreach ($id in $extra) { if (-not $later.ContainsKey($id)) { $unexplained.Add($id) } }
}
$shown = ($unexplained | Select-Object -First 10) -join '、'
Assert-CWEqual 0 $unexplained.Count ('(5) 収集にだけある CVE は、読んだ後に更新されて、期間から出たものだけ。説明のつかないもの: ' + $shown)

Write-Output ('合格 Test-RealNvd（PowerShell ' + $PSVersionTable.PSVersion + '）: 年ごとのファイル ' + $script:feeds + ' 個、その後の変更分の要求 ' + $script:requests.Count + ' 回、' + $minutes.ToString('0.0', $invariant) + ' 分、総件数が減った回数 ' + $fewer + '、取りこぼし 0 件、収集にだけある CVE ' + $extra.Count + ' 件（どれも、期間から出たもの）')
