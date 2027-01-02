# NVD の API に、テストが自分で聞くときの、応答の読み方と、もれの無い読み方（docs/design.md 7.1 の「NVD のページの読み方」）。
# 収集の読み方は使わない。同じコードで読むと、収集の読み落としが、テストの側にも入り、見えないため。使うのは、URL の組み立てと、通信の部品だけ。

# 応答の先頭（返った件数、位置、総件数）と、1つの CVE の記録の始まり（ID、更新日時）。
$script:nvdHead = [regex]::new('^\{"resultsPerPage":([0-9]+),"startIndex":([0-9]+),"totalResults":([0-9]+),')
$script:nvdItem = [regex]::new('\{"cve":\{"id":"(CVE-[0-9]{4}-[0-9]+)"(?:,"sourceIdentifier":"[^"]*")?,"published":"[^"]*","lastModified":"([0-9T:.-]+)"')
# 受け取った、そろった応答の数。
$script:nvdAnswers = 0

function Read-TestNvdAnswer([string]$Text) {
    # 応答の文から、返った件数、位置、総件数、CVE の ID と更新日時を読む。形が想定と違えば、テストを止める。
    $head = $script:nvdHead.Match($Text)
    if (-not $head.Success) { throw 'NVD の応答の先頭が、テストの想定した形ではありません。' }
    $ids = [Collections.Generic.List[string]]::new()
    $times = [Collections.Generic.List[string]]::new()
    foreach ($found in $script:nvdItem.Matches($Text)) { $ids.Add($found.Groups[1].Value); $times.Add($found.Groups[2].Value) }
    $count = [int]$head.Groups[1].Value
    if ($ids.Count -ne $count) { throw ('NVD の応答から読んだ ID の数（' + $ids.Count + '）が、応答に書いてある件数（' + $count + '）と違います。') }
    return [pscustomobject]@{ Text = $Text; Count = $count; Start = [int]$head.Groups[2].Value; Total = [int]$head.Groups[3].Value; Ids = $ids; Times = $times }
}

function Get-TestNvdFault($Answer, [string]$From, $Known = $null) {
    # 応答が、そろっていない理由の文。そろっていれば、空。変わる前の中身かどうかは、From か Known があるときだけ、見分けられる。
    # From は、求めた期間の始め（2027-01-02T08:17:25.123 の形）。Known は、CVE の ID -> 先に受け取った記録（応答の cve の部分）。
    $expected = [Math]::Min(2000, [Math]::Max(0, $Answer.Total - $Answer.Start))
    if ($Answer.Count -ne $expected) { return ([string]$expected + ' 件のはずが、' + $Answer.Count + ' 件') }
    $old = 0
    for ($at = 0; $at -lt $Answer.Count; $at++) {
        $least = $From
        if ($null -ne $Known -and $Known.ContainsKey($Answer.Ids[$at])) { $least = [string]$Known[$Answer.Ids[$at]]['lastModified'] }
        if ([string]::CompareOrdinal($Answer.Times[$at], $least) -lt 0) { $old++ }
    }
    if ($old -gt 0) { return ('変わる前の中身のものが、' + $old + ' 件') }
    return ''
}

function Get-TestNvdAnswer([string]$Url, [string]$From = '', $Known = $null) {
    # NVD に聞き、そろった応答だけを返す（From と Known は、Get-TestNvdFault）。そろっていなければ、10回まで聞く。要求の前に、いつも6.5秒空ける。
    # NVD が一時の失敗（HTTP 500 など。約9分続いたことがある。15章の実験 BQ）を返すと、長いテストを、初めからやり直すことになる。それを
    # 避けるため、1回の要求ごとに、合わせて約31分まで待つ。最後まで答えなければ、失敗する。
    for ($try = 1; $try -le 10; $try++) {
        Start-Sleep -Milliseconds 6500
        $answer = Read-TestNvdAnswer ([string](Invoke-CWHttpGet -Url $Url -WaitSeconds 10, 30, 60, 120, 240, 480, 900)['Text'])
        $fault = Get-TestNvdFault $answer $From $Known
        if (-not $fault) { $script:nvdAnswers++; return $answer }
        Write-Host ('  テストの要求への、NVD の応答が、そろっていない（' + $fault + '）。もう一度聞く: ' + $Url)
    }
    throw ('テストの要求への、NVD の応答が、10回続けて、そろわなかった（' + $fault + '）: ' + $Url)
}

function Read-TestNvdRange([DateTimeOffset]$Start, [DateTimeOffset]$End) {
    # Start から End までに変わった CVE の応答を、もれなく返す。同じ CVE が2回返ることがあり、後のもののほうが新しい。
    # 1つの応答に収まるまで、期間を半分ずつに分ける。1つの応答は、その時点の一覧の写しなので、間に NVD が更新されても、読み飛ばさない。
    $invariant = [Globalization.CultureInfo]::InvariantCulture
    $from = $Start.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fff', $invariant)
    $pages = @(Get-TestNvdAnswer -Url (Get-CWNvdUrl -Start $Start -End $End -StartIndex 0) -From $from)
    $total = $pages[0].Total
    $span = [long][Math]::Floor(($End - $Start).TotalMilliseconds)
    if ($total -gt 2000 -and $span -ge 2) {
        $middle = $Start.AddMilliseconds([Math]::Floor($span / 2))
        Read-TestNvdRange $Start $middle
        Read-TestNvdRange $middle $End
        return
    }
    # 1ミリ秒に 2,000件を超えていて、分けられなければ、前から読み、総件数が最後まで変わらなかった回だけを使う。
    for ($try = 1; $total -gt 2000; $try++) {
        if ($try -gt 3) { throw '1ミリ秒に集まった記録の読み取りが、3回とも、NVD の更新に重なりました。確かめられませんでした。' }
        $pages = @(for ($index = 0; $index -lt $total; $index += 2000) { Get-TestNvdAnswer -Url (Get-CWNvdUrl -Start $Start -End $End -StartIndex $index) -From $from })
        if (@($pages | Where-Object { $_.Total -ne $pages[0].Total }).Count -eq 0) { break }
    }
    $pages = @($pages | Where-Object { $_.Count -gt 0 })
    if ($pages.Count -eq 0) { return }
    $pages
    # 期間の途中で更新が止まった機械が答えると、止まった後の変更は、そろった応答にも、前の中身で入っている。返った中でいちばん新しい更新日時から
    # 後を、0件になるまで聞く。その時刻から進まなければ、次の1ミリ秒から聞く。
    $newest = [string[]]@(foreach ($page in $pages) { $times = $page.Times.ToArray(); [Array]::Sort($times, [StringComparer]::Ordinal); $times[-1] })
    [Array]::Sort($newest, [StringComparer]::Ordinal)
    $rest = [DateTimeOffset]::Parse($newest[0], $invariant, [Globalization.DateTimeStyles]::AssumeUniversal)
    if ($newest[0] -ceq $from) { $rest = $rest.AddMilliseconds(1) }
    if ($rest -le $End) { Read-TestNvdRange $rest $End }
}
