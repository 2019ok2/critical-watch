#Requires -Version 5.1
# 実際の AWS の RSS でのテスト（docs/design.md 7.1、11章の「実際の取得元でのテスト」）。
# Amazon Linux 2023 の勧告の一覧を、収集のコード（Invoke-CWCollection。取得元は ALAS だけ）で取り、
# 次を確かめる。
#   (1) 勧告は、AWS の RSS から読む。人が見るページ（alas2023.html）は読まない。
#   (2) 調査の記録が、テストが自分で取って正規表現で読んだ、人が見るページと、すべての勧告で同じ。比べるのは、
#       勧告の ID、深刻度、パッケージ、CVE、公開日、リンクと、CVE ごとの勧告とパッケージ。ページには
#       公開した時刻が無いので、時刻は、RSS の原文と比べる。CVE の行が公開日時の新しい順（同じなら勧告の ID の順）で、
#       リンクがその先頭の勧告であることも、原文の時刻で確かめる。RSS の書き方か、載せる範囲が変わると、ここで違いが出る。
#   (3) 続けてもう一度収集すると、本文を受け取らずに「変わっていない」で終わる。
#   (4) 翌日の最初の収集（収集の時計だけを1日進める）は、本文を受け取り直す。内容が同じなら、
#       「変わっていない」で終わる。
#   (5) RSS の要求だけを、AWS の存在しない URL に向け、本物の失敗の応答を受け取ると、「取得できず」になり、
#       そのことを知らせる。次の収集は、すべてを受け取って同じ内容に戻り、復旧を知らせる。
# 収集に渡す通信の部品は、実際の通信の部品（Invoke-CWHttpGet）を呼び、要求と応答を控えるだけで、
# 応答は変えない。AWS が更新した直後は、RSS とページの片方だけが先に変わっていることがある。(2) で新しい勧告だけが
# 違うときは、時間を置いて、もう一度動かす。
#   動かし方: tests\Test-RealAlas.ps1 -Online
param([switch]$Online)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealAlas（実際の AWS につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')

$script:feed = 'https://alas.aws.amazon.com/AL2023/alas.rss'
$script:page = 'https://alas.aws.amazon.com/alas2023.html'
$script:missing = 'https://alas.aws.amazon.com/AL2023/critical-watch-none.rss'
# 収集が送った要求。@{ Url; Since = 付けた更新時刻; Status; Length = 本文の文字数 }。Status の 0 は、失敗の応答。
$script:asked = [Collections.Generic.List[object]]::new()
$script:text = $null
$script:broken = $false
$fetch = {
    param($Request)
    $arguments = @{ Url = [string]$Request['Url']; LimitSeconds = [double]$Request['LimitSeconds']; KeepGzip = [bool]$Request['KeepGzip']; Packed = [bool]$Request['Packed'] }
    if ($Request['IfModifiedSince']) { $arguments['IfModifiedSince'] = [string]$Request['IfModifiedSince'] }
    if ($Request['IfNoneMatch']) { $arguments['IfNoneMatch'] = [string]$Request['IfNoneMatch'] }
    $entry = [ordered]@{ Url = [string]$Request['Url']; Since = [string]$Request['IfModifiedSince']; Status = 0; Length = 0 }
    $script:asked.Add($entry)
    if ($script:broken -and $entry.Url -ceq $script:feed) { $arguments['Url'] = $script:missing }
    $response = Invoke-CWHttpGet @arguments
    $entry.Status = [int]$response['Status']
    if ($entry.Url -ceq $script:feed -and $entry.Status -eq 200) { $script:text = [string]$response['Text']; $entry.Length = $script:text.Length }
    $response
}

function Read-TestStamp {
    # AWS が答える、RSS の更新時刻。
    $request = [Net.WebRequest]::Create($script:feed)
    $request.Method = 'HEAD'
    $request.UserAgent = 'CriticalWatch'
    $response = $request.GetResponse()
    try { return [string]$response.Headers['Last-Modified'] } finally { $response.Close() }
}

function Join-TestText($Items) {
    # 重なりを除き、順に並べて「、」でつなぐ。
    $set = [Collections.Generic.SortedSet[string]]::new([string[]]@($Items), [StringComparer]::Ordinal)
    return (@($set) -join '、')
}

function Read-TestPage {
    # 人が見るページを、収集のコードを通さずに取って読む。Advisories = 勧告の ID -> 中身を1行にした文。
    # Cves = CVE -> 「パッケージ 勧告の ID」の一覧の文。
    $client = New-Object Net.WebClient
    $client.Encoding = [Text.Encoding]::UTF8
    $client.Headers.Add('User-Agent', 'CriticalWatch')
    try { $html = $client.DownloadString($script:page) } finally { $client.Dispose() }
    $advisories = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $rows = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    foreach ($part in @($html -csplit "<tr id='" | Select-Object -Skip 1)) {
        $id = $part.Substring(0, $part.IndexOf("'"))
        $cells = [regex]::Matches($part, '(?s)<td[^>]*>\s*(.*?)\s*</td>')
        Assert-CWEqual 6 $cells.Count ('(2) ページの行を、テストが読めた: ' + $id)
        $date = $cells[0].Groups[1].Value
        $link = 'https://alas.aws.amazon.com/' + [regex]::Match($cells[2].Groups[1].Value, 'href=.([^"'']+)').Groups[1].Value
        $package = [regex]::Replace($cells[4].Groups[1].Value, '<[^>]+>', '').Trim()
        $cves = @([regex]::Matches($cells[5].Groups[1].Value, 'CVE-[0-9]{4}-[0-9]+') | ForEach-Object { $_.Value })
        $advisories.Add($id, (@($cells[3].Groups[1].Value, $package, $date, $link, (Join-TestText $cves)) -join ' / '))
        foreach ($cve in $cves) {
            if (-not $rows.ContainsKey($cve)) { $rows[$cve] = [Collections.Generic.List[string]]::new() }
            $rows[$cve].Add($package + ' ' + $id)
        }
    }
    $lists = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($cve in $rows.Keys) { $lists[$cve] = Join-TestText $rows[$cve] }
    return @{ Advisories = $advisories; Cves = $lists }
}

function Read-TestSite($Result) {
    # 収集が行った ALAS の調査の記録。
    $id = $null
    foreach ($entry in $Result.Steps) { if ([string]$entry.Kind -ceq 'AmazonLinux2023') { $id = [string]$entry.RunId } }
    Assert-CWTrue ([bool]$id) '収集が、ALAS の調査を行った。'
    return (Read-CWJsonFile -Path (Join-Path (Get-CWSiteFolder $data 'AmazonLinux2023') ($id + '.json'))).Value
}

function Test-TestTold($Result, [string]$Line) {
    # その収集の知らせに、Line の行があるか。
    foreach ($message in (Get-CWItems (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $Result.JudgementId + '.json'))).Value['Messages'])) {
        foreach ($block in (ConvertFrom-CWJson -Text ([string]$message['Text']))['attachments'][0]['content']['body']) {
            if ($block.ContainsKey('inlines') -and [string]$block['inlines'][0]['text'] -ceq $Line) { return $true }
        }
    }
    return $false
}

$tomorrowClock = { [DateTimeOffset]::UtcNow.AddDays(1) }
# 収集とテストの間に、AWS が RSS を作り直すことがある。始めと終わりで、更新時刻が同じだったときだけ、比べる。
for ($try = 1; $try -le 2; $try++) {
    $root = New-CWTestFolder 'real-alas-rss'
    $data = Join-Path $root 'data'
    $settingsPath = Join-Path $root 'settings.json'
    Write-CWNewFile -Path $settingsPath -Text (ConvertTo-CWJson ([ordered]@{
                Products = @([ordered]@{ Name = 'Amazon Linux 2023'; Except = @() }); Software = @()
                ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
            }))
    Write-Output ('実際の ALAS を、収集のコードで取る（記録の場所: ' + $root + '）')
    $script:asked.Clear()
    $stamp = Read-TestStamp
    $own = Read-TestPage
    $first = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'AmazonLinux2023' -Fetch $fetch -Echo
    $raw = $script:text
    $again = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'AmazonLinux2023' -Fetch $fetch -Echo
    $tomorrow = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'AmazonLinux2023' -Fetch $fetch -Clock $tomorrowClock -Echo
    if ((Read-TestStamp) -ceq $stamp) { break }
    Assert-CWTrue ($try -lt 2) 'テストの間に、AWS が RSS を2回続けて作り直した。時間を置いて、もう一度動かす。'
    Write-Output 'テストの間に、AWS が RSS を作り直したので、取り直す'
}
Write-Output ('テストがページから読んだ勧告: ' + $own.Advisories.Count + ' 件、CVE: ' + $own.Cves.Count + ' 種類（RSS の更新時刻は ' + $stamp + '）')
Assert-CWTrue ($own.Advisories.Count -gt 3000) '(2) テストが、ページの勧告を読めた。'

# (1) 読み先。勧告のほかに読むのは、修正版の版を書いた、パッケージの置き場の更新情報だけ。
$feeds = [Collections.Generic.List[object]]::new()
foreach ($entry in $script:asked) {
    if ($entry.Url -ceq $script:feed) { $feeds.Add($entry); continue }
    Assert-CWTrue ($entry.Url -cmatch '^https://cdn\.amazonlinux\.com/al2023/') ('(1) RSS と、パッケージの置き場のほかは、読まない: ' + $entry.Url)
}
Assert-CWEqual 3 $feeds.Count '(1) RSS の要求は、収集ごとに1回。'
Write-Output '確かめた: (1) 勧告は、AWS の RSS から読んだ'

# (2) 中身。
$site = Read-TestSite $first
$reason = [string]$site['Failure']
Assert-CWEqual 'Complete' $site['Result'] ('(2) 最後まで読めた。' + $reason)
$times = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
foreach ($found in [regex]::Matches($raw, '(?s)<title>(ALAS[^ <]+) .*?<pubDate>\s*([^<]+?)\s*</pubDate>')) {
    $times.Add($found.Groups[1].Value, [DateTime]::Parse($found.Groups[2].Value, [Globalization.CultureInfo]::InvariantCulture).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture))
}
$different = [Collections.Generic.List[string]]::new()
$seen = @{ Advisories = 0; Cves = 0 }
foreach ($key in $site['Records'].Keys) {
    $record = $site['Records'][$key]
    $link = [string]$record['Url']
    $rows = Get-CWItems $record['Rows']
    if (([string]$key).StartsWith('ALAS', [StringComparison]::Ordinal)) {
        $seen.Advisories++
        $released = [string]$record['Published']
        $line = @([string](Get-CWItems $record['Ratings'])[0]['Level'], [string]$rows[0]['Item'], $released.Substring(0, 10), $link, (Join-TestText (Get-CWItems $record['Cves']))) -join ' / '
        if (-not $own.Advisories.ContainsKey($key)) { $different.Add($key + ' が、ページに無い'); continue }
        if ($line -cne $own.Advisories[$key]) { $different.Add($key + ' が「' + $line + '」と「' + $own.Advisories[$key] + '」') }
        if ($released -cne $times[$key].Replace(' ', 'T') + 'Z') { $different.Add($key + ' の公開日時が「' + $released + '」と「' + $times[$key] + '」') }
        continue
    }
    $seen.Cves++
    # 範囲は「修正版の名前、勧告の ID」か、勧告の ID。
    $ids = @(foreach ($row in $rows) { ([string]$row['Scope'] -split '、')[-1] })
    $line = Join-TestText @(for ($i = 0; $i -lt $ids.Count; $i++) { [string]$rows[$i]['Item'] + ' ' + $ids[$i] })
    if (-not $own.Cves.ContainsKey($key)) { $different.Add($key + ' が、ページに無い'); continue }
    if ($line -cne $own.Cves[$key]) { $different.Add($key + ' が「' + $line + '」と「' + $own.Cves[$key] + '」') }
    for ($i = 1; $i -lt $ids.Count; $i++) {
        $turn = [string]::CompareOrdinal($times[$ids[$i - 1]], $times[$ids[$i]])
        if ($turn -lt 0 -or ($turn -eq 0 -and [string]::CompareOrdinal($ids[$i - 1], $ids[$i]) -ge 0)) { $different.Add($key + ' の行が、新しい順でない: ' + $ids[$i - 1] + '、' + $ids[$i]) }
    }
    if ($link -cne ('https://alas.aws.amazon.com/AL2023/' + $ids[0] + '.html')) { $different.Add($key + ' のリンクが、いちばん新しい勧告でない: ' + $link) }
}
Assert-CWEqual 0 $different.Count ('(2) 調査の記録が、人が見るページと同じ。違うもの: ' + (($different | Select-Object -First 10) -join '、'))
Assert-CWEqual $own.Advisories.Count $seen.Advisories '(2) 勧告の数が、ページと同じ。'
Assert-CWEqual $own.Cves.Count $seen.Cves '(2) CVE の数が、ページと同じ。'
Write-Output ('確かめた: (2) 勧告 ' + $seen.Advisories + ' 件と、CVE ' + $seen.Cves + ' 種類が、すべて同じ')

# (3) 続けての収集と、(4) 翌日の最初の収集。
$second = Read-TestSite $again
Assert-CWEqual 304 $feeds[1].Status '(3) 変わっていないので、本文を受け取らない。'
Assert-CWEqual 'Same' $second['Result'] '(3) 続けて収集すると、「変わっていない」で終わる。'
Assert-CWEqual ([string]$site['RunId']) ([string]$second['Same']) '(3) 1回目の記録を指す。'
$third = Read-TestSite $tomorrow
Assert-CWEqual 200 $feeds[2].Status '(4) 翌日の最初の収集は、本文を受け取り直す。'
Assert-CWEqual 'Same' $third['Result'] '(4) 受け取り直しても、内容が同じなら「変わっていない」で終わる。'
Assert-CWEqual ([string]$site['RunId']) ([string]$third['Same']) '(4) 翌日の収集も、1回目の記録を指す。'
Write-Output ('確かめた: (3) 続けての収集は、本文なし。(4) 翌日は、本文 ' + $feeds[2].Length + ' 文字を受け取り直した')

# (5) 失敗と復旧。
$script:asked.Clear()
$script:broken = $true
$lost = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'AmazonLinux2023' -Fetch $fetch -Clock $tomorrowClock -Echo
$fourth = Read-TestSite $lost
Assert-CWEqual 'Failed' $fourth['Result'] '(5) 失敗の応答が返ると、「取得できず」になる。'
$reason = [string]$fourth['Failure']
Assert-CWTrue ($reason.Contains('HTTP 40')) ('(5) 理由は、本物の失敗の応答: ' + $reason)
Assert-CWTrue (Test-TestTold $lost '発生  取得元の失敗: ALAS') '(5) 取得元の失敗を知らせる。'
$script:broken = $false
$script:asked.Clear()
$back = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'AmazonLinux2023' -Fetch $fetch -Clock $tomorrowClock -Echo
$fifth = Read-TestSite $back
$entry = @($script:asked | Where-Object { $_.Url -ceq $script:feed })[0]
Assert-CWEqual '200 ' ([string]$entry.Status + ' ' + $entry.Since) '(5) 失敗の次の収集は、更新時刻を付けずに、すべてを受け取る。'
Assert-CWEqual 'Complete' $fifth['Result'] '(5) 最後まで読めた。'
Assert-CWTrue (Test-TestTold $back '復旧  取得元の失敗: ALAS') '(5) 復旧を知らせる。'
if ((Read-TestStamp) -ceq $stamp) { Assert-CWEqual ([string]$site['Digest']) ([string]$fifth['Digest']) '(5) 内容が、1回目と同じに戻る。' }
Assert-CWEqual 0 ($lost.Events + $back.Events) '(5) 脆弱性の出来事は、作らない。'
Write-Output ('確かめた: (5) 失敗（' + $reason + '）と、復旧')
Write-Output ('合格 Test-RealAlas（PowerShell ' + $PSVersionTable.PSVersion + '）')
