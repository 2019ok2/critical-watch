#Requires -Version 5.1
# Amazon Linux 2023 の「修正版が出た」というお知らせ（勧告。AWS は ALAS と呼びます）を、
# このシステムが正しく読めるかを、実際の AWS につないで確かめるテストです。
#
# 読み落とすと、修正版が出たことに気づけません。深刻度を読み間違えると、急ぐべき脆弱性を、
# 急がないものとして扱ってしまいます。
#
# 確かめ方: このシステムが集めた結果を、テストが自分で読んだ答えと比べます。自分で読むときは、
# このシステムの部品を使いません。同じプログラムで2回読むと、同じ読み間違いをするので、
# 比べても気づけないためです。読む所も、次のように変えています。
# - このシステムが読むもの: AWS がプログラム向けに配っている、勧告の一覧（RSS）
# - テストが自分で読むもの: 人が見るページ（alas2023.html）。同じ勧告が載っている
#
# 確かめること
# (1) このシステムは、勧告を AWS の RSS から読みます。人が見るページは読みません。ページは、
#     見た目の都合で書き方が変わることがあり、公開した時刻も無いためです。
# (2) このシステムが残した記録が、テストがページから読んだ答えと、すべての勧告で同じになります。
#     AWS が RSS の書き方や載せる範囲を変えると、ここで違いが出ます。比べるのは、次の3つです。
#     - 勧告ごとの、ID、深刻度、パッケージ、CVE、公開日、リンク。公開した時刻は、ページに無いので、
#       RSS の元の文と比べます。
#     - CVE ごとの、載っている勧告とパッケージ。
#     - CVE の行の並びとリンク。1つの CVE が、いくつもの勧告に載ることがあります。
#       その行が公開日時の新しい順（同じなら勧告の ID の順）に並び、リンクが先頭の勧告のページであることを、
#       RSS の元の文の時刻で確かめます。
# (3) 続けてもう一度収集すると、中身（本文）を受け取らずに「変わっていない」で終わります。
#     同じものを何度も受け取らないためです。
# (4) 翌日の最初の収集では、本文を受け取り直します。「変わっていない」という AWS の答えを、
#     日をまたいでは信じないためです。内容が同じなら、「変わっていない」で終わります。本当に1日待つのではなく、
#     収集に渡す時計だけを1日進めます。
# (5) RSS の要求だけを、AWS に無い URL に向けて、本物の失敗の応答を受け取らせます。結果は「取得できず」になり、
#     そのことを知らせます。次の収集は、すべてを受け取って同じ内容に戻り、復旧を知らせます。
#
# 1つでも違えば、その場でエラーとして止まります。最後まで進めば「合格」と表示します。
# AWS が一覧を更新した直後は、RSS とページの片方だけが、先に新しくなっていることがあります。
# (2) で新しい勧告だけが違うときは、時間を置いて、もう一度動かします。
#
# 動かし方: powershell.exe -NoProfile -File tests\Test-RealAlas.ps1 -Online
# 約3分から4分かかります。関係するファイルを変えたときは、GitHub の Windows が自動で動かします。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.1 と、11章の「実際の取得元でのテスト」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# -Online を付けたときだけ、実際の取得元につなぎます。付けなければ、何も確かめずに終わります。
param([switch]$Online)
# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# 名前の書き間違いなどを、見過ごさずにエラーにします。
Set-StrictMode -Version 2.0
# 取得元につながないテストをまとめて動かす Test-CriticalWatch.ps1 は、-Online を付けずに、
# このファイルも動かします。そのときは、省いたことだけを表示して終わります。
if (-not $Online) {
    Write-Output '省略 Test-RealAlas（実際の AWS につなぐので、手で -Online を付けて動かす）'
    return
}
# テストで共通に使う道具を読み込みます。「同じはず」を確かめ、違えばエラーとして止める Assert-CWEqual
# などが入っています。
. (Join-Path $PSScriptRoot 'Assert.ps1')
# このシステムの部品（src フォルダーのファイル）を、すべて読み込みます。
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')

# 使う URL です。上から、このシステムが読む RSS、テストが自分で読むページ、(5) で失敗を起こすための、
# AWS に無いファイルです。
$script:feed = 'https://alas.aws.amazon.com/AL2023/alas.rss'
$script:page = 'https://alas.aws.amazon.com/alas2023.html'
$script:missing = 'https://alas.aws.amazon.com/AL2023/critical-watch-none.rss'
# 収集が AWS に送った要求の控えです。要求1つにつき、次の4つを残します。
#   Url: 頼んだ先
#   Since: 「この時刻より後に変わっていれば送ってください」と付けた更新時刻。付けなければ空
#   Status: 応答のコード。失敗の応答のときは、0 のまま
#   Length: 受け取った RSS の、本文の文字数
$script:asked = [Collections.Generic.List[object]]::new()
# 受け取った RSS の元の文です。(2) で、公開日時を確かめるのに使います。
$script:text = $null
# 「はい」の間だけ、RSS の要求を、AWS に無い URL に向けます。(5) で使います。
$script:broken = $false
# 収集に渡す、通信の処理です。収集は、取得元に何かを頼むたびに、これを動かします。
# 中で動かすのは、このシステムの通信の部品（src\Http.ps1 の Invoke-CWHttpGet）です。テストは、
# 要求と応答を控えるだけで、応答の中身は変えません。
$fetch = {
    param($Request)
    # 収集が頼んできた内容を、通信の部品に渡す形に直します。
    $arguments = @{ Url = [string]$Request['Url']; LimitSeconds = [double]$Request['LimitSeconds']; KeepGzip = [bool]$Request['KeepGzip']; Packed = [bool]$Request['Packed'] }
    if ($Request['IfModifiedSince']) { $arguments['IfModifiedSince'] = [string]$Request['IfModifiedSince'] }
    if ($Request['IfNoneMatch']) { $arguments['IfNoneMatch'] = [string]$Request['IfNoneMatch'] }
    # 応答を待つ前に、控えに加えます。失敗の応答では、下の Invoke-CWHttpGet がエラーとして止まり、
    # その後の行へ進まないためです。
    $entry = [ordered]@{ Url = [string]$Request['Url']; Since = [string]$Request['IfModifiedSince']; Status = 0; Length = 0 }
    $script:asked.Add($entry)
    # (5) の間だけ、向け先を変えます。
    if ($script:broken -and $entry.Url -ceq $script:feed) { $arguments['Url'] = $script:missing }
    # 実際につなぎ、応答のコードを控えます。受け取れた RSS は、元の文も控えます。
    $response = Invoke-CWHttpGet @arguments
    $entry.Status = [int]$response['Status']
    if ($entry.Url -ceq $script:feed -and $entry.Status -eq 200) { $script:text = [string]$response['Text']; $entry.Length = $script:text.Length }
    $response
}

function Read-TestStamp {
    # AWS が答える、RSS の更新時刻を返します。テストの間に RSS が作り直されたかを、見分けるために使います。
    # 本文は受け取らず、応答に付いている情報だけを求めます（HEAD という頼み方）。
    # このシステムの部品は使いません。
    $request = [Net.WebRequest]::Create($script:feed)
    $request.Method = 'HEAD'
    $request.UserAgent = 'CriticalWatch'
    $response = $request.GetResponse()
    try { return [string]$response.Headers['Last-Modified'] } finally { $response.Close() }
}

function Join-TestText($Items) {
    # 一覧から重なりを除き、文字の順に並べて、「、」でつないだ1つの文にします。
    # 載っている順番が違っても、中身が同じなら、同じ文になります。文どうしを比べるだけで、違いを見つけられます。
    # 例: 「curl」「bash」「curl」は「bash、curl」になる
    $set = [Collections.Generic.SortedSet[string]]::new([string[]]@($Items), [StringComparer]::Ordinal)
    return (@($set) -join '、')
}

function Read-TestPage {
    # テストの答えを作ります。人が見るページを、このシステムの部品を使わずに受け取って読みます。
    # ページは、Web の画面を表す文（HTML）です。勧告1つが、表の1行になっています。
    #
    # 返す値（表）
    #   Advisories: 勧告の ID ごとに、中身を1行にした文
    #     例: 「Important / kernel / 2026-12-17 / リンク / CVE の一覧」
    #   Cves: CVE ごとに、「パッケージ 勧告の ID」を並べた文
    #     例: 「kernel ALAS2023-2026-3611」

    # ページの全体を受け取ります。Windows に初めから入っている通信の道具を使います。
    $client = New-Object Net.WebClient
    $client.Encoding = [Text.Encoding]::UTF8
    $client.Headers.Add('User-Agent', 'CriticalWatch')
    try { $html = $client.DownloadString($script:page) } finally { $client.Dispose() }
    # 読んだものを入れる表です。上が勧告ごと、下が CVE ごとです。
    $advisories = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $rows = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    # ページを、勧告ごとに切って読みます。1行は「<tr id='勧告の ID'」で始まるので、そこで切ります。初めの1つは、
    # 表より前の部分なので、とばします。
    foreach ($part in @($html -csplit "<tr id='" | Select-Object -Skip 1)) {
        $id = $part.Substring(0, $part.IndexOf("'"))
        # 行の中の欄を、すべて取り出します。欄は <td> から </td> までです。6つのはずです。違えば、
        # ページの書き方が変わって正しく読めないので、ここで止めます。
        # 例: 「<td>Important</td>」からは「Important」を取り出す
        $cells = [regex]::Matches($part, '(?s)<td[^>]*>\s*(.*?)\s*</td>')
        Assert-CWEqual 6 $cells.Count ('(2) ページの行を、テストが読めた: ' + $id)
        # 欄から、公開日（1つ目）、勧告のページへのリンク（3つ目）、パッケージの名前（5つ目）、CVE（6つ目）
        # を読みます。深刻度は4つ目です。パッケージの名前に付いている、画面の飾りの印（<…> の部分）は除きます。
        $date = $cells[0].Groups[1].Value
        $link = 'https://alas.aws.amazon.com/' + [regex]::Match($cells[2].Groups[1].Value, 'href=.([^"'']+)').Groups[1].Value
        $package = [regex]::Replace($cells[4].Groups[1].Value, '<[^>]+>', '').Trim()
        $cves = @([regex]::Matches($cells[5].Groups[1].Value, 'CVE-[0-9]{4}-[0-9]+') | ForEach-Object { $_.Value })
        $advisories.Add($id, (@($cells[3].Groups[1].Value, $package, $date, $link, (Join-TestText $cves)) -join ' / '))
        # 同じ行から、CVE ごとの「パッケージ 勧告の ID」も集めます。
        foreach ($cve in $cves) {
            if (-not $rows.ContainsKey($cve)) { $rows[$cve] = [Collections.Generic.List[string]]::new() }
            $rows[$cve].Add($package + ' ' + $id)
        }
    }
    # CVE ごとに集めたものを、比べやすいように、1つの文にします。
    $lists = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($cve in $rows.Keys) { $lists[$cve] = Join-TestText $rows[$cve] }
    return @{ Advisories = $advisories; Cves = $lists }
}

function Read-TestSite($Result) {
    # 収集の結果（Result）から、ALAS の調査の記録を探して読みます。このシステムが残した記録で、
    # テストが確かめる相手です。
    # 読む場所の $data は、下で作る、このテスト専用の記録のフォルダーです。
    $id = $null
    foreach ($entry in $Result.Steps) { if ([string]$entry.Kind -ceq 'AmazonLinux2023') { $id = [string]$entry.RunId } }
    Assert-CWTrue ([bool]$id) '収集が、ALAS の調査を行った。'
    return (Read-CWJsonFile -Path (Join-Path (Get-CWSiteFolder $data 'AmazonLinux2023') ($id + '.json'))).Value
}

function Test-TestTold($Result, [string]$Line) {
    # その収集が作った知らせの中に、Line とまったく同じ行があるかを調べます。返す値は「はい」か「いいえ」です。
    # 知らせは、判定の記録の Messages に、Teams に送る形（カード）のまま入っています。1通ずつ開いて、
    # 上の行から順に見ます。
    foreach ($message in (Get-CWItems (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $Result.JudgementId + '.json'))).Value['Messages'])) {
        foreach ($block in (ConvertFrom-CWJson -Text ([string]$message['Text']))['attachments'][0]['content']['body']) {
            if ($block.ContainsKey('inlines') -and [string]$block['inlines'][0]['text'] -ceq $Line) { return $true }
        }
    }
    return $false
}

# 収集に渡す、1日進めた時計です。本当に1日待たずに、翌日の収集を試すために使います。
$tomorrowClock = { [DateTimeOffset]::UtcNow.AddDays(1) }
# ここから、実際に集めます。
# 集めている間に、AWS が RSS を作り直すことがあります。始めと終わりで更新時刻が同じだったときだけ、
# 次へ進んで比べます。違っていれば、1回だけ、初めから取り直します。
for ($try = 1; $try -le 2; $try++) {
    # このテスト専用のフォルダーを、新しく作ります。ふだんの収集の記録（records）には触れません。
    $root = New-CWTestFolder 'real-alas-rss'
    $data = Join-Path $root 'data'
    $settingsPath = Join-Path $root 'settings.json'
    # Amazon Linux 2023 だけを見張る設定ファイルを作ります。
    Write-CWNewFile -Path $settingsPath -Text (ConvertTo-CWJson ([ordered]@{
                Products = @([ordered]@{ Name = 'Amazon Linux 2023'; Except = @() }); Software = @()
                ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
            }))
    Write-Output ('実際の ALAS を、収集のコードで取る（記録の場所: ' + $root + '）')
    # 控えを空にして、次の順に集めます。RSS の更新時刻、テストの答え（人が見るページ）、
    # このシステムでの収集を3回。収集は、1回目、続けての2回目、翌日の時計での3回目です。
    # 1回目に受け取った RSS の元の文は、raw に取っておきます。
    $script:asked.Clear()
    $stamp = Read-TestStamp
    $own = Read-TestPage
    $first = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'AmazonLinux2023' -Fetch $fetch -Echo
    $raw = $script:text
    $again = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'AmazonLinux2023' -Fetch $fetch -Echo
    $tomorrow = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'AmazonLinux2023' -Fetch $fetch -Clock $tomorrowClock -Echo
    # 始めと同じ更新時刻なら、集め終わりです。2回続けて違っていたら、比べられないので、ここで止めます。
    if ((Read-TestStamp) -ceq $stamp) { break }
    Assert-CWTrue ($try -lt 2) 'テストの間に、AWS が RSS を2回続けて作り直した。時間を置いて、もう一度動かす。'
    Write-Output 'テストの間に、AWS が RSS を作り直したので、取り直す'
}
# ページから読めた件数を表示し、十分に多いことを確かめます。1件も読めないまま「どちらも空なので同じ」
# と合格することを、防ぐためです。2027-01-01 には 3,429件ありました（実験 BL）。
Write-Output ('テストがページから読んだ勧告: ' + $own.Advisories.Count + ' 件、CVE: ' + $own.Cves.Count + ' 種類（RSS の更新時刻は ' + $stamp + '）')
Assert-CWTrue ($own.Advisories.Count -gt 3000) '(2) テストが、ページの勧告を読めた。'

# (1) どこから読んだかを、要求の控えで確かめます。
# 勧告のほかに読んでよいのは、修正版の版を書いた、パッケージの置き場（cdn.amazonlinux.com）の更新情報だけです。
$feeds = [Collections.Generic.List[object]]::new()
foreach ($entry in $script:asked) {
    if ($entry.Url -ceq $script:feed) { $feeds.Add($entry); continue }
    Assert-CWTrue ($entry.Url -cmatch '^https://cdn\.amazonlinux\.com/al2023/') ('(1) RSS と、パッケージの置き場のほかは、読まない: ' + $entry.Url)
}
# 3回収集したので、RSS の要求は3回のはずです。
Assert-CWEqual 3 $feeds.Count '(1) RSS の要求は、収集ごとに1回。'
Write-Output '確かめた: (1) 勧告は、AWS の RSS から読んだ'

# (2) このシステムの記録を、テストの答えと比べます。初めに、1回目の収集が、最後まで読めたことを確かめます。
$site = Read-TestSite $first
$reason = [string]$site['Failure']
Assert-CWEqual 'Complete' $site['Result'] ('(2) 最後まで読めた。' + $reason)
# 勧告ごとの公開日時を、RSS の元の文から、テストが自分で読み取ります。題名（<title>）の初めにある勧告の ID と、
# その後の公開日時（<pubDate>）を探します。
# 例: 「Sat, 19 Dec 2026 19:14:00 GMT」は「2026-12-19 19:14:00」（UTC。世界で共通の時刻）になる
$times = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
foreach ($found in [regex]::Matches($raw, '(?s)<title>(ALAS[^ <]+) .*?<pubDate>\s*([^<]+?)\s*</pubDate>')) {
    $times.Add($found.Groups[1].Value, [DateTime]::Parse($found.Groups[2].Value, [Globalization.CultureInfo]::InvariantCulture).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture))
}
# 違っていたものを、different に集めます。seen は、比べた件数です。
$different = [Collections.Generic.List[string]]::new()
$seen = @{ Advisories = 0; Cves = 0 }
# このシステムの記録を、1件ずつ見ます。記録には、勧告のもの（ID が ALAS で始まる）と、CVE のものがあります。
foreach ($key in $site['Records'].Keys) {
    $record = $site['Records'][$key]
    $link = [string]$record['Url']
    $rows = Get-CWItems $record['Rows']
    # 勧告の記録は、テストの答えと同じ並びの1行の文にして、文どうしを比べます。公開日時は、
    # RSS の元の文と、秒まで比べます。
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
    # ここからは、CVE の記録です。行の範囲（Scope）には、「修正版の名前、勧告の ID」か、
    # 勧告の ID だけが書いてあります。終わりにある勧告の ID を取り出し、パッケージと組にして、
    # テストの答えと比べます。
    # 例: 「openssl-1:3.0.8-1.amzn2023.0.5、ALAS2023-2026-1234」からは「ALAS2023-2026-1234」を取り出す
    $ids = @(foreach ($row in $rows) { ([string]$row['Scope'] -split '、')[-1] })
    $line = Join-TestText @(for ($i = 0; $i -lt $ids.Count; $i++) { [string]$rows[$i]['Item'] + ' ' + $ids[$i] })
    if (-not $own.Cves.ContainsKey($key)) { $different.Add($key + ' が、ページに無い'); continue }
    if ($line -cne $own.Cves[$key]) { $different.Add($key + ' が「' + $line + '」と「' + $own.Cves[$key] + '」') }
    # 行が、公開日時の新しい勧告から順に並んでいるかを確かめます。公開日時が同じなら、勧告の ID の順です。
    for ($i = 1; $i -lt $ids.Count; $i++) {
        $turn = [string]::CompareOrdinal($times[$ids[$i - 1]], $times[$ids[$i]])
        if ($turn -lt 0 -or ($turn -eq 0 -and [string]::CompareOrdinal($ids[$i - 1], $ids[$i]) -ge 0)) { $different.Add($key + ' の行が、新しい順でない: ' + $ids[$i - 1] + '、' + $ids[$i]) }
    }
    # CVE のリンクが、先頭の（いちばん新しい）勧告のページかを確かめます。
    if ($link -cne ('https://alas.aws.amazon.com/AL2023/' + $ids[0] + '.html')) { $different.Add($key + ' のリンクが、いちばん新しい勧告でない: ' + $link) }
}
# 違うものが1件も無く、勧告の数と CVE の数もページと同じなら、(2) は合格です。
Assert-CWEqual 0 $different.Count ('(2) 調査の記録が、人が見るページと同じ。違うもの: ' + (($different | Select-Object -First 10) -join '、'))
Assert-CWEqual $own.Advisories.Count $seen.Advisories '(2) 勧告の数が、ページと同じ。'
Assert-CWEqual $own.Cves.Count $seen.Cves '(2) CVE の数が、ページと同じ。'
Write-Output ('確かめた: (2) 勧告 ' + $seen.Advisories + ' 件と、CVE ' + $seen.Cves + ' 種類が、すべて同じ')

# (3) 続けての収集を確かめます。RSS の要求に、304（前から変わっていない）が返ったはずです。調査の記録は、
#     「変わっていない」（Same）という小さなものになり、中身のある1回目の記録を指します。
$second = Read-TestSite $again
Assert-CWEqual 304 $feeds[1].Status '(3) 変わっていないので、本文を受け取らない。'
Assert-CWEqual 'Same' $second['Result'] '(3) 続けて収集すると、「変わっていない」で終わる。'
Assert-CWEqual ([string]$site['RunId']) ([string]$second['Same']) '(3) 1回目の記録を指す。'
# (4) 翌日の最初の収集を確かめます。今度は 200（成功）が返り、本文を受け取り直したはずです。内容は同じなので、
#     記録は、やはり「変わっていない」になります。
$third = Read-TestSite $tomorrow
Assert-CWEqual 200 $feeds[2].Status '(4) 翌日の最初の収集は、本文を受け取り直す。'
Assert-CWEqual 'Same' $third['Result'] '(4) 受け取り直しても、内容が同じなら「変わっていない」で終わる。'
Assert-CWEqual ([string]$site['RunId']) ([string]$third['Same']) '(4) 翌日の収集も、1回目の記録を指す。'
Write-Output ('確かめた: (3) 続けての収集は、本文なし。(4) 翌日は、本文 ' + $feeds[2].Length + ' 文字を受け取り直した')

# (5) 失敗と復旧を確かめます。
# 初めに、RSS の要求だけを、AWS に無い URL に向けて収集します。失敗の理由に「HTTP 40」とあれば、
# AWS が返した本物の失敗の応答です。AWS は、無いファイルに、404 ではなく 403 を返します。
$script:asked.Clear()
$script:broken = $true
$lost = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'AmazonLinux2023' -Fetch $fetch -Clock $tomorrowClock -Echo
$fourth = Read-TestSite $lost
Assert-CWEqual 'Failed' $fourth['Result'] '(5) 失敗の応答が返ると、「取得できず」になる。'
$reason = [string]$fourth['Failure']
Assert-CWTrue ($reason.Contains('HTTP 40')) ('(5) 理由は、本物の失敗の応答: ' + $reason)
Assert-CWTrue (Test-TestTold $lost '発生  取得元の失敗: ALAS') '(5) 取得元の失敗を知らせる。'
# 向け先を元に戻して、もう一度収集します。前の回が失敗なので、更新時刻を付けずに（Since が空）、
# すべてを受け取るはずです。復旧も知らせるはずです。
$script:broken = $false
$script:asked.Clear()
$back = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'AmazonLinux2023' -Fetch $fetch -Clock $tomorrowClock -Echo
$fifth = Read-TestSite $back
$entry = @($script:asked | Where-Object { $_.Url -ceq $script:feed })[0]
Assert-CWEqual '200 ' ([string]$entry.Status + ' ' + $entry.Since) '(5) 失敗の次の収集は、更新時刻を付けずに、すべてを受け取る。'
Assert-CWEqual 'Complete' $fifth['Result'] '(5) 最後まで読めた。'
Assert-CWTrue (Test-TestTold $back '復旧  取得元の失敗: ALAS') '(5) 復旧を知らせる。'
# テストを始めてから RSS が作り直されていなければ、内容を見分ける値（Digest）が、1回目と同じに戻るはずです。
if ((Read-TestStamp) -ceq $stamp) { Assert-CWEqual ([string]$site['Digest']) ([string]$fifth['Digest']) '(5) 内容が、1回目と同じに戻る。' }
# 取得元の失敗と復旧は、脆弱性の変化ではありません。脆弱性の出来事は、1件も作られないはずです。
Assert-CWEqual 0 ($lost.Events + $back.Events) '(5) 脆弱性の出来事は、作らない。'
Write-Output ('確かめた: (5) 失敗（' + $reason + '）と、復旧')
Write-Output ('合格 Test-RealAlas（PowerShell ' + $PSVersionTable.PSVersion + '）')
