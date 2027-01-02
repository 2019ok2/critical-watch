#Requires -Version 5.1
# 「悪用が確認された脆弱性の一覧」（KEV。アメリカの政府機関 CISA が公開しています）を、
# このシステムが正しく読めるかを、実際の CISA のサイトにつないで確かめるテストです。
#
# この一覧に載った脆弱性は、監視製品のものなら、スコアが低くても知らせます。読み落とすと、
# もう攻撃に使われている脆弱性に気づけません。
#
# 確かめ方: このシステムが残した記録を、テストが自分で受け取って読んだ一覧と比べます。自分で読むときは、
# このシステムの部品を使いません。同じプログラムで2回読むと、同じ読み間違いをするので、
# 比べても気づけないためです。
# - このシステムが読むもの: 収集を動かして受け取り、調査の記録に残したもの
# - テストが自分で読むもの: CISA の公式サイトから、Windows に初めから入っている通信の道具で受け取ったもの
#
# 確かめること
# (1) このシステムは、一覧を CISA の公式サイトから取ります。GitHub にある写しは使いません。写しは、
#     公式サイトより、数時間から半日遅れるためです（実験 AE）。
# (2) このシステムの記録が、テストが読んだ一覧と、件数、CVE、掲載日、開発元と製品名のすべてで同じになります。
#     もし写しから取っていれば、写しが遅れている間、ここで違いが出ます。
# (3) 続けてもう一度収集すると、中身（本文）を受け取らずに「変わっていない」で終わります。
#     同じものを何度も受け取らないためです。
# (4) 翌日の最初の収集では、本文を受け取り直します。「変わっていない」という CISA の答えを、
#     日をまたいでは信じないためです。内容が同じなら、「変わっていない」で終わります。本当に1日待つのではなく、
#     収集に渡す時計だけを1日進めます。
# (5) 個別に入れたソフトとして Log4j と Git を見張ると、監視の開始で知らせる CVE が、テストが一覧から
#     数えたものと同じになります。特に、次の2つを確かめます。
#     - 「Log4j」は、CVE-2021-44228 に当たります。KEV は、この脆弱性の製品名を「Log4j2」と書いています。
#     - 「Git」は、別の製品の「GitLab」には当たりません。
#
# 1つでも違えば、その場でエラーとして止まります。最後まで進めば「合格」と表示します。
# CISA への要求は、合わせて6回です。4回が収集、2回がテスト自身の要求です。テストの途中で一覧が更新されたときは、
# 初めから取り直すので、12回になります。
#
# 動かし方: powershell.exe -NoProfile -File tests\Test-RealCisaKev.ps1 -Online
# 約25秒かかります。関係するファイルを変えたときは、GitHub の Windows が自動で動かします。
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
    Write-Output '省略 Test-RealCisaKev（実際の CISA につなぐので、手で -Online を付けて動かす）'
    return
}
# テストで共通に使う道具を読み込みます。「同じはず」を確かめ、違えばエラーとして止める Assert-CWEqual
# などが入っています。
. (Join-Path $PSScriptRoot 'Assert.ps1')
# このシステムの部品（src フォルダーのファイル）を、すべて読み込みます。
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')

# CISA の公式サイトにある、一覧のファイルの URL です。このシステムの部品が持っている URL を使わずに、
# ここにも書きます。システムの読み先が、写しなどに変わったときに、(1) で気づくためです。
$script:official = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
# 収集が CISA に送った要求の控えです。要求1つにつき、次の3つを残します。
#   Url: 頼んだ先
#   Status: 応答のコード
#   Length: 受け取った本文の文字数。本文の付かない 304（前から変わっていない）のときは 0
$script:asked = [Collections.Generic.List[object]]::new()

# 収集に渡す、通信の処理です。収集は、取得元に何かを頼むたびに、これを動かします。中で動かすのは、
# このシステムの通信の部品（src\Http.ps1 の Invoke-CWHttpGet）です。テストは、要求と応答を控えるだけで、
# 応答の中身は変えません。
$fetch = {
    param($Request)
    # 収集が頼んできた内容を、通信の部品に渡す形に直します。
    $arguments = @{ Url = [string]$Request['Url']; LimitSeconds = [double]$Request['LimitSeconds']; KeepGzip = [bool]$Request['KeepGzip']; Packed = [bool]$Request['Packed'] }
    if ($Request['IfModifiedSince']) { $arguments['IfModifiedSince'] = [string]$Request['IfModifiedSince'] }
    if ($Request['IfNoneMatch']) { $arguments['IfNoneMatch'] = [string]$Request['IfNoneMatch'] }
    # 実際につなぎ、応答を控えてから、そのまま収集に返します。
    $response = Invoke-CWHttpGet @arguments
    $length = 0
    if ([int]$response['Status'] -ne 304) { $length = ([string]$response['Text']).Length }
    $script:asked.Add([ordered]@{ Url = [string]$Request['Url']; Status = [int]$response['Status']; Length = $length })
    $response
}

function Read-TestCatalog {
    # CISA の公式サイトから一覧を受け取り、テストの答えを作ります。このシステムの部品は使いません。
    #
    # 返す値（表）
    #   Released: CISA が一覧を出した日時。同じ版の一覧かを、見分けるために使う
    #   Count: 一覧に書いてある件数
    #   Items: CVE ごとに、掲載日、開発元、製品名をつないだ文
    #     例: 掲載日が 2026-12-09、開発元が Linux、製品名が Kernel なら「2026-12-09 Linux Kernel」

    # Windows に初めから入っている通信の道具で受け取り、PowerShell に初めからある命令で読み解きます。
    $client = New-Object Net.WebClient
    $client.Encoding = [Text.Encoding]::UTF8
    $client.Headers.Add('User-Agent', 'CriticalWatch')
    try { $text = $client.DownloadString($script:official) } finally { $client.Dispose() }
    $catalog = $text | ConvertFrom-Json
    $items = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($item in $catalog.vulnerabilities) { $items.Add([string]$item.cveID, [string]$item.dateAdded + ' ' + ([string]$item.vendorProject + ' ' + ([string]$item.product).Trim()).Trim()) }
    return [ordered]@{ Released = [string]$catalog.dateReleased; Count = [int]$catalog.count; Items = $items }
}

function Read-TestSite($Result) {
    # 収集の結果（Result）から、CISA KEV の調査の記録を探して読みます。このシステムが残した記録で、
    # テストが確かめる相手です。
    # 読む場所の $data は、下で作る、このテスト専用の記録のフォルダーです。
    $id = $null
    foreach ($entry in $Result.Steps) { if ([string]$entry.Kind -ceq 'CISAKEV') { $id = [string]$entry.RunId } }
    Assert-CWTrue ([bool]$id) '収集が、CISA KEV の調査を行った。'
    return (Read-CWJsonFile -Path (Join-Path (Get-CWSiteFolder $data 'CISAKEV') ($id + '.json'))).Value
}

# (1) から (4) の収集に使う、設定ファイルの中身です。見張る製品は、RHEL 8 だけにします。
$settingsData = [ordered]@{
    Products = @([ordered]@{ Name = 'RHEL 8'; Except = @() }); Software = @()
    ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
}
# ここから、実際に集めます。
# 集めている間に、CISA が一覧を更新することがあります。始めと終わりで一覧が同じ版だったときだけ、
# 次へ進んで比べます。違っていれば、1回だけ、初めから取り直します。
for ($try = 1; $try -le 2; $try++) {
    # このテスト専用のフォルダーを、新しく作ります。ふだんの収集の記録（records）には触れません。
    $root = New-CWTestFolder 'real-kev'
    $data = Join-Path $root 'data'
    $settingsPath = Join-Path $root 'settings.json'
    Write-CWNewFile -Path $settingsPath -Text (ConvertTo-CWJson $settingsData)
    Write-Output ('実際の CISA KEV を、収集のコードで取る（記録の場所: ' + $root + '）')
    # 控えを空にして、次の順に集めます。テストの答え（公式サイトの一覧）、このシステムでの収集を3回。収集は、
    # 1回目、続けての2回目、翌日の時計での3回目です。どれも、取得元は CISA KEV だけにします。
    $script:asked.Clear()
    $own = Read-TestCatalog
    $first = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'CISAKEV' -Fetch $fetch -Echo
    $again = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'CISAKEV' -Fetch $fetch -Echo
    $tomorrow = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'CISAKEV' -Fetch $fetch -Clock { [DateTimeOffset]::UtcNow.AddDays(1) } -Echo
    # 次は、(5) のための収集です。Log4j と Git を見張る設定を作り、記録のフォルダーも分けます。
    # 上の3回の続きにせず、見張り始めの収集にするためです。
    $namedData = Join-Path $root 'named'
    $namedPath = Join-Path $root 'named.json'
    $namedSettings = [ordered]@{
        Products = @(); Software = @([ordered]@{ Name = 'Log4j'; Except = @() }, [ordered]@{ Name = 'Git'; Except = @() })
        ScoreChange = $settingsData.ScoreChange
    }
    Write-CWNewFile -Path $namedPath -Text (ConvertTo-CWJson $namedSettings)
    $named = Invoke-CWCollection -DataDirectory $namedData -SettingsPath $namedPath -Source 'CISAKEV' -Fetch $fetch -Echo
    # 始めと同じ版なら、集め終わりです。2回続けて違っていたら、比べられないので、ここで止めます。
    if ((Read-TestCatalog).Released -ceq $own.Released) { break }
    Assert-CWTrue ($try -lt 2) 'テストの間に、CISA が一覧を2回続けて更新した。時間を置いて、もう一度動かす。'
    Write-Output 'テストの間に、CISA が一覧を更新したので、取り直す'
}
# テストが読んだ件数を表示し、一覧に書いてある件数と同じかを確かめます。テストのほうに読み落としが無いことを、
# 先に確かめるためです。
Write-Output ('テストが公式サイトから読んだ一覧: ' + $own.Items.Count + ' 件（' + $own.Released + ' の版）')
Assert-CWEqual $own.Count $own.Items.Count 'テストが読んだ件数が、一覧に書いてある件数と同じ。'

# ここで、(1) と (2) を確かめます。初めに、違っているものを different に集めます。先に (2) を調べるのは、
# (1) の読み先が違っていたときにも、何件足りないかを示すためです。
$site = Read-TestSite $first
$different = [Collections.Generic.List[string]]::new()
# テストの一覧にある CVE を、1件ずつ、このシステムの記録と比べます。記録に無いものと、
# 掲載日か名前が違うものを集めます。
foreach ($cve in $own.Items.Keys) {
    if (-not (Test-CWKey $site['Records'] $cve)) { $different.Add($cve + ' が無い'); continue }
    $record = $site['Records'][$cve]
    $text = [string]$record['KevAdded'] + ' ' + [string](Get-CWItems $record['Rows'])[0]['Name']
    if ($text -cne $own.Items[$cve]) { $different.Add($cve + ' が「' + $text + '」と「' + $own.Items[$cve] + '」') }
}
# 反対に、このシステムの記録にだけある CVE も集めます。
foreach ($cve in $site['Records'].Keys) { if (-not $own.Items.ContainsKey([string]$cve)) { $different.Add([string]$cve + ' が余分') } }
# 違うものが1件も無く、最後まで読めていれば、(2) は合格です。続けて (1) の、すべての要求の頼んだ先が
# 公式サイトだったことを確かめます。
Assert-CWEqual 0 $different.Count ('(2) 調査の記録が、公式サイトの一覧と同じ。違うもの: ' + (($different | Select-Object -First 10) -join '、'))
Assert-CWEqual 'Complete' $site['Result'] '(2) 最後まで読めた。'
foreach ($entry in $script:asked) { Assert-CWEqual $script:official $entry.Url '(1) CISA の公式サイトから取る。' }
$total = $site['Records'].Count
Write-Output ('確かめた: (1) 公式サイトから取った。(2) ' + $total + ' 件の CVE、掲載日、開発元と製品名が、すべて同じ')

# (3) 続けての収集と、(4) 翌日の最初の収集を確かめます。
# 初めに、収集が CISA に送った要求の数を見ます。上で4回収集したので、要求も4回のはずです。
# テスト自身の2回の要求は、控えに入っていません。
Assert-CWEqual 4 $script:asked.Count '(3)(4)(5) 要求は、収集ごとに1回。'
# (3) 2回目の収集では、304（前から変わっていない）が返ったはずです。調査の記録は、「変わっていない」（Same）
#     という小さなものになり、中身のある1回目の記録を指します。
$second = Read-TestSite $again
Assert-CWEqual 304 $script:asked[1].Status '(3) 変わっていないので、本文を受け取らない。'
Assert-CWEqual 'Same' $second['Result'] '(3) 続けて収集すると、「変わっていない」で終わる。'
Assert-CWEqual ([string]$site['RunId']) ([string]$second['Same']) '(3) 1回目の記録を指す。'
# (4) 翌日の時計での収集では、200（成功）が返り、本文を受け取り直したはずです。内容は同じなので、記録は、
#     やはり「変わっていない」になります。
$third = Read-TestSite $tomorrow
Assert-CWEqual 200 $script:asked[2].Status '(4) 翌日の最初の収集は、本文を受け取り直す。'
Assert-CWEqual 'Same' $third['Result'] '(4) 受け取り直しても、内容が同じなら「変わっていない」で終わる。'
Assert-CWEqual ([string]$site['RunId']) ([string]$third['Same']) '(4) 翌日の収集も、1回目の記録を指す。'
Write-Output ('確かめた: (3) 続けての収集は、本文なし。(4) 翌日は、本文 ' + $script:asked[2].Length + ' 文字を受け取り直した')

# (5) ソフトの名前での判定を確かめます。このシステムの答え（told）は、判定の記録から読む、
#     監視の開始で知らせる CVE です。
# テストの答え（expected）は、一覧の開発元と製品名から、文字の並びの型（正規表現）で数えます。「log4j」か「git」
# が、1つの語として入っているものに当たります。すぐ後に続く数字だけは、あってもかまいません。
# 初めの11文字（掲載日と空白）は、調べる前に除きます。
# 例: 「Apache Log4j2」には当たり、「GitLab」には当たらない
$judged = (Read-CWJsonFile -Path (Join-Path $namedData ('judgements\' + $named.JudgementId + '.json'))).Value
$expected = [Collections.Generic.List[string]]::new()
foreach ($cve in $own.Items.Keys) {
    if ($own.Items[$cve].Substring(11) -match '(?<![a-z0-9])(log4j|git)[0-9]*(?![a-z0-9])') { $expected.Add($cve) }
}
$told = [Collections.Generic.List[string]]::new()
foreach ($item in (Get-CWItems $judged['Start']['Items'])) { $told.Add([string]$item['Key']) }
# どちらも文字の順に並べてから、同じかを比べます。
$expected.Sort([StringComparer]::Ordinal)
$told.Sort([StringComparer]::Ordinal)
Assert-CWEqual ($expected.ToArray() -join '、') ($told.ToArray() -join '、') '(5) Log4j と Git で知らせる CVE が、一覧から数えたものと同じ。'
# KEV が「Log4j2」と書く CVE-2021-44228 を、「Log4j」という名前で見つけられたことを確かめます。
Assert-CWTrue ($told.Contains('CVE-2021-44228')) '(5) Log4j が、KEV の Log4j2（CVE-2021-44228）に当たる。'
# 一覧にある GitLab の CVE が、1件も知らせに入っていないことを確かめます。一覧に GitLab が1件も無ければ、
# 確かめたことになりません。そこで、1件以上あることも確かめます。
$gitlab = 0
foreach ($cve in $own.Items.Keys) { if ($own.Items[$cve] -match 'gitlab') { $gitlab++; Assert-CWTrue (-not $told.Contains($cve)) ('(5) Git は GitLab に当たらない: ' + $cve) } }
Assert-CWTrue ($gitlab -gt 0) '(5) 一覧に、GitLab の CVE がある。'
Write-Output ('確かめた: (5) Log4j と Git に当たった ' + $told.Count + ' 件（' + ($told.ToArray() -join '、') + '）。GitLab の ' + $gitlab + ' 件には、当たらない')
Write-Output ('合格 Test-RealCisaKev（PowerShell ' + $PSVersionTable.PSVersion + '）')
