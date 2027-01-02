#Requires -Version 5.1
# RDS for MySQL（AWS が運用してくれる MySQL）の脆弱性を、正しく知らせるかを確かめるテストです。
# 実際の取得元から受け取ったデータを使います。
#
# AWS は、RDS のどの版で、どの CVE を直したかを、1つのページに書いています。このシステムは、
# そのページと Oracle の勧告を読みます。そして、設定に書いた版に関係する CVE と、更新できるかどうかを決めます。
# ここを間違えると、危険な CVE を見逃したり、まだ直っていないのに「更新すれば直る」と知らせたりします。
#
# 大事な考え方は、このシステムの答えを、テストが自分で数えた答えと比べることです。
# テストは、このシステムの判定のプログラム（src\Judge.ps1 など）を使わずに数えます。同じプログラムで
# 2回数えても、同じ間違いの答えが2つ並ぶだけで、間違いに気づけないためです。数えるための道具は、
# tests\RealCount.ps1 にあります。
# AWS のページの読み方も変えます。このシステムは、見出しと行の形を見て読みます。テストは、
# ページの中の目印（<a name="…">）で版ごとに切り分け、CVE の番号を、文字の並びの型（正規表現）で拾います。
# ほかの取得元（Oracle、NVD、CISA、Red Hat）の分は、このシステムが残した調査の記録から数えます。
# その読み取りが正しいことは、tests\Test-RealOracle.ps1 など、取得元ごとのテストが確かめるためです。
#
# 取得元から受け取った中身は、控えておくだけで、変えません。失敗も、作り物ではありません。(4)、(9)、
# (11) では、その要求だけを、AWS か Oracle の存在しない URL に向けます。そうして返ってくる 404（「無い」
# という応答）は、本物です。
# NVD のスコアは、取る量が多いので、tests\Test-RealNvdScore.ps1 が前に取った記録を写して使います。先に、
# そのテストを動かしておきます。
#
# 確かめることは、次の7つの部分に分けてあります。
# - Page（ページの読み取り）
#   (1) AWS のページから読んだ版ごとの CVE が、テストが別の方法で数えたものと同じ。
#   (2) 続けての収集と、翌日の収集は、「変わっていない」で終わる。
#   (3) 監視の開始で数えるものと、その修正版の有無が、設定の版でテストが数えたものと同じ。監視の開始は、
#       見張り始めたときや、見張る範囲が広がったときに、もう問題になっているものを、まとめて知らせること。
# - Notice（知らせ）
#   (4) AWS のページと、Oracle の2026年11月の文書が 404 のときも、MySQL の判定は進む。
#       RDS の修正版を取れなかったことを知らせる。
#   (5) どちらも取れるようになると、11月の CVE が出来事（前回から変わったことの知らせ）として届き、
#       知らせに版が載る。AWS のページの失敗は、直った（復旧）と知らせる。
#   (6) 続けて収集すると、判定し直さない。
#   修正版が後からページに載ったときの「修正版が出た」という知らせは、tests\Test-RealFix.ps1 が確かめる。
# - Version（版の切り替え）
#   (7) 設定の版を変えると、新しい版で初めて関係ありになったものだけが、監視の開始として、まとめて届く。
#       出来事は作らない。
#   Oracle が勧告に書かなくなった系列（8.0 と 5.7）でも、AWS が後の版で直した CVE は、関係ありにする。
#   AWS もまだ直していなければ、「影響するかは確かめられない」とする。
# - Connectors（接続部品。アプリケーションが MySQL につなぐための部品）
#   (10) 設定の Connectors に書いた部品だけを、その版と比べて知らせる。書いていない部品は知らせない。
#        加えた部品と、変えた版で、初めて関係ありになったものが、監視の開始で届く。
#        部品を外しただけの回は、何も届かない。
# - Unsure（影響するかを確かめられないもの）
#   (11) 8.0 系と Connector/J 9.1.0 を使う設定にする。Oracle の2026年10月の文書を後から受け取ると、
#        載っているものが出来事として届く。影響するかを確かめられないことが、すぐに送る知らせにも、
#        定期報告にも書いてある。すぐに送る知らせには、その理由も書いてある。
# - Series（Oracle が書かない系列）
#   (9) 8.0 系の設定で、AWS のページを、初めの回は読めず、次の回は読めるようにする。すると、
#       ページから関係ありと分かったものが、監視の開始で届く。同じ CVE を RHEL 8 の分として先に知らせていても、
#       MySQL の分を落とさない。約5分かかる。
# - NvdLater（NVD のスコアが後から取れた回）
#   (8) スコアを、初めの回は取れず、次の回は取れるようにする。すると、新しく当たったものと重大になったものが、
#       監視の開始で届く。
#
# 動かし方: tests\Test-RealRds.ps1 -Online
# 後ろに -Part Page のように付けると、その部分だけを動かします。部分ごとに、同時に動かせます。付けなければ、
# すべての部分を順に動かします。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 5.8、7.1 の「RDS の修正版」
# と「MySQL の版の比べ方」、11章にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。
param([switch]$Online, [ValidateSet('All', 'Page', 'Notice', 'Version', 'NvdLater', 'Series', 'Connectors', 'Unsure')][string]$Part = 'All')
# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# 名前の書き間違いなどを、見過ごさずにエラーにします。
Set-StrictMode -Version 2.0
# -Online を付けたときだけ、実際の取得元につなぎます。付けなければ、何も確かめずに終わります。
# 取得元につながない全テスト（Test-CriticalWatch.ps1）からも、付けずに呼ばれるためです。
if (-not $Online) {
    Write-Output '省略 Test-RealRds（実際の AWS と Oracle につなぐので、手で -Online を付けて動かす）'
    return
}
# テストの道具を読み込みます。Assert.ps1 には、答えが正しいかを見て、違えばテストを失敗で止める道具があります。
. (Join-Path $PSScriptRoot 'Assert.ps1')
# このシステムの部品（src フォルダーのファイル）を、すべて読み込みます。
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
# このシステムの判定を使わずに、知らせるはずの CVE を数える道具を読み込みます。
. (Join-Path $PSScriptRoot 'RealCount.ps1')

# 収集に渡す、通信の処理です。本物の通信の部品で受け取り、AWS のページの中身だけを $script:page に控えます。
# 後で、テストが自分で数えるためです。
# 応答のコードが 304（前から変わっていない）のときは、中身が付いていないので、前の控えを残します。
$script:page = $null
$receive = {
    param($Request)
    $response = & $script:testReceive $Request
    if ([string]$Request['Url'] -clike '*MySQL.Concepts.VersionMgmt.md' -and [int]$response['Status'] -ne 304) { $script:page = [string]$response['Text'] }
    $response
}
# わざと失敗させる回に、上の $receive の代わりに渡す処理です。AWS のページと、Oracle の2026年11月の文書への
# 要求だけを、存在しない URL に向けます。すると、本物の 404 が返ります。ほかの要求は、そのまま受け取ります。
# 向け先を変えた回数を、$script:refused で数えます。本当に2つとも失敗させたことを、後で確かめるためです。
$script:refused = 0
$refuse = {
    param($Request)
    $to = $null
    if ([string]$Request['Url'] -clike '*MySQL.Concepts.VersionMgmt.md') { $to = 'https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/critical-watch-no-such-file.md' }
    if ([string]$Request['Url'] -clike '*cspunov2026csaf.json') { $to = 'https://www.oracle.com/docs/tech/security-alerts/critical-watch-no-such-file.json' }
    if ($to) { $script:refused++; $Request = @{ Url = $to; LimitSeconds = $Request['LimitSeconds']; KeepGzip = $Request['KeepGzip']; IfModifiedSince = $null; IfNoneMatch = $null } }
    & $script:receive $Request
}

function Read-TestPage([string]$Text) {
    # AWS のページの文から、CVE ごとに、直った版の一覧を作ります。このシステムの読み方とは別の、
    # テストの数え方です。
    #
    # ページには、版ごとの説明の前に、<a name="…"></a> という目印があります。目印の名前には、版が入っています。
    # 目印から次の目印の手前までを、その版の説明として切り出し、中にある CVE の番号を拾います。
    # AWS は、ふつうのサポートが終わった系列にも、修正を出し続けています。これを「延長サポートの版」と呼びます。
    # 古い延長サポートの版は、目印の名前に「RDS.」が入っていません。そこで、テストが数えた版と、
    # このシステムの記録の版を比べるときは、どちらからも「RDS.」を除きます。
    #
    # 返す値: 表。見出しは CVE の番号、中身は直った版の一覧
    $found = @{}
    # ページの中の目印を、すべて探します。その後、1つずつ見ていきます。
    $marks = [regex]::Matches($Text, '<a name="([^"]+)"></a>')
    for ($i = 0; $i -lt $marks.Count; $i++) {
        # 版の目印でなければ、とばします。版の目印なら、名前の終わりにある版を取り出します。
        # 例: 「…Supported.Minor.8.4.13.R5」なら 8.4.13.R5
        # 例: 「…extended-support-releases-version-8.0.46-RDS.20261202」なら 8.0.46-20261202
        #     （「RDS.」を除いたもの）
        if ($marks[$i].Groups[1].Value -cnotmatch '(?:Supported\.Minor\.|extended-support-releases-version-)([0-9].*)$') { continue }
        $version = $Matches[1].Replace('RDS.', '')
        # 次の目印の手前までを、この版の説明とします。最後の目印なら、ページの終わりまでです。
        $end = $Text.Length
        if ($i + 1 -lt $marks.Count) { $end = $marks[$i + 1].Index }
        # 説明の中の CVE の番号を拾い、この版を書き加えます。CVE の行は、NVD のページへの
        # リンクになっているので、リンクの終わりの「detail/CVE-2026-12345)」のような所を探します。
        foreach ($hit in [regex]::Matches($Text.Substring($marks[$i].Index, $end - $marks[$i].Index), 'detail/(CVE-[0-9]+-[0-9]+)\)')) {
            $cve = $hit.Groups[1].Value
            if (-not $found.ContainsKey($cve)) { $found[$cve] = [Collections.Generic.List[string]]::new() }
            $found[$cve].Add($version)
        }
    }
    return $found
}

function Join-TestVersions($Versions) {
    # 版の一覧を、比べやすい1つの文にします。例: 「8.4.13.R5、8.4.14」
    # 「RDS.」を除き、決まった順に並べてからつなぎます。並び順や書き方だけの違いを、間違いとして
    # 数えないためです。
    $list = [Collections.Generic.List[string]]::new()
    foreach ($version in $Versions) { $list.Add(([string]$version).Replace('RDS.', '')) }
    $list.Sort([StringComparer]::Ordinal)
    return ($list.ToArray() -join '、')
}

function Read-TestStep($Result, [string]$Kind) {
    # 1回の収集の結果から、指定した取得元の、調査の記録を読んで返します。その収集が、その取得元を
    # 調べていなければ、失敗にします。
    #
    # 受け取る値
    #   Result: 収集の結果。調べた取得元と、その記録の番号が入っている
    #   Kind: 取得元の名前。例: RdsMySQL
    $id = $null
    foreach ($entry in $Result.Steps) { if ([string]$entry.Kind -ceq $Kind) { $id = [string]$entry.RunId } }
    Assert-CWTrue ([bool]$id) ('収集が、' + $Kind + ' の調査を行った。')
    return (Read-CWJsonFile -Path (Join-Path (Get-CWSiteFolder $data $Kind) ($id + '.json'))).Value
}

function Read-TestMessages($Result) {
    # 1回の収集で作った知らせを、読みやすい文の行に直して返します。
    # あわせて、どの知らせも、大きさの上限（25,600バイト）を超えていないことを確かめます。
    # Teams が受け取れる大きさには限りがあり、超えると断られるためです（設計書 5.7）。
    #
    # 返す値: 表。見出しは知らせの番号（ID）、中身は文の行の一覧
    $messages = [ordered]@{}
    foreach ($message in (Get-CWItems (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $Result.JudgementId + '.json'))).Value['Messages'])) {
        $id = [string]$message['Id']
        Assert-CWTrue ([Text.Encoding]::UTF8.GetByteCount([string]$message['Text']) -le 25600) ('大きさの上限を超えない: ' + $id)
        $lines = [Collections.Generic.List[string]]::new()
        # 知らせは、Teams のカードの形で保存してあります。カードの本文から、文だけを順に取り出します。
        foreach ($block in (ConvertFrom-CWJson -Text ([string]$message['Text']))['attachments'][0]['content']['body']) {
            if ($block.ContainsKey('inlines')) { $lines.Add([string]$block['inlines'][0]['text']) }
        }
        $messages[$id] = $lines.ToArray()
    }
    return $messages
}

function Get-TestTold([string]$Version = $script:testVersion) {
    # 今ある記録から、その版の MySQL で知らせるはずのものを、テストが数えます。この後の確かめで、
    # 「正しい答え」として使います。
    #
    # 受け取る値
    #   Version: MySQL の版。指定が無ければ、テストで使う標準の版（tests\RealCount.ps1 の testVersion）
    # 返す値（表）
    #   Products: その版に関係する、すべての CVE。1件ごとに、急ぐ度合い、修正版の有無、関係する名前を持つ
    #   Told: そのうち、知らせるはずのもの。1件ごとに、悪用を確認済み（Kev）、重大（Critical）、
    #     重要（Important）のどれかを持つ

    # Oracle の調査の記録と、控えておいた AWS のページから、関係する CVE を数えます。次に、
    # 悪用が確認された脆弱性の一覧（KEV）も使って、知らせるはずのものを選びます。
    $found = Read-TestMySql (Read-TestSite $data 'OracleMySQL') (Read-TestRdsPage $script:page) $Version
    $kev = [Collections.Generic.HashSet[string]]::new([string[]]@((Read-TestSite $data 'CISAKEV')['Records'].Keys), [StringComparer]::Ordinal)
    return @{ Products = $found; Told = (Get-TestExpected -Products ([ordered]@{ 'MySQL' = $found }) -Kev $kev -Wide @('MySQL')) }
}

function Write-TestSettings([string]$Name, [string]$Version = $script:testVersion, [string[]]$Others = @()) {
    # テスト用の設定ファイルを作り、その場所を返します。ふだん使う config\settings.json の代わりです。
    #
    # 受け取る値
    #   Name: 作るファイルの名前
    #   Version: 設定に書く MySQL の版
    #   Others: MySQL のほかに見張る製品の名前。指定が無ければ、MySQL だけ
    $path = Join-Path $script:root $Name
    $own = New-TestProduct 'MySQL'
    $own['Version'] = $Version
    $products = @(foreach ($other in $Others) { [ordered]@{ Name = $other } }) + @($own)
    Write-CWNewFile -Path $path -Text (ConvertTo-CWJson ([ordered]@{
                Products = $products; Software = @()
                ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
            }))
    return $path
}

function New-TestData([string]$Name) {
    # 1つの部分のために、新しい記録のフォルダーと、設定ファイルを用意します。部分ごとに別のフォルダーなので、
    # 同時に動かしても、記録は混ざりません。
    # 前に取った NVD のスコアの記録を写し、テストの側でも読んでおきます。終わりに、フォルダーの場所を画面に
    # 出します。失敗したときに、残った記録を見て調べられるようにするためです。
    $script:root = New-CWTestFolder $Name
    $script:data = Join-Path $script:root 'data'
    $script:settingsPath = Write-TestSettings 'settings.json'
    Copy-TestNvd $script:data
    Read-TestNvd $script:data
    Write-Output ('記録の場所: ' + $script:root)
}

# ここから、部分 Page です。AWS のページを正しく読めることと、監視の開始で知らせるものが正しいことを確かめます。
if (@('All', 'Page') -ccontains $Part) {
    # (1) AWS のページだけを調べる収集を動かします。最後まで読めたこと（Complete）を確かめます。
    New-TestData 'real-rds-page'
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'RdsMySQL' -Fetch $receive -Echo
    $site = Read-TestStep $result 'RdsMySQL'
    Assert-CWEqual 'Complete' $site['Result'] '(1) 最後まで読めた。'
    # 控えておいたページを、テストの方法で数えます。まず、テストの数え方に、
    # 漏れが無いことを確かめます。ページに出てくる CVE の番号をすべて拾い、その種類の数が、
    # 版ごとに切り分けて数えた CVE の数と同じかを見ます。
    # 100種類より多いことも見ます。ページを読めず、どちらも 0 のまま「同じ」になって、
    # 合格してしまうことを防ぐためです。
    $own = Read-TestPage $script:page
    $all = [Collections.Generic.HashSet[string]]::new()
    foreach ($hit in [regex]::Matches($script:page, 'CVE-[0-9]+-[0-9]+')) { [void]$all.Add($hit.Value) }
    Assert-CWTrue ($all.Count -gt 100) '(1) ページに CVE がある。'
    Assert-CWEqual $all.Count $own.Count '(1) テストの数え方が、ページのどの CVE も落としていない。'
    # 次に、このシステムの記録と比べます。CVE の数が同じで、どの CVE も記録にあり、直った版の一覧も同じことを、
    # 1つずつ確かめます。
    Assert-CWEqual $own.Count $site['Records'].Count '(1) CVE の数が同じ。'
    $pairs = 0
    foreach ($cve in $own.Keys) {
        Assert-CWTrue (Test-CWKey $site['Records'] $cve) ('(1) ' + $cve + ' がある。')
        Assert-CWEqual (Join-TestVersions $own[$cve]) (Join-TestVersions $site['Records'][$cve]['Versions']) ('(1) ' + $cve + ' の直った版が同じ。')
        $pairs += $own[$cve].Count
    }
    Write-Output ('確かめた: (1) CVE ' + $own.Count + ' 種類、版との組 ' + $pairs + ' 個が、すべて同じ')

    # (2) 続けて、もう一度収集します。ページは変わっていないので、「変わっていない」（Same）で終わるはずです。
    $again = Read-TestStep (Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'RdsMySQL' -Fetch $receive -Echo) 'RdsMySQL'
    Assert-CWEqual 'Same' $again['Result'] '(2) 続けての収集は、「変わっていない」で終わる。'
    # 翌日の最初の収集は、取得元の「変わっていない」という答えに頼らず、ページを受け取り直す決まりです
    # （設計書 7.1）。控えを空にし、時計を1日進めて収集します。受け取り直したことと、それでも内容が同じなので
    # 「変わっていない」で終わることを確かめます。
    $script:page = $null
    $tomorrow = Read-TestStep (Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'RdsMySQL' -Fetch $receive -Clock { [DateTimeOffset]::UtcNow.AddDays(1) } -Echo) 'RdsMySQL'
    Assert-CWTrue ([bool]$script:page) '(2) 翌日の最初の収集は、本文を受け取り直す。'
    Assert-CWEqual 'Same' $tomorrow['Result'] '(2) 受け取り直しても、内容は同じ。'
    Write-Output '確かめた: (2) 続けての収集と、翌日の収集'

    # (3) 今度は、設定で使うすべての取得元を調べる収集を動かします。MySQL の監視が始まり、
    #     監視の開始の知らせができるはずです。時計は、上で1日進めたので、ここでも進めたままにします。
    # 知らせの大きさが上限を超えていないことも、Read-TestMessages の中で確かめます。
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $receive -Clock { [DateTimeOffset]::UtcNow.AddDays(1) } -Echo
    Assert-CWTrue $result.Start '(3) MySQL の監視が始まった。'
    [void](Read-TestMessages $result)
    # 監視の開始で数えた CVE が、テストが数えたものと、過不足なく同じことを確かめます。
    $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value
    $expected = Get-TestTold
    Assert-TestSame @($expected.Told.Keys) @($record['Start']['Items'] | ForEach-Object { [string]$_['Key'] }) '(3) 監視の開始で数えるもの。'
    # 1件ずつ、テストの答えと比べます。比べるのは、急ぐ度合い（重大か重要か）、影響するか、更新できるか、
    # などです。悪用を確認済みのものも、すぐに知らせるので、重大に数えます。
    $usable = 0
    $levels = @{ Critical = 0; Important = 0 }
    foreach ($item in $record['Start']['Items']) {
        $cve = [string]$item['Key']
        $level = 'Critical'
        if ($expected.Told[$cve] -ceq 'Important') { $level = 'Important' }
        Assert-CWEqual $level $item['Level'] ('(3) 重さ: ' + $cve)
        $levels[$level]++
        Assert-TestMySqlItem $expected.Products[$cve] $item['Products']['MySQL'] ('(3) ' + $cve)
        if ($expected.Products[$cve].Fix -ceq 'Fixed') { $usable++ }
    }
    # 更新できるものが1件も無ければ、失敗にします。「更新できる」と正しく決められるかを、
    # 確かめたことにならないためです。
    Assert-CWTrue ($usable -gt 0) '(3) 更新できるものがある（確かめが、意味を持つ）。'
    Write-Output ('確かめた: (3) MySQL ' + $script:testVersion + ' に関係する ' + $expected.Products.Count + ' 件のうち、知らせるのは ' + $expected.Told.Count + ' 件（すぐに ' + $levels.Critical + ' 件、定期報告に ' + $levels.Important + ' 件）。更新できるもの ' + $usable + ' 件')
    # AWS のページにだけあって、Oracle の記録に無い CVE を数えます。今の決まりでは知らせないので、
    # 正しいかどうかは決めず、件数と番号を画面に出すだけです（設計書 14章）。
    $oracle = (Read-TestStep $result 'OracleMySQL')['Records']
    $only = [Collections.Generic.List[string]]::new()
    foreach ($cve in $own.Keys) { if (-not (Test-CWKey $oracle $cve)) { $only.Add($cve) } }
    Write-Output ('AWS のページにだけある CVE: ' + $only.Count + ' 件 ' + ($only.ToArray() -join '、'))
}

# ここから、部分 Notice です。AWS のページを取れないときも MySQL の知らせが止まらないことと、
# 取れるようになった後の知らせを確かめます。
if (@('All', 'Notice') -ccontains $Part) {
    # (4) AWS のページと、Oracle の2026年11月の文書への要求を、存在しない URL に向けて収集します。
    #     2つとも失敗させたことを、回数で確かめます。
    New-TestData 'real-rds-notice'
    $first = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $refuse -Echo
    Assert-CWEqual 2 $script:refused '(4) 404 に向けた要求は、2つ。'
    # AWS のページは「取得できず」（Failed）になり、理由は本物の 404 のはずです。それでも、
    # Oracle の勧告で判定が進み、MySQL の監視が始まることを確かめます。
    $failed = Read-TestStep $first 'RdsMySQL'
    Assert-CWEqual 'Failed' $failed['Result'] '(4) AWS のページは、取得できず。'
    Assert-CWTrue (([string]$failed['Failure']).Contains('HTTP 404')) '(4) 理由は、本物の HTTP 404。'
    Assert-CWTrue $first.Start '(4) AWS のページを取れなくても、MySQL の監視が始まる。'
    # 届く文に、次の3つが書いてあることを確かめます。RDS の修正版を取れなかったこと。MySQL の判定は、
    # Oracle の勧告で続けていること。監視の開始に、まだ確かめていない範囲として、RDS の修正版があること。
    $messages = Read-TestMessages $first
    $texts = ($messages.Values | ForEach-Object { $_ }) -join [Environment]::NewLine
    Assert-CWTrue ($texts.Contains('発生  取得元の失敗: RDS の修正版')) '(4) RDS の修正版の失敗を知らせる。'
    Assert-CWTrue ($texts.Contains('MySQL の判定は、Oracle の勧告で続けている')) '(4) 判定が続いていることを書く。'
    Assert-CWTrue ($texts.Contains('RDS の修正版 は取得できず')) '(4) 監視の開始に、確かめていない範囲として書く。'
    Write-Output '確かめた: (4) AWS のページが 404 でも、MySQL の判定は進む'

    # (5) 次は、どちらも受け取れるようにして収集します。11月の文書の CVE は、前の回には無かったものなので、
    #     出来事として届くはずです。
    $second = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $receive -Echo
    Assert-CWTrue ($second.Events -gt 0) '(5) 11月の文書の CVE が、出来事になる。'
    # この回の知らせを読みます。AWS のページを取れるようになったこと（復旧）を、知らせたかも見ておきます。
    $listed = 0
    $resolved = $false
    $messages = Read-TestMessages $second
    foreach ($id in $messages.Keys) { if ($messages[$id] -ccontains '復旧  取得元の失敗: RDS の修正版') { $resolved = $true } }
    # 届いた出来事を、1件ずつ、テストが数えた答えと比べます。
    $expected = Get-TestTold
    foreach ($event in (Get-CWItems (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $second.JudgementId + '.json'))).Value['Events'])) {
        $cve = [string]$event['Key']
        $own = $expected.Products[$cve]
        Assert-TestMySqlItem $own $event['Now']['Products']['MySQL'] ('(5) ' + $cve)
        # AWS のページを初めて読めた回なので、直った版が載っていても、「修正版が出た」とは知らせないはずです。
        # 前から載っていたもので、いつ載ったかが分からないためです（設計書 7.1）。
        foreach ($reason in $event['Reasons']) { Assert-CWTrue ([string]$reason['Name'] -cne 'Fix') ('(5) 初めて読めた回は、修正版が出たとは知らせない: ' + $cve) }
        # サーバー本体の CVE で、更新先の版が AWS のページに無いときは、その理由を1行で書く決まりです
        # （設計書 5.8）。その行を作る部品（Get-CWRdsLine）が、当てはまる CVE のときだけ、
        # 行を返すことを確かめます。
        $line = Get-CWRdsLine -Product $event['Now']['Products']['MySQL'] -Rds @{ Records = @{}; Failed = $false; Version = $script:testVersion }
        Assert-CWEqual ($own.Server -and $own.Fix -cne 'Fixed') ($null -ne $line) ('(5) 更新先の版が無い本体の CVE にだけ、理由の行がある: ' + $cve)
        if ($own.Fix -ceq 'Fixed') { $listed++ }
        # 「更新できるか」の行に、テストが数えた更新先の版が、すべて書いてあることを確かめます。重大なものは、
        # すぐに送る知らせに、その行があるはずです。重要なものは、次の定期報告に載せるので、
        # すぐには送らないはずです。
        $text = Format-CWFixLine -Name 'MySQL' -Product $event['Now']['Products']['MySQL']
        foreach ($version in $own.Packages['MySQL Server']) { Assert-CWTrue ($text.Contains($version)) ('(5) 更新先の版がある: ' + $text) }
        if ([string]$event['Level'] -ceq 'Critical') { Assert-CWTrue ($messages[[string]$event['Id']] -ccontains $text) ('(5) すぐに知らせる知らせに、更新できるかの行がある: ' + $cve) }
        else { Assert-CWTrue (-not $messages.Contains([string]$event['Id'])) ('(5) 重要は、すぐには送らない: ' + $cve) }
        Write-Output ('  ' + $cve + '  ' + $event.Level + '  ' + $text + $(if ($line) { '  ' + $line }))
    }
    # 更新できる出来事が1件も無ければ、失敗にします。版が載ることを、確かめたことにならないためです。
    # AWS のページの失敗が直ったと知らせたことも、ここで確かめます。
    Assert-CWTrue ($listed -gt 0) '(5) 更新できる出来事がある（確かめが、意味を持つ）。'
    Assert-CWTrue $resolved '(5) RDS の修正版の失敗の、復旧を知らせる。'
    Write-Output ('確かめた: (5) 出来事 ' + $second.Events + ' 件のうち、版の載ったもの ' + $listed + ' 件')

    # (6) 続けて、もう一度収集します。取得元も設定も変わっていないので、判定し直さないはずです。同じ材料からは、
    #     同じ答えしか出ないためです（設計書 5.1）。
    $third = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $receive -Echo
    Assert-CWTrue (-not $third.Judged) '(6) 続けて収集すると、判定し直さない。'
    Assert-CWEqual 'Same' ((Read-TestStep $third 'RdsMySQL')['Result']) '(6) AWS のページは、変わっていない。'
    Write-Output '確かめた: (6) 続けての収集'
}
# ここから、部分 Version です。(7) 設定に書いた MySQL の版を変えたときに、新しい版で初めて
# 関係ありになったものだけが届くことを確かめます。RDS を更新した後に、設定の版を書き直すときの動きです。
if (@('All', 'Version') -ccontains $Part) {
    New-TestData 'real-rds-version'
    # 初めに、標準の版で収集しておきます。そこから、版を順に変えて、そのたびに収集します。
    # ふつうの版（8.4.7 など）、RDS の修正版（R の付くもの）、延長サポートの版（-RDS. と日付の付くもの）
    # を混ぜてあります。Oracle が勧告に書かなくなった 8.0 系と 5.7 系も入れてあります。
    [void](Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $receive -Echo)
    $before = $script:testVersion
    foreach ($version in @('8.0.44', '8.0.46-RDS.20260908', '8.4.7', '8.0.46-RDS.20261202', '5.7.44-RDS.20260902', '8.4.13', '8.4.13.R5')) {
        # 前の版で知らせるはずのもの（$was）と、新しい版で知らせるはずのもの（$now）を、テストが数えます。
        $was = Get-TestTold $before
        $now = Get-TestTold $version
        # この回に届くはずのものを選びます。前の版にも関係していた CVE は、もう知らせてあるので、除きます。
        # ただし、前の版では影響するかを確かめられず、新しい版では影響すると分かった CVE は、
        # もう一度知らせます。逆のときも同じです。
        $added = @($now.Told.Keys | Where-Object { -not $was.Products.ContainsKey($_) -or $now.Products[$_].Server -ne $was.Products[$_].Server })
        $unsure = @($added | Where-Object { $now.Products[$_].Fix -ceq 'Unsure' }).Count
        # 設定の版を変えて収集します。監視の開始で知らせたものが、上で選んだものと、過不足なく同じことを
        # 確かめます。影響するかと更新できるかも、1件ずつ比べます。
        # 脆弱性の情報が変わったのではなく、見張る範囲が変わっただけなので、出来事は1件も作らないはずです。
        $result = Invoke-CWCollection -DataDirectory $data -SettingsPath (Write-TestSettings ('to-' + $version + '.json') $version) -Fetch $receive -Echo
        $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value
        Assert-CWTrue ($null -ne $record['Start']) ('(7) 版を変えると、監視の開始を知らせる: ' + $version)
        Assert-TestSame $added @((Get-CWItems $record['Start']['Items']) | ForEach-Object { [string]$_['Key'] }) ('(7) 新しい版で、初めて関係ありになったもの: ' + $version)
        foreach ($item in (Get-CWItems $record['Start']['Items'])) { Assert-TestMySqlItem $now.Products[[string]$item['Key']] $item['Products']['MySQL'] ('(7) ' + $version + ' の ' + $item.Key) }
        Assert-CWEqual 0 (Get-CWItems $record['Events']).Count ('(7) 版を変えただけで、出来事を作らない: ' + $version)
        # 知らせの見出しに、どの版からどの版に変えたかが書いてあることを確かめます。
        $text = 'MySQL の版を、' + $before + ' から ' + $version + ' に変えた'
        Assert-CWTrue (([string]@($record['Messages'] | Where-Object { $_['Kind'] -ceq 'Start' })[0]['Text']).Contains($text)) ('(7) 見出しに「' + $text + '」がある。')
        Write-Output ('確かめた: (7) ' + $text + '。知らせるもの ' + $was.Told.Count + ' 件から ' + $now.Told.Count + ' 件。監視の開始に ' + $added.Count + ' 件（うち、影響するかは確かめられないもの ' + $unsure + ' 件）')
        $before = $version
    }
}
# ここから、部分 Connectors です。(10) MySQL の接続部品は、設定に書いたものだけを、書いた版と比べて
# 知らせることを確かめます。書いていない部品は、使っていないものとする決まりです（設計書 5.1）。
if (@('All', 'Connectors') -ccontains $Part) {
    New-TestData 'real-rds-connectors'
    # 前の回に数えた答え（$was）と、前の回の設定（$before）を、覚えておく場所です。
    $was = $null
    $before = [ordered]@{}
    $count = 0
    # 設定を、次の5つの形に順に変えながら収集します。Set は設定に書く部品と版、Has は知らせの
    # 見出しにあるはずの文です。
    # 1. 接続部品を書かない。
    # 2. Connector/J 9.1.0 を加える。
    # 3. Connector/J の版を 8.0.33 に変え、Connector/ODBC 9.1.0 を加える。
    # 4. Connector/J の版を、8.0.33 と 9.7.1 の2つにする。
    # 5. Connector/J の 8.0.33 と、Connector/ODBC を外す。外しただけなので、何も届かないはず。
    foreach ($step in @(
            @{ Set = [ordered]@{}; Has = @() }
            @{ Set = [ordered]@{ 'Connector/J' = '9.1.0' }; Has = @('MySQL の接続部品に、Connector/J 9.1.0 を加えた') }
            @{ Set = [ordered]@{ 'Connector/J' = '8.0.33'; 'Connector/ODBC' = '9.1.0' }; Has = @('MySQL の Connector/J の版を、9.1.0 から 8.0.33 に変えた', 'MySQL の接続部品に、Connector/ODBC 9.1.0 を加えた') }
            @{ Set = [ordered]@{ 'Connector/J' = @('8.0.33', '9.7.1'); 'Connector/ODBC' = '9.1.0' }; Has = @('MySQL の Connector/J の版を、8.0.33 から 8.0.33、9.7.1 に変えた') }
            @{ Set = [ordered]@{ 'Connector/J' = '9.7.1' }; Has = @() }
        )) {
        # この回の設定ファイルを作って収集し、テストも、同じ設定で数え直します。$shown は、今の設定を、
        # 画面に出すために短く書いたものです。例: 「Connector/J 8.0.33、Connector/ODBC 9.1.0」
        $count++
        $script:testConnectors = $step.Set
        $shown = @(foreach ($name in $step.Set.Keys) { foreach ($text in @($step.Set[$name])) { $name + ' ' + $text } }) -join '、'
        if (-not $shown) { $shown = '書かない' }
        $result = Invoke-CWCollection -DataDirectory $data -SettingsPath (Write-TestSettings ('connectors-' + $count + '.json')) -Fetch $receive -Echo
        $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value
        $now = Get-TestTold
        # 知らせるはずのもののうち、この回に新しく届くものを選びます。初めの回は、すべてです。2回目からは、
        # 新しく書いた版に関係するものです。
        # ただし、版を入れ替えたときに、外した版でも同じ状態（影響あり、または確かめられない）だったものは、
        # もう知らせてあるので除きます。
        $new = @(foreach ($cve in $now.Told.Keys) {
                $fresh = $null -eq $was
                foreach ($name in $step.Set.Keys) {
                    # 前の回に書いていた版（$old）と、そのうち、この回に外した版（$gone）を調べます。
                    $old = @($before[$name] | Where-Object { $_ })
                    $gone = @($old | Where-Object { @($step.Set[$name]) -cnotcontains $_ })
                    foreach ($text in @($step.Set[$name])) {
                        # この回に書いた版を、1つずつ見ます。この CVE がその版に関係しないか、
                        # その版が前の回からあれば、とばします。
                        $state = [string]$now.Products[$cve].Names[$name + ' ' + $text]
                        if (-not $state -or $old -ccontains $text) { continue }
                        # 外した版で、もう同じ状態だと知らせてあるかを見ます。そうでなければ、
                        # 新しく届くものに数えます。
                        $told = $false
                        foreach ($other in $gone) { if ($was.Products.ContainsKey($cve) -and [string]$was.Products[$cve].Names[$name + ' ' + $other] -ceq $state) { $told = $true } }
                        if (-not $told) { $fresh = $true }
                    }
                }
                if ($fresh) { $cve }
            })
        # 設定を変えただけなので、出来事は1件も作らないはずです。
        Assert-CWEqual 0 (Get-CWItems $record['Events']).Count ('(10) 設定を変えただけで、出来事を作らない: ' + $shown)
        $started = @($record['Messages'] | Where-Object { $_['Kind'] -ceq 'Start' })
        # 部品を外しただけの回は、監視の開始も届かず、新しく届くものも0件のはずです。
        if ($null -ne $was -and $step.Has.Count -eq 0) {
            Assert-CWTrue ($null -eq $record['Start'] -and $started.Count -eq 0 -and $new.Count -eq 0) ('(10) 外しただけの回は、何も知らせない: ' + $shown)
            Write-Output ('確かめた: (10) 接続部品を ' + $shown + ' だけにした。知らせるものは ' + $was.Told.Count + ' 件から ' + $now.Told.Count + ' 件に減り、何も届かない')
        }
        else {
            # ほかの回は、監視の開始が届くはずです。知らせたものが、上で選んだものと過不足なく同じで、見出しに、
            # 加えた部品と変えた版が書いてあることを確かめます。
            $items = Get-CWItems $record['Start']['Items']
            Assert-TestSame $new @($items | ForEach-Object { [string]$_['Key'] }) ('(10) 監視の開始で知らせるもの: ' + $shown)
            $lines = Read-TestLines $started
            foreach ($text in $step.Has) { Assert-CWTrue ($lines[0].Contains($text)) ('(10) 見出しに「' + $text + '」がある: ' + $lines[0]) }
            # 1件ずつ、影響するかと、更新できるかを、テストの答えと比べます。接続部品の名前で知らせるものは、
            # 「影響あり」と「影響するかは確かめられない」に分けて、件数を数えておきます。
            # 重大なものは、Teams の文にすべての名前が載る決まりなので、載っているはずの中身を、
            # $wanted に集めておきます。
            $wanted = [Collections.Generic.List[string]]::new()
            $sure = 0
            $unsure = 0
            foreach ($item in $items) {
                $cve = [string]$item['Key']
                $own = $now.Products[$cve]
                Assert-TestMySqlItem $own $item['Products']['MySQL'] ('(10) ' + $shown + ' の ' + $cve)
                foreach ($name in $own.Names.Keys) {
                    if ($name.StartsWith('Connector')) { if ($own.Names[$name] -ceq 'Sure') { $sure++ } else { $unsure++ } }
                    if ([string]$item['Level'] -ceq 'Critical') { $wanted.Add('MySQL|' + $name + '|' + (Get-TestMySqlLabel $own $name) + '|' + $cve) }
                }
            }
            # Teams の文には、部品の名前ごとに、CVE を並べた行があります。その行を読み取り、
            # $wanted に集めたものと、過不足なく同じことを確かめます。
            Assert-TestSame $wanted.ToArray() (Read-TestPackages $lines) ('(10) すぐに知らせるものの、名前ごとの行: ' + $shown)
            # 接続部品を書いていない初めの回は、接続部品の知らせが1件も無いはずです。書いた回は、
            # 1件も無ければ失敗にします。正しく知らせるかを、確かめたことにならないためです。
            if ($null -eq $was) { Assert-CWEqual 0 ($sure + $unsure) '(10) 書いていない接続部品は、知らせない。' }
            else { Assert-CWTrue ($sure + $unsure -gt 0) ('(10) 接続部品で知らせるものがある（確かめが、意味を持つ）: ' + $shown) }
            # 届く文のうち、接続部品の行を3つまで画面に出します。人が読んで、おかしな所が無いかを見るためです。
            foreach ($line in ($lines | Where-Object { $_.StartsWith('Connector') } | Select-Object -First 3)) { Write-Output ('  ' + $line) }
            Write-Output ('確かめた: (10) 接続部品 ' + $shown + '。監視の開始に ' + $new.Count + ' 件。接続部品の名前で、影響あり ' + $sure + ' 件、影響するかは確かめられない ' + $unsure + ' 件')
        }
        # この回の答えと設定を覚えておき、次の回で比べるのに使います。
        $was = $now
        $before = $step.Set
    }
    # 接続部品の設定を、何も書いていない状態に戻します。続けて動く、ほかの部分に影響させないためです。
    $script:testConnectors = [ordered]@{}
}
# ここから、部分 Unsure です。(11) 使っている版に影響するかを、公開元が書いていない CVE が、
# 「影響するかは確かめられない」と書かれて届くことを確かめます。Oracle は、サポートの終わった系列や、
# 古い接続部品に影響するかを、勧告に書かなくなります。書いていないことを「影響が無い」と読むと、
# 危険なものを見逃します。
if (@('All', 'Unsure') -ccontains $Part) {
    # MySQL の 8.0 系の版と、Connector/J 9.1.0 を使っている、という設定にします。
    $version = '8.0.46-RDS.20261202'
    $script:testConnectors = [ordered]@{ 'Connector/J' = '9.1.0' }
    New-TestData 'real-rds-unsure'
    $path = Write-TestSettings 'unsure.json' $version
    # 初めの回は、Oracle の2026年10月の文書への要求だけを、存在しない URL に向けます。
    # 次の回にその文書を受け取ると、載っている CVE が、後から加わったことになります。
    $hide = {
        param($Request)
        if ([string]$Request['Url'] -clike '*cpuoct2026csaf.json') { $Request = @{ Url = 'https://www.oracle.com/docs/tech/security-alerts/critical-watch-no-such-file.json'; LimitSeconds = $Request['LimitSeconds']; KeepGzip = $Request['KeepGzip']; IfModifiedSince = $null; IfNoneMatch = $null } }
        & $script:receive $Request
    }
    # 初めの回の監視の開始で知らせるものが、10月の文書が無い状態でテストが数えたものと、同じことを確かめます。
    $first = Invoke-CWCollection -DataDirectory $data -SettingsPath $path -Fetch $hide -Echo
    $was = Get-TestTold $version
    $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $first.JudgementId + '.json'))).Value
    Assert-TestSame @($was.Told.Keys) @((Get-CWItems $record['Start']['Items']) | ForEach-Object { [string]$_['Key'] }) '(11) 初めの回に、監視の開始で知らせるもの。'
    # 次の回は、10月の文書も受け取ります。新しく加わったものが、過不足なく出来事になることを確かめます。
    $second = Invoke-CWCollection -DataDirectory $data -SettingsPath $path -Fetch $receive -Echo
    $now = Get-TestTold $version
    $added = @($now.Told.Keys | Where-Object { -not $was.Told.ContainsKey($_) })
    $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $second.JudgementId + '.json'))).Value
    Assert-TestSame $added @((Get-CWItems $record['Events']) | ForEach-Object { [string]$_['Key'] }) '(11) 10月の文書で加わったものが、出来事になる。'
    # 文を確かめる準備をします。$messages は、この回にすぐ送る知らせです。$report は、定期報告の文です。
    # 定期報告は、日付が変わった最初の収集が作るので、時計を1日進めて、もう一度収集します。
    $messages = Read-TestMessages $second
    $report = Read-TestLines @((Read-CWJsonFile -Path (Join-Path $data ('judgements\' + (Invoke-CWCollection -DataDirectory $data -SettingsPath $path -Fetch $receive -Clock { [DateTimeOffset]::UtcNow.AddDays(1) } -Echo).JudgementId + '.json'))).Value['Messages'] | Where-Object { $_['Kind'] -ceq 'Report' })
    # 知らせに書いてあるはずの、確かめられない理由の文です。Server はサーバー本体、
    # Connector は接続部品の理由です。
    $why = @{ Server = 'Oracle は、サポートの終わった 8.0 系に影響するかを、勧告に書いていない。AWS が 8.0 系で直せば、もう一度知らせる'; Connector = 'Oracle は、Connector/J 9.1.0 より新しい版だけを、勧告に書いている。9.1.0 に影響しないとは限らない' }
    $levels = @{ Critical = 0; Important = 0 }
    # 出来事を1件ずつ、テストの答えと比べます。この後の文の確かめは、「影響するかは確かめられない」
    # もの（Unsure）だけに行います。
    foreach ($event in (Get-CWItems $record['Events'])) {
        $cve = [string]$event['Key']
        $own = $now.Products[$cve]
        Assert-TestMySqlItem $own $event['Now']['Products']['MySQL'] ('(11) ' + $cve)
        if ($own.Fix -cne 'Unsure') { continue }
        $levels[[string]$event['Level']]++
        $names = @($own.Names.Keys) -join '、'
        # 重大なものは、すぐに送る知らせの文を見ます。「影響するかは確かめられない」と、その理由が書いてあり、
        # 製品の行に「影響あり」とは書いていないことを確かめます。
        if ([string]$event['Level'] -ceq 'Critical') {
            $lines = $messages[[string]$event['Id']]
            Assert-CWTrue ($lines -ccontains ('MySQL: 影響するかは確かめられない（' + $names + '）')) ('(11) 知らせに、確かめられないことを書く: ' + $cve)
            Assert-CWTrue (@($lines | Where-Object { $_.StartsWith('MySQL: 影響するかは確かめられない。') }).Count -eq 1) ('(11) 製品の行に、影響ありとは書かない: ' + $cve)
            foreach ($name in $own.Names.Keys) { $kind = 'Connector'; if ($name.StartsWith('MySQL Server')) { $kind = 'Server' }; Assert-CWTrue ($lines -ccontains $why[$kind]) ('(11) 理由の行がある: ' + $cve + ' ' + $name) }
            foreach ($line in $lines) { Write-Output ('  ' + $line) }
        }
        else {
            # 重要なものは、定期報告の文を見ます。その CVE の行が1つだけあり、製品の名前と「影響するかは
            # 確かめられない」が書いてあることを確かめます。
            # 「調査中」と書いていないことも見ます。調査中は、公開元が調べている途中という意味で、
            # 公開元が何も書いていないこととは違うためです。
            $line = @($report | Where-Object { $_.StartsWith($cve + '  ') })
            Assert-CWTrue ($line.Count -eq 1 -and $line[0].Contains('MySQL（' + $names + '）') -and $line[0].Contains('影響するかは確かめられない') -and -not $line[0].Contains('調査中')) ('(11) 定期報告の行: ' + ($line -join ' / '))
            Write-Output ('  ' + $line[0])
        }
    }
    # 重大なものと重要なものの、どちらかが1件も無ければ、失敗にします。片方の文を、
    # 確かめたことにならないためです。
    Assert-CWTrue ($levels.Critical -gt 0 -and $levels.Important -gt 0) '(11) 影響するかを確かめられない出来事が、重大にも重要にもある（確かめが、意味を持つ）。'
    # 接続部品の設定を、何も書いていない状態に戻します。
    $script:testConnectors = [ordered]@{}
    Write-Output ('確かめた: (11) 後から公開された ' + $added.Count + ' 件のうち、影響するかを確かめられないもの ' + ($levels.Critical + $levels.Important) + ' 件が、そう書いて届いた')
}
# ここから、部分 Series です。(9) Oracle は、新しい勧告に 8.0 系を書かなくなりました。そこで、
# 8.0 系のことが書いていない CVE は、8.0 系に関係するかを、AWS のページで決めます（設計書 7.1）。そのページを、
# 初めの回に読めず、次の回に読めたときに、ページから分かったものが届くことを確かめます。
# RHEL 8 も見張る設定にします。同じ CVE を、RHEL 8 の分として先に知らせていても、MySQL の分を「もう知らせた」
# として落とさないことを見るためです。
if (@('All', 'Series') -ccontains $Part) {
    New-TestData 'real-rds-series'
    $version = '8.0.46-RDS.20260908'
    $path = Write-TestSettings 'series.json' $version @('RHEL 8')
    # 初めの回は、AWS のページへの要求だけを、存在しない URL に向けます。
    $closed = {
        param($Request)
        if ([string]$Request['Url'] -clike '*MySQL.Concepts.VersionMgmt.md') { $Request = @{ Url = 'https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/critical-watch-no-such-file.md'; LimitSeconds = $Request['LimitSeconds']; KeepGzip = $Request['KeepGzip']; IfModifiedSince = $null; IfNoneMatch = $null } }
        & $script:receive $Request
    }
    # AWS のページは「取得できず」になるはずです。失敗の知らせに、Oracle が書かない系列は、
    # この間は確かめられないと書いてあることを確かめます。
    $first = Invoke-CWCollection -DataDirectory $data -SettingsPath $path -Fetch $closed -Echo
    Assert-CWEqual 'Failed' ((Read-TestStep $first 'RdsMySQL')['Result']) '(9) AWS のページは、取得できず。'
    Assert-CWTrue ((@(Read-TestMessages $first | ForEach-Object { $_.Values } | ForEach-Object { $_ }) -join [Environment]::NewLine).Contains('Oracle が勧告に書かない系列（8.0 など）は、この間、確かめられない')) '(9) 確かめられない系列があることを、失敗の知らせに書く。'
    # AWS のページが無い状態で、MySQL に関係するもの（$none）を、テストが数えます。次に、
    # この回に知らせたすべての CVE（$early）と、そのうち、MySQL の分として知らせたもの（$own）を覚えておきます。
    $none = Read-TestMySql (Read-TestSite $data 'OracleMySQL') $null $version
    $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $first.JudgementId + '.json'))).Value
    $early = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $own = [Collections.Generic.List[string]]::new()
    foreach ($item in $record['Start']['Items']) { [void]$early.Add([string]$item['Key']); if (Test-CWKey $item['Products'] 'MySQL') { $own.Add([string]$item['Key']) } }

    # 次の回は、AWS のページも受け取ります。MySQL に関係するもの（$all）と、RHEL 8 と合わせて知らせるはずのもの
    # （$told）を、テストが数え直します。
    $second = Invoke-CWCollection -DataDirectory $data -SettingsPath $path -Fetch $receive -Echo
    $all = Read-TestMySql (Read-TestSite $data 'OracleMySQL') (Read-TestRdsPage $script:page) $version
    $kev = [Collections.Generic.HashSet[string]]::new([string[]]@((Read-TestSite $data 'CISAKEV')['Records'].Keys), [StringComparer]::Ordinal)
    $told = Get-TestExpected -Products ([ordered]@{ 'RHEL 8' = (Read-TestRecords (Read-TestSite $data 'RedHat')); 'MySQL' = $all }) -Kev $kev -Wide @('RHEL 8', 'MySQL')
    # 初めの回に MySQL の分として知らせたものが、テストが数えたものと同じことを確かめます。
    Assert-TestSame @($none.Keys | Where-Object { $told.ContainsKey($_) }) $own.ToArray() '(9) ページを読めない間に、MySQL の分として知らせるもの。'
    # AWS のページで初めて関係ありと分かったもの（$added）を選びます。その中には、RHEL 8 の分として先に
    # 知らせていたものと、この回に初めて知らせるものがあるはずです。どちらかが1件も無ければ、
    # 両方の動きを確かめられないので、失敗にします。
    $added = @($all.Keys | Where-Object { $told.ContainsKey($_) -and -not $none.ContainsKey($_) })
    $both = @($added | Where-Object { $early.Contains($_) }).Count
    Assert-CWTrue ($both -gt 0 -and $both -lt $added.Count) '(9) RHEL 8 の分として先に知らせたものも、初めて知らせるものもある（確かめが、意味を持つ）。'
    # この回の監視の開始で知らせたものが、$added と過不足なく同じことを確かめます。影響するかと、
    # 更新できるかも、1件ずつ比べます。
    $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $second.JudgementId + '.json'))).Value
    $items = @()
    if ($null -ne $record['Start']) { $items = Get-CWItems $record['Start']['Items'] }
    Assert-TestSame $added @($items | ForEach-Object { [string]$_['Key'] }) '(9) ページから、関係ありと分かったもの。'
    foreach ($item in $items) { Assert-TestMySqlItem $all[[string]$item['Key']] $item['Products']['MySQL'] ('(9) ' + $item.Key) }
    # AWS のページを初めて読めただけなので、出来事は作らないはずです。見出しには、初めて読めたという理由が
    # 書いてあるはずです。
    Assert-CWEqual 0 (Get-CWItems $record['Events']).Count '(9) 初めて読めただけで、出来事を作らない。'
    Assert-CWTrue (([string]@($record['Messages'] | Where-Object { $_['Kind'] -ceq 'Start' })[0]['Text']).Contains('RDS で直った版を、初めて読めた')) '(9) 見出しに、理由がある。'
    Write-Output ('確かめた: (9) ' + $version + ' で、AWS のページから関係ありと分かった ' + $added.Count + ' 件（うち、RHEL 8 の分として先に知らせていたもの ' + $both + ' 件）を、監視の開始で知らせる')

    # 続けて、もう一度収集します。何も変わっていないので、判定し直さないはずです。
    $third = Invoke-CWCollection -DataDirectory $data -SettingsPath $path -Fetch $receive -Echo
    Assert-CWTrue (-not $third.Judged) '(9) 続けて収集すると、判定し直さない。'
}
# ここから、部分 NvdLater です。(8) 初めの回に NVD につながらず、スコアを取れなかったときの動きを確かめます。
# 次の回に取れると、そのスコアで新しく当たったものと、重大になったものが、監視の開始で届くはずです。
if (@('All', 'NvdLater') -ccontains $Part) {
    # 記録のフォルダーと設定を用意します。ほかの部分で使う New-TestData は、NVD のスコアの記録も写すので、
    # ここでは使いません。初めの回を、スコアがまだ1つも無い状態から始めるためです。
    $script:root = New-CWTestFolder 'real-rds-nvd'
    $script:data = Join-Path $script:root 'data'
    $script:settingsPath = Write-TestSettings 'settings.json'
    Write-Output ('記録の場所: ' + $script:root)
    # テストの数え方も、NVD のスコアが無い状態にします。ほかの部分を先に動かしていると、
    # 前に読んだスコアが残っているためです。
    # testQuiet は、NVD の API への要求に、控えておいた「0件」の応答を使うかの印です。初めの回では使いません。
    # 後で記録を写すと、使うようになります。
    $script:testNvd = @{}
    $script:testQuiet = $false
    # NVD のファイルへの要求だけを、つながらない宛先に向けます。宛先は、この PC 自身（127.0.0.1）の、
    # ふつうは何も使っていない通信の番号（ポート）です。
    $cut = {
        param($Request)
        if ([string]$Request['Url'] -clike 'https://nvd.nist.gov/*') { $Request['Url'] = 'https://127.0.0.1:9/none' }
        & $receive $Request
    }
    # 時計を2日戻して収集します。この後で写す NVD の記録より、前の時刻に失敗したことにするためです。
    # 失敗のほうが後の時刻だと、次の回は、NVD のすべてを取り直してしまいます。写す記録が2日より
    # 古いときも、そうなります。
    $first = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $cut -Clock { [DateTimeOffset]::UtcNow.AddDays(-2) } -Echo
    # NVD のスコアは「取得できず」になるはずです。その間は、Oracle が付けた値だけで決めます。
    # 監視の開始で知らせたものが、テストが Oracle の値だけで数えたものと同じことを確かめます。
    Assert-CWEqual 'Failed' ((Read-TestStep $first 'NVDScore')['Result']) '(8) NVD のスコアは、取得できず。'
    $was = (Get-TestTold).Told
    $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $first.JudgementId + '.json'))).Value
    Assert-TestSame ([string[]]@($was.Keys)) @((Get-CWItems $record['Start']['Items']) | ForEach-Object { [string]$_['Key'] }) '(8) 取れない間は、Oracle の値だけで決める。'
    # 前に取った NVD のスコアの記録を写してから、もう一度収集します。これが、スコアを初めて取れた回になります。
    # テストも、スコアを加えて数え直します。
    Copy-TestNvd $data
    Read-TestNvd $data
    $second = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $receive -Echo
    $now = (Get-TestTold).Told
    $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $second.JudgementId + '.json'))).Value
    # 新しく当たったものと、急ぐ度合いが変わったもの（重要から重大など）を選びます。
    # 1件も無ければ、失敗にします。
    $added = @($now.Keys | Where-Object { -not $was.ContainsKey($_) -or [string]$was[$_] -cne [string]$now[$_] })
    Assert-CWTrue ($added.Count -gt 0) '(8) NVD の値で変わったものがある（確かめが、意味を持つ）。'
    # 監視の開始で知らせたものが、上で選んだものと過不足なく同じことを確かめます。スコアを初めて
    # 取れただけなので、出来事は作らないはずです。
    Assert-TestSame $added @((Get-CWItems $record['Start']['Items']) | ForEach-Object { [string]$_['Key'] }) '(8) 初めて取れた回に、新しく当たったものと、重大になったものを、監視の開始で知らせる。'
    Assert-CWEqual 0 (Get-CWItems $record['Events']).Count '(8) 初めて取れただけで、出来事を作らない。'
    Write-Output ('確かめた: (8) NVD のスコアが後から取れた。知らせるもの ' + $was.Count + ' 件から ' + $now.Count + ' 件。監視の開始に ' + $added.Count + ' 件')
}
# ここまで、どの確かめでも止まらなければ、合格です。
Write-Output ('合格 Test-RealRds（PowerShell ' + $PSVersionTable.PSVersion + '）: 動かした部分は ' + $Part)
