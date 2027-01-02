#Requires -Version 5.1
# 脆弱性の修正が「更新済み」かどうかを、正しく決めているかを確かめるテストです。実際の取得元から受け取った
# データと、本物のサーバーの一覧を使います。「サーバーの一覧」は、サーバーに入っているものを書き出した
# ファイルです。取り方は docs/server-list.md にあります。
#
# このシステムは、更新済みのものを知らせません。更新済みとするのは、すべてのサーバーに修正版以上の版が
# 入っていて、その後に再起動していると、確かめられたときだけです。
# ここを間違えて、まだ直していないものを更新済みとすると、要る更新に、だれも気づけません。反対に、
# 直したものを更新済みとしなければ、済んだことの知らせが残り続け、本当に要る更新が見えにくくなります。
#
# 大事な考え方は、このシステムの答えを、別の道具の答えと比べることです。同じプログラムで2回調べても、
# 同じ間違いの答えが2つ並ぶだけで、間違いに気づけないためです。比べる相手は、次の2つです。どちらの答えも、
# サーバーの一覧の隣のファイルにあります。
# - rpm（パッケージを管理する、OS の命令）: 2つの版のうち、どちらが新しいか
# - dnf（パッケージを入れる、OS の命令）: Amazon Linux 2023 の勧告ごとに、その修正が入っているか
# 知らせるはずのものは、dnf の答えから、テストが自分で数えます。このシステムの判定のプログラム
# （src\InstalledList.ps1 や src\Judge.ps1 など）は使いません。数えるための道具は、
# tests\RealCount.ps1 にあります。
# RHEL 8 の答えは、このテストとは別に、Red Hat の公式の判定データ（OVAL）と比べました。その結果は、
# 設計書 15章の実験 AQ にあります。
#
# 先に、次の3つのテストを動かしておきます。その結果を、このテストが使うためです。無ければ、
# 確かめずに失敗にします。
# - tests\Test-RealInstalledList.ps1: 公開されているコンテナーの中で、サーバーで動かすのと同じ命令を動かして
#   取った、サーバーの一覧
# - tests\Test-RealNvdScore.ps1: NVD のスコアの、調査の記録
# - tests\Test-RealAlasVex.ps1: Amazon Linux の VEX（修正版がまだ無い脆弱性の文書）の、調査の記録
# サーバーの一覧は、RHEL 8 と Amazon Linux 2023 に、次の3種類ずつあります。
# - 最新（rhel-0、amazon-0）: いちばん新しいコンテナーのもの
# - 古い（rhelold-0、amazonold-0）: 古いコンテナーのもの
# - 一部だけ更新（rhelold-1、amazonold-1）: 古いコンテナーで、openssl だけを更新した後のもの
# 「最新」と「古い」の一覧は、サーバーが起動した時刻を、一覧を取った時刻のすぐ後に書き換えて使います。
# コンテナーは、たった今パッケージを入れたばかりです。そのままでは、起動より後に入れたことになり、
# 入れたものがどれも「再起動が要る」になるためです。「一部だけ更新」の一覧は、(5) で「再起動が要る」
# を確かめるので、書き換えません。
#
# 確かめることは、次の7つです。番号は、画面に出る文の番号と同じです。動かす順に並べています。
# (1) 版の比べ方が、本物の rpm の答えと同じになります。
# (3) 最新のサーバーだけで収集すると、監視の開始に載る Amazon Linux 2023 のものが、テストの数えたものと
#     同じになります。監視の開始は、見張り始めたときや、見張る範囲が広がったときに、もう問題になっているものを、
#     まとめて知らせることです。更新済みのものは、知らせずに、記録に残します。
# (2) Amazon Linux 2023 の勧告を1つずつ調べた答えが、dnf の答えと合います。dnf が「入っていない」と言うものを、
#     更新済みとはしません。
# (4) 古いサーバーが加わると、更新済みでなくなったものだけが、監視の開始で届きます。
#     最新のサーバーだけに戻すと、何も届きません。
# (5) 更新した後に再起動していないパッケージは、「再起動が要る」と書いて知らせます。
#     更新が要るものとは、分けて書きます。
# (6) 動いている kernel（OS の中心のプログラム）が古ければ「再起動が要る」とし、どれが動いているか
#     分からなければ、更新済みとしません。コンテナーの中では kernel が動かないので、
#     実際にある版の kernel の行を、テストが一覧に加えます。動いている kernel の版も、テストが書き換えます。
#     本当の再起動は、していません。
#     Amazon Linux 2023 の kernel は、2025年7月に、エポック（版より先に比べる数）が 0 から 1 に変わりました。
#     その前に出た勧告のものも、更新済みと分かります。
# (7) 定期報告（1日に1回の、まとめの知らせ）に、更新済みなので知らせていないものの件数が出ます。
# 1つでも違えば、その場でエラーとして止まります。最後まで進めば「合格」と表示します。Teams には送りません。
#
# 動かし方: tests\Test-RealUpdated.ps1 -Online
# 約20分かかります。後ろに -ListFolder を付けると、本物のサーバーの一覧があるフォルダーを指定できます（上の
# 1つ目のテストが作る、wsl という名前のもの）。付けなければ、いちばん新しいものを使います。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 5.5、7.4 の「更新済みの判定」と、11章にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。
param([switch]$Online, [string]$ListFolder)
# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# 名前の書き間違いなどを、見過ごさずにエラーにします。
Set-StrictMode -Version 2.0
# -Online を付けたときだけ、実際の取得元につなぎます。付けなければ、何も確かめずに終わります。
# 取得元につながない全テスト（Test-CriticalWatch.ps1）からも、付けずに呼ばれるためです。
if (-not $Online) {
    Write-Output '省略 Test-RealUpdated（実際の取得元につなぐので、手で -Online を付けて動かす）'
    return
}
# テストの道具を読み込みます。Assert.ps1 には、答えが正しいかを見て、違えばテストを失敗で止める道具があります。
. (Join-Path $PSScriptRoot 'Assert.ps1')
# このシステムの部品（src フォルダーのファイル）を、すべて読み込みます。
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
# このシステムの判定を使わずに、知らせるはずの CVE を数える道具を読み込みます。
. (Join-Path $PSScriptRoot 'RealCount.ps1')

# 本物のサーバーの一覧があるフォルダーを決めます。-ListFolder を付けずに動かしたときは、
# tests\Test-RealInstalledList.ps1 が残したもののうち、いちばん新しいものを使います。探す目印の amazonold-1.open
# は、古い Amazon Linux 2023 の一覧を取り終えると、最後にできるファイルです。
# 1つも無ければ、先に動かすテストの名前を出して、ここで止めます。
$made = @(Get-ChildItem -Path (Join-Path ([IO.Path]::GetTempPath()) 'CriticalWatchTests\*-real-installed-*\wsl\amazonold-1.open') -File | Sort-Object LastWriteTime -Descending | ForEach-Object { $_.DirectoryName })
if (-not $ListFolder -and $made.Count -gt 0) { $ListFolder = $made[0] }
Assert-CWTrue ([bool]$ListFolder) '本物の一覧がある（無ければ、tests\Test-RealInstalledList.ps1 -Online を先に動かす）。'

# 受け取った応答（取得元から返ってきた中身）の控えです。見出しは URL です。
$script:kept = @{}
$fetch = {
    # 収集に渡す、通信の処理です。収集は、取得元から何かを受け取るたびに、これを動かします。
    #
    # 実際の運用と同じ部品（src\Http.ps1）で、実際の取得元から受け取ります。一度受け取った応答は、
    # テストが終わるまで使い回します。途中で取得元が更新されて、比べる相手が変わるのを防ぐためです。
    #
    # 受け取る値
    #   Request: 収集が作った要求。受け取り先の URL、時間の上限など
    # 返す値: 応答
    param($Request)
    # たくさんの URL を並べた要求なら、まとめて受け取る部品に渡します。Amazon Linux の VEX の文書が、
    # これに当たります。この分だけは控えないので、要るたびに受け取ります。
    if ($null -ne $Request['Urls']) { return (Invoke-CWHttpGetMany -Urls $Request['Urls']) }
    # NVD の API（変わったものを聞く窓口）への要求なら、「変わったものは0件」という本物の応答を
    # 返します。スコアは、前に取った記録を写して使うためです。使う道具は、tests\RealCount.ps1 の
    # Get-TestNvdResponse です。
    $quiet = Get-TestNvdResponse ([string]$Request['Url'])
    if ($null -ne $quiet) { return $quiet }
    $url = [string]$Request['Url']
    # 初めて受け取る URL なら、実際に受け取って、控えておきます。2回目からは、控えを使います。
    # 収集が示した「前に受け取ったものの更新時刻」が、控えの更新時刻と同じなら、「変わっていない」
    # （304）と答えます。
    if (-not $script:kept.ContainsKey($url)) { $script:kept[$url] = Invoke-CWHttpGet -Url $url -LimitSeconds ([double]$Request['LimitSeconds']) -KeepGzip:([bool]$Request['KeepGzip']) -Packed:([bool]$Request['Packed']) }
    elseif ($Request['IfModifiedSince'] -and [string]$Request['IfModifiedSince'] -ceq [string]$script:kept[$url]['LastModified']) { return @{ Status = 304; LastModified = $null; ETag = $null } }
    return $script:kept[$url]
}

function Invoke-TestCollection([Collections.IDictionary]$Files, [int]$Minute, [string]$Source = 'CISAKEV') {
    # サーバーの一覧を置いて収集を1回動かし、その回の判定の記録（何を知らせるかを決めた結果のファイル）
    # を読んで返します。
    #
    # 動かすのは、実際の運用と同じ、このシステムの収集です。Teams の送り先を渡さないので、Teams には送りません。
    #
    # 受け取る値
    #   Files: 表。見出しはサーバーの名前、中身は一覧の文。名前が rhel で始まるサーバーは RHEL 8、
    #     ほかは Amazon Linux 2023 とする
    #   Minute: 収集の用意をした時刻（$began）から、何分後の収集とするか。1440 なら、ちょうど1日後。
    #     待たずに動かすため
    #   Source: 調査する取得元の名前。指定が無ければ CISA だけを調査し、ほかの取得元の分は、
    #     前の調査の記録から判定する。空の文字を渡すと、すべての取得元を調査する

    # サーバーの一覧を新しいフォルダーに置きながら、製品ごとに、サーバーの名前を集めます。
    $script:step++
    $folder = Join-Path $script:root ('lists-' + $script:step)
    [void][IO.Directory]::CreateDirectory($folder)
    $servers = @{ 'RHEL 8' = @(); 'Amazon Linux 2023' = @() }
    foreach ($name in $Files.Keys) {
        Write-CWNewFile -Path (Join-Path $folder ($name + '.txt')) -Text $Files[$name]
        if ($name -like 'rhel*') { $servers['RHEL 8'] += $name } else { $servers['Amazon Linux 2023'] += $name }
    }
    # 設定ファイルを作ります。製品ごとの Servers に、集めた名前を書きます。スコアの変化は、
    # 0.1 の差でも知らせる設定です。
    $products = @(foreach ($name in @('RHEL 8', 'Amazon Linux 2023')) { [ordered]@{ Name = $name; Servers = $servers[$name] } })
    $path = Join-Path $script:root ('settings-' + $script:step + '.json')
    Write-CWNewFile -Path $path -Text (ConvertTo-CWJson ([ordered]@{ Products = $products; Software = @(); ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true } }))
    # この PC の時計を、指定された分だけ進めたものを渡して、収集を動かします。
    $script:offset = $began.AddMinutes($Minute) - [DateTimeOffset]::UtcNow
    $script:result = Invoke-CWCollection -DataDirectory $script:data -SettingsPath $path -ListDirectory $folder -Source $Source -Fetch $fetch -Clock { [DateTimeOffset]::UtcNow + $script:offset } -Echo
    return (Read-CWJsonFile -Path (Join-Path $script:data ('judgements\' + $script:result.JudgementId + '.json'))).Value
}

function Read-TestAdvisories([string]$Name, [string]$Kind) {
    # dnf が答えた、Amazon Linux 2023 の勧告の ID を集めます。
    #
    # 受け取る値
    #   Name: 一覧の名前。例: amazon-0
    #   Kind: done なら、修正がもう入っている勧告。open なら、修正がまだ入っていない勧告

    # 行の初めにある、勧告の ID だけを取り出します。同じ ID が何行にも出てきても、1つと数えます。
    # 例: 「ALAS2023-2025-1037 …」から ALAS2023-2025-1037
    $found = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($line in (Read-CWText -Path (Join-Path $ListFolder ($Name + '.' + $Kind))).Split("`n")) { if ($line -cmatch '^(ALAS2023\S*)\s') { [void]$found.Add($Matches[1]) } }
    return , $found
}

function Read-TestAmazonNames([string[]]$Lists) {
    # dnf が数えた、入っているパッケージの名前と、元のパッケージ（そのパッケージを作るもとになったもの）
    # の名前を集めます。公開元が、そのどちらかの名前で書くためです。
    # 返す値: 入っているものの表（tests\RealCount.ps1 の New-TestInstalled が作る）。下の Get-TestAmazon で、
    # 公開元が書いた名前のものが入っているかを調べるのに使う

    # ファイルは、1行がパッケージ1つです。「|」で区切った、1つ目の欄が名前、
    # 2つ目の欄が元のパッケージの名前です。
    # 例: openssl-libs|openssl|3.0.8-1.amzn2023.0.5
    $found = [Collections.Generic.List[string]]::new()
    foreach ($list in $Lists) { foreach ($line in (Read-CWText -Path (Join-Path $ListFolder ($list + '.dnf'))).Split("`n")) { if ($line) { $found.Add($line.Split('|')[0]); $found.Add($line.Split('|')[1]) } } }
    return (New-TestInstalled $found.ToArray())
}

function Get-TestAmazon([string[]]$Lists) {
    # Amazon Linux 2023 について、知らせるはずのものと、更新済みのはずのものを、テストが自分で数えます。
    # 更新済みかどうかは、dnf の答えで決めます。このシステムの判定は使いません。
    #
    # 次の順に数えます。
    # 1. 入っているパッケージに関係するものから、通知の条件に当たるものを集める。
    # 2. dnf の答えを読む。
    # 3. 1件ずつ、まだ直っていない行が残っているかを数える。残っていなければ、更新済みに移す。
    #
    # 受け取る値
    #   Lists: 一覧の名前。サーバー1台に1つ。例: amazon-0
    # 返す値（表）
    #   Told: 知らせるはずのもの。見出しは CVE の番号か勧告の ID、中身は Kev（悪用を確認済み）、
    #     Critical（重大）、Important（重要）のどれか
    #   Done: 更新済みのはずのもの

    # 1. 勧告（修正版の出たもの）と VEX（まだ無いもの）を合わせ、通知の条件に当たるものを集めます。
    $installed = Read-TestAmazonNames $Lists
    $alas = Read-TestSite $script:data 'AmazonLinux2023'
    $found = Join-TestVex (Read-TestRecords $alas $installed) $script:data $installed
    $kev = Read-TestKev $script:kept[$script:CWKevUrl]['Text']
    $told = Get-TestExpected -Products ([ordered]@{ 'Amazon Linux 2023' = $found }) -Kev $kev -Wide @('Amazon Linux 2023')
    # 2. $waiting は、どれか1台でも、修正が入っていない勧告です。$sets は、修正が入っている勧告で、
    #    サーバーごとに分けてあります。
    $waiting = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($list in $Lists) { $waiting.UnionWith((Read-TestAdvisories $list 'open')) }
    $sets = @(foreach ($list in $Lists) { , (Read-TestAdvisories $list 'done') })
    $vex = (Read-TestSite $script:data 'AmazonLinuxVEX')['Records']
    $done = [Collections.Generic.List[string]]::new()
    # 3. 1件ずつ、まだ直っていない行の数（$left）を数えます。
    foreach ($key in @($told.Keys)) {
        $left = 0
        # 初めに、勧告のある行を見ます。入っていないパッケージの行は、とばします。行の Scope の終わりに、
        # 勧告の ID があります。
        # 例: 「kernel-1:6.1.158-180.294.amzn2023、ALAS2023-…」から、「ALAS2023-…」を取り出す
        if ($alas['Records'].ContainsKey($key)) {
            foreach ($row in $alas['Records'][$key]['Rows']) {
                if ((Get-TestKind $installed ([string]$row['Item'])) -ceq 'Absent') { continue }
                $id = [regex]::Match([string]$row['Scope'], 'ALAS2023\S*$').Value
                # 直っているのは、その勧告が、どのサーバーの「入っていない」にも無く、
                # どれかのサーバーの「入っている」にあるときです。そうでなければ、直っていない行に数えます。
                if ($waiting.Contains($id) -or @($sets | Where-Object { $_.Contains($id) }).Count -eq 0) { $left++ }
            }
        }
        # 次に、修正版がまだ無い行（VEX）を見ます。入っているパッケージに、影響なしでない行があれば、
        # 直っていない行に数えます。
        if ($vex.ContainsKey($key)) { foreach ($row in $vex[$key]['Rows']) { if ($row['Status'] -cne 'NotAffected' -and (Get-TestKind $installed ([string]$row['Item'])) -cne 'Absent') { $left++ } } }
        # 直っていない行が1つも残らなければ、更新済みに移します。
        if ($left -eq 0) { $done.Add($key); [void]$told.Remove($key) }
    }
    return @{ Told = $told; Done = $done.ToArray() }
}

function Get-TestItems($Record, [string]$Product) {
    # 監視の開始に載ったもののうち、指定した製品で、通知の条件に当たるものを選びます。1つの CVE が、
    # 2つの製品に関係することもあるので、製品ごとに分けて見るためです。
    # 返す値: 表。見出しは CVE の番号か勧告の ID、中身は、判定の記録にある、その1件分
    $found = [ordered]@{}
    if ($null -ne $Record['Start']) { foreach ($item in (Get-CWItems $Record['Start']['Items'])) { if ((Test-CWKey $item['Products'] $Product) -and [bool]$item['Products'][$Product]['Problem']) { $found[[string]$item['Key']] = $item } } }
    return $found
}

function Show-TestText($Record, [string]$Kind, [string]$Like, [int]$Count) {
    # 知らせの文の実物を、画面に出します。読んで分かる文かを、人が見るためです。長い行は260字で切ります。
    #
    # 受け取る値
    #   Record: 判定の記録
    #   Kind: 知らせの種類。Start（監視の開始）か Report（定期報告）
    #   Like: 出す行の形。「*」は、どんな文字の並びにも当たる。例: 「更新済み*」は、「更新済み」で始まる行
    #   Count: 出す行の数の上限
    foreach ($message in (Get-CWItems $Record['Messages'])) {
        if ([string]$message['Kind'] -cne $Kind) { continue }
        foreach ($block in (ConvertFrom-CWJson -Text ([string]$message['Text']))['attachments'][0]['content']['body']) {
            if (-not $block.ContainsKey('inlines')) { continue }
            $line = [string]$block['inlines'][0]['text']
            if ($Count -gt 0 -and $line -like $Like) { $Count--; if ($line.Length -gt 260) { $line = $line.Substring(0, 260) + '（略）' }; Write-Output ('  文面: ' + $line) }
        }
    }
}

# (1) 版の比べ方を、本物の rpm と比べます。ここを間違えると、古い版を「修正版以上」と見てしまうためです。
# .cmp で終わるファイルは、rpm の答えです。1行に、2つの版と、答えが並んでいます。答えは、
# 1つ目の版が新しければ 1、古ければ -1、同じなら 0 です。同じ2つの版を、このシステムの部品（Compare-CWRpmText）
# でも比べて、答えが同じかを見ます。
# 例: 2.28 2.3 1（2.28 のほうが新しい。28 は 3 より大きいため）
$count = 0
foreach ($path in [IO.Directory]::GetFiles($ListFolder, '*.cmp')) {
    foreach ($line in (Read-CWText -Path $path).Split("`n")) {
        if (-not $line) { continue }
        $parts = $line.Split(' ')
        Assert-CWEqual ([int]$parts[2]) (Compare-CWRpmText -A $parts[0] -B $parts[1]) ('(1) ' + $parts[0] + ' と ' + $parts[1])
        $count++
    }
}
# 1万組以上を比べたことも確かめます。比べた数が少なければ、確かめたことにならないためです。
Assert-CWTrue ($count -ge 10000) '(1) 本物の版の組が、1万以上ある。'
Write-Output ('確かめた: (1) 本物の rpm と比べた版の組 ' + $count)

# ここから、収集の用意です。6つの一覧の文を読みます。
$text = @{}
foreach ($name in @('rhel-0', 'rhelold-0', 'rhelold-1', 'amazon-0', 'amazonold-0', 'amazonold-1')) { $text[$name] = Read-CWText -Path (Join-Path $ListFolder ($name + '.txt')) }
# 「最新」と「古い」の一覧（名前の終わりが -0）だけ、サーバーが起動した時刻（boot=）を、
# 一覧を取った時刻の1秒後に書き換えます。どのパッケージも、入れた後に再起動したことになります。
# 例: 一覧を取ったのが「# end 2027-01-04T01:00:00Z」なら、その1秒後を、1970年の初めからの秒数で書く
foreach ($name in @($text.Keys)) {
    if ($name -notlike '*-0') { continue }
    $taken = [DateTimeOffset]::Parse([regex]::Match($text[$name], '# end (\S+)').Groups[1].Value)
    $text[$name] = [regex]::Replace($text[$name], 'boot=\d+', ('boot=' + ($taken.ToUnixTimeSeconds() + 1)))
}
# 今の時刻（$began）を覚え、テスト用のフォルダーを作ります。量の多い NVD のスコアと Amazon Linux の VEX は、
# 取り直さずに、前に取った記録を写します。写した NVD のスコアは、テストが自分で数えるときにも使うので、
# ここで読んでおきます。
$began = [DateTimeOffset]::UtcNow
$script:step = 0
$script:root = New-CWTestFolder 'real-updated'
$script:data = Join-Path $script:root 'data'
Copy-TestNvd $data
Copy-TestVex $data
Read-TestNvd $data
Write-Output ('記録の場所: ' + $script:root)

# (3) 最新のサーバーだけで、初めて収集します。Amazon Linux 2023 で監視の開始に載ったものが、
#     テストの数えたもの（$new）と同じかを見ます。足りなくても、余分でも、失敗です。
$record = Invoke-TestCollection ([ordered]@{ 'rhel-a' = $text['rhel-0']; 'amazon-a' = $text['amazon-0'] }) 0 ''
$new = Get-TestAmazon @('amazon-0')
$items = Get-TestItems $record 'Amazon Linux 2023'
Assert-TestSame ([string[]]@($new.Told.Keys)) ([string[]]@($items.Keys)) '(3) Amazon Linux 2023 の、監視の開始に載ったもの。'
# 更新済みのものが、どこへ行ったかも見ます。このシステムは、更新済みなので知らせなかったものを、
# 判定の記録の Updated に残します。同じ CVE が RHEL 8 でも条件に当たれば、RHEL 8 の分として知らせ、
# Updated には入れません。テストが「更新済み」と数えたものは、必ず、そのどちらかにあるはずです。
$rhelShown = Get-TestItems $record 'RHEL 8'
$updated = (Get-CWItems $record['Updated']).Length
Write-Output ('確かめた: (3) Amazon Linux 2023 で知らせるもの ' + $items.Count + ' 件、更新済み ' + $new.Done.Length + ' 件。RHEL 8 で知らせるもの ' + $rhelShown.Count + ' 件。2つを合わせた更新済み ' + $updated + ' 件')
$lost = @($new.Done | Where-Object { (Get-CWItems $record['Updated']) -cnotcontains $_ -and -not $rhelShown.Contains($_) })
Assert-CWEqual 0 $lost.Count ('(3) 更新済みのものは、記録に残るか、RHEL 8 の分として知らせる: ' + ($lost -join '、'))
Show-TestText $record 'Start' '*' 6

# (2) 勧告を1つずつ、このシステムと dnf の答えで比べます。「最新」「古い」「一部だけ更新」の3つの一覧で、
#     別々に確かめます。
$alas = (Read-TestSite $data 'AmazonLinux2023')['Records']
foreach ($name in @('amazon-0', 'amazonold-0', 'amazonold-1')) {
    # このシステムの部品（src\InstalledList.ps1）で一覧を読み、更新済みかを決めるための表を作ります。
    $folder = Join-Path $root ('one-' + $name)
    [void][IO.Directory]::CreateDirectory($folder)
    Write-CWNewFile -Path (Join-Path $folder 'one.txt') -Text $text[$name]
    $read = Read-CWServerLists -Settings ([ordered]@{ Products = @([ordered]@{ Name = 'Amazon Linux 2023'; Servers = @('one') }) }) -Directory $folder -Previous $null
    $table = New-CWUpdateTable $read.Lists['Amazon Linux 2023']
    # dnf の答えを読みます。$done は修正が入っている勧告、$open は入っていない勧告です。
    $done = Read-TestAdvisories $name 'done'
    $open = Read-TestAdvisories $name 'open'
    $counts = @{ Done = 0; Waiting = 0; Old = 0; Unsure = 0 }
    $unsure = [Collections.Generic.List[string]]::new()
    # dnf の答えにある勧告だけを、1つずつ見ます。勧告の初めの行から、修正版（「、」の前の部分）を取り出して、
    # このシステムに聞きます。答え（$state）の 0 は更新済み、1以上は再起動が要るサーバーの台数、-1 は「古いか、
    # 確かめられない」です。修正版が書いていなければ、-1 とします。
    foreach ($id in $alas.Keys) {
        if ($id -notlike 'ALAS*' -or (-not $done.Contains($id) -and -not $open.Contains($id))) { continue }
        $row = $alas[$id]['Rows'][0]
        $state = -1
        if (([string]$row['Scope']).Contains('、')) { $state = Get-CWUpdateState -Table $table -Item ([string]$row['Item']) -Text ([string]$row['Scope']).Split([char]'、')[0] }
        # dnf が「入っていない」と言うものは、必ず -1 のはずです。ほかの答えなら、要る更新を見逃します。
        if ($open.Contains($id)) { Assert-CWEqual -1 $state ('(2) ' + $name + ': dnf が、入っていないと言う勧告を、更新済みとしない: ' + $id); $counts.Old++; continue }
        # dnf が「入っている」と言うものは、答えごとに数えます。
        if ($state -eq 0) { $counts.Done++ } elseif ($state -gt 0) { $counts.Waiting++ } else { $counts.Unsure++; $unsure.Add($id + ' ' + $row['Item']) }
    }
    # 「入っている」のに「確かめられない」となるものは、知らせる側に残ります。多すぎると、
    # 直したものの知らせが減らないので、決められたものの20分の1以下であることを見ます（全体の95%
    # 以上で決められる）。
    # 例: 実験 AQ（設計書 15章）では、「最新」の一覧で、決められたものが247件、確かめられないものが3件だった
    Assert-CWTrue ($counts.Unsure * 20 -le $counts.Done + $counts.Waiting) ('(2) ' + $name + ': dnf が入っていると言う勧告の、95% 以上を、更新済みか、再起動が要ると言える。言えないもの: ' + ($unsure.ToArray() -join '、'))
    Write-Output ('確かめた: (2) ' + $name + ' の勧告: 更新済み ' + $counts.Done + '、再起動が要る ' + $counts.Waiting + '、古い ' + $counts.Old + '、確かめられないので知らせる ' + $counts.Unsure + '（' + (($unsure.ToArray() | Select-Object -First 5) -join '、') + '）')
}

# (4) 10分後の収集です。RHEL 8 と Amazon Linux 2023 に、古いサーバーが1台ずつ加わりました。
#     すべてのサーバーで直っていたものの中に、そうでなくなったものが出ます。
$record = Invoke-TestCollection ([ordered]@{ 'rhel-a' = $text['rhel-0']; 'rhel-b' = $text['rhelold-0']; 'amazon-a' = $text['amazon-0']; 'amazon-b' = $text['amazonold-0'] }) 10
$both = Get-TestAmazon @('amazon-0', 'amazonold-0')
$items = Get-TestItems $record 'Amazon Linux 2023'
# $wanted は、古いサーバーが加わったために、新しく知らせるはずのものです。それがすべて、
# 監視の開始に載っていることを見ます。更新済みのままのものが、載っていないことも見ます。
# 脆弱性が新しく出たのではないので、出来事（前回から変わったことの知らせ）にはしません。
$wanted = @($both.Told.Keys | Where-Object { -not $new.Told.ContainsKey($_) })
Assert-CWTrue ($wanted.Count -gt 0) '(4) 古いサーバーで、知らせるものが増える（確かめが、意味を持つ）。'
Assert-CWEqual 0 @($wanted | Where-Object { -not $items.Contains($_) }).Count '(4) 更新済みでなくなったものが、すべて監視の開始に載る。'
Assert-CWEqual 0 @($items.Keys | Where-Object { -not $both.Told.ContainsKey($_) }).Count '(4) 更新済みのままのものは、載らない。'
Assert-CWEqual 0 (Get-CWItems $record['Events']).Length '(4) 出来事は無い。'
$rhelShown = Get-TestItems $record 'RHEL 8'
$updated = (Get-CWItems $record['Updated']).Length
Write-Output ('確かめた: (4) 古いサーバーが加わって、監視の開始に載った Amazon Linux 2023 のもの ' + $items.Count + ' 件、RHEL 8 のもの ' + $rhelShown.Count + ' 件。更新済み ' + $updated + ' 件')
Show-TestText $record 'Start' '*' 5
# 最新のサーバーだけに戻します。知らせるものが減るだけなので、何も届かないはずです。
$record = Invoke-TestCollection ([ordered]@{ 'rhel-a' = $text['rhel-0']; 'amazon-a' = $text['amazon-0'] }) 20
Assert-CWEqual 0 ((Get-CWItems $record['Events']).Length + (Get-CWItems $record['Messages']).Length) '(4) 最新に戻すと、何も届かない。'

# (5) 古いサーバーで、openssl だけを更新しました。サーバーが起動した時刻は、更新より前です。再起動がまだなので、
#     古い openssl が動いているおそれがあります。openssl は「再起動が要る」、ほかのパッケージは「更新が要る」
#     と、分けて知らせるはずです。
$record = Invoke-TestCollection ([ordered]@{ 'rhel-a' = $text['rhel-0']; 'rhel-b' = $text['rhelold-1']; 'amazon-a' = $text['amazon-0']; 'amazon-b' = $text['amazonold-1'] }) 30
foreach ($product in @('RHEL 8', 'Amazon Linux 2023')) {
    $states = @{ Restart = 0; Other = 0 }
    # 監視の開始に載ったものの修正版を、1つずつ見ます。Restart は、更新は入っていて、再起動が要るサーバーの
    # 台数です。openssl を更新した後に再起動していないのは1台だけなので、openssl では 1 になるはずです。
    foreach ($item in (Get-TestItems $record $product).Values) {
        foreach ($fix in (Get-CWItems $item['Products'][$product]['Fixes'])) {
            if ([string]$fix['Item'] -ceq 'openssl') { Assert-CWEqual 1 ([int]$fix['Restart']) ('(5) ' + $product + ' の openssl は、再起動が要るサーバーが1台: ' + $item.Key); $states.Restart++ }
            elseif ([int]$fix['Restart'] -eq 0) { $states.Other++ }
        }
    }
    Assert-CWTrue ($states.Restart -gt 0 -and $states.Other -gt 0) ('(5) ' + $product + ' に、再起動が要るものと、更新が要るものが、両方ある。')
    Write-Output ('確かめた: (5) ' + $product + ' の修正版: 再起動が要る ' + $states.Restart + '、更新が要る ' + $states.Other)
}
# 再起動が要るパッケージの名前は、判定の記録の Restart にも残るはずです。
Show-TestText $record 'Start' '*再起動*' 6
foreach ($name in @('openssl（RHEL 8）', 'openssl（Amazon Linux 2023）')) { Assert-CWTrue ((Get-CWItems $record['Restart']) -ccontains $name) ('(5) 再起動が要るものに、記録される: ' + $name) }
# 翌日の、最初の収集です。もう知らせたものでも、再起動が済むまでは、毎日の定期報告に出すはずです。
# 一度知らせたものは、もう一度は知らせないので、再起動を忘れても、ほかに気づく所が無いためです。
$record = Invoke-TestCollection ([ordered]@{ 'rhel-a' = $text['rhel-0']; 'rhel-b' = $text['rhelold-1']; 'amazon-a' = $text['amazon-0']; 'amazon-b' = $text['amazonold-1'] }) 1440 ''
Assert-CWEqual 1 @($record['Messages'] | Where-Object { [string]$_['Kind'] -ceq 'Report' -and ([string]$_['Text']).Contains('再起動が要るもの: ') }).Count '(5) 翌日の定期報告に、再起動が要るものがある。'
Show-TestText $record 'Report' '再起動が要るもの*' 1

# (6) 動いている kernel の版で、答えが変わるかを見ます。kernel は、更新しても、再起動するまで古い版が動き
#     続けるためです。RHEL 8 の最新の一覧に、kernel のパッケージの行を2つ加えます。新しい版（$release）と、
#     古い版です。調べる修正版は、新しい版と同じものです。
$release = '4.18.0-553.el8_10'
$row = "kernel-core`t0`t$release`tx86_64`tkernel-$release.src.rpm`t(none)`t1700000000`tThe Linux kernel"
$older = $row.Replace($release, '4.18.0-513.5.1.el8_9')
# 場合ごとに、動いている kernel の版と、正しい答えを並べています。
# - 新しい版が動いている: 0（更新済み）
# - 古い版が動いている: 1（再起動が要るサーバーが1台）
# - 一覧に無い版（RHEL 9 のもの）が動いている: -1（確かめられない）
# - 調べもの用の kernel（版の終わりに +debug が付く）が動いている: -1（確かめられない）
foreach ($case in @(@('4.18.0-553.el8_10.x86_64', 0), @('4.18.0-513.5.1.el8_9.x86_64', 1), @('5.14.0-1.el9.x86_64', -1), @('4.18.0-553.el8_10.x86_64+debug', -1))) {
    $folder = Join-Path $root ('kernel-' + $case[0])
    [void][IO.Directory]::CreateDirectory($folder)
    # 一覧の最後の行も直します。動いている kernel の版を書き換え、行の数を、加えた2行の分だけ増やします。
    # 数が合わない一覧は、使えないものとして扱われるためです。
    $count = [int][regex]::Match($text['rhel-0'], 'lines=(\d+)').Groups[1].Value + 2
    $changed = $text['rhel-0'].Replace("`n# software`n", ("`n" + $older + "`n" + $row + "`n# software`n"))
    $changed = [regex]::Replace($changed, 'kernel=\S+ lines=\d+', ('kernel=' + $case[0] + ' lines=' + $count))
    Write-CWNewFile -Path (Join-Path $folder 'one.txt') -Text $changed
    # このシステムの部品で一覧を読み、更新済みかを聞きます。
    $read = Read-CWServerLists -Settings ([ordered]@{ Products = @([ordered]@{ Name = 'RHEL 8'; Servers = @('one') }) }) -Directory $folder -Previous $null
    Assert-CWEqual 0 $read.Problems.Length '(6) 一覧を読める。'
    $table = New-CWUpdateTable $read.Lists['RHEL 8']
    Assert-CWEqual $case[1] (Get-CWUpdateState -Table $table -Item 'kernel' -Text 'kernel-0:4.18.0-553.el8_10') ('(6) 動いている kernel が ' + $case[0] + ' のとき。')
    # 入っている版より新しい修正版のことを聞くと、どの場合も -1（古い）のはずです。
    Assert-CWEqual -1 (Get-CWUpdateState -Table $table -Item 'kernel' -Text 'kernel-0:4.18.0-553.5.1.el8_10') '(6) 入っている kernel より新しい修正版。'
}
Write-Output '確かめた: (6) 動いている kernel が新しい、古い、分からないとき'
# (6) の続きで、次は Amazon Linux 2023 の kernel です。エポックが 0 から 1 に変わる前の勧告は、修正版を、
#     エポック 0 で書いています。入っている kernel のエポックが 1 でも、正しく決められるかを見ます。
# 入っている kernel は、2023.9.20251208 の版（6.1.158。エポックは 1）です。動いている kernel は、
# 2通りを試します。同じ版と、エポックが 0 のときの版（6.1.141。ALAS2023-2025-1037 のもの）です。
$release = '6.1.158-180.294.amzn2023'
$row = "kernel`t1`t$release`tx86_64`tkernel-$release.src.rpm`t(none)`t1700000000`tThe Linux kernel"
foreach ($running in @($release, '6.1.141-155.222.amzn2023')) {
    $folder = Join-Path $root ('epoch-' + $running)
    [void][IO.Directory]::CreateDirectory($folder)
    # 最新の一覧に、入っている kernel の行と、動いている kernel の行（エポックは 0）の、2行を加えます。
    # 2つが同じ版なら、1行だけを加えます。(6) の初めと同じに、最後の行も直します。
    $count = [int][regex]::Match($text['amazon-0'], 'lines=(\d+)').Groups[1].Value + 2
    $changed = $text['amazon-0'].Replace("`n# software`n", ("`n" + $row + "`n" + $row.Replace($release, $running).Replace("`t1`t", "`t0`t") + "`n# software`n"))
    if ($running -ceq $release) { $count--; $changed = $text['amazon-0'].Replace("`n# software`n", ("`n" + $row + "`n# software`n")) }
    $changed = [regex]::Replace($changed, 'kernel=\S+ lines=\d+', ('kernel=' + $running + '.x86_64 lines=' + $count))
    Write-CWNewFile -Path (Join-Path $folder 'one.txt') -Text $changed
    # このシステムの部品で一覧を読みます。$counts は、エポックが変わる前の勧告と、後の勧告の数です。
    $read = Read-CWServerLists -Settings ([ordered]@{ Products = @([ordered]@{ Name = 'Amazon Linux 2023'; Servers = @('one') }) }) -Directory $folder -Previous $null
    Assert-CWEqual 0 $read.Problems.Length '(6) 一覧を読める。'
    $table = New-CWUpdateTable $read.Lists['Amazon Linux 2023']
    $counts = @{ Before = 0; After = 0 }
    # 6.1 系の kernel の勧告を、1つずつ見ます。修正版から、エポックと版を取り出します。
    # 例: 「kernel-1:6.1.158-180.294.amzn2023、ALAS2023-…」から、1 と 6.1.158
    foreach ($id in $alas.Keys) {
        $line = [regex]::Match([string]$alas[$id]['Rows'][0]['Scope'], '^kernel-([01]):(6\.1\.[0-9]+)-([^、]+)、')
        if ($id -notlike 'ALAS*' -or -not $line.Success) { continue }
        # 正しい答えを、テストが決めます。この版は、3つ目の数だけで、順に並びます。例: 6.1.158 なら 158
        # - 158 より大きい: -1（入っている版より新しい修正版なので、更新が要る）
        # - 158 より小さく、動いている版より大きい: 1（更新は入っているが、再起動が要る）
        # - 動いている版以下: 0（更新済み）
        # 158 の勧告は、3つ目の数だけでは、入っている版と比べられないので、とばします。
        $third = [int]$line.Groups[2].Value.Split('.')[2]
        $wanted = 0
        if ($third -gt 158) { $wanted = -1 } elseif ($third -gt [int]$running.Split('.')[2].Split('-')[0]) { $wanted = 1 }
        if ($third -eq 158) { continue }
        if ($line.Groups[1].Value -ceq '0') { $counts.Before++ } else { $counts.After++ }
        Assert-CWEqual $wanted (Get-CWUpdateState -Table $table -Item 'kernel' -Text ([string]$alas[$id]['Rows'][0]['Scope']).Split([char]'、')[0]) ('(6) 動いている kernel が ' + $running + ' のときの、' + $id + ' ' + $line.Value)
    }
    # エポックが変わる前の勧告と、後の勧告を、どちらも1件以上比べたことを確かめます。
    Assert-CWTrue ($counts.Before -gt 0 -and $counts.After -gt 0) '(6) エポックが変わる前と後の勧告が、両方ある。'
    Write-Output ('確かめた: (6) 動いている kernel が ' + $running + ' のとき、エポックが変わる前の勧告 ' + $counts.Before + ' 件と、後の勧告 ' + $counts.After + ' 件')
}

# (7) 2日後の、最初の収集です。最新のサーバーだけに戻します。再起動が要るものは、もう無いはずです。定期報告に、
#     更新済みなので知らせていないものの件数が書いてあり、判定の記録（Updated）の件数と同じはずです。
$record = Invoke-TestCollection ([ordered]@{ 'rhel-a' = $text['rhel-0']; 'amazon-a' = $text['amazon-0'] }) 2880 ''
Assert-CWEqual 0 @($record['Messages'] | Where-Object { ([string]$_['Text']).Contains('再起動が要るもの: ') }).Count '(7) 再起動が要るものの行は、無くなる。'
$line = '更新済みなので知らせていないもの: ' + (Get-CWItems $record['Updated']).Length + '件'
Assert-CWEqual 1 @($record['Messages'] | Where-Object { [string]$_['Kind'] -ceq 'Report' -and ([string]$_['Text']).Contains($line) }).Count ('(7) 定期報告に、更新済みの数がある: ' + $line)
Assert-CWTrue ((Get-CWItems $record['Updated']).Length -gt 0) '(7) 更新済みのものがある。'
Show-TestText $record 'Report' '更新済み*' 1
# ここまで来れば、合格です。使った PowerShell の版を、画面に出します。
Write-Output ('合格 Test-RealUpdated（使った版は ' + $PSVersionTable.PSVersion + '）')
