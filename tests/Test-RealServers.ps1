#Requires -Version 5.1
# サーバーの一覧で知らせを絞ったとき、絞り方が正しいかを確かめるテストです。実際の取得元から受け取ったデータと、
# 本物のサーバーの一覧を使います。「サーバーの一覧」は、サーバーに入っているものを書き出したファイルです。
# 取り方は docs/server-list.md にあります。
#
# 設定で、製品の Servers にサーバーの名前を書くと、このシステムは、その製品の次の脆弱性を、
# 1件ずつは知らせなくなります。
# - どのサーバーにも入っていないパッケージのもの
# - どのサーバーでも使っていない、コンテナーと Flatpak（RPM とは別の、アプリの配り方）のもの。
#   定期報告に、件数だけを書く
# - kernel（OS の中心のプログラム）のもののうち、どのサーバーでも動くことの無い部品だけのもの。
#   定期報告に、件数だけを書く
# - すべてのサーバーで更新済みのもの。これだけは、別のテスト（tests\Test-RealUpdated.ps1）が確かめる
# ここを間違えると、入っているものの脆弱性が届かず、だれも気づけません。反対に、うまく絞れていなければ、
# 関係の無い知らせに、大事な知らせが埋もれます。
#
# 大事な考え方は、このシステムの答えを、テストが自分で数えた答えと比べることです。テストは、
# このシステムの判定のプログラム（src\InstalledList.ps1 や src\Judge.ps1 など）を使わずに数えます。
# 同じプログラムで2回数えても、同じ間違いの答えが2つ並ぶだけで、間違いに気づけないためです。数えるための道具は、
# tests\RealCount.ps1 にあります。
# 数える材料にも、本物の命令の答えを使います。どれも、サーバーの一覧の隣にあるファイルです。
# - 入っているものの名前: dnf（パッケージを入れる命令）の答え。.dnf で終わるファイルにある
# - kernel の部品と、それが動くのに要る部品: modprobe（kernel の部品を読み込む命令）
#   の答え。.deps で終わるファイルにある
# 動くことの無い部品だけの CVE は、数える順も変えています。テストは、先にソースのファイルを、
# 動くことがあるものと無いものに分けてから数えます（tests\RealCount.ps1 の Get-TestIdle）。
#
# 先に、次の3つのテストを動かしておきます。その結果を、このテストが使うためです。無ければ、
# 確かめずに失敗にします。
# - tests\Test-RealInstalledList.ps1: 公開されているコンテナーの中で、本物の rpm の命令を動かして
#   取った、サーバーの一覧
# - tests\Test-RealNvdScore.ps1: NVD のスコアと、直したファイルの名前の、調査の記録
# - tests\Test-RealAlasVex.ps1: Amazon Linux の VEX（修正版がまだ無い脆弱性の文書）の、調査の記録
#
# テストの中のサーバーは3台です。test-a と test-b が RHEL 8、test-c が Amazon Linux 2023 です。
# 収集のたびに置く一覧を替えて、サーバーの様子が変わったことにします。
# 確かめることは、次の4つの部分に分けてあります。番号は、画面に出る文の番号と同じです。動かす順に並べています。
# - Narrow（入っているパッケージでの絞り込み）
#   (1) 初めから絞ると、監視の開始に載るものが、テストの数えたものと同じになります。監視の開始は、
#       見張り始めたときや、見張る範囲が広がったときに、もう問題になっているものを、まとめて知らせることです。
#       公開元が書く名前を「入っている」「決められない」「入っていない」の3つに分けた答えも、同じになります。
#   (2) httpd が加わると、その分だけが、監視の開始で届きます。出来事（前回から変わったことの
#       知らせ）にはしません。
#   (3) httpd が消えると、何も届きません。
#   (9) コンテナーか Flatpak を使い始めるか、調べられない所ができると、その分だけが、監視の開始で届きます。
#       使わなくなると、何も届きません。
#   (4) 絞るのをやめると、除いていた分だけが、監視の開始で届きます。
#   (5) 一覧のファイルが無く、前に使えた一覧も無いときは、すべてを対象にし、そのことを知らせます。
# - Kernel（kernel の部品での絞り込み）。本物の kernel のパッケージを入れて取った一覧
#   （tests\Test-RealInstalledList.ps1 の (13)）を使う
#   (10) 部品を調べられないサーバーが1台でもあれば、その製品は、部品では絞りません。監視の開始に、
#        その理由が出ます。もう1つの製品は、部品で絞ります。
#   (11) すべてのサーバーで調べられると、動くことの無い部品だけの CVE が外れます。外れるだけなので、
#        何も届きません。悪用が確認されたものは、外れません。
#   (12) 1台で、止まっていた部品が動くと、その部品の分だけが、監視の開始で届きます。止まると、何も届きません。
#   (13) 翌日の定期報告（1日に1回の、まとめの知らせ）に、部品で除いている件数が出ます。
#   (16) 絞るのをやめると、部品で除いていた分も、監視の開始で届きます。
#   (14) 本物の kernel で、一般の利用者の操作だけで動き出した部品（2027-01-01 に測ったもの）を、
#        どれも「動くことがある」としています。
# - Late（NVD が遅れて読めたとき）
#   (15) 最初の収集で NVD を読めなければ、部品では絞りません。次に読めた回に、外れたことを、
#        1件ずつは知らせません。
# - Trouble（一覧が使えないときと、古いとき）
#   (6) ファイルが無い、途中で切れている、OS が違うときは、前の一覧で絞り続け、理由を知らせます。
#       すべて使えるようになると、復旧を知らせます。
#   (7) 翌日の定期報告に、いつの一覧かが出ます。出来事に、一覧に無いパッケージだけのものはありません。
#   (8) 70日前の一覧でも、古いとは知らせずに絞り続けます。定期報告に、いつの一覧かを書きます。
# 1つでも違えば、その場でエラーとして止まります。最後まで進めば「合格」と表示します。Teams には送りません。
#
# 動かし方: tests\Test-RealServers.ps1 -Online
# 後ろに -Part Narrow のように付けると、その部分だけを動かします。4つの部分は、同時に動かせます。
# 1つに約5分から15分かかります。付けなければ、すべての部分を順に動かします。
# - -ListFolder: 本物のサーバーの一覧があるフォルダー（上の1つ目のテストが作る、wsl という名前のもの）。
#   付けなければ、いちばん新しいものを使う
# - -OldAlas: 前に取っておいた、ALAS（Amazon Linux 2023 の勧告）の RSS のファイル。Trouble の (7) で、
#   前の RSS から今の RSS への変化を起こすのに使う
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 5.5、5.6、5.7、7.3、7.4 と、11章にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。
param([switch]$Online, [ValidateSet('All', 'Narrow', 'Kernel', 'Late', 'Trouble')][string]$Part = 'All', [string]$ListFolder, [string]$OldAlas)
# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# 名前の書き間違いなどを、見過ごさずにエラーにします。
Set-StrictMode -Version 2.0
# -Online を付けたときだけ、実際の取得元につなぎます。付けなければ、何も確かめずに終わります。
# 取得元につながない全テスト（Test-CriticalWatch.ps1）からも、付けずに呼ばれるためです。
if (-not $Online) {
    Write-Output '省略 Test-RealServers（実際の取得元につなぐので、手で -Online を付けて動かす）'
    return
}
# テストの道具を読み込みます。Assert.ps1 には、答えが正しいかを見て、違えばテストを失敗で止める道具があります。
. (Join-Path $PSScriptRoot 'Assert.ps1')
# このシステムの部品（src フォルダーのファイル）を、すべて読み込みます。
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
# このシステムの判定を使わずに、知らせるはずの CVE を数える道具を読み込みます。
. (Join-Path $PSScriptRoot 'RealCount.ps1')

# 本物のサーバーの一覧があるフォルダーを決めます。-ListFolder を付けずに動かしたときは、
# tests\Test-RealInstalledList.ps1 が残したもののうち、いちばん新しいものを使います。探す目印の
# amazonkernel.options は、Amazon Linux 2023 の kernel の一覧を取り終えると、最後にできるファイルです。
# 1つも無ければ、先に動かすテストの名前を出して、ここで止めます。
$made = @(Get-ChildItem -Path (Join-Path ([IO.Path]::GetTempPath()) 'CriticalWatchTests\*-real-installed-*\wsl\amazonkernel.options') -File | Sort-Object LastWriteTime -Descending | ForEach-Object { $_.DirectoryName })
if (-not $ListFolder -and $made.Count -gt 0) { $ListFolder = $made[0] }
Assert-CWTrue ([bool]$ListFolder) '本物の一覧がある（無ければ、tests\Test-RealInstalledList.ps1 -Online を先に動かす）。'

# ここからは、収集に渡す、通信の処理の準備です。
# names は、受け取り先の URL の形と、取得元の名前の表です。受け取った応答を、この名前を付けて控えておくために
# 使います。URL の形の「*」は、どんな文字の並びにも当たります。
# 例: https://security.access.redhat.com/data/meta/v1/cvemap.xml は、RedHat
$script:names = @{ '*cvemap.xml' = 'RedHat'; '*AL2023/alas.rss' = 'AmazonLinux2023'; '*known_exploited_vulnerabilities.json' = 'CISAKEV' }
# 受け取った応答（取得元から返ってきた中身）の控えです。一度受け取ったものは、テストが終わるまで使い回します。
# 途中で取得元が更新されて、比べる相手が変わるのを防ぐためです。
$script:kept = @{}
# 今の応答の代わりに使う、前に取っておいた応答のファイルです。見出しは取得元の名前です。
# Trouble の部分で -OldAlas を渡したときだけ、中身が入ります。
$script:past = @{}
# NVD につながらないことにするか、の印です。Late の部分だけが「はい」にします。
$script:down = $false
$fetch = {
    # 収集に渡す、通信の処理です。収集は、取得元から何かを受け取るたびに、これを動かします。
    #
    # 実際の運用と同じ部品（src\Http.ps1）で、実際の取得元から受け取ります。運用と違うのは、次の3つです。
    # - 一度受け取った応答を、使い回す
    # - NVD の API（変わったものを聞く窓口）への要求には、「変わったものは0件」という本物の応答を使う（道具は
    #   tests\RealCount.ps1 にある）
    # - 部分によって、前に取っておいた応答を使うか、NVD につながらないことにする
    #
    # 受け取る値
    #   Request: 収集が作った要求。受け取り先の URL、時間の上限など
    # 返す値: 応答
    param($Request)
    # たくさんの URL を並べた要求なら、まとめて受け取る部品に渡します。Amazon Linux の VEX の文書が、
    # これに当たります。この分だけは控えないので、要るたびに受け取ります。
    if ($null -ne $Request['Urls']) { return (Invoke-CWHttpGetMany -Urls $Request['Urls']) }
    $url = [string]$Request['Url']
    # NVD につながらないことにした回です。失敗を作り物にせず、届かない送り先に、本当につなぎます。
    # 127.0.0.1 はこの PC 自身を指し、1 は、ふつうは使われていない番号です。
    if ($script:down -and $url -clike '*nvd.nist.gov/*') { return (Invoke-CWHttpGet -Url 'https://127.0.0.1:1/none' -LimitSeconds ([double]$Request['LimitSeconds'])) }
    # NVD の API への要求に使う「0件」の応答があれば、それを返して終わります。
    $quiet = Get-TestNvdResponse $url
    if ($null -ne $quiet) { return $quiet }
    # URL から、取得元の名前を決めます。上の表のどれにも当たらなければ、URL をそのまま名前にします。
    $name = $url
    foreach ($pattern in $script:names.Keys) { if ($url -clike $pattern) { $name = $script:names[$pattern] } }
    # 前に取っておいた応答を使う取得元なら、そのファイルを読んで返します。
    if ($script:past.ContainsKey($name)) { return @{ Status = 200; Text = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($script:past[$name])); LastModified = $null; ETag = $null } }
    # この取得元から初めて受け取るときは、実際に受け取って、控えておきます。
    if (-not $script:kept.ContainsKey($name)) { $script:kept[$name] = Invoke-CWHttpGet -Url $url -LimitSeconds ([double]$Request['LimitSeconds']) -KeepGzip:([bool]$Request['KeepGzip']) -Packed:([bool]$Request['Packed']) }
    # 2回目からは、控えを使います。収集は「前に受け取ったこの時刻から、変わっていれば送ってほしい」
    # と頼むことがあります。その時刻が控えの更新時刻と同じなら、中身も同じなので、「変わっていない」
    # （304）と答えます。
    elseif ($Request['IfModifiedSince'] -and [string]$Request['IfModifiedSince'] -ceq [string]$script:kept[$name]['LastModified']) { return @{ Status = 304; LastModified = $null; ETag = $null } }
    return $script:kept[$name]
}

function New-TestData([string]$Name) {
    # 1つの部分のために、新しいフォルダーと、記録の材料を用意します。
    #
    # 部分ごとに新しいフォルダーを使うので、どの部分も、初めて収集するところから始まります。同時に動かしても、
    # ほかの部分と混ざりません。
    # 量の多い NVD のスコアと Amazon Linux の VEX は、取り直さずに、前に取った記録を写します。
    # NVD につながらないことにした部分（Late）では、NVD のスコアの記録を写しません。
    #
    # 受け取る値
    #   Name: フォルダーの名前に付ける言葉。例: real-servers-narrow
    $script:root = New-CWTestFolder $Name
    $script:data = Join-Path $script:root 'data'
    $script:step = 0
    if (-not $script:down) { Copy-TestNvd $script:data; Read-TestNvd $script:data }
    Copy-TestVex $script:data
    Write-Output ('記録の場所: ' + $script:root)
}

function New-TestLists([Collections.IDictionary]$Files, [string]$Server = '', [string[]]$Lines = @()) {
    # サーバーの一覧を入れたフォルダーを、新しく作ります。人が一覧を取り直して、置き直したことに当たります。
    #
    # 本物の一覧を写すときに、サーバーが起動した時刻を 0 に書き換えます。どのパッケージも、
    # 起動した後に入れたことになるので、再起動が済んでおらず、更新済み（修正版が入っていて、
    # 再起動も済んでいること）になりません。更新済みの判定は、別のテスト（tests\Test-RealUpdated.ps1）
    # が確かめるので、ここでは混ざらないようにします。
    #
    # 受け取る値
    #   Files: 表。見出しはサーバーの名前、中身は本物の一覧のファイルの場所
    #   Server、Lines: 1台の一覧にだけ行を加えるときに、そのサーバーの名前と、加える行を渡す。行は、
    #     一覧の2つ目の部分（OS の配布元のほかから入れたもの）の終わりに入れる
    # 返す値: 作ったフォルダーの場所
    $script:step++
    $folder = Join-Path $script:root ('lists-' + $script:step)
    [void][IO.Directory]::CreateDirectory($folder)
    foreach ($name in $Files.Keys) {
        # 起動した時刻を書き換えます。例: 「boot=1798700000」を「boot=0」にする
        $text = [regex]::Replace((Read-CWText -Path $Files[$name]), 'boot=\d+', 'boot=0')
        if ($name -ceq $Server) {
            # 行を加えます。一覧の最後の行には、行の数（lines=）が書いてあります。数が合わない一覧は
            # 使えないものとして扱われるので、数も、加えた分だけ増やします。
            $count = [int][regex]::Match($text, ' lines=(\d+)').Groups[1].Value
            $text = $text.Replace("`n# kernel`n", "`n" + ($Lines -join "`n") + "`n# kernel`n").Replace(' lines=' + $count, ' lines=' + ($count + $Lines.Length))
        }
        Write-CWNewFile -Path (Join-Path $folder ($name + '.txt')) -Text $text
    }
    return $folder
}

function Invoke-TestCollection([string]$Lists, [DateTimeOffset]$At, [string]$Source = '', [switch]$Plain) {
    # 収集を1回動かし、その回の判定の記録（何を知らせるかを決めた結果のファイル）を読んで返します。
    #
    # 動かすのは、実際の運用と同じ、このシステムの収集です。Teams の送り先を渡さないので、Teams には送りません。
    # 終了コードなど、収集が返した値は $script:result に残します。
    #
    # 受け取る値
    #   Lists: サーバーの一覧を入れたフォルダー
    #   At: 収集に「今」として渡す時刻。10分後や翌日の収集を、待たずに動かすため
    #   Source: 調査する取得元の名前。渡すと、ほかの取得元は調査せず、前の調査の記録から判定する
    #   Plain: 付けると、設定に Servers を書かない。サーバーの一覧で絞らない設定になる

    # 設定ファイルを作ります。RHEL 8 のサーバーは test-a と test-b、Amazon Linux 2023 のサーバーは test-c です。
    # 通知の範囲は書かないので、どちらの製品も「重要まで」になります。スコアの変化は、
    # 0.1 の差でも知らせる設定です。
    $products = @([ordered]@{ Name = 'RHEL 8' }, [ordered]@{ Name = 'Amazon Linux 2023' })
    if (-not $Plain) { $products[0]['Servers'] = @('test-a', 'test-b'); $products[1]['Servers'] = @('test-c') }
    $script:step++
    $path = Join-Path $script:root ('settings-' + $script:step + '.json')
    Write-CWNewFile -Path $path -Text (ConvertTo-CWJson ([ordered]@{ Products = $products; Software = @(); ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true } }))
    # 渡された時刻と、この PC の時計の差を覚えます。収集には、その差だけずらした時計を渡します。
    $script:offset = $At - [DateTimeOffset]::UtcNow
    $script:result = Invoke-CWCollection -DataDirectory $script:data -SettingsPath $path -ListDirectory $Lists -Source $Source -Fetch $script:fetch -Clock { [DateTimeOffset]::UtcNow + $script:offset } -Echo
    # 判定の記録を読みます。どの回でも、Teams に送る1通が、大きさの上限（25,600バイト）
    # に収まっていることを確かめます。
    $record = (Read-CWJsonFile -Path (Join-Path $script:data ('judgements\' + $script:result.JudgementId + '.json'))).Value
    foreach ($message in $record['Messages']) { Assert-CWTrue ([Text.Encoding]::UTF8.GetByteCount([string]$message['Text']) -le 25600) ('メッセージの大きさが、上限までに収まる: ' + $message.Id) }
    return $record
}

function Read-TestNames([string[]]$Lists, [string[]]$Modules, [string[]]$Unused = @('コンテナー', 'Flatpak')) {
    # サーバーに入っているものの名前を、dnf の答えから集めます。テストが、知らせるはずのものを
    # 数えるときに使います。
    #
    # 集めるのは、パッケージの名前、元のパッケージ（そのパッケージを作るもとになったもの）の名前、
    # 渡されたモジュールの名前です。公開元が、そのどれかの名前で書くためです。
    # dnf の答えは、1行がパッケージ1つです。欄は「|」で区切ってあります。
    # 例: openssl-libs|openssl|1.1.1k-14.el8_6
    #
    # 受け取る値
    #   Lists: 一覧の名前。どれか1つに入っていれば、入っているものとする。例: rhel-0
    #   Modules: モジュール（httpd の 2.4 系のように、系列を選んで入れるもの）の名前。例: httpd:2.4
    #   Unused: どのサーバーでも使っていないもの。指定が無ければ、コンテナーと Flatpak の両方
    # 返す値: 入っているものの表（tests\RealCount.ps1 の New-TestInstalled が作る）
    $found = [Collections.Generic.List[string]]::new()
    foreach ($list in $Lists) { foreach ($line in (Read-CWText -Path (Join-Path $ListFolder ($list + '.dnf'))).Split("`n")) { if ($line) { $found.Add($line.Split('|')[0]); $found.Add($line.Split('|')[1]) } } }
    foreach ($module in $Modules) { $found.Add($module) }
    return (New-TestInstalled $found.ToArray() $Unused)
}

function New-TestKernelList([string]$Name, [string[]]$On) {
    # 本物の kernel のパッケージを入れて取った一覧を写し、どの部品が動いているかを、
    # 渡された名前に合わせて書き換えます。
    #
    # 元の一覧は、Windows の中の Linux（WSL）のコンテナーで取りました。コンテナーの中で動いているのは WSL の
    # kernel なので、どの部品が動いているかは、サーバーとは違います。そこで、この関数で決めます。
    # 動いている kernel の版は、その系列のいちばん古いものに書き換えます。上の New-TestLists と同じで、
    # 更新済みのものを無くすためです。kernel が更新済みかは、起動した時刻ではなく、動いている版で決まります。
    #
    # 受け取る値
    #   Name: 元の一覧の名前。rhelkernel（RHEL 8）か amazonkernel（Amazon Linux 2023）
    #   On: 動いていることにする部品の名前
    # 返す値（表）
    #   List: 作った一覧の場所
    #   On: 受け取った部品の名前のまま。テストが数えるときに、この表ごと渡す（tests\RealCount.ps1
    #     の Get-TestIdle）
    $script:step++
    $path = Join-Path $script:root ($Name + '-' + $script:step + '.txt')
    # 動いている kernel の版を書き換えてから、1行ずつに分けます。
    # 例: 一覧の最後の行の「kernel=4.18.0-553.6.1.el8_10.x86_64」を「kernel=4.18.0-80.el8.x86_64」にする
    $oldest = @{ rhelkernel = '4.18.0-80.el8.x86_64'; amazonkernel = '6.1.10-15.42.amzn2023.x86_64' }
    $rows = [regex]::Replace((Read-CWText -Path (Join-Path $ListFolder ($Name + '.txt'))), ' kernel=\S+ lines=', (' kernel=' + $oldest[$Name] + ' lines=')).Split("`n")
    # 「part」で始まる行が、部品1つ分です。2つ目の欄が部品の名前、4つ目の欄が、動いているかの印（on）です。
    # 渡された部品にだけ、印を付けます。
    # 例: part | xfs | kernel | on | libcrc32c | fs-xfs（区切りは、実際にはタブ）
    for ($i = 0; $i -lt $rows.Length; $i++) {
        if (-not $rows[$i].StartsWith("part`t", [StringComparison]::Ordinal)) { continue }
        $cells = $rows[$i].Split("`t")
        $cells[3] = ''
        if ($On -ccontains $cells[1]) { $cells[3] = 'on' }
        $rows[$i] = $cells -join "`t"
    }
    # 書き換えた一覧を保存し、modprobe の答え（.deps）を、同じ名前で隣に写します。
    Write-CWNewFile -Path $path -Text ($rows -join "`n")
    [IO.File]::Copy((Join-Path $ListFolder ($Name + '.deps')), [IO.Path]::ChangeExtension($path, '.deps'))
    return @{ List = $path; On = $On }
}

# 絞る前（Open）には知らせるはずで、絞った後（Narrow）には知らせないはずのものを返します。どちらも、
# 下の Get-TestState が返す表です。
function Get-TestLess($Open, $Narrow) { return , [string[]]@($Open.Told.Keys | Where-Object { -not $Narrow.Told.ContainsKey($_) }) }

function Get-TestState([AllowNull()]$Rhel, [AllowNull()]$Amazon, [AllowNull()]$RhelIdle = $null, [AllowNull()]$AmazonIdle = $null) {
    # 今の調査の記録から、知らせるはずのものを、テストが自分で数えます。このシステムが知らせたものと比べる、
    # 「正しい答え」です。数えるのには tests\RealCount.ps1 の道具を使い、このシステムの判定は使いません。
    #
    # 受け取る値
    #   Rhel、Amazon: 入っているものの表（上の Read-TestNames が返す）。値なし（$null）なら、一覧では絞らない
    #   RhelIdle、AmazonIdle: 動くことの無い kernel の部品だけの CVE の番号（Get-TestIdle が返す）。
    #     値なしなら、部品では絞らない
    # 返す値（表）
    #   Told: 知らせるはずのもの。見出しは CVE の番号か勧告の ID、中身は Kev（悪用を確認済み）、
    #     Critical（重大）、Important（重要）のどれか
    #   Products: 製品ごとの結果。見出しは製品の名前
    #   Kev: 悪用が確認された CVE の番号
    $kev = Read-TestKev $script:kept['CISAKEV']['Text']
    # Amazon Linux 2023 は、修正版の出たもの（勧告）と、まだ無いもの（VEX）を、合わせて数えます。
    $products = [ordered]@{
        'RHEL 8' = (Read-TestRecords (Read-TestSite $script:data 'RedHat') $Rhel $RhelIdle)
        'Amazon Linux 2023' = (Join-TestVex (Read-TestRecords (Read-TestSite $script:data 'AmazonLinux2023') $Amazon $AmazonIdle) $script:data $Amazon $AmazonIdle)
    }
    return @{ Told = (Get-TestExpected -Products $products -Kev $kev -Wide @('RHEL 8', 'Amazon Linux 2023')); Products = $products; Kev = $kev }
}

function Get-TestGrown($Before, $After) {
    # 見張る範囲が広がったときに、監視の開始に載るはずのものを選びます。次のどれかに当たるものです。
    # - 初めて条件に当たったものと、重要から、重大か悪用を確認済みに重くなったもの
    # - 関係する製品が増えたもの
    # - 同じ製品の中で、関係する名前（パッケージなど）が増えたもの
    #
    # 受け取る値
    #   Before、After: 広がる前と後の、上の Get-TestState が返した表
    # 返す値: CVE の番号か勧告の ID の一覧
    $found = [Collections.Generic.List[string]]::new()
    foreach ($key in $After.Told.Keys) {
        # 上の3つを、順に調べます。1つでも当たれば選びます。
        $grew = -not $Before.Told.ContainsKey($key) -or ($After.Told[$key] -cne 'Important' -and $Before.Told[$key] -ceq 'Important')
        foreach ($product in $After.Products.Keys) { if ($After.Products[$product].ContainsKey($key) -and -not $Before.Products[$product].ContainsKey($key)) { $grew = $true } }
        foreach ($product in $After.Products.Keys) { if ($After.Products[$product].ContainsKey($key) -and $Before.Products[$product].ContainsKey($key) -and $After.Products[$product][$key].Names.Count -gt $Before.Products[$product][$key].Names.Count) { $grew = $true } }
        if ($grew) { $found.Add($key) }
    }
    return , $found.ToArray()
}

function Get-TestStart($Record) {
    # 判定の記録から、監視の開始に載ったものの、CVE の番号か勧告の ID を集めます。監視の開始が無い回なら、
    # 空の一覧を返します。
    $found = [Collections.Generic.List[string]]::new()
    if ($null -ne $Record['Start']) { foreach ($item in (Get-CWItems $Record['Start']['Items'])) { $found.Add([string]$item['Key']) } }
    return , $found.ToArray()
}

function Read-TestText($Record, [string]$Kind) {
    # 判定の記録から、1つの種類の知らせの文を取り出し、すべての行をつないで返します。
    #
    # 知らせは、Teams のカード（枠の中に文を並べて見せる形）で、JSON の文として記録にあります。その中から、
    # 人が読む文だけを取り出します。
    #
    # 受け取る値
    #   Record: 判定の記録
    #   Kind: 知らせの種類。このテストで使うのは、Start（監視の開始）、Report（定期報告）、Problem（運用の問題）
    $lines = [Collections.Generic.List[string]]::new()
    foreach ($message in (Get-CWItems $Record['Messages'])) {
        if ([string]$message['Kind'] -cne $Kind) { continue }
        foreach ($block in (ConvertFrom-CWJson -Text ([string]$message['Text']))['attachments'][0]['content']['body']) { if ($block.ContainsKey('inlines')) { $lines.Add([string]$block['inlines'][0]['text']) } }
    }
    return ($lines.ToArray() -join "`n")
}

function Assert-TestQuiet($Record, [string]$Label) {
    # 出来事も、監視の開始も無い回であることを確かめます。Label は、どの確かめかを示す言葉で、
    # 失敗したときに画面に出ます。
    Assert-CWEqual 0 (Get-CWItems $Record['Events']).Length ($Label + ' 出来事は無い。')
    Assert-CWTrue ($null -eq $Record['Start']) ($Label + ' 監視の開始は無い。')
}

function Get-TestProblems($Record, [string]$Type, [string]$State) {
    # 判定の記録から、運用の問題の知らせのうち、種類と状態の合うものを選びます。
    #
    # 受け取る値
    #   Type: 問題の種類。このテストで見るのは ListProblem（サーバーの一覧の問題）
    #   State: Raised（起きた）か Resolved（直った）
    $found = [Collections.Generic.List[object]]::new()
    foreach ($problem in (Get-CWItems $Record['ProblemEvents'])) { if ([string]$problem['Type'] -ceq $Type -and [string]$problem['State'] -ceq $State) { $found.Add($problem) } }
    return , $found.ToArray()
}

function Show-TestText([string]$Text, [int]$Lines) {
    # 知らせの文の実物を、初めから Lines の数の行だけ、画面に出します。読んで分かる文かを、人が見るためです。
    # 長い行は300字で切ります。サーバーの名前は、テスト用に付けたものなので、画面に出してもかまいません。
    Write-Output '--- 文面の実物'
    foreach ($line in ($Text.Split("`n") | Select-Object -First $Lines)) { if ($line.Length -gt 300) { $line = $line.Substring(0, 300) + '（略）' }; Write-Output ('  ' + $line) }
}

# どの部分でも使う材料をそろえます。まず、本物の一覧のファイルの場所です。名前の後ろの数字は、次の意味です。
# - 0: 公開されているコンテナーの、初めの様子
# - 1: httpd などを加えた後。RHEL 8 には python39、Amazon Linux 2023 には bind-utils も加えた
# - 2: そこから httpd を消した後
$place = @{}
foreach ($name in @('rhel-0', 'rhel-1', 'rhel-2', 'amazon-0', 'amazon-1', 'amazon-2')) { $place[$name] = Join-Path $ListFolder ($name + '.txt') }
# このテストを始めた時刻です。「10分後の収集」などの時刻を、ここから決めます。
$began = [DateTimeOffset]::UtcNow
# サーバー3台の様子を、2通り用意します。$without は httpd がどこにも無い様子、$with は httpd がある様子です。
# Rhel と Amazon は、テストが数えるのに使う、入っているものの表です。Files は、収集に読ませる一覧です。
# 使っているモジュールの名前は、ここに書いて渡します。dnf のモジュールの一覧は、httpd を消した後も、
# httpd:2.4 を「使う」と示すためです。消した後は、残した python39:3.9 だけを渡します。
$without = @{ Rhel = (Read-TestNames @('rhel-0', 'rhel-2') @('python39:3.9')); Amazon = (Read-TestNames @('amazon-2') @()) }
$with = @{ Rhel = (Read-TestNames @('rhel-0', 'rhel-1') @('python39:3.9', 'httpd:2.4')); Amazon = (Read-TestNames @('amazon-1') @()) }
$without['Files'] = [ordered]@{ 'test-a' = $place['rhel-0']; 'test-b' = $place['rhel-2']; 'test-c' = $place['amazon-2'] }
$with['Files'] = [ordered]@{ 'test-a' = $place['rhel-0']; 'test-b' = $place['rhel-1']; 'test-c' = $place['amazon-1'] }

# 入っているパッケージでの絞り込みの部分（Narrow）です。次の順に、一覧か設定を替えながら収集し、届いたものを、
# テストが数えたものと比べます。
# (1) 初めから、一覧で絞る。
# (2) httpd が加わる。
# (3) httpd が消える。
# (9) コンテナーか Flatpak を使い始める。または、調べられない所ができる。
# (4) 絞るのをやめる。
# (5) 使える一覧が、前にも今も無い。
if ($Part -ceq 'All' -or $Part -ceq 'Narrow') {
    New-TestData 'real-servers-narrow'
    # (1) 初めから一覧で絞って、収集します。$all は絞らないとき、$narrow は絞ったときに、
    #     知らせるはずのものです。監視の開始に載ったものが $narrow と同じかを見ます。足りなくても、余分でも、
    #     失敗です。続けて、1件ずつ、重さも同じかを見ます。
    $record = Invoke-TestCollection -Lists (New-TestLists $without.Files) -At $began
    $all = Get-TestState $null $null
    $narrow = Get-TestState $without.Rhel $without.Amazon
    $start = Get-TestStart $record
    Assert-TestSame ([string[]]@($narrow.Told.Keys)) $start '(1) 監視の開始に載ったもの。'
    foreach ($item in $record['Start']['Items']) {
        # 判定の記録では、悪用が確認されたものには、重さとは別に、CISA が一覧に載せた日（KevAdded）が付きます。
        # その日があれば Kev に読み替えて、テストの答えと比べます。
        $level = [string]$item['Level']
        if ($item['KevAdded']) { $level = 'Kev' }
        Assert-CWEqual $narrow.Told[[string]$item['Key']] $level ('(1) ' + $item.Key + ' の重さ。')
    }
    # 公開元が書く名前を、「入っている」「決められない」「入っていない」の3つに分けた答えも、
    # 製品ごとに比べます。このシステムの答え（Get-CWInstalledKind）と、テストの答え（Get-TestKind）が、
    # どの名前でも同じはずです。
    # 名前は、調査の記録から集めます。影響なしの行の名前は、知らせることが無いので、除きます。
    foreach ($pair in @(@('RHEL 8', 'RedHat', $without.Rhel), @('Amazon Linux 2023', @('AmazonLinux2023', 'AmazonLinuxVEX'), $without.Amazon))) {
        $product = $pair[0]
        $index = New-CWListIndex $record['Servers'][$product]
        $counts = [ordered]@{ Installed = 0; Unsure = 0; Absent = 0 }
        $items = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($source in $pair[1]) {
            $records = (Read-TestSite $data $source)['Records']
            foreach ($key in $records.Keys) { foreach ($row in $records[$key]['Rows']) { if ($row['Item'] -and $row['Status'] -cne 'NotAffected') { [void]$items.Add([string]$row['Item']) } } }
        }
        foreach ($item in $items) {
            $kind = Get-TestKind $pair[2] $item
            Assert-CWEqual $kind (Get-CWInstalledKind -Index $index -Item $item).Kind ('(1) ' + $product + ' の ' + $item + ' の分け方。')
            $counts[$kind]++
        }
        # 絞るとどれだけ減るかが人に分かるように、この製品だけの件数を、絞る前と後で数えて、画面に出します。
        $one = @{}
        foreach ($state in @(@('前', $all), @('後', $narrow))) {
            $only = Get-TestExpected -Products ([ordered]@{ $product = $state[1].Products[$product] }) -Kev $all.Kev -Wide @($product)
            $one[$state[0]] = Get-TestCountText $only ([string[]]@($only.Keys))
        }
        Write-Output ('確かめた: (1) ' + $product + ' の公開元の名前: 入っている ' + $counts.Installed + '、決められない ' + $counts.Unsure + '、入っていない ' + $counts.Absent)
        Write-Output ('確かめた: (1) ' + $product + ' の絞る前: ' + $one['前'])
        Write-Output ('確かめた: (1) ' + $product + ' の絞った後: ' + $one['後'])
    }
    Write-Output ('確かめた: (1) 2つの製品を合わせて、絞る前 ' + (Get-TestCountText $all.Told ([string[]]@($all.Told.Keys))) + '、絞った後 ' + (Get-TestCountText $narrow.Told $start))
    # コンテナーと Flatpak をどのサーバーでも使っていないので、知らせていないものを比べます。このシステムは、
    # それを判定の記録の Unused に残します（定期報告に、件数を出すため）。テストは、2つとも「使っているかを
    # 確かめられない」として数え直します。そのときに増える分が、Unused と同じはずです。
    $open = Get-TestState (Read-TestNames @('rhel-0', 'rhel-2') @('python39:3.9') @()) (Read-TestNames @('amazon-2') @() @())
    $wanted = [string[]]@($open.Told.Keys | Where-Object { -not $narrow.Told.ContainsKey($_) })
    Assert-TestSame $wanted ([string[]](Get-CWItems $record['Unused'])) '(1) コンテナーか Flatpak を使っていないので、知らせていないもの。'
    Write-Output ('確かめた: (1) コンテナーか Flatpak を使っていないので、知らせないもの ' + $wanted.Length + ' 件')
    Show-TestText (Read-TestText $record 'Start') 8

    # (2) 10分後の収集です。test-b と test-c に、httpd が加わりました。新しい脆弱性が出たのではなく、
    #     見張る範囲が広がっただけです。増えた分は、出来事ではなく、監視の開始で届くはずです。
    #     見たいのは一覧を替えたときの動きなので、調査するのは CISA だけにします（-Source）。
    #     ほかの取得元の分は、前の調査の記録から判定します。
    $record = Invoke-TestCollection -Lists (New-TestLists $with.Files) -At $began.AddMinutes(10) -Source 'CISAKEV'
    $wider = Get-TestState $with.Rhel $with.Amazon
    $grown = Get-TestGrown $narrow $wider
    # 増えるものが1件も無ければ、確かめたことにならないので、失敗にします。
    Assert-CWTrue ($grown.Length -gt 0) '(2) httpd が加わって、知らせるものが増える（確かめが、意味を持つ）。'
    Assert-TestSame $grown (Get-TestStart $record) '(2) 監視の開始に載ったもの。'
    Assert-CWEqual 0 (Get-CWItems $record['Events']).Length '(2) 出来事は無い。'
    # 知らせの文に、どの製品の一覧に、何が加わったかが書いてあることも見ます。
    $text = Read-TestText $record 'Start'
    Assert-CWTrue ($text.Contains('RHEL 8 のサーバーの一覧に、') -and $text.Contains('httpd:2.4')) '(2) 知らせに、加わった名前がある。'
    Show-TestText $text 8
    Write-Output ('確かめた: (2) httpd が加わって、監視の開始に載ったもの ' + $grown.Length + ' 件')

    # (3) httpd の無い一覧に戻します。減るだけなので、何も届かないはずです。一覧が変わったので、
    #     取得元に変わりが無くても、判定はやり直すはずです。
    $record = Invoke-TestCollection -Lists (New-TestLists $without.Files) -At $began.AddMinutes(20) -Source 'CISAKEV'
    Assert-CWTrue $script:result.Judged '(3) 一覧が変わったので、判定し直す。'
    Assert-TestQuiet $record '(3)'
    Assert-CWEqual 0 (Get-CWItems $record['Messages']).Length '(3) 何も届かない。'
    # もう一度、同じ一覧で収集します。一覧も取得元も変わっていないので、判定もしないはずです。
    $record = Invoke-TestCollection -Lists (New-TestLists $without.Files) -At $began.AddMinutes(30) -Source 'CISAKEV'
    Assert-CWTrue (-not $script:result.Judged) '(3) 一覧も、取得元も同じ回は、判定し直さない。'
    Write-Output '確かめた: (3) httpd が消えても、何も届かない。同じ一覧の回は、判定し直さない'

    # (9) コンテナーと Flatpak は、パッケージ（RPM）の記録に出ません。そこで、このシステムは、
    #     どのサーバーでも使っていないと確かめられたときだけ、その分の脆弱性を除きます。1台でも使い始めるか、
    #     調べられない所ができると、除いていた分が、監視の開始で届くはずです。次の3つの場合を、1つずつ試します。
    # - test-b が、コンテナーを使い始める
    # - test-a が、Flatpak を使い始める
    # - test-c に、調べられない所がある。使っていないと言い切れないので、コンテナーと Flatpak の両方が対象に戻る
    # 試すたびに、元の一覧に戻します。使わなくなったことになり、何も届かないはずです。
    # 加える行は、uses-1.txt から取ります。本物の podman（コンテナーを動かす道具）
    # と flatpak を使っている所で取った一覧です。
    $used = (Read-CWText -Path (Join-Path $ListFolder 'uses-1.txt')).Split("`n")
    $minute = 31
    # 場合ごとに、サーバーの名前、加える行の種類、RHEL 8 で使っていないもの、Amazon Linux 2023 で
    # 使っていないものを並べています。後ろの2つは、テストが数えるときに使います。
    foreach ($case in @(@('test-b', 'container-store', @('Flatpak'), @('コンテナー', 'Flatpak')), @('test-a', 'flatpak', @('コンテナー'), @('コンテナー', 'Flatpak')), @('test-c', 'unread', @('コンテナー', 'Flatpak'), @()))) {
        # 加える行を決めます。「調べられない所」（unread）の行だけは、ここで作ります。
        # サーバーで動かす命令（docs/server-list.md）が書くのと、同じ形です。
        # ほかの2つは、本物の一覧から、その種類の行を選びます。1行だけ見つかるはずです。
        # コンテナーの行は名前の欄が空で、Flatpak の行は名前が入っています。
        # 例: flatpak | org.gtk.Gtk3theme.Adwaita-dark | | /home/op/…（区切りは、実際にはタブ）
        $lines = [string[]]@("unread`tネットワークの先のフォルダー`t`t/mnt/test")
        if ($case[1] -cne 'unread') { $lines = [string[]]@($used | Where-Object { $_.StartsWith($case[1] + "`t`t", [StringComparison]::Ordinal) -or $_ -cmatch ('^' + $case[1] + '\t[^\t]+\t\t/') }); Assert-CWEqual 1 $lines.Length ('(9) 本物の行: ' + $case[1]) }
        # その行を加えた一覧で収集し、監視の開始に載ったものを、テストが数えた「増えるはずのもの」と比べます。
        $record = Invoke-TestCollection -Lists (New-TestLists $without.Files $case[0] $lines) -At $began.AddMinutes($minute) -Source 'CISAKEV'
        $after = Get-TestState (Read-TestNames @('rhel-0', 'rhel-2') @('python39:3.9') $case[2]) (Read-TestNames @('amazon-2') @() $case[3])
        $grown = Get-TestGrown $narrow $after
        Assert-TestSame $grown (Get-TestStart $record) ('(9) 監視の開始に載ったもの: ' + $case[1])
        Assert-CWEqual 0 (Get-CWItems $record['Events']).Length '(9) 出来事は無い。'
        Write-Output ('確かめた: (9) ' + $case[1] + ' の行が加わって、監視の開始に載ったもの ' + $grown.Length + ' 件')
        if ($grown.Length -gt 0) { Show-TestText (Read-TestText $record 'Start') 3 }
        # 行の無い、元の一覧に戻して収集します。
        $record = Invoke-TestCollection -Lists (New-TestLists $without.Files) -At $began.AddMinutes($minute + 1) -Source 'CISAKEV'
        Assert-TestQuiet $record '(9) 使わなくなった:'
        $minute += 2
    }

    # (4) 設定から Servers を消して（-Plain）、絞るのをやめます。除いていた分だけが、監視の開始で届くはずです。
    #     一覧を使わなくなるので、判定の記録にも、一覧は残らないはずです。
    $record = Invoke-TestCollection -Lists (New-TestLists ([ordered]@{})) -At $began.AddMinutes(40) -Source 'CISAKEV' -Plain
    $grown = Get-TestGrown $narrow $all
    Assert-TestSame $grown (Get-TestStart $record) '(4) 監視の開始に載ったもの。'
    Assert-CWEqual 0 (Get-CWItems $record['Events']).Length '(4) 出来事は無い。'
    Assert-CWTrue (-not (Test-CWKey $record 'Servers')) '(4) 絞らない製品の一覧は、記録に無い。'
    Show-TestText (Read-TestText $record 'Start') 4
    Write-Output ('確かめた: (4) 絞るのをやめて、監視の開始に載ったもの ' + $grown.Length + ' 件')

    # (5) 設定に Servers を書き直しますが、一覧のファイルは1つも置きません。直前の回は絞っていないので、
    #     前に使えた一覧もありません。このシステムは、絞らずに、すべてを対象にするはずです。
    #     直前の回と範囲が同じなので、脆弱性の知らせは届きません。
    $record = Invoke-TestCollection -Lists (New-TestLists ([ordered]@{})) -At $began.AddMinutes(50) -Source 'CISAKEV'
    Assert-TestQuiet $record '(5)'
    # 代わりに、2つの製品のそれぞれで、「サーバーの一覧の問題」を知らせるはずです。Continues は、
    # 前の一覧で絞り続けているか、の印です。ここでは「いいえ」になります。終了コードの 2 は、
    # 収集は終わったけれど、運用の問題がある、という意味です。
    $raised = Get-TestProblems $record 'ListProblem' 'Raised'
    Assert-CWEqual 2 $raised.Length '(5) 2つの製品の、サーバーの一覧の問題を知らせる。'
    foreach ($problem in $raised) { Assert-CWTrue (-not $problem['Continues'] -and ([string]$problem['Detail']).Contains('ファイルが無い')) ('(5) すべてを対象にしていることと、理由: ' + $problem.Detail) }
    Assert-CWTrue (-not (Test-CWKey $record 'Servers')) '(5) 使える一覧は、記録に無い。'
    Assert-CWEqual 2 $script:result.ExitCode '(5) 終了コードは 2。'
    Show-TestText (Read-TestText $record 'Problem') 4
    Write-Output '確かめた: (5) 使える一覧が無いときは、すべてを対象にして、知らせる'
}

# 下の Kernel と Late の部分で、動いていることにする kernel の部品です。$usual は、AWS のサーバーでいつも
# 動いている部品の代表です。ディスク、ネットワーク、ファイルシステム、CPU の部品を選んでいます。$more は、
# それに、2台目のサーバーが使う3つを足したものです。
$usual = [string[]]@('ena', 'nvme', 'nvme_core', 'xfs', 'libcrc32c', 'crc32c_intel', 'ata_piix', 'libata', 'i2c_piix4', 'serio_raw', 'sunrpc', 'dm_mod', 'intel_rapl_msr', 'intel_rapl_common')
$more = [string[]]@($usual + @('nfsv4', 'dm_multipath', 'sg'))
# 下の (14) で使う、本物の kernel で測った結果です。一般の利用者（root でない人）の操作だけで動き出した、
# kernel の部品の名前が並んでいます。
# AlmaLinux 8（RHEL 8 の互換の OS）の kernel 4.18.0-553.187.1 と、Amazon Linux 2023 の kernel 6.1.193-244.422 を
# 起動し、利用者にできる操作を試しました（2027-01-01。設計書 15章の実験 BO）。
# 同じ名前の部品でも、どちらの kernel で動き出したかを分けてあります。both は両方の kernel で、
# rhelkernel は AlmaLinux 8 だけで、amazonkernel は Amazon Linux 2023 だけで動き出したものです。
# raid6_pq と xor は、btrfs（ファイルシステムの1つ）のある Amazon Linux 2023 だけで動き出しました。
$script:started = @{ both = @'
8021q af_key af_packet_diag ansi_cprng anubis arc4 auth_rpcgss binfmt_misc blowfish_common blowfish_generic blowfish_x86_64 bonding bridge
camellia_aesni_avx2 camellia_aesni_avx_x86_64 camellia_generic camellia_x86_64 can can_bcm can_dev can_raw cast5_avx_x86_64 cast5_generic
cast6_avx_x86_64 cast6_generic cast_common ccm ceph chacha20poly1305 cifs cifs_arc4 cifs_md4 cls_basic cls_bpf cls_flow cls_flower cls_fw cls_route
cls_u32 cmac crc32_generic crc_itu_t crypto_user des3_ede_x86_64 des_generic dns_resolver dummy ebt_limit ebt_mark ebt_pkttype echainiv em_cmp
em_ipset em_meta em_nbyte em_text em_u32 esp4 esp6 fcrypt fscache garp geneve grace gre ib_core ifb inet_diag ip6_gre ip6_tunnel ip6_udp_tunnel
ip6_vti ip_gre ip_set ip_tunnel ip_vs ip_vti ipip ipvlan ipvtap iw_cm khazad libarc4 libceph llc lockd lrw macvlan macvtap md4 michael_mic
mpls_iptunnel mpls_router mrp msdos netlink_diag nf_conncount nf_conntrack nf_conntrack_netlink nf_defrag_ipv4 nf_defrag_ipv6 nf_dup_ipv4 nf_dup_ipv6
nf_dup_netdev nf_flow_table nf_flow_table_inet nf_log_syslog nf_nat nf_reject_ipv4 nf_reject_ipv6 nf_socket_ipv4 nf_socket_ipv6 nf_tables
nf_tproxy_ipv4 nf_tproxy_ipv6 nfnetlink nfnetlink_cthelper nfnetlink_cttimeout nfnetlink_log nfnetlink_queue nfs nfs_acl nfsd nft_chain_nat nft_compat
nft_connlimit nft_ct nft_dup_ipv4 nft_dup_ipv6 nft_dup_netdev nft_fib nft_fib_inet nft_fib_ipv4 nft_fib_ipv6 nft_fib_netdev nft_flow_offload
nft_fwd_netdev nft_hash nft_limit nft_log nft_masq nft_nat nft_numgen nft_objref nft_queue nft_quota nft_redir nft_reject nft_reject_bridge
nft_reject_inet nft_reject_ipv4 nft_reject_ipv6 nft_socket nft_tproxy nft_xfrm nlmon openvswitch overlay pcbc pcrypt poly1305_generic poly1305_x86_64
ppp_generic pppoe pppox raw_diag rmd160 sch_codel sch_fq sch_hfsc sch_hhf sch_htb sch_ingress sch_pie sch_plug sch_prio sch_sfq sch_tbf
scsi_transport_iscsi seed serpent_avx2 serpent_avx_x86_64 serpent_generic serpent_sse2_x86_64 sit slhc squashfs stp tap tcp_diag tea team tls tun
tunnel4 tunnel6 twofish_avx_x86_64 twofish_common twofish_generic twofish_x86_64 twofish_x86_64_3way udf udp_diag udp_tunnel unix_diag veth virtiofs
vmac vmw_vmci vmw_vsock_virtio_transport_common vmw_vsock_vmci_transport vrf vsock vsock_diag vsock_loopback vxlan wp512 xcbc xfrm6_tunnel
xfrm_interface xt_AUDIT xt_CHECKSUM xt_CLASSIFY xt_CONNSECMARK xt_CT xt_DSCP xt_HL xt_HMARK xt_IDLETIMER xt_LOG xt_NETMAP xt_NFLOG xt_NFQUEUE
xt_RATEEST xt_REDIRECT xt_SECMARK xt_TCPMSS xt_TCPOPTSTRIP xt_TEE xt_TPROXY xt_TRACE xt_addrtype xt_bpf xt_cgroup xt_cluster xt_comment xt_connbytes
xt_connlabel xt_connlimit xt_connmark xt_conntrack xt_cpu xt_devgroup xt_dscp xt_ecn xt_esp xt_hashlimit xt_helper xt_hl xt_iprange xt_ipvs xt_length
xt_limit xt_mac xt_mark xt_multiport xt_osf xt_owner xt_physdev xt_pkttype xt_policy xt_quota xt_rateest xt_realm xt_recent xt_sctp xt_set xt_socket
xt_state xt_statistic xt_string xt_tcpmss xts
'@; rhelkernel = @'
6lowpan atm bluetooth bnep cfg80211 chacha20_generic chacha20_x86_64 cls_matchall cls_rsvp cls_rsvp6 cls_tcindex cmtp cramfs crc8 dh_generic dlci dlm
ecdh_generic fuse gfs2 gigaset hci_uart hidp ib_cm ib_ipoib ieee802154 ieee802154_6lowpan ieee802154_socket intel_qat kernelcapi l2tp_core l2tp_ip
l2tp_ip6 macsec n_gsm n_hdlc nf_flow_table_ipv4 nf_flow_table_ipv6 nf_osf nft_counter oprofile ppp_async ppp_synctty pps_ldisc pptp qrtr rdma_cm
rfcomm rfkill rmd128 rmd256 rmd320 rpcrdma salsa20_generic sch_mqprio_lib seqiv ser_gigaset sha3_generic tgr192 vsockmon xsk_diag xt_dccp
'@; amazonkernel = @'
af_alg algif_aead algif_hash algif_rng algif_skcipher authenc authencesn blake2b_generic bpfilter btrfs cbc cfb chacha_generic chacha_x86_64
cls_cgroup cts curve25519_x86_64 ecb em_ipt erofs essiv exfat gcm keywrap ksocklnd libcfs libchacha libchacha20poly1305 libcurve25519_generic libdes
libpoly1305 lnet lz4 lz4_compress lz4_decompress lz4hc lz4hc_compress mpls_gso netdevsim netfs nf_synproxy_core nfnetlink_acct nfnetlink_osf nft_osf
nft_synproxy nft_tunnel nls_utf8 nsh ntfs3 obdclass ofb psample raid6_pq rds rds_tcp sch_cake sch_cbs sch_choke sch_drr sch_gred sch_mqprio sch_multiq
sch_netem sch_qfq sch_red sch_sfb sch_teql sctp sctp_diag ufs vcan vfio vfio_iommu_type1 vhost vhost_iotlb vhost_net vhost_vsock wireguard xfrm_algo
xfrm_user xor xt_MASQUERADE xt_ipcomp xt_l2tp xt_nfacct xt_time xt_u32 xxhash_generic zstd zstd_compress
'@ }

# kernel の部品での絞り込みの部分（Kernel）です。kernel の脆弱性の多くは、機器のドライバーなど、
# 使っていない部品の欠陥です。どのサーバーでも動くことの無い部品だけのものは、1件ずつは知らせません
# （設計書 7.4 の「kernel の部品」）。次の順に確かめます。
# (10) 部品を調べられないサーバーが、1台ある。
# (11) すべてのサーバーで、調べられた。
# (12) 止まっていた部品が動く。その後、止まる。
# (13) 翌日の定期報告。
# (16) 絞るのをやめる。
# (14) 「動くことがある」部品の決め方を、測った結果と比べる。
if ($Part -ceq 'All' -or $Part -ceq 'Kernel') {
    New-TestData 'real-servers-kernel'
    # $named は、CVE ごとに、直したソースのファイルの名前を並べた表です。どの部品の欠陥かを、
    # テストが決めるのに使います。続く3つは、サーバー3台分の一覧です。test-b だけは、
    # 動いている部品を3つ多くします。
    $named = Read-TestNvdFiles $script:data
    $rhelFirst = New-TestKernelList 'rhelkernel' $usual
    $rhelSecond = New-TestKernelList 'rhelkernel' $more
    $amazonFirst = New-TestKernelList 'amazonkernel' $usual

    # (10) test-b にだけ、部品を調べられない一覧（rhel-0）を置きます。この一覧に書いてある、
    #      動いている kernel は WSL のもので、対応の表（src\KernelParts.txt）にありません。RHEL 8 は、
    #      1台でも調べられなければ部品では絞らず、Amazon Linux 2023 だけを部品で絞るはずです。
    $mixed = [ordered]@{ 'test-a' = $rhelFirst.List; 'test-b' = $place['rhel-0']; 'test-c' = $amazonFirst.List }
    $record = Invoke-TestCollection -Lists (New-TestLists $mixed) -At $began
    # 知らせるはずのものを、テストが数えます。$open は、どちらの製品も部品では絞らないとき、$half は、
    # Amazon Linux 2023 だけを部品で絞ったときです。$amazonIdle を作るときの「2」は、対応の表での、
    # Amazon Linux 2023 の 6.1 系の番号です。
    $kev = Read-TestKev $script:kept['CISAKEV']['Text']
    $rhel = Read-TestNames @('rhelkernel', 'rhel-0') @()
    $amazon = Read-TestNames @('amazonkernel') @()
    $amazonIdle = Get-TestIdle -Lists @($amazonFirst) -Digit '2' -Files $named -Kev $kev
    $open = Get-TestState $rhel $amazon
    $half = Get-TestState $rhel $amazon $null $amazonIdle
    # 監視の開始に載ったものと、部品で除いたものを、テストの答えと比べます。このシステムは、部品で除いたものを、
    # 判定の記録の Idle に残します。
    Assert-TestSame ([string[]]@($half.Told.Keys)) (Get-TestStart $record) '(10) 監視の開始に載ったもの。'
    Assert-TestSame (Get-TestLess $open $half) ([string[]](Get-CWItems $record['Idle'])) '(10) 動くことの無い部品だけなので、知らせていないもの。'
    # 監視の開始の「サーバーの一覧: 」で始まる行に、RHEL 8 を部品で絞っていないことと、
    # その理由が書いてあるはずです。絞っている Amazon Linux 2023 のことは、書きません。
    $line = @((Read-TestText $record 'Start').Split("`n") | Where-Object { $_.StartsWith('サーバーの一覧: ', [StringComparison]::Ordinal) })
    Assert-CWTrue ($line.Count -eq 1 -and $line[0].Contains('RHEL 8 の kernel は、部品を調べられていないので、すべてが対象（test-b: 動いている kernel') -and -not $line[0].Contains('Amazon Linux 2023 の kernel')) ('(10) 監視の開始に、部品で絞っていない製品と、理由がある: ' + $line[0])
    Write-Output ('  ' + $line[0])
    Write-Output ('確かめた: (10) 部品で絞らない: ' + (Get-TestCountText $open.Told ([string[]]@($open.Told.Keys))) + '。Amazon Linux 2023 だけを絞る: ' + (Get-TestCountText $half.Told ([string[]]@($half.Told.Keys))))

    # (11) 10分後の収集です。test-b の一覧が、部品を調べられるものに替わりました。RHEL 8 も部品で
    #      絞れるようになり、知らせるものが減ります。減るだけなので、何も届かないはずです。
    $both = [ordered]@{ 'test-a' = $rhelFirst.List; 'test-b' = $rhelSecond.List; 'test-c' = $amazonFirst.List }
    $record = Invoke-TestCollection -Lists (New-TestLists $both) -At $began.AddMinutes(10) -Source 'CISAKEV'
    Assert-TestQuiet $record '(11)'
    Assert-CWEqual 0 (Get-CWItems $record['Messages']).Length '(11) 何も届かない。'
    # 部品で除いたものを、テストの答え（$less）と比べます。今度は、RHEL 8 も部品で絞って数えます。「1」は、
    # 対応の表での、RHEL 8 の kernel の番号です。
    $rhel = Read-TestNames @('rhelkernel') @()
    $rhelIdle = Get-TestIdle -Lists @($rhelFirst, $rhelSecond) -Digit '1' -Files $named -Kev $kev
    $open = Get-TestState $rhel $amazon
    $narrow = Get-TestState $rhel $amazon $rhelIdle $amazonIdle
    $less = Get-TestLess $open $narrow
    Assert-TestSame $less ([string[]](Get-CWItems $record['Idle'])) '(11) 動くことの無い部品だけなので、知らせていないもの。'
    # 除いたものの中に、悪用が確認されたものが1件も無いことを見ます。どの部品のものでも、
    # 知らせる決まりのためです。除いたものが少なければ、これを確かめたことにならないので、
    # 500件より多いことも見ます。
    Assert-CWTrue ($less.Length -gt 500 -and @($less | Where-Object { $kev.Contains($_) }).Count -eq 0) '(11) 悪用が確認されたものは、外れない。'
    Write-Output ('確かめた: (11) 部品で絞らない: ' + (Get-TestCountText $open.Told ([string[]]@($open.Told.Keys))) + '。絞った後: ' + (Get-TestCountText $narrow.Told ([string[]]@($narrow.Told.Keys))) + '。外れたもの: ' + (Get-TestCountText $open.Told $less))

    # (12) test-b で、止まっていた mlx5_core（ネットワークカードの部品）が動き出しました。その部品の分だけが、
    #      監視の開始で届くはずです。
    $rhelThird = New-TestKernelList 'rhelkernel' ($more + @('mlx5_core'))
    $record = Invoke-TestCollection -Lists (New-TestLists ([ordered]@{ 'test-a' = $rhelFirst.List; 'test-b' = $rhelThird.List; 'test-c' = $amazonFirst.List })) -At $began.AddMinutes(20) -Source 'CISAKEV'
    $wider = Get-TestState $rhel $amazon (Get-TestIdle -Lists @($rhelFirst, $rhelThird) -Digit '1' -Files $named -Kev $kev) $amazonIdle
    $grown = Get-TestGrown $narrow $wider
    Assert-CWTrue ($grown.Length -gt 0) '(12) 部品が動いて、知らせるものが増える（確かめが、意味を持つ）。'
    Assert-TestSame $grown (Get-TestStart $record) '(12) 監視の開始に載ったもの。'
    Assert-CWEqual 0 (Get-CWItems $record['Events']).Length '(12) 出来事は無い。'
    Show-TestText (Read-TestText $record 'Start') 6
    # 10分後に、その部品が止まりました。減るだけなので、何も届かないはずです。
    $record = Invoke-TestCollection -Lists (New-TestLists $both) -At $began.AddMinutes(30) -Source 'CISAKEV'
    Assert-TestQuiet $record '(12) 止まると:'
    Assert-CWEqual 0 (Get-CWItems $record['Messages']).Length '(12) 止まると、何も届かない。'
    Write-Output ('確かめた: (12) mlx5_core が動いて、監視の開始に載ったもの ' + $grown.Length + ' 件。止まると、何も届かない')

    # (13) 翌日の、最初の収集です。定期報告が届く回です。取得元の応答は、どれも前と同じものを使うので、
    #      新しい知らせは無いはずです。
    $record = Invoke-TestCollection -Lists (New-TestLists $both) -At $began.AddDays(1)
    Assert-TestQuiet $record '(13)'
    # 定期報告に、部品で除いている件数を書いた行が、1行だけあるはずです。どのサーバーの部品も
    # 調べられているので、調べられていないことを知らせる文は、無いはずです。
    $text = (Read-TestText $record 'Report').Split("`n")
    $line = [string[]]@($text | Where-Object { $_.StartsWith('kernel の部品が、どのサーバーでも動くことが無いので知らせていないもの: ' + $less.Length + '件', [StringComparison]::Ordinal) })
    Assert-CWEqual 1 $line.Length ('(13) 定期報告に、除いている件数がある: ' + $less.Length)
    Assert-CWEqual 0 @($text | Where-Object { $_.Contains(' の kernel は、') -or $_.Contains(' の kernel で、') }).Count '(13) 部品を調べられているので、そのことは書かない。'
    Write-Output ('確かめた: (13) ' + $line[0])

    # (16) 設定から Servers を消して、絞るのをやめます。入っていないパッケージの分も、部品で除いていた分も、
    #      監視の開始で届くはずです。部品で除いていたもの（$less）が、1件も残らず戻ったことも見ます。
    $record = Invoke-TestCollection -Lists (New-TestLists ([ordered]@{})) -At $began.AddDays(1).AddMinutes(10) -Source 'CISAKEV' -Plain
    $grown = Get-TestGrown $narrow (Get-TestState $null $null)
    Assert-TestSame $grown (Get-TestStart $record) '(16) 監視の開始に載ったもの。'
    Assert-CWEqual 0 (Get-CWItems $record['Events']).Length '(16) 出来事は無い。'
    $back = [Collections.Generic.HashSet[string]]::new([string[]]$grown, [StringComparer]::Ordinal)
    Assert-CWEqual 0 @($less | Where-Object { -not $back.Contains($_) }).Count '(16) 動くことの無い部品だけなので除いていたものが、すべて戻る。'
    Write-Output ('確かめた: (16) 絞るのをやめて、監視の開始に載ったもの ' + $grown.Length + ' 件。そのうち、動くことの無い部品だけなので除いていたもの ' + $less.Length + ' 件')

    # (14) 「動くことがある」部品の決め方を、本物の kernel で測った結果と比べます。このシステムは、
    #      利用者が使おうとするだけで動き出す部品を、名前の形で見分けます（src\KernelParts.ps1 の
    #      $script:CWKernelAsked）。その形に漏れがあると、動いている部品の脆弱性を、知らせないことになります。
    # 上の (10) から (12) では、この漏れに気づけません。テストの数え方（Get-TestIdle）も、
    # 同じ形の一覧を使うためです。そこで、測った部品が、どれも「動くことがある」に入っているかを、ここで見ます。
    foreach ($name in @('rhelkernel', 'amazonkernel')) {
        # $own.Parts は、このシステムが「動くことがある」とした部品です。$here は、測った部品のうち、
        # この一覧の kernel にもあるものです。無いものは、比べられないので除きます。
        $own = (Read-CWServerFile -Path (New-TestKernelList $name $usual).List).Kernel
        $rows = (Read-CWText -Path (Join-Path $ListFolder ($name + '.txt')))
        $here = [string[]]@(($script:started['both'] + ' ' + $script:started[$name]).Split([char[]]" `n", [StringSplitOptions]::RemoveEmptyEntries) | Where-Object { $rows.Contains("`npart`t" + $_ + "`tkernel`t") -or $rows.Contains("`npart`t" + $_ + "`textra`t") })
        Assert-CWTrue ($here.Length -gt 300) ('(14) ' + $name + ': 比べる部品がある: ' + $here.Length)
        Assert-TestSame ([string[]]@()) ([string[]]@($here | Where-Object { -not $own.Parts.Contains($_) })) ('(14) ' + $name + ': 利用者の操作で動き出した部品で、「動くことがある」に入っていないもの。')
        Write-Output ('確かめた: (14) ' + $name + ': 利用者の操作で動き出した部品 ' + $here.Length + ' 個は、どれも「動くことがある」（全部で ' + $own.Parts.Count + ' 個）')
    }
}

# 最初の収集で、NVD を読めなかったときの部分（Late）です。どの部品の欠陥かは、NVD にある、
# 直したファイルの名前で決めます。NVD を読めない間は、部品では絞れません。次の回に読めると、
# たくさんのものが一度に外れます。そのことを1件ずつ知らせると、100件を超える知らせが一度に届いてしまいます。
# そうならないことを確かめます。
if ($Part -ceq 'All' -or $Part -ceq 'Late') {
    # (15) NVD につながらないことにして、収集します。この印を先に付けるのは、New-TestData に、
    #      NVD のスコアの記録を写させないためです。テストが数えるのに使うスコアの表（testNvd）も、空にします。
    $script:down = $true
    New-TestData 'real-servers-late'
    $script:testNvd = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $rhelFirst = New-TestKernelList 'rhelkernel' $usual
    $rhelSecond = New-TestKernelList 'rhelkernel' $more
    $amazonFirst = New-TestKernelList 'amazonkernel' $usual
    $both = [ordered]@{ 'test-a' = $rhelFirst.List; 'test-b' = $rhelSecond.List; 'test-c' = $amazonFirst.List }
    $rhel = Read-TestNames @('rhelkernel') @()
    $amazon = Read-TestNames @('amazonkernel') @()
    # NVD を読めないので、終了コードは 2（運用の問題がある）になります。監視の開始に載ったものは、
    # NVD のスコアを使わず、部品でも絞らずに数えたものと、同じはずです。
    $record = Invoke-TestCollection -Lists (New-TestLists $both) -At $began
    Assert-CWEqual 2 $script:result.ExitCode '(15) NVD を読めないので、終了コードは 2。'
    $before = Get-TestState $rhel $amazon
    Assert-TestSame ([string[]]@($before.Told.Keys)) (Get-TestStart $record) '(15) NVD を読めない回に、監視の開始に載ったもの。'
    Assert-CWEqual 0 (Get-CWItems $record['Idle']).Length '(15) NVD を読めない回は、部品では絞らない。'

    # 3時間後の収集です。NVD につながるようになりました。初めて読めた回なので、収集は、すべての CVE を、
    # 年ごとのファイルから取ります（約260 MB）。その後の変更を聞く要求には、「0件」
    # の応答を使います（testQuiet）。
    $script:down = $false
    $script:testQuiet = $true
    $record = Invoke-TestCollection -Lists (New-TestLists $both) -At $began.AddHours(3)
    # 読めたスコアと、直したファイルの名前を使って、テストも数え直します。$after は、部品でも絞ったときに、
    # 知らせるはずのものです。
    Read-TestNvd $script:data
    $kev = Read-TestKev $script:kept['CISAKEV']['Text']
    $named = Read-TestNvdFiles $script:data
    $after = Get-TestState $rhel $amazon (Get-TestIdle -Lists @($rhelFirst, $rhelSecond) -Digit '1' -Files $named -Kev $kev) (Get-TestIdle -Lists @($amazonFirst) -Digit '2' -Files $named -Kev $kev)
    # 出来事が無いことと、部品で除いたもの（Idle）が、テストの答えと同じことを見ます。
    Assert-CWEqual 0 (Get-CWItems $record['Events']).Length '(15) 読めた回に、出来事は無い。'
    Assert-TestSame (Get-TestLess (Get-TestState $rhel $amazon) $after) ([string[]](Get-CWItems $record['Idle'])) '(15) 読めた回に、動くことの無い部品だけなので、知らせていないもの。'
    # 前の回には載せて、今は知らせないものが、100件より多くあるはずです。この回の監視の開始に、
    # そうした外れたものが載っていないことを見ます。
    $gone = Get-TestLess $before $after
    Assert-CWTrue ($gone.Length -gt 100) ('(15) 前に載せたものが外れる（確かめが、意味を持つ）: ' + $gone.Length)
    $shown = [Collections.Generic.HashSet[string]]::new((Get-TestStart $record), [StringComparer]::Ordinal)
    Assert-TestSame ([string[]]@()) ([string[]]@($shown | Where-Object { -not $after.Told.ContainsKey($_) })) '(15) 読めた回に、監視の開始に載ったもののうち、外れたもの。'
    # 反対に、NVD のスコアが分かって、初めて条件に当たったものと、重要から重くなったものは、
    # すべて監視の開始に載るはずです。
    $heavier = [string[]]@($after.Told.Keys | Where-Object { -not $before.Told.ContainsKey($_) -or ($before.Told[$_] -ceq 'Important' -and $after.Told[$_] -cne 'Important') })
    Assert-CWTrue ($heavier.Length -gt 0) '(15) NVD のスコアで、初めて当たったか、重くなったものがある（確かめが、意味を持つ）。'
    Assert-TestSame ([string[]]@()) ([string[]]@($heavier | Where-Object { -not $shown.Contains($_) })) '(15) NVD のスコアで、初めて当たったか、重くなったもののうち、監視の開始に載っていないもの。'
    Write-Output ('確かめた: (15) NVD を読めない回: ' + (Get-TestCountText $before.Told ([string[]]@($before.Told.Keys))) + '。読めた回: ' + (Get-TestCountText $after.Told ([string[]]@($after.Told.Keys))) + '。外れた ' + $gone.Length + ' 件は、1件ずつは知らせない')
}

# 一覧が使えないときと、古いときの部分（Trouble）です。次の順に確かめます。
# (6) 1台の一覧が使えなくなる。その後、使えるようになる。
# (7) 翌日の定期報告。
# (8) 一覧を取り直さないまま、70日がたつ。
if ($Part -ceq 'All' -or $Part -ceq 'Trouble') {
    New-TestData 'real-servers-trouble'
    # 初めの収集です。3台とも、使える一覧があります。-OldAlas で前の RSS を渡されていれば、この回だけは、
    # それを使います。(7) で今の RSS に替えたときに、その間に出た勧告が、新しい知らせになるようにするためです。
    if ($OldAlas) { $script:past['AmazonLinux2023'] = $OldAlas }
    $record = Invoke-TestCollection -Lists (New-TestLists $with.Files) -At $began
    $script:past = @{}
    # $wasNarrow は、この回に知らせるはずのものです。$first は、絞り込みに使った一覧の中身を、
    # 1つの文にまとめたものです。次の (6) で、同じ一覧を使い続けているかを比べます。
    $wasNarrow = Get-TestState $with.Rhel $with.Amazon
    $first = Get-CWListText $record['Servers']

    # (6) RHEL 8 の test-b の一覧だけを、使えないものに替えます。作り物ではなく、
    #     本物の一覧のファイルを使います。
    # - ファイルを置かない
    # - 途中で切れたファイルを置く
    # - Amazon Linux 2023 の一覧を、取り違えて置く
    $good = Read-CWText -Path $place['rhel-1']
    $cases = @(
        @('ファイルが無い', $null), @('最後の行が', $good.Substring(0, [int]($good.Length / 2))), @('OS が Amazon Linux 2023', (Read-CWText -Path $place['amazon-1']))
    )
    $minute = 0
    # どの場合も、次のようになるはずです。
    # - 脆弱性の知らせは届かず、絞り込みは、前の一覧で続く
    # - RHEL 8 の問題だけを、ファイルの名前と理由を付けて知らせる。前の一覧で続けている印（Continues）も付く
    # - 理由が前の回と変わっただけでは、「直った」とは知らせない
    # - 終了コードは 2 になる
    foreach ($case in $cases) {
        $folder = New-TestLists ([ordered]@{ 'test-a' = $place['rhel-0']; 'test-c' = $place['amazon-1'] })
        # 場合に合わせて、test-b の一覧を置きます。「ファイルが無い」の場合は、置きません。
        if ($null -ne $case[1]) { Write-CWNewFile -Path (Join-Path $folder 'test-b.txt') -Text $case[1] }
        $minute += 10
        $record = Invoke-TestCollection -Lists $folder -At $began.AddMinutes($minute) -Source 'CISAKEV'
        # 収集の結果が、上のとおりかを、1つずつ見ます。
        $label = '(6) ' + $case[0] + ':'
        Assert-TestQuiet $record $label
        Assert-CWEqual $first (Get-CWListText $record['Servers']) ($label + ' 前の一覧で続ける。')
        $raised = Get-TestProblems $record 'ListProblem' 'Raised'
        Assert-CWEqual 1 $raised.Length ($label + ' 1つの製品の問題だけを知らせる。')
        Assert-CWTrue ([string]$raised[0]['Subject'] -ceq 'RHEL 8' -and [bool]$raised[0]['Continues'] -and ([string]$raised[0]['Detail']).Contains('test-b.txt: ' + $case[0])) ($label + ' 理由: ' + $raised[0].Detail)
        Assert-CWEqual 0 (Get-TestProblems $record 'ListProblem' 'Resolved').Length ($label + ' 理由が変わっただけでは、復旧を知らせない。')
        Assert-CWEqual 2 $script:result.ExitCode ($label + ' 終了コードは 2。')
        Show-TestText (Read-TestText $record 'Problem') 3
    }
    # 3台とも使える一覧に戻します。問題が直ったこと（復旧）を、1件だけ知らせるはずです。
    $record = Invoke-TestCollection -Lists (New-TestLists $with.Files) -At $began.AddMinutes(40) -Source 'CISAKEV'
    Assert-TestQuiet $record '(6) 復旧:'
    Assert-CWEqual 1 (Get-TestProblems $record 'ListProblem' 'Resolved').Length '(6) すべて使えると、復旧を知らせる。'
    Show-TestText (Read-TestText $record 'Problem') 2
    Write-Output '確かめた: (6) 使えない一覧の間は、前の一覧で続ける'

    # (7) 翌日の、最初の収集です。定期報告が届く回です。前の RSS を使っていれば、ここで今の RSS に替わり、
    #     その間に出た勧告が、出来事として届きます。
    $record = Invoke-TestCollection -Lists (New-TestLists $with.Files) -At $began.AddDays(1)
    $nowNarrow = Get-TestState $with.Rhel $with.Amazon
    # 出来事は、どれも、入っているパッケージのもののはずです。前の RSS か今の RSS で数えた「知らせるはずのもの」
    # に、あることを見ます。
    $events = Get-CWItems $record['Events']
    foreach ($event in $events) { Assert-CWTrue ($nowNarrow.Told.ContainsKey([string]$event['Key']) -or $wasNarrow.Told.ContainsKey([string]$event['Key'])) ('(7) 出来事は、入っているパッケージのもの: ' + $event.Key) }
    # 定期報告の「サーバーの一覧: 」で始まる行に、製品ごとに、いつの一覧かが書いてあるはずです。正しい日付は、
    # rhel-0 の一覧の最後の行から取ります。どの一覧も、同じテストが続けて取ったものなので、同じ日付を使います。
    # 例: # end 2027-01-04T01:00:00Z から 2027-01-04
    $text = Read-TestText $record 'Report'
    $line = @($text.Split("`n") | Where-Object { $_.StartsWith('サーバーの一覧: ', [StringComparison]::Ordinal) })
    Assert-CWEqual 1 $line.Count '(7) 定期報告に、サーバーの一覧の行がある。'
    $taken = [DateTimeOffset]::Parse([regex]::Match((Read-CWText -Path $place['rhel-0']), '# end (\S+)').Groups[1].Value)
    foreach ($product in @('RHEL 8', 'Amazon Linux 2023')) {
        Assert-CWTrue ($line[0].Contains($product + ' は ' + $taken.ToLocalTime().ToString('yyyy-MM-dd') + ' の時点')) ('(7) ' + $product + ' の一覧の時点: ' + $line[0])
    }
    Write-Output ('  ' + $line[0])
    # コンテナーも Flatpak も使っていないので知らせていないものの件数も、定期報告にあるはずです。
    # 判定の記録（Unused）の件数と比べます。
    $line = @($text.Split("`n") | Where-Object { $_.StartsWith('コンテナーか Flatpak の分で', [StringComparison]::Ordinal) })
    Assert-CWTrue ($line.Count -eq 1 -and $line[0].EndsWith(': ' + (Get-CWItems $record['Unused']).Length + '件')) '(7) 定期報告に、コンテナーか Flatpak の分の件数がある。'
    Write-Output ('  ' + $line[0])
    # 前の RSS を使ったときは、出来事が1件以上あったことも確かめます。使わなかったときは、出来事が起きないので、
    # 確かめていないことを画面に出します。
    if ($OldAlas) {
        Assert-CWTrue ($events.Length -gt 0) '(7) ALAS の一覧が替わって、出来事がある（確かめが、意味を持つ）。'
        Write-Output ('確かめた: (7) 出来事 ' + $events.Length + ' 件は、どれも、入っているパッケージのもの')
    }
    else { Write-Output '確かめていない: (7) 出来事が、入っているパッケージのものだけか（前の ALAS の RSS を、-OldAlas で渡すと確かめる）' }

    # (8) 一覧を取り直さないまま、一覧を取った日から70日がたった、最初の収集です。取り直しは、
    #     人が予定して行うことなので、このシステムは催促しません（設計書 7.4）。「一覧が古い」とは知らせません。
    #     絞り込みは続け、定期報告に、いつの一覧かを書くはずです。
    $record = Invoke-TestCollection -Lists (New-TestLists $with.Files) -At $taken.AddDays(70)
    Assert-TestQuiet $record '(8) 古い一覧:'
    Assert-CWEqual 0 (Get-TestProblems $record 'ListProblem' 'Raised').Length '(8) 一覧の問題を知らせない。'
    Assert-CWTrue (Test-CWKey $record['Servers'] 'RHEL 8') '(8) 絞り込みは続ける。'
    $line = @((Read-TestText $record 'Report').Split("`n") | Where-Object { $_.StartsWith('サーバーの一覧: ', [StringComparison]::Ordinal) })
    Assert-CWTrue ($line.Count -eq 1 -and $line[0].Contains('RHEL 8 は ' + $taken.ToLocalTime().ToString('yyyy-MM-dd') + ' の時点')) '(8) 定期報告に、一覧の時点がある。'
    Assert-CWEqual 0 @($record['Messages'] | Where-Object { ([string]$_['Text']).Contains('一覧が古い') }).Count '(8) 一覧が古いとは知らせない。'
    Write-Output '確かめた: (8) 70日前の一覧でも、知らせずに続け、定期報告に時点だけを書く'
}
# ここまで来れば、合格です。確かめた部分と、使った PowerShell の版を、画面に出します。
Write-Output ('合格 Test-RealServers（確かめた部分は ' + $Part + ' で、使った版は ' + $PSVersionTable.PSVersion + '）')
