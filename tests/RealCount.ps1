# 実際の取得元のデータを使うテストが、共通に使う「数え方」の道具です。
#
# このシステムの知らせが正しいかを見るには、比べる相手の「正しい答え」が要ります。どの CVE を、
# どの重さで知らせるはずか、という答えです。ここにある道具を使って、テストがその答えを、
# 公開元のデータから自分で数えます。
# 数えるときに、このシステムの判定のプログラム（src\Judge.ps1 など）は使いません。同じプログラムで2回数えても、
# 同じ間違いの答えが2つ並ぶだけで、間違いに気づけないためです。そこで、同じ決まり（設計書 5.1）を、
# ここに別の書き方で書いています。公開元のファイルを読む方法も、できるだけ変えています。
#
# このシステムの部品（src フォルダー）も少し使いますが、ファイルを読む、通信する、といった下働きのためです。
# どちらの関数かは、名前で見分けられます。
# - 「-」の後ろが CW で始まる関数: このシステムの部品。ただし、確かめの道具（Assert-CWTrue など）
#   は tests\Assert.ps1 にある
# - 「-」の後ろが Test で始まる関数: テストの側で書いたもの
# 数えることそのものに、このシステムのものを使うのは、Get-TestIdle だけです。何を使うかは、
# その関数の初めに書いています。
#
# このファイルだけを動かすことはありません。次の13個のテストが、初めに読み込んで使います。
# どの道具をどのテストが使うかは、関数ごとの「使うテスト」に書いています。そこでは、名前の初めの「Test-Real」
# を省きます。「Level」なら、tests\Test-RealLevel.ps1 のことです。
# - Level: 重大か重要かの判定と、通知の範囲の切り替え
# - Fix: 修正版の有無と、修正版が出たときの知らせ
# - Rds: RDS for MySQL の脆弱性
# - Servers: サーバーの一覧での絞り込み
# - Updated: 更新済みのものを除く判定
# - InstalledList: サーバーの一覧の取り方と、表の作り方
# - Monitor: 監視と、自動で動かすための部分
# - New: 「新規」と「既公開・今回初検知」の分け方
# - Software: 個別に入れたソフト
# - Streams: RHEL 8 の部品のサポートの終わり
# - Teams: Teams への送信
# - AlasVex: Amazon Linux の VEX の読み取り
# - NvdScore: NVD のスコアの読み取り
#
# 何から数えるかは、公開元ごとに違います。
# - RHEL 8: Red Hat の応答（取得元から返ってきた中身）そのもの
# - Amazon Linux 2023 の勧告（ALAS）: AWS の応答そのもの
# - 悪用の確認（KEV）: CISA の応答そのもの
# - RDS で直った版: AWS のページの応答そのもの
# - MySQL のスコアと、影響する版: 調査の記録（このシステムが応答を読み取って残したファイル）
# - NVD のスコア: 調査の記録
# - Amazon Linux 2023 の、修正版がまだ無い脆弱性（VEX）: 調査の記録
# 初めの4つは、応答の読み方も、テストが自分で書いています。後の3つは、応答を正しく読めているかを、
# 別のテストが確かめています。順に、tests\Test-RealOracle.ps1、tests\Test-RealNvdScore.ps1、
# tests\Test-RealAlasVex.ps1 です。
# サーバーの一覧で絞る確かめなどでは、RHEL 8 と勧告も、調査の記録から数えます（Read-TestRecords）。
#
# 数えた結果は、製品ごとに1つの表にします。見出しは CVE の番号か勧告の ID で、中身は次の値です。
# コメントで「製品ごとの結果」と書いてあれば、この表のことです。
#   Level: 重さ。Critical（重大）、Important（重要）、None（どちらでもない）
#   Fix: 修正版の有無。Fixed（更新できる）、Pending（修正待ち）、NoPlan（直す予定なし）、Unknown（不明）。
#     MySQL には、Unsure（影響するかを確かめられない）もある
#   Packages: 修正版の出ているパッケージの表。見出しはパッケージの名前、中身は勧告の ID の一覧。MySQL では、
#     直った RDS の版の一覧
#   Rest: 修正版の無いパッケージの表。見出しはパッケージの名前、中身は Pending か NoPlan。
#     RHEL 8 と VEX の結果に付く
#   Published: 公開日。Read-TestRedHat（RHEL 8）と Read-TestRecords の結果に付く
#   Names: MySQL では、知らせに書く名前の表。中身は Sure（影響する）か Unsure（確かめられない）
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 5.1、7.1、7.4 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# テストで使う MySQL の版です。本番の版ではなく、確かめるための暫定の版です（設計書 13章の 2026-12-31 の行）。
$script:testVersion = '8.4.13'
# 設定に書く、MySQL の接続部品です（アプリケーションが MySQL につなぐための部品。Connector/J など）。
# 表の見出しは部品の名前、中身は版（1つか、一覧）です。空なら、設定に書きません。
$script:testConnectors = [ordered]@{}
# すぐに知らせるスコアの下限です。設定の UrgentScore と同じ意味で、スコアがこの値以上なら「重大」と数えます。
$script:testUrgent = 9.0
# NVD のスコアの表です。CVE の番号ごとに、CVSS の版（Version）と点数（Score）を持ちます。
# 下の Read-TestNvd が中身を入れます。空のときは、公開元が付けたスコアだけで数えます。
$script:testNvd = @{}
# 公開元の評価の言葉を、重さを比べられるように、数に直す表です。数が大きいほど重い評価です。
$script:ranks = @{ Low = 1; Moderate = 2; Medium = 2; High = 3; Important = 3; Critical = 4 }

function Get-TestLevel([int]$Rank, [double]$Top) {
    # 評価とスコアから、重大、重要、どちらでもない、のどれかを決めます。設計書 5.1 の決まりを、
    # テストの側で書いたものです。このファイルの中だけで使います。
    #
    # 受け取る値
    #   Rank: 公開元の評価を、上の表で数に直したもの。評価が付いていなければ 0
    #   Top: いちばん高いスコア。スコアが無ければ 0

    # スコアが下限（ふつうは 9.0）以上か、評価が Critical なら、重大です。
    if ($Top -ge $script:testUrgent -or $Rank -eq 4) { return 'Critical' }
    # 評価が Important か High、またはスコアが 7.0 以上なら、重要です。
    if ($Rank -eq 3 -or $Top -ge 7) { return 'Important' }
    return 'None'
}

function Read-TestNvd([string]$Folder) {
    # NVD のスコアを、調査の記録から読み、上の $script:testNvd に入れます。
    #
    # NVD の応答を正しく読めているかは、tests\Test-RealNvdScore.ps1 が確かめます。ここでは、
    # その読み取りの結果である記録を使います。
    # 記録は、調査のたびに1つずつ増えます。初めの記録には、すべての CVE が書いてあります。後の記録には、
    # 変わったものだけが書いてあります。古い順に重ねて読むと、今のスコアになります。
    # 使うテスト: Level、Fix、Rds、InstalledList、Servers、Updated
    #
    # 受け取る値
    #   Folder: 記録のフォルダー（収集が、結果を残す場所）
    $script:testNvd = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    # 記録のファイルを、名前の順に並べます。名前は調査を始めた時刻なので、古い順になります。
    $paths = @([IO.Directory]::GetFiles((Join-Path $Folder 'sites\NVDScore'), '*.json'))
    [Array]::Sort($paths, [StringComparer]::Ordinal)
    foreach ($path in $paths) {
        $record = (Read-CWJsonFile -Path $path).Value
        # 最後まで取れなかった回の記録は、使いません。
        if ([string]$record['Result'] -cne 'Complete') { continue }
        # すべてを取り直した記録（Whole）なら、それまでに読んだものを捨てて、ここから始めます。
        if ($record['Whole']) { $script:testNvd.Clear() }
        # Table は、1行が CVE 1件の文です。番号、点数、CVSS の版、点数を付けた組織の順に並んでいます。
        # 例: CVE-2026-12345 9.8 3.1 NVD
        # 番号だけの行は、スコアが無くなった印なので、表から消します。
        foreach ($line in ([string]$record['Table'] -split "`n")) {
            $parts = $line -split ' ', 4
            if ($parts.Count -eq 4) { $script:testNvd[$parts[0]] = @{ Score = [double]::Parse($parts[1], [Globalization.CultureInfo]::InvariantCulture); Version = $parts[2] } } else { [void]$script:testNvd.Remove($parts[0]) }
        }
    }
    # 30万件より多く読めたかを確かめます。書き方が変わって少ししか読めなくなったのに、
    # 気づかずに進むのを防ぎます。
    Assert-CWTrue ($script:testNvd.Count -gt 300000) ('NVD のスコアを、テストが読めた: ' + $script:testNvd.Count + ' 件')
}

function Copy-TestNvd([string]$Folder) {
    # 前に取っておいた NVD のスコアの記録を写し、このテストが NVD から取り直さずに済むようにします。
    #
    # すべての CVE のスコアは約260 MB あり、受け取るのに時間がかかります。NVD の負担にもなるので、
    # テストのたびには取りません。写すのは、tests\Test-RealNvdScore.ps1 が実際の NVD から取った記録です。
    # 写した後の収集は、「その後に変わったもの」だけを NVD に聞きます。その要求には、下の Get-TestNvdResponse
    # が、「0件」という本物の応答を返します。
    # 使うテスト: Level、Fix、Rds、InstalledList、Monitor、Servers、Software、Streams、Teams、Updated
    #
    # 受け取る値
    #   Folder: 写す先の、記録のフォルダー

    # テストのフォルダーに残っている記録から、いちばん新しいものを選びます。1 MB より大きいものだけを見ます。
    # 「変わったものだけ」の小さな記録を、選ばないためです。
    $found = @(Get-ChildItem -Path (Join-Path $script:CWTestRoot '*-real-nvd-score-*\data\sites\NVDScore\*.json') -File | Where-Object { $_.Length -gt 1MB } | Sort-Object Name -Descending)
    # 1つも無ければ、先に動かすテストの名前を出して、ここで止めます。
    Assert-CWTrue ($found.Count -gt 0) 'NVD のスコアの調査の記録がある（無ければ、tests\Test-RealNvdScore.ps1 -Online を先に動かす）。'
    # このテストの記録のフォルダーに写します。
    $target = Join-Path $Folder 'sites\NVDScore'
    [void][IO.Directory]::CreateDirectory($target)
    [IO.File]::Copy($found[0].FullName, (Join-Path $target $found[0].Name))
    # この後、NVD の API（変わったものを聞く窓口）への要求には、「0件」の応答を使う、という印を付けます。
    $script:testQuiet = $true
}

function Copy-TestVex([string]$Folder) {
    # 前に取っておいた Amazon Linux の VEX の記録を写し、このテストが取り直さずに済むようにします。
    #
    # VEX は、AWS が CVE ごとに1つずつ出す文書です。修正版がまだ無い脆弱性は、これで分かります。
    # 約4万個あるので、テストのたびには取りません。写すのは、tests\Test-RealAlasVex.ps1 が実際の AWS
    # から取った記録です。
    # その後に変わった文書だけは、テストの中の収集が、実際の AWS から取ります。
    # 使うテスト: Level、Fix、InstalledList、Monitor、New、Servers、Teams、Updated
    #
    # 受け取る値
    #   Folder: 写す先の、記録のフォルダー

    # いちばん新しい記録を選びます。3 MB より大きいものだけを見ます。すべての文書を読み終えた記録は、
    # 約5 MB あります。「変わっていない」とだけ書いた記録や、途中で止まった回の小さな記録を、選ばないためです。
    # 無ければ、先に動かすテストの名前を出して止めます。
    $found = @(Get-ChildItem -Path (Join-Path $script:CWTestRoot '*-real-alas-vex-*\data\sites\AmazonLinuxVEX\*.json') -File | Where-Object { $_.Length -gt 3MB } | Sort-Object Name -Descending)
    Assert-CWTrue ($found.Count -gt 0) 'VEX の調査の記録がある（無ければ、tests\Test-RealAlasVex.ps1 -Online を先に動かす）。'
    # このテストの記録のフォルダーに写します。
    $target = Join-Path $Folder 'sites\AmazonLinuxVEX'
    [void][IO.Directory]::CreateDirectory($target)
    [IO.File]::Copy($found[0].FullName, (Join-Path $target $found[0].Name))
}

# NVD の API への要求に「0件」の応答を使うか、の印です。上の Copy-TestNvd が、
# 記録を写したときに「はい」にします。
$script:testQuiet = $false
# その「0件」の応答の控えです。初めて要るときに1回だけ受け取り、後は同じものを使います。
$script:testEmpty = $null

function Get-TestNvdResponse([string]$Url) {
    # NVD の API（変わったものを聞く窓口）への要求なら、「変わったものは0件」という応答を返します。
    # 作り物ではなく、実際の NVD から受け取った本物です。
    #
    # 記録を写したテスト（上の Copy-TestNvd）が、NVD から取り直さないために使います。
    # 応答は、変更が1件も無かった1ミリ秒だけの期間（UTC の 2026-12-30 3:00）を指定して、受け取ります。
    # ほかの要求のときと、上の印（$script:testQuiet）が「いいえ」のときは、値なし（$null）を返します。
    # 呼んだ側は、値なしなら、ふつうに通信します。NVD の、年ごとにまとめたファイルへの要求も、
    # API ではないので、値なしです。
    # 使うテスト: Level、Fix、Servers、Streams、Updated と、下の testReceive
    if (-not $script:testQuiet -or $Url -cnotlike 'https://services.nvd.nist.gov/*') { return $null }
    # まだ控えが無ければ、受け取って、本当に0件かを確かめます。応答の中の、次の形の文字を見ます。
    # 例: "totalResults": 0
    if ($null -eq $script:testEmpty) {
        $script:testEmpty = Invoke-CWHttpGet -Url 'https://services.nvd.nist.gov/rest/json/cves/2.0?lastModStartDate=2026-12-30T03:00:00.000Z&lastModEndDate=2026-12-30T03:00:00.001Z&startIndex=0&resultsPerPage=2000'
        Assert-CWTrue ($script:testEmpty['Text'] -cmatch '"totalResults"\s*:\s*0\b') '変更の無い期間の、NVD の応答が、0件'
    }
    return $script:testEmpty
}

$script:testReceive = {
    # このシステムの収集に渡す、通信の処理です。収集は、取得元から何かを受け取るたびに、これを動かします。
    #
    # 実際の運用と同じ部品（src\Http.ps1）で、実際の取得元から受け取ります。違うのは、NVD の API への要求に、
    # 上の「0件」の応答を使うことだけです。
    # 使うテスト: Rds、InstalledList、Monitor、Teams、AlasVex、Software、New
    param($Request)
    # たくさんの URL を並べた要求なら、まとめて受け取る部品に渡します。
    if ($null -ne $Request['Urls']) { return (Invoke-CWHttpGetMany -Urls $Request['Urls']) }
    # NVD の API への要求で、上の印が付いていれば、「0件」の応答を返して終わります。
    $quiet = Get-TestNvdResponse ([string]$Request['Url'])
    if ($null -ne $quiet) { return $quiet }
    # ほかの要求は、収集が決めた指定（時間の上限、縮めたまま受け取るか、など）を付けて、実際に受け取ります。
    # 前に受け取ったときの更新時刻と印があれば、それも付けます。相手の中身が変わっていなければ、
    # 受け取り直さずに済みます。
    $arguments = @{ Url = [string]$Request['Url']; LimitSeconds = [double]$Request['LimitSeconds']; KeepGzip = [bool]$Request['KeepGzip']; Packed = [bool]$Request['Packed'] }
    if ($Request['IfModifiedSince']) { $arguments['IfModifiedSince'] = [string]$Request['IfModifiedSince'] }
    if ($Request['IfNoneMatch']) { $arguments['IfNoneMatch'] = [string]$Request['IfNoneMatch'] }
    Invoke-CWHttpGet @arguments
}

function Get-TestTop($Scores, [string[]]$Keys = @()) {
    # いちばん高いスコアを選んで返します。スコアが1つも無ければ、0 を返します。
    #
    # CVSS 2.0 のスコアは、新しい方式（3.x と 4.0）のスコアが1つも無いときだけ使います（設計書 5.1）。
    # 使うテスト: InstalledList、Monitor、Software と、このファイルの中
    #
    # 受け取る値
    #   Scores: 公開元が付けたスコアの一覧。1つずつが、CVSS の版（Version）と点数（Score）を持つ
    #   Keys: CVE の番号の一覧。渡すと、その CVE の NVD のスコアも加えて選ぶ

    # Keys の CVE に NVD のスコアがあれば、一覧に加えます。
    $Scores = @($Scores) + @(foreach ($key in $Keys) { if ($script:testNvd.ContainsKey($key)) { $script:testNvd[$key] } })
    # CVSS 2.0（Old）と新しい方式（New）に分けて、それぞれのいちばん高い点数を残します。New の初めの値 -1 は、
    # まだ1つも見つかっていない印です。
    $top = @{ Old = 0.0; New = -1.0 }
    foreach ($entry in $Scores) {
        if ($null -eq $entry) { continue }
        $kind = 'New'
        if (([string]$entry['Version'])[0] -eq '2') { $kind = 'Old' }
        $top[$kind] = [Math]::Max($top[$kind], [double]$entry['Score'])
    }
    # 新しい方式のスコアがあれば、そちらを返します。無いときだけ、CVSS 2.0 のものを返します。
    if ($top['New'] -ge 0) { return $top['New'] }
    return $top['Old']
}

# CVSS 4.0 の点数を確かめるための表です。見出しは採点の内訳（ベクトル）、中身は NVD が付けた基本値です。
#
# NVD に載っている CVSS 4.0 の点数は、基本値（脆弱性そのものの性質だけで決まる値）とは限りません。
# 内訳に「悪用の報告は無い」（E:U）などの状況が書いてあると、その分だけ低くなっています。そのまま使うと、
# 重大なものを見落とします。そこで、このシステムは、内訳から基本値を計算します（src\Cvss4.ps1）。
# テストは、計算の代わりに、この表を使います。NVD が、同じ内訳に、状況を書かずに付けた点数です。
# 計算式とは別の求め方なので、計算の間違いに気づけます。
$script:testBases = [Collections.Generic.Dictionary[string, double]]::new([StringComparer]::Ordinal)
# NVD の応答から、CVSS 4.0 の内訳と点数を拾うための、文字の並びの型（正規表現）です。取り出すのは、
# 基本の指標11個の並び、その後ろに続く部分（無いこともある）、点数の3つです。
# 例: "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "baseScore": 9.3
$script:testVector = [regex]::new('"vectorString"\s*:\s*"CVSS:4\.0/((?:[A-Z]{2}:[A-Z]/){10}SA:[A-Z])([^"]*)"[^{}]*?"baseScore"\s*:\s*([0-9.]+)', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# 上の「後ろに続く部分」に、点数を変える指標が書いてあるかを調べる型です。「/E:U」（悪用の報告は無い）、
# 「/CR:H」、「/MAV:N」のような部分に当たります。「/E:X」には当たりません。X は「決めていない」という意味で、
# 点数を変えないためです。
$script:testThreat = [regex]::new('/(?:E|CR|IR|AR|M[A-Z]+):[^X]', [Text.RegularExpressions.RegexOptions]::CultureInvariant)

function Add-TestBases([string]$Text) {
    # NVD の応答の文から、CVSS 4.0 の採点を集め、上の表に加えます。点数を変える指標が書いてある採点は、
    # 基本値ではないので、入れません。
    # 使うテスト: NvdScore、Software
    foreach ($found in $script:testVector.Matches($Text)) {
        if (-not $script:testThreat.IsMatch($found.Groups[2].Value)) { $script:testBases[$found.Groups[1].Value] = [double]::Parse($found.Groups[3].Value, [Globalization.CultureInfo]::InvariantCulture) }
    }
}

function Get-TestBase($Data) {
    # NVD の採点1つから、判定に使うはずの点数を決めます。
    #
    # CVSS 4.0 で、点数を変える指標が書いてあれば、同じ内訳の基本値を上の表から探します。返すのは、
    # 書いてある点数と、見つけた基本値の、高いほうです。ほかの採点は、書いてある点数をそのまま返します。
    # 表に同じ内訳が無ければ、-1 を返します。比べる相手が無い、という印です。
    # 使うテスト: NvdScore、Software
    #
    # 受け取る値
    #   Data: NVD の応答の中の、採点1つ分（cvssData）
    $score = [double]$Data['baseScore']
    if ([string]$Data['version'] -cne '4.0') { return $score }
    $text = [string]$Data['vectorString']
    # 内訳を、基本の指標11個の並びと、その後ろの部分に分けます。読めない書き方なら、ここで止めます。
    $vector = [regex]::Match($text, '^CVSS:4\.0/((?:[A-Z]{2}:[A-Z]/){10}SA:[A-Z])(.*)$')
    Assert-CWTrue $vector.Success ('CVSS 4.0 のベクトルを、テストが読めた: ' + $text)
    # 点数を変える指標が書いていなければ、書いてある点数が、そのまま基本値です。
    if (-not $script:testThreat.IsMatch($vector.Groups[2].Value)) { return $score }
    $base = 0.0
    if (-not $script:testBases.TryGetValue($vector.Groups[1].Value, [ref]$base)) { return -1.0 }
    return [Math]::Max($score, $base)
}

function Read-TestRedHat([byte[]]$Bytes) {
    # Red Hat の応答から、RHEL 8 に関係する CVE を数えます。応答は、すべての CVE を1つにまとめたファイルです。
    #
    # このシステムは、このファイルを XML という形として読みます。テストは、ただの文字として読みます。
    # CVE ごとに切り分けて、要る所を文字の並びの型で拾います。読み方が違えば、同じ読み間違いをしないためです。
    # 数えるのは、「影響なし」でない行が RHEL 8 に1つでもある CVE です。延長サポート（8.8 などの小さい
    # 版にとどまったまま、修正版を受け取る契約）の行は数えません（設計書 5.1）。
    # 使うテスト: Level、Fix
    #
    # 次の順に数えます。
    # (1) 縮めてあるファイルを元に戻しながら少しずつ読み、CVE 1件分ずつに切り分ける。
    # (2) RHEL 8 の行を拾い、修正版のあるパッケージと、無いパッケージに分ける。行の評価は、
    #     いちばん重いものを残す。
    # (3) 評価とスコアから重さを決め、結果に入れる。
    #
    # 受け取る値
    #   Bytes: 受け取ったままのデータ（gzip という形で縮めてある）
    # 返す値: 製品ごとの結果（初めのコメント）。ほかに、次の値も付ける
    #   Top: いちばん高いスコア
    #   Rank: 評価を数に直したもの
    #   OldOnly: Red Hat が付けたスコアが、CVSS 2.0 のものだけか
    $found = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    # これから作る型では、改行も「どの文字でも1つ」（.）に当てます。1行分の情報が、ファイルの中では何行にも
    # 分かれているためです。
    $options = [Text.RegularExpressions.RegexOptions]'Singleline, CultureInvariant'
    # RHEL 8 の行を拾う型です。AffectedRelease は修正版の出た行、PackageState はまだ出ていない行です。
    # 取り出すのは、行の種類、行に付いた指定、製品名の「8」の後ろ、行の中身の4つです。
    # 例: <AffectedRelease cpe="…"><ProductName>Red Hat Enterprise Linux 8</ProductName>…</AffectedRelease>
    $named = [regex]::new('<(AffectedRelease|PackageState)\b([^>]*)>\s*<ProductName>\s*Red Hat Enterprise Linux 8([^<]*)</ProductName>(.*?)</\1>', $options)
    # 製品名が空の行を拾う型です。代わりに、行に付いた CPE（製品と版を表す共通の書き方）で、RHEL 8 かを見ます。
    # 途中の空の ( ) は、取り出すものの順番を、上の型とそろえるためのものです。
    # 例: <PackageState cpe="cpe:/a:redhat:enterprise_linux:8::appstream"><ProductName/>…</PackageState>
    $nameless = [regex]::new('<(AffectedRelease|PackageState)\b([^>]*cpe="cpe:/[ao]:redhat:(?:enterprise_linux|rhel_[a-z0-9_]+):8[.:"][^>]*)>\s*(?:<ProductName\s*/>|<ProductName>\s*</ProductName>)()(.*?)</\1>', $options)
    # CVE 1件分から、スコア、評価、公開日を拾う型です。
    # 例: <CVSS3BaseScore>7.5</CVSS3BaseScore>、<ThreatSeverity>Important</ThreatSeverity>
    $score = [regex]::new('<CVSS([34]?)BaseScore>\s*([0-9.]+)\s*<', $options)
    $severity = [regex]::new('<ThreatSeverity>\s*([A-Za-z]+)\s*<', $options)
    $public = [regex]::new('<PublicDate>\s*([^<\s]+)\s*</PublicDate>', $options)
    # (1) 縮めてあるファイルを元に戻しながら、約800万字ずつ読みます。元に戻すと約500 MB になるので、
    #     一度に全部は読みません。
    $gzip = [IO.Compression.GZipStream]::new([IO.MemoryStream]::new($Bytes, $false), [IO.Compression.CompressionMode]::Decompress)
    $reader = [IO.StreamReader]::new($gzip, [Text.Encoding]::UTF8)
    try {
        $buffer = [char[]]::new(8388608)
        $rest = ''
        while (($read = $reader.ReadBlock($buffer, 0, $buffer.Length)) -gt 0) {
            # 前の回に読み残した分を、今読んだ分の前につなぎます。
            $text = $rest + [string]::new($buffer, 0, $read)
            $from = 0
            # CVE 1件分の終わりの印を探し、そこまでを1件分とします。印がもう無ければ、続きを読みに行きます。
            # 例: </Vulnerability>
            while ($true) {
                $end = $text.IndexOf('</Vulnerability>', $from, [StringComparison]::Ordinal)
                if ($end -lt 0) { break }
                $length = $end - $from
                # RHEL 8 の名前も、空の製品名も無い CVE は、くわしく見ずにとばします。
                $rhel = $text.IndexOf('Red Hat Enterprise Linux 8', $from, $length, [StringComparison]::Ordinal) -ge 0
                if ($rhel -or $text.IndexOf('<ProductName></ProductName>', $from, $length, [StringComparison]::Ordinal) -ge 0 -or $text.IndexOf('<ProductName/>', $from, $length, [StringComparison]::Ordinal) -ge 0) {
                    $block = $text.Substring($from, $length)
                    # CVE 全体の評価を、数に直します。書いていなければ 0 です。
                    $general = 0
                    $word = $severity.Match($block)
                    if ($word.Success) { $general = $script:ranks[$word.Groups[1].Value] }
                    # この CVE の、RHEL 8 の行から集めるものです。rank は評価、rows は行の数、
                    # noPlan は「直す予定なし」の行の数です。packages は修正版のあるパッケージ、
                    # rest8 は無いパッケージを入れます。
                    $rank = 0
                    $rows = 0
                    $noPlan = 0
                    $packages = [ordered]@{}
                    $rest8 = [ordered]@{}
                    # (2) 製品名で探す型と CPE で探す型で、RHEL 8 の行を1つずつ見ます。
                    foreach ($pattern in @($named, $nameless)) {
                        foreach ($row in $pattern.Matches($block)) {
                            # 延長サポートの行は、とばします。製品名なら、「8」のすぐ後ろが「.8」
                            # のようになっているものです。CPE なら、「rhel_eus:8.8」や「enterprise_linux:8.8」
                            # のようなものです。
                            if ($row.Groups[3].Value -cmatch '^\.[0-9]' -or ($pattern -eq $nameless -and $row.Groups[2].Value -cmatch 'redhat:rhel_|enterprise_linux:8\.[0-9]')) { continue }
                            $inner = $row.Groups[4].Value
                            # 修正版の無い行です。状態が「影響なし」（Not affected）なら、とばします。
                            # 「直さない」（Will not fix）か「サポートの対象外」（Out of support scope）
                            # なら「予定なし」、ほかの状態は「修正待ち」とします。
                            if ($row.Groups[1].Value -ceq 'PackageState') {
                                if ($inner -cmatch '<FixState>\s*Not affected\s*</FixState>') { continue }
                                $state = 'Pending'
                                if ($inner -cmatch '<FixState>\s*(Will not fix|Out of support scope)\s*</FixState>') { $noPlan++; $state = 'NoPlan' }
                                # パッケージの名前を取り出します。モジュール（httpd の 2.4 系のように、
                                # 系列を選んで入れるもの）の中のパッケージは、モジュールの名前にまとめます。
                                # 例: 「python27:2.7/python2」は「python27:2.7」にする
                                # 同じ名前の行がいくつもあるときは、1つでも修正待ちがあれば
                                # 「修正待ち」とします。
                                $name = [regex]::Replace([regex]::Match($inner, '<PackageName\b[^>]*>\s*([^<\s]+)\s*</PackageName>').Groups[1].Value, '^([^:/]+:[^:/]+)/.*$', '$1')
                                if (-not $rest8.Contains($name) -or $state -ceq 'Pending') { $rest8[$name] = $state }
                            }
                            else {
                                # 修正版の出た行です。修正版の名前（Package）から、
                                # パッケージの名前だけを取り出します。
                                # 例: 「glibc-0:2.28-225.el8_8.6」から「glibc」、
                                #     「httpd:2.4-8070020230131172653.bd1311ed」から「httpd:2.4」
                                $package = [regex]::Match($inner, '<Package\b[^>]*>\s*([^<\s]+)\s*</Package>').Groups[1].Value
                                # 修正版の名前が無ければ、ここで止めます。書き方が変わって読めなくなったときに、
                                # 比べないまま合格にしないためです。
                                if (-not $package) { throw ('Red Hat のファイルの、修正版の行のパッケージを、テストが読めない: ' + $inner) }
                                $name = $package
                                if ($package -cmatch '^(.+)-[0-9]+:[^:]+$') { $name = $Matches[1] } elseif ($package -cmatch '^([^:/]+:[^-/]+)-') { $name = $Matches[1] }
                                # 勧告の ID（RHSA-2023:5455 など）を、そのパッケージの一覧に加えます。
                                # ID が無ければ、修正版の名前で代用します。
                                $advisory = [regex]::Match($inner, '<Advisory\b[^>]*>\s*([^<\s]+)\s*</Advisory>').Groups[1].Value
                                if (-not $advisory) { $advisory = $package }
                                if (-not $packages.Contains($name)) { $packages[$name] = @() }
                                if ($packages[$name] -cnotcontains $advisory) { $packages[$name] += $advisory }
                            }
                            # 行の評価を見ます。行に評価（impact="important" など）が付いていればそれを、
                            # 無ければ CVE 全体の評価を使います。いちばん重いものを残します。
                            $rows++
                            $own = $general
                            if ($row.Groups[2].Value -cmatch '\bimpact="([a-z]+)"') { $own = $script:ranks[$Matches[1]] }
                            if ($own -gt $rank) { $rank = $own }
                        }
                    }
                    # (3) RHEL 8 の行が1つでもあれば、結果に入れます。
                    # いちばん高いスコアは、Red Hat のスコアと、同じ CVE の NVD のスコアから選びます。
                    # 欄の名前に版の数字が無いスコア（CVSSBaseScore）は、CVSS 2.0 のものです。
                    if ($rows -gt 0) {
                        $top = Get-TestTop @(foreach ($value in $score.Matches($block)) { @{ Version = $(if ($value.Groups[1].Value) { $value.Groups[1].Value } else { '2' }); Score = [double]::Parse($value.Groups[2].Value, [Globalization.CultureInfo]::InvariantCulture) } }) @([regex]::Match($block, '<Vulnerability name="([^"]+)"').Groups[1].Value)
                        # 同じ名前のパッケージが両方にあれば、修正版のあるほうに数えます。
                        foreach ($name in $packages.Keys) { $rest8.Remove($name) }
                        # 修正版の有無を決めます。修正版が1つでもあれば「更新できる」、
                        # すべての行が予定なしなら「予定なし」、ほかは「修正待ち」です。
                        $fix = 'Pending'
                        if ($packages.Count -gt 0) { $fix = 'Fixed' } elseif ($noPlan -eq $rows) { $fix = 'NoPlan' }
                        $found[[regex]::Match($block, '<Vulnerability name="([^"]+)"').Groups[1].Value] = @{ Level = (Get-TestLevel $rank $top); Fix = $fix; Packages = $packages; Rest = $rest8; Published = $public.Match($block).Groups[1].Value; Top = $top; Rank = $rank; OldOnly = ($score.Matches($block).Count -gt 0 -and $block -cnotmatch '<CVSS[34]BaseScore>') }
                    }
                }
                # 次の CVE は、終わりの印（16字）の後ろから探します。
                $from = $end + 16
            }
            # 終わりの印がまだ来ていない残りは、次に読む分につなぐために取っておきます。
            $rest = $text.Substring($from)
        }
    }
    finally { $reader.Dispose() }
    return $found
}

function Read-TestAlas([string]$Text) {
    # Amazon Linux 2023 の勧告の一覧（ALAS の RSS）から、勧告と CVE を数えます。
    #
    # このシステムは、この一覧を XML という形として読みます。テストは、ただの文字として勧告ごとに切り分け、
    # 要る所を文字の並びの型で拾います。
    # 結果には、勧告と CVE の両方を入れます。深刻度は勧告にだけ付いているので、重大か重要かは勧告で決めます。
    # CVE のほうは、重さを None にして、Amazon Linux 2023 に関係があることだけを残します。
    # 悪用が確認された CVE（KEV）なら、関係があるだけで知らせるためです（設計書 5.1）。
    # どちらも、勧告が出ているので「更新できる」です。
    # 使うテスト: Level、Fix
    #
    # 受け取る値
    #   Text: RSS の文
    # 返す値: 製品ごとの結果（初めのコメント）。勧告には、Mark（深刻度と、載っている CVE を並べた文）も付ける。
    # 前の RSS と今の RSS で、勧告の中身が変わったかを比べるのに使う
    $found = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    # 「<item>」の所で切ると、1つずつが勧告1件分になります。3,000件より多く切れたかを確かめます。
    $items = @($Text -csplit '<item>' | Select-Object -Skip 1)
    Assert-CWTrue ($items.Count -gt 3000) ('ALAS の RSS を、テストが勧告ごとに切れた: ' + $items.Count + ' 件')
    foreach ($item in $items) {
        # 題名から、勧告の ID、深刻度、パッケージの名前を取り出します。1件でも読めなければ、ここで止めます。
        # 書き方が変わったときに、比べないまま合格にしないためです。
        # 例: <title>ALAS2023-2026-1234 (important): openssl</title>
        if ($item -cnotmatch '<title>(ALAS2023[A-Z0-9]*-\d{4}-\d+) \((\w+)\): ([^<]+)</title>') { throw ('ALAS の RSS の勧告を、テストが読めない: ' + $item) }
        $id = $Matches[1]
        $word = $Matches[2]
        $package = $Matches[3]
        # 載っている CVE の番号を拾い、勧告を結果に入れます。重さは、勧告の深刻度と、載っている CVE の NVD の
        # スコアの、いちばん高いもので決めます。
        $cves = @([regex]::Matches($item, 'CVE-\d{4}-\d{4,}') | ForEach-Object { $_.Value })
        $found[$id] = @{ Level = (Get-TestLevel $script:ranks[$word] (Get-TestTop @() $cves)); Fix = 'Fixed'; Packages = [ordered]@{ $package = @($id) }; Mark = ($word + ' ' + ($cves -join ' ')) }
        # CVE ごとに、どのパッケージが、どの勧告で直ったかを集めます。1つの CVE が、いくつもの勧告に
        # 載ることがあります。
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
    # CISA の応答から、悪用が確認された CVE（KEV）の番号を集めて返します。PowerShell に初めから入っている、
    # JSON を読む命令を使います。
    # 使うテスト: Level、Fix、Servers、Updated
    $keys = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($item in ($Text | ConvertFrom-Json).vulnerabilities) { [void]$keys.Add([string]$item.cveID) }
    return , $keys
}

function Read-TestSite([string]$Folder, [string]$Source) {
    # 1つの取得元の調査の記録のうち、CVE の情報が書いてある、いちばん新しいものを返します。
    #
    # 「前から変わっていない」で終わった調査の記録には、CVE の情報（Records）がありません。そこで、
    # 新しいほうから順に見て、情報のある記録を探します。1つも無ければ、エラーとして止めます。
    # 使うテスト: Level、Fix、Rds、InstalledList、New、Servers、Software、Updated
    #
    # 受け取る値
    #   Folder: 記録のフォルダー
    #   Source: 取得元の名前。例: RedHat、AmazonLinux2023、OracleMySQL
    $paths = @([IO.Directory]::GetFiles((Join-Path $Folder ('sites\' + $Source)), '*.json'))
    [Array]::Sort($paths, [StringComparer]::Ordinal)
    for ($i = $paths.Count - 1; $i -ge 0; $i--) {
        $record = (Read-CWJsonFile -Path $paths[$i]).Value
        if (Test-CWKey $record 'Records') { return $record }
    }
    throw ('調査の記録が無い: ' + $Source)
}

function Read-TestRdsPage([string]$Text) {
    # AWS のページから、CVE ごとに、直った RDS for MySQL の版の一覧を作ります。
    #
    # このシステムは、版の書いてある見出しの行を見て読みます。テストは、ページの中の目印（<a name="…">）
    # で版ごとに切り分けます。読み方が違えば、同じ読み間違いをしないためです。
    # 使うテスト: Rds、Level、Fix
    #
    # 受け取る値
    #   Text: ページの文
    # 返す値: 表。見出しは CVE の番号、中身は直った版の一覧
    $found = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    # 1つの目印から、次の目印の手前までを、1つの版の説明として見ます。目印の名前に版が無ければ、とばします。
    # 例: 名前の終わりが「Supported.Minor.8.4.13.R5」か
    #     「extended-support-releases-version-8.0.46-RDS.20261202」のような目印
    foreach ($part in ($Text -split '(?=<a name=")')) {
        if ($part -cnotmatch '^<a name="[^"]*(?:Supported\.Minor\.|extended-support-releases-version-)([0-9][0-9A-Za-z.-]*)"') { continue }
        # 延長サポートの版（ふつうのサポートが終わった系列に、AWS が修正を出し続ける版）のうち、
        # 古いものの目印には、日付の前の「RDS.」がありません。書き加えて、そろえます。
        # 例: 「5.7.44-20240408」を「5.7.44-RDS.20240408」にする
        $version = $Matches[1] -replace '-(?:RDS\.)?([0-9]{8})$', '-RDS.$1'
        # 説明の中の CVE の番号を拾います。CVE の行は NVD のページへのリンクなので、
        # その URL の終わりの形で見つけます。
        # 例: detail/CVE-2026-12345)
        foreach ($hit in [regex]::Matches($part, 'detail/(CVE-[0-9]+-[0-9]+)\)')) {
            if (-not $found.ContainsKey($hit.Groups[1].Value)) { $found[$hit.Groups[1].Value] = @() }
            $found[$hit.Groups[1].Value] += $version
        }
    }
    return , $found
}

function Read-TestConnector($Rows, [string]$Part, [string]$Version) {
    # MySQL の接続部品（Connector/J など）の1つの版に、ある CVE が影響するかを、Oracle の行から決めます。
    # 下の Read-TestMySql だけが使います。
    #
    # 受け取る値
    #   Rows: その CVE の、Oracle の行の一覧
    #   Part: 部品の名前。例: Connector/J
    #   Version: 使っている版。例: 9.1.0
    # 返す値: 影響するなら In、影響するかを確かめられないなら Unsure、関係なければ空の文字

    # 版を、大きさを比べられる形にします。series は系列（版の初めの2つの数）です。例: 9.1.0 なら「9.1.」
    $base = [version]$Version
    $series = [string]$base.Major + '.' + $base.Minor + '.'
    # この部品の行から、影響する版の範囲だけを集めます。部品の名前が書いていない行は、
    # どの部品にも当たるものとします。知らない書き方なら、ここで止めます。
    # 例: 「MySQL Connectors(Connector/J) Version 9.0.0-9.2.0」から「9.0.0-9.2.0」を取り出す
    # 例: 「MySQL Connectors Version 8.3.0 and prior」から「8.3.0 and prior」を取り出す
    $texts = @(foreach ($row in $Rows) {
            if ($row['Item'] -cne 'MySQL Connectors' -or $row['Status'] -ceq 'NotAffected') { continue }
            if ([string]$row['Name'] -cnotmatch '^MySQL Connectors(?:\((?:[^()]*_)?(Connector/[A-Za-z.+]+)\))? Version ([^()]+)$') { throw ('接続部品の行の書き方を、テストが知らない: ' + $row.Name) }
            if (-not $Matches.ContainsKey(1) -or $Matches[1] -ieq $Part) { $Matches[2] }
        })
    # 使っている版と同じ系列の範囲が、1つでも書いてあるかを調べます。
    $own = $false
    foreach ($text in $texts) { if (($text + '.').StartsWith($series)) { $own = $true } }
    # 範囲を1つずつ比べ、使っている版が入れば In を返します。入らず、もっと新しい版の範囲なら、
    # later に印を付けます。範囲の書き方は3つです。
    # - 「9.0.0-9.2.0」: 9.0.0 以上、9.2.0 以下
    # - 「8.3.0 and prior」: 8.3.0 以下。同じ系列の範囲がほかに書いてあれば、ちがう系列のこの行は見ない
    # - 「9.7.1」か「9.7」: その版だけ、またはその系列のすべて
    $later = $false
    foreach ($text in $texts) {
        if ($text -cmatch '^([\d.]+)-([\d.]+)$') { if ($base -ge [version]$Matches[1] -and $base -le [version]$Matches[2]) { return 'In' }; if ($base -lt [version]$Matches[1]) { $later = $true } }
        elseif ($text -cmatch '^([\d.]+) and prior$') { if ($base -le [version]$Matches[1] -and (-not $own -or $text.StartsWith($series))) { return 'In' } }
        elseif ($text -cmatch '^[\d.]+$') { if (([string]$base + '.').StartsWith($text + '.')) { return 'In' }; if ($base -lt [version]$text) { $later = $true } }
        else { throw ('接続部品の範囲の書き方を、テストが知らない: ' + $text) }
    }
    # 同じ系列の範囲が無く、もっと新しい版の範囲があれば、確かめられないとします。Oracle は、
    # そのとき支援している版しか書かないので、書いていないことは、影響が無いことを示さないためです。
    if ($later -and -not $own) { return 'Unsure' }
    return ''
}

function Read-TestMySql($Record, [AllowNull()]$Fixed, [string]$Version = $script:testVersion, $Connectors = $script:testConnectors) {
    # MySQL に関係する CVE を、使っている版と接続部品について数えます。決まりは、
    # 設計書 7.1 の「MySQL の版の比べ方」です。
    # 使うテスト: Rds、Level、Fix
    #
    # CVE ごとに、次の順に決めます。
    # (1) Oracle が書いた影響の範囲に、使っている版が入るか。
    # (2) AWS のページで、使っている版までに直っているか。後の版で直っていれば、それを更新先とする。
    # (3) 影響するかを、どちらの公開元からも決められないものか。
    # (4) 接続部品に影響するか。
    # (5) 重さと、修正版の有無。
    #
    # 受け取る値
    #   Record: Oracle の調査の記録
    #   Fixed: AWS のページで直った版（上の Read-TestRdsPage の結果）。ページを読めていなければ、値なし（$null）
    #   Version: 使っている版。「8.4.13」か「8.4.13.R5」か、延長サポートの「8.0.46-RDS.20261202」の形
    #   Connectors: 接続部品の表。見出しは部品の名前、中身は版（1つか、一覧）
    # 返す値: 製品ごとの結果（初めのコメント）。ほかに、Server（サーバー本体に影響するか）も付ける
    $found = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    # 版を、初めの3つの数と、その後ろの修正の番号に分けます。例: 8.4.13.R5 なら、8.4.13 と 5。
    # 番号が無ければ 0 とします。
    # series は系列（版の初めの2つの数）です。例: 「8.4.」
    $base = [version]($Version -replace '(\.R|-RDS\.)\d+$', '')
    $patch = 0
    if ($Version -cmatch '(?:\.R|-RDS\.)(\d+)$') { $patch = [int]$Matches[1] }
    $series = [string]$base.Major + '.' + $base.Minor + '.'
    # 使っている系列に、延長サポートの版があるかを、AWS のページで調べます。あれば、ふつうのサポートが終わった
    # 系列です。Oracle は、終わった系列を勧告に書かなくなるので、この答えを (3) で使います。
    $extended = $false
    if ($null -ne $Fixed) { foreach ($list in $Fixed.Values) { foreach ($fix in $list) { if ($fix.StartsWith($series) -and $fix.Contains('-RDS.')) { $extended = $true } } } }

    # ここから、CVE を1件ずつ見ます。
    foreach ($key in $Record['Records'].Keys) {
        $entry = $Record['Records'][$key]
        $server = $false
        $done = $false
        # (1) サーバー本体（MySQL Server）の行から、版の範囲と状態を集めます。own は、
        #     使っている系列の範囲が1つでも書いてあるかです。
        $ranges = @($entry['Rows'] | Where-Object { $_['Item'] -ceq 'MySQL Server' } | ForEach-Object { @{ Text = ([string]$_['Name'] -csplit ' Version ')[-1]; Status = [string]$_['Status'] } })
        $own = @($ranges | Where-Object { ($_.Text + '.').StartsWith($series) }).Count -gt 0
        # 影響なしの行をとばして、範囲に入るかを見ます。範囲の書き方は、接続部品と同じです（上の
        # Read-TestConnector）。知らない書き方なら、ここで止めます。
        foreach ($range in $ranges) {
            if ($range.Status -ceq 'NotAffected') { continue }
            if ($range.Text -cmatch '^([\d.]+)-([\d.]+)$') { $in = $base -ge [version]$Matches[1] -and $base -le [version]$Matches[2] }
            elseif ($range.Text -cmatch '^([\d.]+) and prior$') { $in = $base -le [version]$Matches[1] -and (-not $own -or $range.Text.StartsWith($series)) }
            elseif ($range.Text -cmatch '^[\d.]+$') { $in = ([string]$base + '.').StartsWith($range.Text + '.') }
            else { throw ('MySQL の範囲の書き方を、テストが知らない: ' + $range.Text) }
            if ($in) { $server = $true }
        }
        # (2) AWS のページに、この CVE を直した版があれば、使っている版と比べます。直った版も、初めの3つの数と、
        #     修正の番号に分けます。
        $packages = [ordered]@{}
        if ($null -ne $Fixed -and $Fixed.ContainsKey([string]$key)) {
            foreach ($fix in $Fixed[[string]$key]) {
                $other = [version]($fix -replace '(\.R|-RDS\.)\d+$', '')
                $number = 0
                if ($fix -cmatch '(?:\.R|-RDS\.)(\d+)$') { $number = [int]$Matches[1] }
                # 3つの数が同じで、番号が使っている版以下なら、もう直っています。同じ系列の、
                # それより後の版なら、更新先に加えます。
                # 例: 8.4.13.R6 を使っているとき、8.4.13.R5 で直ったものは、もう直っている。
                #     8.4.13.R7 で直ったものは、更新先になる
                if ($other -eq $base -and $number -le $patch) { $done = $true }
                elseif ($fix.StartsWith($series) -and $other -ge $base) {
                    $packages['MySQL Server'] = @($packages['MySQL Server'] | Where-Object { $_ }) + $fix
                    # Oracle がこの系列を書いていなくても、AWS が後の版で直したのなら、今の版には残っています。
                    # 影響があるものとします。
                    if (-not $own -and @($ranges | Where-Object { $_.Status -cne 'NotAffected' }).Count -gt 0) { $server = $true }
                }
            }
            # もう直っていれば、影響は無いものとします。影響が無ければ、更新先も要らないので、消します。
            if ($done) { $server = $false }
        }
        if (-not $server) { $packages.Clear() }
        # (3) 影響があれば、名前に「MySQL Server」を Sure（影響する）で入れます。
        $names = [ordered]@{}
        if ($server) { $names['MySQL Server'] = 'Sure' }
        elseif ($extended -and -not $done -and -not $own -and @($ranges | Where-Object { $_.Status -cne 'NotAffected' }).Count -gt 0) {
            # Oracle がこの系列を書いておらず、AWS もまだ直していない CVE です。ただし、
            # その CVE を載せた勧告が、ほかの CVE ではこの系列を書いていれば、この CVE の影響は無いと読めます
            # （Series は、勧告に出てくる系列の一覧）。それも無ければ、Unsure（確かめられない）で入れます。
            $listed = @()
            if (Test-CWKey $entry 'Series') { $listed = @($entry['Series']) }
            if ($listed -cnotcontains $series.TrimEnd('.')) { $names['MySQL Server ' + $series.TrimEnd('.') + ' 系'] = 'Unsure' }
        }
        # (4) 設定に書いた接続部品を、版ごとに調べます。
        foreach ($part in $Connectors.Keys) {
            foreach ($text in @($Connectors[$part])) {
                $state = Read-TestConnector $entry['Rows'] $part $text
                if ($state -ceq 'In') { $names[$part + ' ' + $text] = 'Sure' } elseif ($state) { $names[$part + ' ' + $text] = 'Unsure' }
            }
        }
        # (5) 関係する名前が1つも無ければ、結果に入れません。重さは、Oracle と NVD のスコアだけで決めます。
        #     Oracle は、評価の言葉を付けないためです。
        if ($names.Count -eq 0) { continue }
        $top = Get-TestTop $entry['Scores'] @([string]$key)
        # 修正版の有無です。更新先があれば「更新できる」、無ければ「不明」です。ふつうの版で直ったものは、
        # AWS のページに載らないためです。確かめられないものしか無ければ、「確かめられない」とします。
        $fix = 'Unsure'
        if (@($names.Values) -ccontains 'Sure') { $fix = 'Unknown' }
        if ($packages.Count -gt 0) { $fix = 'Fixed' }
        $found[[string]$key] = @{ Level = (Get-TestLevel 0 $top); Fix = $fix; Packages = $packages; Server = $server; Names = $names }
    }
    return , $found
}

function Get-TestAgeLabel([string]$Published, [DateTime]$Since) {
    # 公開日から、「新規」（New）か「既公開・今回初検知」（FirstSeen）かを決めます。設計書 5.3 の決まりを、
    # テストの側で書いたものです。
    #
    # 「既公開・今回初検知」は、前に公開されていて、今回初めて見つけたものです。比べるのは時刻ではなく日付で、
    # どちらも、この PC の日付です。
    # 使うテスト: Level、New
    #
    # 受け取る値
    #   Published: 公開元が書いた公開日時
    #   Since: この日から後（この日も含む）に公開されたものを「新規」とする日

    # 公開日時を、この PC の時刻に直します。時差が書いていなければ、UTC（世界で共通の時刻）として読みます。
    $shown = [DateTimeOffset]::Parse($Published, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).LocalDateTime
    if ([int]($shown.Date - $Since.Date).TotalDays -ge 0) { return 'New' }
    return 'FirstSeen'
}

function New-TestProduct([string]$Name) {
    # テスト用の設定ファイルに書く、監視製品1つ分の値を作ります。MySQL だけは、版（Version）と、
    # あれば接続部品（Connectors）も書きます。
    # 使うテスト: Level、Fix、Rds
    $entry = [ordered]@{ Name = $Name }
    if ($Name -ceq 'MySQL') {
        $entry['Version'] = $script:testVersion
        if ($script:testConnectors.Count -gt 0) { $entry['Connectors'] = @(foreach ($part in $script:testConnectors.Keys) { [ordered]@{ Name = $part; Version = $script:testConnectors[$part] } }) }
    }
    return $entry
}

function Get-TestMySqlLabel($Entry, [string]$Name) {
    # MySQL の結果から、知らせに「更新できるか」として出るはずの言葉を決めます。
    # 使うテスト: Rds
    #
    # 受け取る値
    #   Entry: CVE 1件分の結果（上の Read-TestMySql が数えたもの）
    #   Name: 知らせに書く名前。例: 「MySQL Server」「Connector/J 9.1.0」
    if ($Entry.Names[$Name] -ceq 'Unsure') { return '影響するかは確かめられない' }
    if ($Entry.Packages.Contains($Name)) { return '更新できる' }
    return '修正版の有無は不明'
}

function Assert-TestMySqlItem($Entry, $Product, [string]$Label) {
    # このシステムが MySQL について決めた値が、テストの数えたものと同じかを確かめます。違えば、
    # エラーとして止めます。
    # 使うテスト: Rds
    #
    # 受け取る値
    #   Entry: テストが数えた、CVE 1件分の結果
    #   Product: このシステムが決めた、MySQL の値。監視の開始の1件か、出来事から取り出したもの
    #   Label: どの確かめかを示す言葉。失敗したときに画面に出る

    # 1つ目: 修正版の有無です。
    Assert-CWEqual $Entry.Fix $Product['Fix'] ($Label + ' の、修正版の有無。')
    # 2つ目: 関係です。影響すると分かっているものが1つでもあれば「影響あり」（Affected）、無ければ「調査中」
    # （UnderInvestigation）になるはずです。
    $value = 'UnderInvestigation'
    if (@($Entry.Names.Values) -ccontains 'Sure') { $value = 'Affected' }
    Assert-CWEqual $value $Product['Value'] ($Label + ' の、関係。')
    # 3つ目: 知らせに書く名前です。名前の一覧（Names）は、監視の開始の値にだけあります。
    # 出来事の値では、比べません。
    if (Test-CWKey $Product 'Names') { Assert-TestSame @($Entry.Names.Keys) ([string[]](Get-CWItems $Product['Names'])) ($Label + ' の、名前。') }
    # 4つ目: 修正版の無いものの一覧です。影響するかを確かめられないものは Unsure、
    # ほかは Unknown（不明）になるはずです。
    $rest = @(foreach ($name in $Entry.Names.Keys) { if (-not $Entry.Packages.Contains($name)) { if ($Entry.Names[$name] -ceq 'Unsure') { $name + '|Unsure' } else { $name + '|Unknown' } } })
    Assert-TestSame $rest @((Get-CWItems $Product['Unfixed']) | ForEach-Object { [string]$_['Item'] + '|' + [string]$_['Fix'] }) ($Label + ' の、修正版の無いもの。')
}

function New-TestInstalled([string[]]$Names, [string[]]$Unused = @('コンテナー', 'Flatpak')) {
    # サーバーに入っているものの名前を、公開元の名前と比べられる形にそろえて、表にします。
    # 下の Get-TestKind に渡します。
    #
    # サーバーの一覧で絞る決まり（設計書 7.4 の「名前の合わせ方」）を、このシステムの部品を
    # 使わずに書いたものです。
    # 使うテスト: InstalledList、Servers、Updated
    #
    # 受け取る値
    #   Names: 入っているものの名前（サーバーの dnf が数えたもの）。パッケージ、元のパッケージ、
    #     モジュールの「名前:ストリーム」（httpd:2.4 など）
    #   Unused: どのサーバーでも使っていないもの。「コンテナー」と「Flatpak」のどちらか、両方、空のどれか。
    #     指定が無ければ両方
    # 返す値（表）
    #   Own: そろえた名前の集まり
    #   Unused: 受け取った値のまま
    #   Kinds: Get-TestKind が調べた答えの控え。初めは空
    $own = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    # 名前を小文字にし、英数字でない文字を空白1つに変えて、そろえます。例: 「httpd:2.4」は「httpd 2 4」
    foreach ($name in $Names) { [void]$own.Add([regex]::Replace($name.ToLowerInvariant(), '[^a-z0-9]+', ' ').Trim()) }
    return @{ Own = $own; Unused = $Unused; Kinds = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal) }
}

function Get-TestKind($Installed, [string]$Item) {
    # 公開元が書いた名前のものが、サーバーに入っているかを決めます。
    #
    # 「決められない」ものは、知らせる側に残します。入っていないと言い切れないものを、外さないためです。
    # 使うテスト: InstalledList、Servers、Updated
    #
    # 受け取る値
    #   Installed: 上の New-TestInstalled が返した表
    #   Item: 公開元が書いた名前。例: openssl、httpd:2.4
    # 返す値: Installed（入っている）、Unsure（決められない）、Absent（入っていない）のどれか

    # 前に調べた名前なら、控えてある答えを返します。
    if ($Installed.Kinds.ContainsKey($Item)) { return $Installed.Kinds[$Item] }
    # コンテナーと Flatpak（アプリケーションを、動かすのに要るものと一緒に配る仕組み）は、RPM の記録に出ません。
    # 名前の形で見分けておき、後で、使っているサーバーがあるかを見ます。
    # - 「:flatpak」を含む: Flatpak。例: gimp:flatpak/OpenEXR
    # - それ以外で「/」を含むか、「-container」で終わる: コンテナー。例: rhel8/httpd-24。
    #   libnvidia-container のように、この形の名前の RPM もある。入っていれば、下で「入っている」になる
    # - そのうち、「flatpak」も含む: Flatpak を配るためのコンテナーなので、両方とする。例: rhel8/firefox-flatpak
    $needs = @()
    if ($Item -clike '*:flatpak*') { $needs = @('Flatpak') }
    elseif ($Item -cmatch '/|-container$') { $needs = @('コンテナー'); if ($Item -clike '*flatpak*') { $needs += 'Flatpak' } }
    # 「モジュール:ストリーム/名前」の形（go-toolset:rhel8/… など）は、モジュールの中のパッケージとも読めます。
    # そこで、「/」の前と後ろも、別の名前として調べます。
    $parts = @($Item)
    if ($Item -cnotlike '*flatpak*' -and $Item -cmatch '^([^/]+:[^/]+)/(.+)$') { $parts += $Matches[1]; $parts += $Matches[2] }
    # どれにも当たらなければ「入っていない」です。名前を1つずつ、入っているものと比べます。
    $kind = 'Absent'
    foreach ($part in $parts) {
        $words = [regex]::Replace($part.ToLowerInvariant(), '[^a-z0-9]+', ' ').Trim()
        # 名前の全体が同じものがあれば、「入っている」で決まりです。「/」で分けた片方だけが同じなら、
        # 「決められない」とします。
        if ($Installed.Own.Contains($words)) { if ($part -ceq $Item) { $kind = 'Installed'; break }; $kind = 'Unsure' }
        # 入っているものの名前が、この名前で始まり、さらに語が続くときも、「決められない」です。公開元が、
        # 後ろの版を省いて書くことがあるためです。
        # 例: 公開元は「kpatch-patch」、入っているものは「kpatch-patch-4_18_0-…」
        foreach ($name in $Installed.Own) { if ($name.StartsWith($words + ' ', [StringComparison]::Ordinal)) { $kind = 'Unsure'; break } }
    }
    # 「入っていない」となったコンテナーと Flatpak は、どのサーバーでも使っていないと分かっているもの（Unused）
    # だけを、そのままにします。ほかは「決められない」に変えます。
    if ($kind -ceq 'Absent') { foreach ($need in $needs) { if ($Installed.Unused -cnotcontains $need) { $kind = 'Unsure' } } }
    $Installed.Kinds[$Item] = $kind
    return $kind
}

function Read-TestNvdFiles([string]$Folder) {
    # kernel の CVE ごとに、直したソースのファイルの名前を、NVD のスコアの調査の記録から集めます。
    #
    # どの部品の欠陥かを、下の Get-TestIdle が決めるのに使います。名前を正しく読めているかは、
    # tests\Test-RealNvdScore.ps1 が確かめます。
    # 使うテスト: Servers
    #
    # 返す値: 表。見出しは CVE の番号、中身はファイルの名前の一覧
    $found = [Collections.Generic.Dictionary[string, string[]]]::new([StringComparer]::Ordinal)
    # 上の Read-TestNvd と同じに、記録を古い順に重ねます。
    $paths = @([IO.Directory]::GetFiles((Join-Path $Folder 'sites\NVDScore'), '*.json'))
    [Array]::Sort($paths, [StringComparer]::Ordinal)
    foreach ($path in $paths) {
        $record = (Read-CWJsonFile -Path $path).Value
        if ([string]$record['Result'] -cne 'Complete') { continue }
        # すべてを取り直した記録なら、それまでの分を捨てます。ほかの記録なら、そこに出てくる CVE の分だけを
        # 消して、新しいものに入れ替えます。
        if ($record['Whole']) { $found.Clear() } else { foreach ($line in ([string]$record['Table'] -split "`n")) { [void]$found.Remove($line.Split(' ')[0]) } }
        # Files は、1行が CVE 1件の文です。番号の後ろに、ファイルの名前が並びます。
        # 例: CVE-2026-12345 drivers/net/usb/rtl8150.c net/core/dev.c
        foreach ($line in ([string]$record['Files'] -split "`n")) { $words = $line.Split(' '); if ($words.Length -gt 1) { $found[$words[0]] = [string[]]$words[1..($words.Length - 1)] } }
    }
    return , $found
}

function Get-TestIdle {
    # どのサーバーでも動くことの無い kernel の部品だけを直した CVE を数えます。このシステムは、そういう CVE を、
    # 1件ずつは知らせません（設計書 7.4 の「kernel の部品」）。
    #
    # 数え方は、このシステムと変えてあります。このシステムは、CVE ごとに、直したファイルの部品を調べます。
    # テストは、先にすべてのソースのファイルを、動くことがあるものと無いものに分けます。
    # いっしょに要るほかの部品も、自分ではたどりません。本物の modprobe（kernel の部品を読み込む命令）
    # の答えを使います。
    # ただし、次の2つは、このシステムのものを使います。どちらも、正しいかを、別のテストが確かめています。
    # - 使おうとするだけで動く部品の、名前の形の一覧（src\KernelParts.ps1）。確かめるのは
    #   tests\Test-RealServers.ps1 の (14)
    # - ソースのファイルと、部品の対応の表（src\KernelParts.txt）。確かめるのは tests\Test-RealKernel.ps1
    # 使うテスト: Servers
    #
    # 次の順に数えます。
    # (1) サーバーごとに、動くことがある部品を集める。
    # (2) ソースのファイルを、動くことがあるものと無いものに分ける。
    # (3) 直したコードが、どれも動くことの無いものである CVE を選ぶ。
    #
    # 受け取る値
    #   Lists: 1つの製品のサーバーの一覧。1台分は、List（サーバーの一覧のファイル）と、
    #     On（動いている部品の名前）を持つ。modprobe の答えは、List の隣の、
    #     同じ名前で .deps で終わるファイルにある
    #   Digit: 部品の表（src\KernelParts.txt）での、kernel の系列の番号。1 は RHEL 8、
    #     2 は Amazon Linux 2023 の 6.1 系
    #   Files: 上の Read-TestNvdFiles の結果
    #   Kev: 悪用が確認された CVE の番号の集まり。動くことの無い部品のものでも、除かない
    # 返す値: 1件ずつは知らせないはずの CVE の番号の集まり
    param([Parameter(Mandatory = $true)][object[]]$Lists, [Parameter(Mandatory = $true)][string]$Digit, [Parameter(Mandatory = $true)]$Files, [Parameter(Mandatory = $true)]$Kev)
    # running は動くことがある部品、options は kernel の本体に組み込んである機能（その設定の名前）です。
    # どれか1台でも当てはまれば入れます。
    $running = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $options = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    # (1) 動くことがある部品は、2種類あります。今動いているものと、一般の利用者が使おうとするだけで、
    #     kernel が自分で読み込むものです。2つ目は、名前の形で見分けます。
    # その形の一覧（$script:CWKernelAsked）は、このシステムの部品（src\KernelParts.ps1）のものです。
    # 一覧が正しいかは、tests\Test-RealServers.ps1 の (14) が、本物の kernel で動き出した部品と
    # 比べて確かめます。
    foreach ($one in $Lists) {
        $starts = [Collections.Generic.HashSet[string]]::new([string[]]$one.On, [StringComparer]::Ordinal)
        # サーバーの一覧の「# kernel」の後の行を見ます。option の行は、組み込んである機能です。
        # part の行は部品で、部品の名前（2つ目の欄）と、kernel が頼むときの名前（6つ目の欄）が書いてあります。
        # どれか1つでも上の形に当たれば、動くことがある部品とします。
        foreach ($row in ((Read-CWText -Path $one.List) -split "`n# kernel`n")[1].Split("`n")) {
            $cells = $row.Split("`t")
            if ($cells[0] -ceq 'option') { [void]$options.Add($cells[1]) }
            if ($cells[0] -cne 'part') { continue }
            foreach ($name in ($cells[1] + ' ' + $cells[5].Replace('-', '_')).Split(' ')) { if ($script:CWKernelAsked.IsMatch($name)) { [void]$starts.Add($cells[1]) } }
        }
        # 動くことがある部品に要る、ほかの部品も加えます。.deps のファイルは、1行が部品1つ分です。
        # 初めが部品の名前、後ろが、それを読み込むときに一緒に読み込まれる部品です。
        # 例: ext4 mbcache jbd2 ext4
        foreach ($line in (Read-CWText -Path ([IO.Path]::ChangeExtension($one.List, '.deps'))).Trim().Split("`n")) {
            $words = $line.Replace('-', '_').Trim().Split(' ')
            if ($starts.Contains($words[0])) { foreach ($word in $words) { [void]$running.Add($word) } }
        }
    }
    # (2) このシステムの部品の表（src\KernelParts.txt）から、ソースのファイル（拡張子なし）ごとに、
    #     動くことがあるかを決めます。「フォルダー/」という見出しには、そのフォルダーのどれかのファイルが
    #     動くことがあるかを入れます。ヘッダー（ほかのコードに読み込まれて使われる、.h のファイル）
    #     を調べるときに使います。
    $used = [Collections.Generic.Dictionary[string, bool]]::new([StringComparer]::Ordinal)
    $folder = ''
    foreach ($line in (Read-CWText -Path (Join-Path $script:CWRepositoryRoot 'src\KernelParts.txt')).Split("`n")) {
        if (-not $line -or $line[0] -ceq '#') { continue }
        # 空白で始まらない行は、フォルダーの名前です。次のフォルダーが出てくるまでの行が、その中のファイルです。
        if ($line[0] -cne ' ') { $folder = $line + '/'; continue }
        # 空白で始まる行は、系列の番号、入る先、ファイルの名前の順です。入る先は「設定の名前:部品の名前」
        # か、kernel の本体を表す「-」で、いくつかあれば「|」で区切ってあります。見ている系列の番号が無い
        # 行は、とばします。
        # 例: 「 12 CRYPTO_AES_NI_INTEL:aesni_intel aesni-intel_avx-x86_64」は、1 と 2 の系列の行
        $words = $line.Split(' ')
        if (-not $words[1].Contains($Digit)) { continue }
        # 入る先の1つでも、kernel の本体か、組み込んである機能か、動くことがある部品なら、
        # 「動くことがある」です。
        $is = $false
        foreach ($pair in $words[2].Split('|')) { if ($pair -ceq '-' -or $options.Contains($pair.Split(':')[0]) -or $running.Contains($pair.Split(':')[1])) { $is = $true } }
        # フォルダーの分と、ファイルごとの分を書き込みます（3つ目の欄を空にして、フォルダーの分も同じくり返しで
        # 書く）。同じ名前が何度も出るときは、1つでも「動くことがある」なら、そのままにします。
        $words[2] = ''
        for ($i = 2; $i -lt $words.Length; $i++) { $name = $folder + $words[$i]; $used[$name] = $is -or ($used.ContainsKey($name) -and $used[$name]) }
    }
    # 部品、機能、ファイルの数が、どれも十分かを確かめます。読み方が崩れて、
    # 少ししか読めないまま進むのを防ぎます。
    Assert-CWTrue ($running.Count -gt 300 -and $options.Count -gt 1000 -and $used.Count -gt 10000) ('部品と、組み込みの機能と、ソースのファイルを、テストが読めた: ' + $running.Count + '、' + $options.Count + '、' + $used.Count)

    # (3) CVE を1件ずつ見ます。悪用が確認されたものは、初めから除かないものとします。code は、
    #     調べたコードの数です。
    $idle = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($key in $Files.Keys) {
        $code = 0
        $is = -not $Kev.Contains($key)
        foreach ($file in $Files[$key]) {
            # 開発用の道具、例、説明のフォルダーにあるファイルと、コードでないファイルは、
            # サーバーでは動かないので、とばします。
            if ($file -cmatch '^(tools|samples|scripts|Documentation)/' -or $file -cnotmatch '\.(c|S|rs|h)$') { continue }
            # x86 でない CPU 用のファイル（arch/arm64/ など）は、動くことの無いコードとして数えます。
            # ほかのヘッダーは、コードの数に入れません。ヘッダーだけを直した CVE を、除かないためです。
            $header = $file.EndsWith('.h', [StringComparison]::Ordinal)
            if (-not $header -or $file -cmatch '^arch/(?!x86/)') { $code++ }
            if ($file -cmatch '^arch/(?!x86/)') { continue }
            # そのファイルが動くことがあるかを、上の表で調べます。ヘッダーなら、フォルダー全体で見ます。
            # 表に名前が無いファイルは、「*」（中のファイルの名前が分からないフォルダーの印）で見ます。
            # 表に無いファイルか、動くことがあるファイルが1つでもあれば、この CVE は除きません。
            $folder = $file.Substring(0, $file.LastIndexOf('/') + 1)
            $name = $folder
            if (-not $header) { $name = $file.Substring(0, $file.LastIndexOf('.')); if (-not $used.ContainsKey($name)) { $name = $folder + '*' } }
            if (-not $used.ContainsKey($name) -or $used[$name]) { $is = $false }
        }
        # 調べたコードが1つ以上あり、どれも動くことの無い CVE だけを、結果に入れます。
        if ($is -and $code -gt 0) { [void]$idle.Add($key) }
    }
    return , $idle
}

function Read-TestRecords($Record, [AllowNull()]$Installed, [AllowNull()]$Idle = $null) {
    # 調査の記録から、製品に関係する CVE（と勧告）を数えます。RHEL 8、Amazon Linux 2023 の勧告（ALAS）、
    # VEX の記録に使います。
    #
    # 使うのは記録だけで、このシステムの判定は使いません。記録が公開元の中身と合っているかは、
    # 別のテスト（Test-RealLevel、Test-RealAlas、Test-RealAlasVex）が確かめます。
    # 使うテスト: Level、Rds、Servers、Updated と、下の Join-TestVex
    #
    # 受け取る値
    #   Record: 調査の記録（上の Read-TestSite が返したもの）
    #   Installed: サーバーに入っているものの表（New-TestInstalled の結果）。渡すと、「入っていない」
    #     名前の行を、無いものとする。値なし（$null）なら、絞らない
    #   Idle: 動くことの無い kernel の部品だけを直した CVE（Get-TestIdle の結果）。渡すと、
    #     その CVE の kernel の行を、無いものとする
    # 返す値: 製品ごとの結果（初めのコメント）。ここでは、Names は残った行の名前（パッケージなど）
    # の集まりで、Packages は空
    $found = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    foreach ($key in $Record['Records'].Keys) {
        $entry = $Record['Records'][$key]
        # 公開元が、その CVE（か勧告）の全体に付けた評価です。いくつかあれば、いちばん重いものを残します。
        $general = 0
        foreach ($rating in $entry['Ratings']) { $general = [Math]::Max($general, $script:ranks[[string]$rating['Level']]) }
        # この CVE の行から集めるものです。rank は評価、words は行ごとの修正版の有無、names は行の名前、
        # rest は修正版の無いパッケージです。
        $rank = 0
        $words = [Collections.Generic.List[string]]::new()
        $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $rest = [ordered]@{}
        foreach ($row in $entry['Rows']) {
            # 次の行は、無いものとします。
            # - 影響なしの行
            # - サーバーに入っていない名前の行（Installed を渡したとき）
            # - 動くことの無い部品だけを直した CVE の、kernel の行（Idle を渡したとき）。
            #   kernel を動かしたまま直すパッケージの行も含む
            # 例: 3つ目の名前は、kernel、kernel6.12、kernel-rt、kernel-livepatch-6.1.12-19.43、kpatch-patch
            if ($row['Status'] -ceq 'NotAffected') { continue }
            if ($null -ne $Installed -and $row['Item'] -and (Get-TestKind $Installed ([string]$row['Item'])) -ceq 'Absent') { continue }
            if ($null -ne $Idle -and $Idle.Contains([string]$key) -and [string]$row['Item'] -cmatch '^(kernel[0-9.]*|kernel-rt|kernel-livepatch-[0-9].*|kpatch-patch.*)$') { continue }
            # 残った行から、修正版の有無、名前、評価を集めます。修正版の無いパッケージの名前を集めるのは、
            # VEX の記録のときだけです。行に評価が付いていなければ、CVE 全体の評価を使います。
            $words.Add([string]$row['Fix'])
            [void]$names.Add([string]$row['Item'])
            if ($Record['Source'] -ceq 'AmazonLinuxVEX') { $rest[[string]$row['Item']] = [string]$row['Fix'] }
            $own = $general
            if ($row.ContainsKey('Level') -and $row['Level']) { $own = $script:ranks[[string]$row['Level']] }
            $rank = [Math]::Max($rank, $own)
        }
        # 行が1つも残らなければ、関係なしとして、結果に入れません。
        if ($words.Count -eq 0) { continue }
        # いちばん高いスコアを決めます。ふつうは、公開元のスコアに、その CVE の NVD のスコアを加えて選びます。
        # Amazon Linux 2023 の勧告の記録だけは、違います（設計書 5.1）。CVE には、NVD のスコアを加えません。
        # 勧告には、載っている CVE すべての NVD のスコアを加えます。番号は、勧告の説明の文から拾います。
        $keys = @([string]$key)
        if ($Record['Source'] -ceq 'AmazonLinux2023') { $keys = @(); if ([string]$key -clike 'ALAS*') { $keys = @([regex]::Matches([string]$entry['Description'], 'CVE-\d{4}-\d{4,}') | ForEach-Object { $_.Value }) } }
        $top = Get-TestTop $entry['Scores'] $keys
        # 修正版の有無は、「更新できる」行が1つでもあれば「更新できる」、無くて「修正待ち」
        # の行があれば「修正待ち」、どちらも無ければ「予定なし」とします。
        $fix = 'NoPlan'
        foreach ($word in @('Pending', 'Fixed')) { if ($words -ccontains $word) { $fix = $word } }
        $found[[string]$key] = @{ Level = (Get-TestLevel $rank $top); Fix = $fix; Packages = [ordered]@{}; Rest = $rest; Names = $names; Published = [string]$entry['Published'] }
    }
    return $found
}

function Join-TestVex($Found, [string]$Folder, [AllowNull()]$Installed, [AllowNull()]$Idle = $null) {
    # Amazon Linux 2023 の、修正版の出たもの（ALAS）に、まだ無いもの（VEX）を合わせて、1つの結果にします。
    #
    # 一部のパッケージだけが直っている CVE もあります。そのときは「更新できる」とし、直っていないパッケージの
    # 名前を Rest に残します（設計書 5.1）。
    # VEX を正しく読めているかは、tests\Test-RealAlasVex.ps1 が確かめます。
    # 使うテスト: Level、Fix、Servers、Updated
    #
    # 受け取る値
    #   Found: 修正版の出たものの結果（Read-TestAlas か Read-TestRecords が数えたもの）
    #   Folder: 記録のフォルダー。ここから、VEX の調査の記録を読む
    #   Installed、Idle: 上の Read-TestRecords に渡すものと同じ
    # 返す値: 2つを合わせた結果
    $open = Read-TestRecords (Read-TestSite $Folder 'AmazonLinuxVEX') $Installed $Idle
    foreach ($key in $open.Keys) {
        # 両方にある CVE は、VEX の結果に、直ったパッケージを書き加えます。直ったパッケージは、
        # 「修正版の無いもの」から外します。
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
    # 数えた結果から、知らせるはずのものと、その届け方を決めます。設計書 5.1 の決まりを、
    # テストの側で書いたものです。
    # 使うテスト: Level、Fix、Rds、Servers、Updated
    #
    # 受け取る値
    #   Products: 製品ごとの結果を、製品の名前を見出しにしてまとめた表
    #   Kev: 悪用が確認された CVE の番号の集まり（上の Read-TestKev の結果）
    #   Wide: 通知の範囲を「重要まで」にした製品の名前。ほかの製品は「重大だけ」
    # 返す値: 表。見出しは CVE の番号か勧告の ID、中身は次のどれか
    #   Kev、Critical: 悪用を確認済みか、重大。すぐに知らせるもの
    #   Important: 重要。定期報告に載せるもの
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Products, [Parameter(Mandatory = $true)]$Kev, [AllowEmptyCollection()][string[]]$Wide = @())
    $told = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($name in $Products.Keys) {
        foreach ($key in $Products[$name].Keys) {
            $entry = $Products[$name][$key]
            # 悪用の確認と重大は、製品の範囲にかかわらず知らせます。両方に当たるものは、悪用の確認に数えます。
            # 重要は、範囲が「重要まで」の製品だけで数えます。ほかの製品でもう重大に決まっていれば、変えません。
            if ($Kev.Contains($key)) { $told[$key] = 'Kev' }
            elseif ($entry.Level -ceq 'Critical') { $told[$key] = 'Critical' }
            elseif ($entry.Level -ceq 'Important' -and $Wide -ccontains $name -and -not $told.ContainsKey($key)) { $told[$key] = 'Important' }
        }
    }
    return $told
}

function Test-TestProblem($Entry, $Kev, [string]$Key, [bool]$Wide) {
    # 1つの製品だけで見て、通知の条件に当たるかを返します（はい、いいえ）。決まりは、
    # 上の Get-TestExpected と同じです。
    # 使うテスト: Level、Fix
    #
    # 受け取る値
    #   Entry: その製品の、1件分の結果
    #   Kev: 悪用が確認された CVE の番号の集まり
    #   Key: CVE の番号か、勧告の ID
    #   Wide: その製品の通知の範囲が「重要まで」か
    return ($Kev.Contains($Key) -or $Entry.Level -ceq 'Critical' -or ($Wide -and $Entry.Level -ceq 'Important'))
}

function Read-TestLines($Messages) {
    # 知らせの文を、Teams に送る形（カード）から取り出し、行の一覧にします。何通かに分かれていれば、
    # すべてを続けて並べます。
    # リンクの行（inlines の無いもの）は、入れません。
    # 使うテスト: Level、Fix、Rds、Software、Streams
    $lines = [Collections.Generic.List[string]]::new()
    foreach ($message in $Messages) { foreach ($block in (ConvertFrom-CWJson -Text ([string]$message['Text']))['attachments'][0]['content']['body']) { if ($block.ContainsKey('inlines')) { $lines.Add([string]$block['inlines'][0]['text']) } } }
    return , $lines.ToArray()
}

function Read-TestPackages([string[]]$Lines) {
    # 知らせの行のうち、パッケージごとにまとめた行を、「製品|パッケージ|更新できるか|CVE か勧告」
    # の形にばらします。テストが数えた側（下の Get-TestPackages）と、そのまま比べるためです。
    #
    # 行に書いてある件数が、並んでいる数と同じかも確かめます。
    # 使うテスト: Level、Fix、Rds
    $found = [Collections.Generic.List[string]]::new()
    $counts = [ordered]@{}
    foreach ($line in $Lines) {
        # 読むのは、次の形の行だけです。CVE が多いと、同じ書き出しで「（続き）」と付いた行が、後に続きます。
        # 次の例は、3件を2行に分けて書いた形です。
        # 例: openssl、shim（RHEL 8）  更新できる・3件・最高 9.8: CVE-2026-12345、CVE-2026-12346
        # 例: openssl、shim（RHEL 8）  更新できる（続き）: CVE-2026-12347
        if ($line -cnotmatch '^(.+)（(RHEL 8|Amazon Linux 2023|MySQL)）  (更新できる|修正待ち|予定なし|修正版の有無は不明|影響するかは確かめられない)(?:・(\d+)件|（続き）)(.*)$') { continue }
        # 行を、製品、パッケージの名前（「、」で並ぶことがある）、更新できるか、件数、残りの文に分けます。
        # 残りの文から、CVE と勧告の番号を拾います。
        $head = $Matches[2] + '|' + $Matches[1] + '|' + $Matches[3]
        $product = $Matches[2]
        $packages = $Matches[1].Split([char]'、')
        $fix = $Matches[3]
        $wanted = $Matches[4]
        $keys = [regex]::Matches($Matches[5], '(?:CVE-\d{4}-\d{4,}|ALAS2023[A-Z0-9]*-\d{4}-\d+)')
        # 件数の書いてある行なら、並んだ数を 0 から数え始めます。「（続き）」の行の分は、そこに足します。
        if ($wanted) { $counts[$head] = @([int]$wanted, 0) }
        $counts[$head][1] += $keys.Count
        foreach ($package in $packages) { foreach ($key in $keys) { $found.Add($product + '|' + $package + '|' + $fix + '|' + $key.Value) } }
    }
    # 書いてある件数と、並んだ数が同じかを確かめます。
    foreach ($head in $counts.Keys) { Assert-CWEqual $counts[$head][0] $counts[$head][1] ('行の件数と、並んだ数が同じ: ' + $head) }
    return , $found.ToArray()
}

function Get-TestPackages([Collections.IDictionary]$Products, [string]$Name, [string[]]$Keys) {
    # テストが数えた結果から、上の Read-TestPackages と同じ「製品|パッケージ|更新できるか|CVE か勧告」
    # の形の一覧を作ります。RHEL 8 と Amazon Linux 2023 に使います。
    # 使うテスト: Fix
    #
    # 受け取る値
    #   Products: 製品ごとの結果を、製品の名前を見出しにしてまとめた表
    #   Name: 一覧を作る製品の名前
    #   Keys: 一覧に入れる CVE の番号か、勧告の ID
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
    # 定期報告の行から、「重要」なものの件数と名前を取り出します。
    # 使うテスト: Level、Fix
    #
    # 返す値（表）
    #   New: 「新しく増えた」と書いてある件数。その行が無ければ -1
    #   Standing: 「今も当たる」と書いてある件数。その行が無ければ -1
    #   Keys: 名前の載った CVE の番号か、勧告の ID。1つずつ
    $result = @{ New = -1; Standing = -1; Keys = @() }
    $keys = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($line in $Lines) {
        # 件数の行と、CVE か勧告の番号で始まる行を読みます。同じものが2回載っていれば、エラーとして止めます。
        # 例: 新しく増えた重要なもの: 12件（下に名前）。今も当たる重要なものは、合わせて 5000件
        if ($line -cmatch '^新しく増えた重要なもの: (\d+)件.*合わせて (\d+)件$') { $result.New = [int]$Matches[1]; $result.Standing = [int]$Matches[2] }
        elseif ($line -cmatch '^((?:CVE|ALAS)[A-Z0-9-]+)  ') { Assert-CWTrue $keys.Add($Matches[1]) ('同じものを、2回載せない: ' + $Matches[1]) }
    }
    # パッケージごとにまとめた行に載っている名前も、加えます。
    foreach ($entry in (Read-TestPackages $Lines)) { [void]$keys.Add($entry.Split('|')[3]) }
    $result.Keys = [string[]]@($keys)
    return $result
}

function Assert-TestSame([string[]]$Expected, [string[]]$Actual, [string]$Message) {
    # 2つの一覧の中身が同じかを確かめます。並ぶ順と、同じものが何回あるかは見ません。違えば、
    # 足りないものと余分なものを10個ずつまで見せて、エラーとして止めます。
    # 使うテスト: AlasVex、Fix、Level、Rds、Servers、Streams、Updated
    # InstalledList は、同じ名前の別の関数を自分の中に作って、そちらを使います。
    #
    # 受け取る値
    #   Expected: あるはずのもの
    #   Actual: 実際にあったもの
    #   Message: 何を確かめているかの説明。失敗したときに画面に出る
    $left = [Collections.Generic.HashSet[string]]::new([string[]]@($Expected), [StringComparer]::Ordinal)
    $right = [Collections.Generic.HashSet[string]]::new([string[]]@($Actual), [StringComparer]::Ordinal)
    $missing = @($left | Where-Object { -not $right.Contains($_) })
    $extra = @($right | Where-Object { -not $left.Contains($_) })
    Assert-CWTrue ($missing.Count -eq 0 -and $extra.Count -eq 0) ($Message + ' 足りないもの ' + $missing.Count + ' 件: ' + (($missing | Select-Object -First 10) -join '、') + '。余分なもの ' + $extra.Count + ' 件: ' + (($extra | Select-Object -First 10) -join '、'))
}

function Get-TestCountText($Told, [string[]]$Keys) {
    # 件数を、知らせの見出しと同じ書き方の文にします。例: 「40件（KEV 12件、重大 8件、重要 20件）」
    # 使うテスト: Level、Fix、Servers
    #
    # 受け取る値
    #   Told: 知らせるはずのもの（上の Get-TestExpected の結果）
    #   Keys: そのうち、数えるもの
    $count = @{ Kev = 0; Critical = 0; Important = 0 }
    foreach ($key in $Keys) { $count[$Told[$key]]++ }
    return ([string]$Keys.Count + '件（KEV ' + $count['Kev'] + '件、重大 ' + $count['Critical'] + '件、重要 ' + $count['Important'] + '件）')
}
