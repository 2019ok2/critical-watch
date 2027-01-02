#Requires -Version 5.1
# このシステムが、知らせる脆弱性を正しく選んでいるかを、実際の取得元から取ったデータで確かめるテストです。
# 次の2つの場面を見ます。
# - 設定で、通知の範囲（重大だけか、重要までか）や、すぐに知らせるスコアの下限を変えたとき
# - 取得元の情報が変わったとき
#
# 選び方が間違っていると、急ぐべき脆弱性が届きません。反対に、設定を変えただけで、もう知らせたものが、
# もう一度届くこともあります。
#
# 確かめ方: このシステムが知らせたものを、テストが自分で数えた答えと比べます。自分で数えるときは、
# このシステムの判定の部品を使いません。同じプログラムで2回数えると、同じ間違いをするので、
# 比べても気づけないためです。
# - 重大か重要かの決め方: 設計書 5.1 の決まりを、テスト用に別に書いたもの（tests\RealCount.ps1）を使う
# - (1) から (4) と (6) で、取得元の応答そのものから数えるもの: Red Hat のファイル、ALAS（Amazon Linux 2023 の
#   勧告）、KEV（CISA が出す、悪用が確認された脆弱性の一覧）、AWS の RDS のページ
# - 同じく、このシステムの調査の記録から数えるもの: Oracle の MySQL の勧告、Amazon Linux の VEX（修正版がまだ
#   無い脆弱性の文書）、NVD のスコア
# - (5) では、RDS のページのほかは、すべて調査の記録から数える
# 調査の記録が正しいことは、ほかで確かめています。Red Hat は (1)、ALAS は Test-RealAlas.ps1、
# VEX は Test-RealAlasVex.ps1、MySQL は Test-RealOracle.ps1、KEV は Test-RealCisaKev.ps1、
# NVD のスコアは Test-RealNvdScore.ps1 です。
#
# 確かめること（設定を変えたとき。-Part Level）
# (1) 基本の製品（RHEL 8、Amazon Linux 2023、MySQL）の範囲を、すべて「重大だけ」にして、初めて収集します。
#     監視の開始（見張り始めたときの、まとめの知らせ）に載るのは、重大なものと、KEV に
#     載っているものだけになります。
# (2) すべてを「重要まで」に広げます。新しく範囲に入った分だけが、監視の開始としてまとめて届きます。
# (3) RHEL 8 だけを「重大だけ」に狭めます。何も届かず、外れた件数が進行ログに出ます。
# (4) RHEL 8 の範囲の指定（Level）を、設定から消します。指定が無いときは「重要まで」なので、
#     (3) で外れた分だけが、監視の開始として届きます。
# (6) すぐに知らせるスコアの下限（UrgentScore）を、9.0 から 6.5 に下げます。監視の開始として届くのは、
#     新しく条件に当たったものと、定期報告（1日に1回の、まとめの知らせ）に載せるものから、
#     すぐに知らせるものに変わったものだけです。9.0 に戻すと、何も届きません。
#
# 確かめること（取得元の情報が変わったとき。-Part Change）
# (5) 前に控えておいた本物の応答、今の応答の順に収集し、その間に実際に起きた変化を使います。
#     次のことを確かめます。
#     - 問題になったもの、問題でなくなったもの、重要から重大に上がったものが、テストの答えと同じになる。
#     - 重大の出来事は、すぐに、1件につき1通で届く。重要の出来事は、すぐには届かず、次の定期報告に1回だけ載る。
#     - 定期報告の行に、理由の言葉がある。初めて知らせるものは、公開されてから10日目までなら「新規」、
#       もっと前に公開されていたなら「既公開・今回初検知」になる。
#     - 次の日の前に MySQL の範囲を狭めると、それで外れたものは、定期報告に載らない。
#
# 1つでも違えば、その場でエラーとして止まります。最後まで進めば「合格」と表示します。
# Teams には送りません。送るために作られた文を、このシステムの判定の記録から読んで確かめます。
# 先に、tests\Test-RealNvdScore.ps1 と tests\Test-RealAlasVex.ps1 を動かしておきます。2つが残した調査の記録を、
# 写して使うためです。
# -Part Level は、始めてから約2時間を過ぎると止まります。このシステムが NVD のスコアを取り直し、
# 比べる相手が変わるためです。
#
# 動かし方: powershell.exe -NoProfile -File tests\Test-RealLevel.ps1 -Online
# 次のように2つに分けて、同時に動かすこともできます。時間は、実験 BP で測ったものです。
# - -Part Level を付ける: (1) から (4) と (6) だけを確かめる。約61分
# - -Part Change を付ける: (5) だけを確かめる。約32分
# 前の応答のファイルは2つで、(5) を確かめるときに要ります。-OldRedHat に Red Hat のファイル（cvemap.xml を
# gzip で縮めたもの）の場所、-OldAlas に ALAS の RSS の場所を書きます。-Part を付けず、
# 前の応答も渡さなければ、(5) は省きます。
# 関係するファイルを変えたときは、GitHub の Windows が自動で動かします。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 5.1、5.3、5.5、5.8、7.3 と、
# 11章の「実際の取得元でのテスト」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# -Online を付けたときだけ、実際の取得元につなぎます。付けなければ、何も確かめずに終わります。
# -Part は、どの部分を確かめるかです。-OldRedHat と -OldAlas は、(5) で使う、前の応答のファイルの場所です。
param([switch]$Online, [ValidateSet('All', 'Level', 'Change')][string]$Part = 'All', [string]$OldRedHat, [string]$OldAlas)
# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# 名前の書き間違いなどを、見過ごさずにエラーにします。
Set-StrictMode -Version 2.0
# 取得元につながないテストをまとめて動かす Test-CriticalWatch.ps1 は、-Online を付けずに、
# このファイルも動かします。そのときは、省いたことだけを表示して終わります。
if (-not $Online) {
    Write-Output '省略 Test-RealLevel（実際の取得元につなぐので、手で -Online を付けて動かす）'
    return
}
# テストで共通に使う道具を読み込みます。「同じはず」を確かめ、違えばエラーとして止める Assert-CWEqual
# などが入っています。
. (Join-Path $PSScriptRoot 'Assert.ps1')
# このシステムの部品（src フォルダーのファイル）を、すべて読み込みます。
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
# 実際のデータでのテストが、共通に使う道具を読み込みます。Read-TestRedHat や Get-TestExpected など、
# 名前に Test の付く関数が、テストの側の数え方です。このシステムの判定の部品は使っていません。
. (Join-Path $PSScriptRoot 'RealCount.ps1')
# 前の応答のファイルを、2つとも渡されたかどうかです。-Part Change を選んだのに渡されていなければ、
# 確かめられないので、ここで止めます。
$hasOld = $OldRedHat -and $OldAlas
Assert-CWTrue ($Part -cne 'Change' -or $hasOld) '出来事の確かめには、前の応答（-OldRedHat と -OldAlas）が要る。'

# Teams に送る1通の、大きさの上限（25,600バイト）です。Teams が受け取れるのは約 28 KB までなので、
# このシステムは、それより小さく収めます（設計書 5.7）。
$script:limit = 25600
# 収集が受け取った応答の控えです。テストが自分で数えるときに使います。取得元の名前ごとに、応答の本文を入れます。
# Red Hat だけは、gzip で縮めたままのデータです。
$script:kept = @{}
# 「はい」の間は、Red Hat と ALAS の今の応答の代わりに、前の応答のファイルを使います。
# (5) の1回目の収集で使います。
$script:useOld = $false
# 「はい」の間は、取得元が更新されても、最初に受け取った内容のまま続けます。(2)、(3)、(4)、(6) で使います。
$script:hold = $false

# 収集に渡す、通信の処理です。収集は、取得元に何かを頼むたびに、これを動かします。中で動かすのは、
# このシステムの通信の部品（src\Http.ps1）です。テストは、後で数えるために応答を控えます。
# 応答の中身は変えません。
$fetch = {
    param($Request)
    # たくさんの文書をまとめて頼まれたとき（Amazon Linux の VEX）は、まとめて受け取る部品を使います。
    if ($null -ne $Request['Urls']) { return (Invoke-CWHttpGetMany -Urls $Request['Urls']) }
    # NVD の API への要求には、「変更は0件」という、NVD から実際に受け取った応答を返します。
    # スコアは別のテストが取った記録を使うので、約260 MB を取り直さないためです。
    $quiet = Get-TestNvdResponse ([string]$Request['Url'])
    if ($null -ne $quiet) { return $quiet }
    # (5) の1回目の収集の間だけ、前の応答のファイルを返します。
    if ($script:useOld) {
        if ([string]$Request['Url'] -clike '*cvemap.xml') { return @{ Status = 200; Bytes = [IO.File]::ReadAllBytes($OldRedHat); LastModified = $null; ETag = $null } }
        if ([string]$Request['Url'] -clike '*AL2023/alas.rss') { return @{ Status = 200; Text = [IO.File]::ReadAllText($OldAlas); LastModified = $null; ETag = $null } }
    }
    # 収集が頼んできた内容を、通信の部品に渡す形に直します。
    $arguments = @{ Url = [string]$Request['Url']; LimitSeconds = [double]$Request['LimitSeconds']; KeepGzip = [bool]$Request['KeepGzip']; Packed = [bool]$Request['Packed'] }
    if ($Request['IfModifiedSince']) { $arguments['IfModifiedSince'] = [string]$Request['IfModifiedSince'] }
    if ($Request['IfNoneMatch']) { $arguments['IfNoneMatch'] = [string]$Request['IfNoneMatch'] }
    # 設定を切り替えている間に取得元が更新されると、増えたものが、設定のためか、更新のためかを、分けられません。
    # 特に Red Hat のファイルは、約1時間ごとに更新されます。
    # そこで、「この時刻より後に変わっていれば、ください」と頼むときの時刻を、今の時刻に替えます。取得元は、
    # 本物の 304（前から変わっていない）を返します。
    if ($script:hold -and ($arguments.Contains('IfModifiedSince') -or $arguments.Contains('IfNoneMatch'))) { $arguments.Remove('IfNoneMatch'); $arguments['IfModifiedSince'] = [DateTimeOffset]::UtcNow.ToString('R') }
    # 実際につなぎます。本文が付いていれば（304 でなければ）、テストが数えるときに使うものを控えます。上から、
    # Red Hat、RDS、ALAS、CISA KEV です。
    $response = Invoke-CWHttpGet @arguments
    if ([int]$response['Status'] -ne 304) {
        if ([string]$Request['Url'] -clike '*cvemap.xml') { $script:kept['RedHat'] = $response['Bytes'] }
        if ([string]$Request['Url'] -clike '*MySQL.Concepts.VersionMgmt.md') { $script:kept['RdsMySQL'] = $response['Text'] }
        if ([string]$Request['Url'] -clike '*AL2023/alas.rss') { $script:kept['AmazonLinux2023'] = $response['Text'] }
        if ([string]$Request['Url'] -clike '*known_exploited_vulnerabilities.json') { $script:kept['CISAKEV'] = $response['Text'] }
    }
    $response
}

function New-TestSettings([string]$Name, [Collections.IDictionary]$Levels, [AllowNull()]$Urgent = $null) {
    # テストで使う設定ファイルを作り、その場所を返します。
    #
    # 受け取る値
    #   Name: 設定ファイルの名前
    #   Levels: 見張る製品と、その通知の範囲。範囲が値なし（`$null`）の製品には、範囲の指定（Level）を書かない
    #   Urgent: すぐに知らせるスコアの下限。値なし（`$null`）なら、設定に書かない
    $products = [Collections.Generic.List[object]]::new()
    foreach ($product in $Levels.Keys) {
        $entry = New-TestProduct $product
        if ($null -ne $Levels[$product]) { $entry['Level'] = $Levels[$product] }
        $products.Add($entry)
    }
    $path = Join-Path $root ($Name + '.json')
    $settings = [ordered]@{ Products = $products.ToArray(); Software = @(); ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true } }
    if ($null -ne $Urgent) { $settings['UrgentScore'] = [decimal]$Urgent }
    Write-CWNewFile -Path $path -Text (ConvertTo-CWJson $settings)
    return $path
}

function Invoke-TestCollection([string]$SettingsPath) {
    # 渡された設定で、収集を1回行います。返す値は、このシステムが残した判定の記録です。
    # あわせて、どの取得元からも取れたことと、知らせの大きさが上限に収まることを、毎回確かめます。

    # このフォルダーでの初めての収集かどうかを、先に見ておきます。判定の記録のフォルダーがまだ
    # 無ければ、初めてです。
    $first = -not [IO.Directory]::Exists((Join-Path $data 'judgements'))
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $SettingsPath -Fetch $fetch -Echo
    Assert-CWTrue $result.Judged '設定ファイルが通り、判定を行った。'
    # 2回目からの収集では、どの取得元も「変わっていない」（Same）のはずです。取得元が更新されていれば、
    # 比べる相手が変わってしまうので、ここで止めます。判定（Judgement）の行は、取得元ではないので、とばします。
    foreach ($step in $result.Steps) {
        $kind = [string]$step['Kind']
        if ($kind -ceq 'Judgement') { continue }
        Assert-CWTrue ([string]$step['Result'] -cne 'Failed') ('取得元から取れた: ' + $kind)
        Assert-CWTrue ($first -or [string]$step['Result'] -ceq 'Same') ('テストの間に、取得元が更新された（' + $kind + '）。もう一度動かす。')
    }
    # かかった時間と、判定の記録の大きさを表示します。合格かどうかには使いません。
    $path = Join-Path $data ('judgements\' + $result.JudgementId + '.json')
    $kilobytes = [int]((Get-Item -LiteralPath $path).Length / 1KB)
    Write-Host ('収集にかかった時間: ' + [int]$watch.Elapsed.TotalSeconds + ' 秒。判定の記録の大きさ: ' + $kilobytes + ' キロバイト')
    # この収集が作った知らせを1通ずつ見て、大きさが上限に収まることを確かめます。
    $record = (Read-CWJsonFile -Path $path).Value
    foreach ($message in $record['Messages']) {
        $id = [string]$message['Id']
        Assert-CWTrue ([Text.Encoding]::UTF8.GetByteCount([string]$message['Text']) -le $script:limit) ('メッセージの大きさが、上限までに収まる: ' + $id)
    }
    return $record
}

function Assert-TestStart($Record, $Expected, [string[]]$Keys, [string]$Text, [string]$Label) {
    # 監視の開始の知らせが、テストの答えと同じかを確かめます。
    #
    # 受け取る値
    #   Record: このシステムが残した判定の記録
    #   Expected: テストの答え。CVE か勧告の ID ごとに、Kev（悪用を確認済み）、Critical（重大）、
    #     Important（重要）のどれか
    #   Keys: 監視の開始に載るはずの、CVE か勧告の ID
    #   Text: 見出しの、件数の前に書いてあるはずの文
    #   Label: 違っていたときに表示する文の、初めに付ける番号

    # Keys のすべてが、過不足なく、1回ずつ載っているはずです。どれも監視の開始として知らせるものなので、
    # 出来事（取得元の情報が変わったという知らせ）は、1件も無いはずです。
    Assert-CWTrue ($null -ne $Record['Start']) ($Label + ' 監視の開始を知らせる。')
    $told = @($Record['Start']['Items'] | ForEach-Object { [string]$_['Key'] })
    Assert-TestSame $Keys $told ($Label + ' 監視の開始に載るもの。')
    Assert-CWEqual $Keys.Count $told.Count ($Label + ' 同じものを、2回数えない。')
    Assert-CWEqual 0 @($Record['Events']).Count ($Label + ' 範囲を切り替えただけで、出来事を作らない。')
    # Teams に送る文に、名前が載っているものを確かめます。すぐに知らせるもの（KEV と重大）は、
    # すべての名前が載るはずです。重要なものは、ここでは件数だけが載り、名前は次の定期報告に載ります。
    $message = @($Record['Messages'] | Where-Object { $_['Kind'] -ceq 'Start' })
    Assert-TestSame @($Keys | Where-Object { $Expected[$_] -cne 'Important' }) @((Read-TestPackages (Read-TestLines $message)) | ForEach-Object { $_.Split('|')[3] }) ($Label + ' 監視の開始に、名前の載ったもの。')
    # 見出しの文と、件数の内訳を確かめます。
    # 例: 「初めての収集で 40件（KEV 12件、重大 8件、重要 20件）」
    $wanted = $Text + (Get-TestCountText $Expected $Keys)
    Assert-CWTrue (([string]$message[0]['Text']).Contains($wanted)) ($Label + ' 見出しに「' + $wanted + '」がある。')
}

# ここから、設定を変えたときを確かめます（-Part Change を選んだときは、とばします）。
if ($Part -cne 'Change') {
    # このテスト専用のフォルダーを、新しく作ります。ふだんの収集の記録（records）には触れません。
    $root = New-CWTestFolder 'real-level'
    $data = Join-Path $root 'data'
    Write-Output ('範囲を「重大だけ」にして、実際の取得元から収集する（記録の場所: ' + $root + '）')
    # NVD のスコアと、Amazon Linux の VEX は、別のテストが取った調査の記録を写します。スコアは、
    # テストが数えるときにも使うので、ここで読んでおきます。
    Copy-TestNvd $data
    Copy-TestVex $data
    Read-TestNvd $data
    # (1) の収集です。基本の製品を、すべて「重大だけ」にします。
    $names = @('RHEL 8', 'Amazon Linux 2023', 'MySQL')
    $record = Invoke-TestCollection (New-TestSettings 'critical' ([ordered]@{ 'RHEL 8' = 'Critical'; 'Amazon Linux 2023' = 'Critical'; 'MySQL' = 'Critical' }))
    # この後は、取得元が更新されても、今受け取った内容のまま続けます。
    $script:hold = $true
    # テストの答えを作ります。products は、製品ごとの、関係のある脆弱性の一覧です。1件ごとに、重さと、
    # 修正版の有無が入ります。kev は、KEV に載っている CVE です。
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $products = [ordered]@{ 'RHEL 8' = (Read-TestRedHat $script:kept['RedHat']); 'Amazon Linux 2023' = (Join-TestVex (Read-TestAlas $script:kept['AmazonLinux2023']) $data); 'MySQL' = (Read-TestMySql (Read-TestSite $data 'OracleMySQL') (Read-TestRdsPage $script:kept['RdsMySQL'])) }
    $kev = Read-TestKev $script:kept['CISAKEV']
    Write-Output ('テストが自分で数えるのにかかった時間: ' + [int]$watch.Elapsed.TotalSeconds + ' 秒')
    # 知らせるはずのものを、範囲の3通りで数えます。narrow は、すべてが「重大だけ」。wide は、
    # すべてが「重要まで」。mixed は、RHEL 8 だけが「重大だけ」です。
    $narrow = Get-TestExpected -Products $products -Kev $kev
    $wide = Get-TestExpected -Products $products -Kev $kev -Wide $names
    $mixed = Get-TestExpected -Products $products -Kev $kev -Wide @('Amazon Linux 2023', 'MySQL')
    # 数えた件数を、製品ごとに表示します。
    foreach ($name in $names) {
        $counts = @{ Critical = 0; Important = 0; None = 0 }
        foreach ($entry in $products[$name].Values) { $counts[$entry.Level]++ }
        $heavy = $counts['Critical']
        $light = $counts['Important']
        Write-Output ('テストが数えた ' + $name + ': 関係あり ' + $products[$name].Count + ' 件、重大 ' + $heavy + ' 件、重要 ' + $light + ' 件')
    }
    # ここで (1) を確かめます。初めに、このシステムが Red Hat のファイルを正しく読んでいるかを、
    # 調査の記録で見ます。テストが自分で読んだものと、すべての CVE で、公開日、重さ、
    # 修正版の有無が同じはずです。
    $read = Read-TestRecords (Read-TestSite $data 'RedHat')
    $rhel = $products['RHEL 8']
    Assert-TestSame @($rhel.Keys) @($read.Keys) '(1) RHEL 8 に関係ありの CVE が、テストの数えたものと同じ。'
    Assert-CWEqual '' (@($read.Keys | Where-Object { -not $rhel[$_].Published -or $read[$_].Published -cne $rhel[$_].Published }) -join '、') '(1) 公開日が、Red Hat のファイルの PublicDate と同じ。'
    foreach ($key in $read.Keys) { if ($read[$key].Level -cne $rhel[$key].Level -or $read[$key].Fix -cne $rhel[$key].Fix) { throw ('失敗: (1) 重さか、修正版の有無が違う: ' + $key + ' は、収集の記録では ' + $read[$key].Level + '・' + $read[$key].Fix + '、テストでは ' + $rhel[$key].Level + '・' + $rhel[$key].Fix) } }

    # 次に、監視の開始に載ったものが、テストの答え（narrow）と同じかを確かめます。
    Assert-TestStart $record $narrow @($narrow.Keys) '初めての収集で ' '(1)'
    Write-Output ('確かめた: (1) 重大だけ: ' + (Get-TestCountText $narrow @($narrow.Keys)))

    # (2) すべてを「重要まで」に広げて、収集します。wide にあって narrow に無いもの（added）だけが、
    #     監視の開始に載るはずです。
    $record = Invoke-TestCollection (New-TestSettings 'important' ([ordered]@{ 'RHEL 8' = 'Important'; 'Amazon Linux 2023' = 'Important'; 'MySQL' = 'Important' }))
    $added = @($wide.Keys | Where-Object { -not $narrow.ContainsKey($_) })
    Assert-TestStart $record $wide $added 'RHEL 8、Amazon Linux 2023、MySQL の通知の範囲を、重要までに広げた。' '(2)'
    # 知らせに書く、製品ごとの内訳も確かめます。数えるのは、その製品で条件に当たるものだけのはずです。
    # 1つの CVE が、いくつもの製品に関係し、片方の製品でだけ条件に当たることがあるためです。
    foreach ($entry in $record['Start']['Breakdown']) {
        $name = [string]$entry['Product']
        $own = @($added | Where-Object { $products[$name].ContainsKey($_) -and (Test-TestProblem $products[$name][$_] $kev $_ $true) })
        Assert-CWEqual $own.Count $entry['Problems'] ('(2) 内訳の件数は、その製品で条件に当たるものだけ: ' + $name)
    }
    Assert-CWEqual 3 @($record['Start']['Breakdown']).Count '(2) 広げた製品の内訳が出る。'
    Write-Output ('確かめた: (2) 重要まで広げた: ' + (Get-TestCountText $wide $added))

    # (3) RHEL 8 だけを「重大だけ」に狭めて、収集します。外れるもの（gone）があっても、何も届かないはずです。
    #     範囲を変えたことと、外れた件数は、進行ログに出るはずです。
    $record = Invoke-TestCollection (New-TestSettings 'mixed' ([ordered]@{ 'RHEL 8' = 'Critical'; 'Amazon Linux 2023' = 'Important'; 'MySQL' = 'Important' }))
    $gone = @($wide.Keys | Where-Object { -not $mixed.ContainsKey($_) })
    Assert-CWTrue ($gone.Count -gt 0) '(3) RHEL 8 の範囲だけで当たるものがある（確かめが、意味を持つ）。'
    Assert-CWTrue ($null -eq $record['Start'] -and @($record['Events']).Count -eq 0) '(3) 狭めても、何も知らせない。'
    $log = Read-CWText -Path (Join-Path $data ('logs\' + $record['Collection'] + '.log'))
    foreach ($text in @('RHEL 8 の通知の範囲を、重要までから、重大だけに変えた', ('通知の対象でなくなった記録 ' + (Format-CWCount $gone.Count) + ' 件'))) { Assert-CWTrue ($log.Contains($text)) ('(3) 進行ログに「' + $text + '」が出る。') }
    Write-Output ('確かめた: (3) RHEL 8 を重大だけに狭めた。外れた ' + $gone.Count + ' 件は、進行ログに出た')

    # (4) RHEL 8 の範囲の指定を、設定から消して、収集します。「重要まで」に戻るので、(3) で外れたものと同じもの
    #     （back）だけが、監視の開始に載るはずです。
    $record = Invoke-TestCollection (New-TestSettings 'default' ([ordered]@{ 'RHEL 8' = $null; 'Amazon Linux 2023' = 'Important'; 'MySQL' = 'Important' }))
    $back = @($wide.Keys | Where-Object { -not $mixed.ContainsKey($_) })
    Assert-TestStart $record $wide $back 'RHEL 8 の通知の範囲を、重要までに広げた。' '(4)'
    Write-Output ('確かめた: (4) Level を消して、重要までに戻した: ' + (Get-TestCountText $wide $back))

    # (6) 先に、下限が 6.5 のときのテストの答え（low）を作ります。作り終えたら、テストの側の下限は、
    #     元の 9.0 に戻します。
    $levels = [ordered]@{ 'RHEL 8' = 'Important'; 'Amazon Linux 2023' = 'Important'; 'MySQL' = 'Important' }
    $script:testUrgent = 6.5
    $low = Get-TestExpected -Kev $kev -Wide $names -Products ([ordered]@{ 'RHEL 8' = (Read-TestRedHat $script:kept['RedHat']); 'Amazon Linux 2023' = (Join-TestVex (Read-TestAlas $script:kept['AmazonLinux2023']) $data); 'MySQL' = (Read-TestMySql (Read-TestSite $data 'OracleMySQL') (Read-TestRdsPage $script:kept['RdsMySQL'])) })
    $script:testUrgent = 9.0
    # 下限を 6.5 に下げて、収集します。監視の開始に載るはずのもの（risen）は、新しく、
    # すぐに知らせるものになったものです。そのうち fresh は、それまで、どこにも知らせていなかったものです。
    # 残りは、定期報告に載せるものだったものです。どちらも1件以上ないと、確かめたことにならないので、
    # 先にそれを見ます。
    $record = Invoke-TestCollection (New-TestSettings 'low' $levels 6.5)
    $risen = @($low.Keys | Where-Object { $low[$_] -cne 'Important' -and (-not $wide.ContainsKey($_) -or $wide[$_] -ceq 'Important') })
    $fresh = @($risen | Where-Object { -not $wide.ContainsKey($_) })
    Assert-CWTrue ($fresh.Count -gt 0 -and $fresh.Count -lt $risen.Count) '(6) 新しく当たったものと、定期報告から変わったものが、どちらもある（確かめが、意味を持つ）。'
    Assert-TestStart $record $low $risen 'すぐに知らせるスコアの下限を、9.0 から 6.5 に下げた。' '(6)'
    # 下限を 9.0 に戻して、収集します。知らせるものが減るだけなので、何も届かないはずです。
    $record = Invoke-TestCollection (New-TestSettings 'high' $levels 9.0)
    Assert-CWTrue ($null -eq $record['Start'] -and @($record['Events']).Count -eq 0) '(6) 下限を上げても、何も知らせない。'
    Write-Output ('確かめた: (6) 下限を 6.5 に下げた: 監視の開始に ' + $risen.Count + ' 件（新しく当たった ' + $fresh.Count + ' 件）。9.0 に戻した回は、何も届かない')
}

# (5) 取得元の情報が変わったときを確かめます。前の応答を渡されたときだけ動きます。
if ($Part -ceq 'Change' -or ($Part -ceq 'All' -and $hasOld)) {
    # 取得元を「変わっていない」とする扱いを、やめます。続けて、(1) と同じように、専用のフォルダーと、
    # 写した記録を用意します。
    $script:hold = $false
    $root = New-CWTestFolder 'real-change'
    $data = Join-Path $root 'data'
    Copy-TestNvd $data
    Copy-TestVex $data
    Read-TestNvd $data
    # 前の応答のファイルの場所を、ドライブの名前から始まる、省略の無い書き方に直します。
    $OldRedHat = [IO.Path]::GetFullPath($OldRedHat)
    $OldAlas = [IO.Path]::GetFullPath($OldAlas)
    # 設定は、すべて「重要まで」にします。sources は、製品ごとの、調査の記録のフォルダーの名前です。
    $settingsPath = New-TestSettings 'settings' ([ordered]@{ 'RHEL 8' = 'Important'; 'Amazon Linux 2023' = 'Important'; 'MySQL' = 'Important' })
    $sources = [ordered]@{ 'RHEL 8' = 'RedHat'; 'Amazon Linux 2023' = 'AmazonLinux2023'; 'MySQL' = 'OracleMySQL' }
    $wideNames = [Collections.Generic.List[string]]::new([string[]]@($sources.Keys))
    Write-Output ('前の実際の応答と、今の応答の順に収集する（記録の場所: ' + $root + '）')
    # 1回目の収集です。Red Hat と ALAS だけは、前の応答を使います。ほかの取得元は、今の応答です。
    $script:useOld = $true
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $fetch -Echo
    $script:useOld = $false
    # 1回目の判定の記録（begun）を読みます。続けて、この時点のテストの答え（old と oldKev）を、
    # 調査の記録から作ります。
    $begun = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value
    $old = [ordered]@{}
    $listed = Read-TestRdsPage $script:kept['RdsMySQL']
    foreach ($name in $sources.Keys) { $site = Read-TestSite $data $sources[$name]; if ($name -ceq 'MySQL') { $old[$name] = Read-TestMySql $site $listed } else { $old[$name] = Read-TestRecords $site } }
    $old['Amazon Linux 2023'] = Join-TestVex $old['Amazon Linux 2023'] $data
    $oldKev = [Collections.Generic.HashSet[string]]::new([string[]]@((Read-TestSite $data 'CISAKEV')['Records'].Keys), [StringComparer]::Ordinal)
    # 2回目の収集です。今度は、すべて今の応答を使います。前の応答から変わった分が、出来事になるはずです。
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $fetch -Echo
    $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value
    # この時点のテストの答え（new と newKev）を、同じように作ります。
    # 今の記録に載っていないものは、前のままとします。載っていないことだけでは、問題が無くなったとは
    # 言えないためです（設計書 5.3）。ただし、影響なしだけになったもの（記録の Cleared にあるもの）と、
    # 行がすべて影響なしになったものは、関係なしとします。
    $new = [ordered]@{}
    $listed = Read-TestRdsPage $script:kept['RdsMySQL']
    foreach ($name in $sources.Keys) {
        $site = Read-TestSite $data $sources[$name]
        if ($name -ceq 'MySQL') { $new[$name] = Read-TestMySql $site $listed } else { $new[$name] = Read-TestRecords $site }
        if ($name -ceq 'Amazon Linux 2023') { $new[$name] = Join-TestVex $new[$name] $data }
        $cleared = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        if (Test-CWKey $site 'Cleared') { foreach ($key in $site['Cleared']) { [void]$cleared.Add([string]$key) } }
        foreach ($key in $old[$name].Keys) { if (-not $new[$name].ContainsKey($key) -and -not (Test-CWKey $site['Records'] $key) -and -not $cleared.Contains($key)) { $new[$name][$key] = $old[$name][$key] } }
    }
    $newKev = [Collections.Generic.HashSet[string]]::new([string[]]@((Read-TestSite $data 'CISAKEV')['Records'].Keys), [StringComparer]::Ordinal)
    # 前に知らせるはずだったもの（before）と、今知らせるはずのもの（after）を数え、2つを比べて、
    # 起きたはずの変化を出します。isCritical は、どれかの製品で重大に当たるかを調べる処理です。
    #   became: 新しく、知らせるものになった
    #   ended: 知らせるものではなくなった
    #   raised: 前から知らせるもので、新しく重大に当たるようになった
    $before = Get-TestExpected -Products $old -Kev $oldKev -Wide $wideNames.ToArray()
    $after = Get-TestExpected -Products $new -Kev $newKev -Wide $wideNames.ToArray()
    $isCritical = { param($Products, [string]$Key) foreach ($name in $Products.Keys) { if ($Products[$name].ContainsKey($Key) -and $Products[$name][$Key].Level -ceq 'Critical') { return $true } }; return $false }
    $still = [Collections.Generic.HashSet[string]]::new([string[]]@($after.Keys), [StringComparer]::Ordinal)
    $became = @($after.Keys | Where-Object { -not $before.ContainsKey($_) })
    $ended = @($before.Keys | Where-Object { -not $still.Contains($_) })
    $raised = @($still | Where-Object { $before.ContainsKey($_) -and (& $isCritical $new $_) -and -not (& $isCritical $old $_) })
    # このシステムが作った出来事（events）と比べます。出来事の種類（Kind）は、Became（問題になった）、
    # Ended（問題でなくなった）、Changed（問題のまま、中身が変わった）の3つです。
    $events = @($record['Events'])
    Assert-CWTrue ($null -eq $record['Start']) '(5) 範囲は同じなので、監視の開始は知らせない。'
    Assert-TestSame $became @($events | Where-Object { $_['Kind'] -ceq 'Became' } | ForEach-Object { [string]$_['Key'] }) '(5) 知らせるものになったもの。'
    Assert-TestSame $ended @($events | Where-Object { $_['Kind'] -ceq 'Ended' } | ForEach-Object { [string]$_['Key'] }) '(5) 問題でなくなったもの。'
    # 初めて知らせるものの、「新規」と「既公開・今回初検知」の分け方を確かめます。公開日が、収集の日の10日前か、
    # それより後なら「新規」です（設計書 5.3）。知らせに書く公開日は、その CVE か勧告を載せている取得元の、
    # 公開日のはずです。
    # 収集の日は、判定の実行ID から読みます。テストの途中で日付が変わっても、ずれないようにするためです。
    $dated = [ordered]@{ 'RHEL 8' = (Read-TestSite $data 'RedHat'); 'Amazon Linux 2023' = (Read-TestSite $data 'AmazonLinux2023'); 'VEX' = (Read-TestSite $data 'AmazonLinuxVEX'); 'MySQL' = (Read-TestSite $data 'OracleMySQL') }
    $since = (ConvertFrom-CWTimeId $result.JudgementId).LocalDateTime.Date.AddDays(-10)
    $ages = @{ New = 0; FirstSeen = 0 }
    foreach ($event in $events) {
        foreach ($reason in $event['Reasons']) {
            $name = [string]$reason['Name']
            if (-not $ages.ContainsKey($name)) { continue }
            # 知らせに書いてある公開日が、取得元に書いてある公開日かを見ます。続けて、理由の言葉を、
            # テストが自分で分けた答えと比べます。
            $key = [string]$event['Key']
            $published = [string]$reason['Published']
            $dates = @(foreach ($site in $dated.Values) { if (Test-CWKey $site['Records'] $key) { [string]$site['Records'][$key]['Published'] } })
            Assert-CWTrue ($dates -ccontains $published) ('(5) 知らせに書く公開日が、取得元の公開日: ' + $key)
            Assert-CWEqual (Get-TestAgeLabel $published $since) $name ('(5) 新規か、既公開か: ' + $key + '（公開日 ' + $published + '）')
            $ages[$name]++
        }
    }
    # 両方とも1件以上あったことを見ます。片方だけでは、分け方を確かめたことにならないためです。
    $newCount = $ages['New']
    $oldCount = $ages['FirstSeen']
    Assert-CWTrue ($newCount -gt 0 -and $oldCount -gt 0) '(5) 新規と、既公開・今回初検知の、どちらもある（確かめが、意味を持つ）。'
    # 重大に上がったと知らせたもの（理由に Critical があるもの）を、テストの答え（raised）と比べます。
    $lifted = @($events | Where-Object { $_['Kind'] -ceq 'Changed' -and @($_['Reasons'] | ForEach-Object { [string]$_['Name'] }) -ccontains 'Critical' } | ForEach-Object { [string]$_['Key'] })
    Assert-TestSame $raised $lifted '(5) 重要（か KEV だけ）から、重大に上がったもの。'
    # 重要なだけのものに、「対象に該当」（関係のある製品が増えた）と知らせる場合を確かめます。
    # 知らせるのは、前はその製品の条件に当たらず、今は当たるようになった製品だけのはずです。isOwn は、
    # その製品の条件に当たるかを調べる処理です。前か今に、重大か KEV に当たるものは、
    # 別の決まりなので、とばします。
    $isOwn = { param($Products, [string]$Name, [string]$Key) return ($Products[$Name].ContainsKey($Key) -and ($Products[$Name][$Key].Level -ceq 'Critical' -or ($Products[$Name][$Key].Level -ceq 'Important' -and $wideNames -ccontains $Name))) }
    $joined = @(foreach ($key in $still) {
            if (-not $before.ContainsKey($key) -or $oldKev.Contains($key) -or $newKev.Contains($key) -or (& $isCritical $old $key) -or (& $isCritical $new $key)) { continue }
            foreach ($name in $new.Keys) { if ((& $isOwn $new $name $key) -and -not (& $isOwn $old $name $key)) { $key + '|' + $name } }
        })
    $told = @(foreach ($event in $events) {
            if ($event['Kind'] -cne 'Changed' -or $event['Level'] -cne 'Important') { continue }
            foreach ($reason in $event['Reasons']) { if ($reason['Name'] -ceq 'Target') { foreach ($name in $reason['Products']) { [string]$event['Key'] + '|' + [string]$name } } }
        })
    Assert-TestSame $joined $told '(5) 重要だけの記録で、対象に加わった製品。'
    # 2回目の収集が作った知らせの文を、知らせの ID で探せるようにしておきます。後で、重さと届け方を
    # 確かめるときに使います。
    $texts = @{}
    foreach ($message in $record['Messages']) { $texts[[string]$message['Id']] = [string]$message['Text'] }
    # 次の日の前に、MySQL の範囲を「重大だけ」に狭めます。MySQL だけで重要に当たっていたもの（dropped）は、
    # 出来事にならずに外れ、定期報告にも載らないはずです（設計書 5.5、5.7）。
    $settingsPath = New-TestSettings 'settings-narrow' ([ordered]@{ 'RHEL 8' = 'Important'; 'Amazon Linux 2023' = 'Important'; 'MySQL' = 'Critical' })
    $narrowed = Get-TestExpected -Products $new -Kev $newKev -Wide @('RHEL 8', 'Amazon Linux 2023')
    $dropped = @($after.Keys | Where-Object { -not $narrowed.ContainsKey($_) })
    Assert-CWTrue ($dropped.Count -gt 0) '(5) 範囲を狭めると、外れるものがある（確かめが、意味を持つ）。'
    # 次の日の収集です。本当に1日待つのではなく、収集に渡す時計だけを1日進めます。日付が変わって最初の
    # 収集なので、定期報告が作られるはずです。その間に取得元が変わっていれば、その分の出来事も入ります。
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $fetch -Clock { [DateTimeOffset]::UtcNow.AddDays(1) } -Echo
    $next = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value
    $message = @($next['Messages'] | Where-Object { $_['Kind'] -ceq 'Report' })
    Assert-CWTrue ($message.Count -gt 0) '(5) 次の日に、定期報告ができる。'
    $lines = Read-TestLines $message
    $report = Read-TestReportKeys $lines
    # 定期報告に載るはずのもの（waits）を数えます。1回目の監視の開始で数えた重要なものに、その後の出来事を、
    # 起きた順に重ねます。重要の出来事は加え、すぐに知らせたものは除きます。範囲を狭めて外れたものも除きます。
    $waits = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($item in $begun['Start']['Items']) { if ([string]$item['Level'] -ceq 'Important') { [void]$waits.Add([string]$item['Key']) } }
    foreach ($event in (@($record['Events']) + @($next['Events']))) { if ([string]$event['Level'] -ceq 'Important') { [void]$waits.Add([string]$event['Key']) } else { [void]$waits.Remove([string]$event['Key']) } }
    foreach ($key in $dropped) { [void]$waits.Remove($key) }
    # 定期報告に書いてある件数と、名前が載ったものを比べます。
    Assert-CWEqual $waits.Count $report.New '(5) 定期報告の、新しく増えた重要なものの件数。'
    Assert-TestSame @($waits) $report.Keys '(5) 定期報告に、名前の載ったもの。'
    # 定期報告の、出来事の行の書き方を確かめます。CVE か勧告の ID の次に、理由の言葉が書いてあるはずです
    # （設計書 5.3、5.8）。「更新できる」などの状態は、行の終わりにあります。words は、記録に書く理由の名前と、
    # 知らせに書く言葉の対応です。
    # 例: 「CVE-2026-12345  修正版が出た・スコアの変化  …」、「CVE-2026-12345  条件から外れた: …」
    $words = @{ New = '新規'; FirstSeen = '既公開・今回初検知'; Target = '対象に該当'; Confirmed = '影響の確定'; Fix = '修正版が出た'; Score = 'スコアの変化'; Ended = '条件から外れた'; Corrected = '製品との関係の訂正'; Matched = '通知の条件に当たった' }
    # 同じものに何度も変化があれば、最後の出来事の理由が書かれるはずです。そこで、
    # 最後の重要の出来事（latest）だけを残します。
    $latest = @{}
    foreach ($one in (@($record['Events']) + @($next['Events']))) { if ([string]$one['Level'] -ceq 'Important') { $latest[[string]$one['Key']] = $one } else { $latest.Remove([string]$one['Key']) } }
    foreach ($key in $dropped) { $latest.Remove($key) }
    # その ID で始まる行が、ちょうど1行あり、正しい理由の言葉が続くことを、1件ずつ確かめます。
    foreach ($key in $latest.Keys) {
        $names = @($latest[$key]['Reasons'] | ForEach-Object { [string]$_['Name'] })
        if ($names -ccontains 'Ended') { $head = $key + '  ' + $words['Ended'] + ': ' } else { $head = $key + '  ' + (@($names | ForEach-Object { $words[$_] }) -join '・') + '  ' }
        $line = @($lines | Where-Object { $_.StartsWith($key + '  ', [StringComparison]::Ordinal) })
        Assert-CWTrue ($line.Count -eq 1 -and $line[0].StartsWith($head, [StringComparison]::Ordinal)) ('(5) 定期報告の行に、出来事の理由がある。正しい始まり: ' + $head + ' 実際の行: ' + ($line -join ' / '))
    }
    # 2回目の収集の出来事を1件ずつ見て、重さと届け方を確かめます。前か今に、重大か KEV に当たるものは、
    # 重大の出来事です。すぐに1件につき1通で知らせ、定期報告には載せないはずです。ほかは重要の出来事で、
    # すぐには送らないはずです。
    $heavy = 0
    foreach ($event in $events) {
        $key = [string]$event['Key']
        $level = 'Important'
        if ($newKev.Contains($key) -or $oldKev.Contains($key) -or (& $isCritical $new $key) -or (& $isCritical $old $key)) { $level = 'Critical' }
        Assert-CWEqual $level $event['Level'] ('(5) 出来事の重さ: ' + $key)
        # 重大の出来事の知らせには、出来事と同じ ID が付きます。その ID の1通があるかを見ます。
        if ($level -ceq 'Critical') {
            $heavy++
            Assert-CWTrue ($texts.ContainsKey([string]$event['Id'])) ('(5) 重大の出来事は、1件に1通: ' + $key)
            Assert-CWTrue ($report.Keys -cnotcontains $key) ('(5) すぐに知らせたものは、定期報告に載せない: ' + $key)
        }
        else {
            Assert-CWTrue (-not $texts.ContainsKey([string]$event['Id'])) ('(5) 重要の出来事は、すぐには送らない: ' + $key)
        }
    }
    # 重要の出来事が1件以上あったことと、どの知らせも上限の大きさに収まることを確かめます。
    Assert-CWTrue ($events.Count -gt $heavy) '(5) 重要の出来事が、実際に起きていた（確かめが、意味を持つ）。'
    foreach ($id in $texts.Keys) { Assert-CWTrue ([Text.Encoding]::UTF8.GetByteCount($texts[$id]) -le $script:limit) ('(5) メッセージの大きさが、上限までに収まる: ' + $id) }
    $changed = $events.Count - $became.Count - $ended.Count
    Write-Output ('確かめた: (5) 出来事 ' + $events.Count + ' 件（重大 ' + $heavy + ' 件、重要 ' + ($events.Count - $heavy) + ' 件）。知らせるものになった ' + $became.Count + ' 件、問題でなくなった ' + $ended.Count + ' 件、中身が変わった ' + $changed + ' 件（うち、重大に上がった ' + $raised.Count + ' 件）。新規 ' + $newCount + ' 件、既公開・今回初検知 ' + $oldCount + ' 件。定期報告の、理由を確かめた行 ' + $latest.Count + ' 行、範囲を狭めて載らなくなったもの ' + $dropped.Count + ' 件。定期報告に載る重要なもの ' + $waits.Count + ' 件（初めての収集の分を含む）')
}
elseif ($Part -ceq 'All') { Write-Output '省いた: (5) 出来事（前の応答を -OldRedHat と -OldAlas で渡すと確かめる）' }
Write-Output ('合格 Test-RealLevel（確かめた部分は ' + $Part + ' で、使った版は ' + $PSVersionTable.PSVersion + '）')
