#Requires -Version 5.1
# Amazon Linux 2023 の、修正版がまだ無い脆弱性を、このシステムが正しく読めるかを、実際の AWS につないで
# 確かめるテストです。
#
# AWS は、CVE ごとの文書（VEX）を、約4万個公開しています。修正版が出たお知らせ（ALAS の勧告）には、
# まだ直っていない脆弱性は載りません。この文書を読み落とすと、危険が残っていることに気づけません。
#
# 確かめ方: このシステムが残した記録を、テストが自分で数えた答えと比べます。自分で数えるときは、
# このシステムの部品を使いません。同じプログラムで2回読むと、同じ読み間違いをするので、
# 比べても気づけないためです。
# - 読む文書: 収集が受け取ったものと同じ。約4万個あるので、テストのために取り直さない
# - このシステムの読み方: JSON という決まった形の文として読み解く
# - テストの読み方: 文字の並びの型（正規表現）で、要る所だけを探す
#
# 確かめること
# (1) 初めの回の途中で AWS につながらなくなると、「取得できず」で終わり、残りの数を知らせます。
#     それまでに読めたものは記録に残り、次の回が使います。
# (2) 次の回は、残りだけを取り、最後まで読めます。かかった時間、使ったメモリー、記録の大きさも測ります。
# (3) CVE、パッケージ、修正版の有無、スコアが、テストが数えたものと、すべて同じになります。
# (4) 続けて動かすと、変わっていないので、文書を取りません。1日後と2日後の収集も、変わったものだけを取ります。
#     本当に待つのではなく、収集に渡す時計だけを進めます。
# (5) 前に読んだときと時刻が違う文書と、まだ読んでいない文書だけを、もう一度取り、同じ内容になります。
#     このために、前の記録の写しを、テストがわざと変えて使います。
# (6) 最後に求めた文書だけを受け取れなかった回に、その文書が、黙って抜けません。読めない記録になり、
#     次の収集で読み直します。このために、その1個の要求だけを、AWS に無いファイルに向けて、
#     本物の失敗の応答を受け取ります。
#
# 1つでも違えば、その場でエラーとして止まります。最後まで進めば「合格」と表示します。
# ここで取った記録は、ほかのテストも使います（tests\RealCount.ps1 の Copy-TestVex が写します）。
# 約4万個の文書を、テストのたびに取り直さないためです。
#
# 動かし方: powershell.exe -NoProfile -File tests\Test-RealAlasVex.ps1 -Online
# 約14分かかります。そのうち約4分は、(1) で「つながらない」と決まるのを待つ時間です。関係するファイルを
# 変えたときは、GitHub の Windows が自動で動かします。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.1 の「Amazon Linux の VEX」と、
# 11章の「実際の取得元でのテスト」にあります。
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
    Write-Output '省略 Test-RealAlasVex（実際の AWS につなぐので、手で -Online を付けて動かす）'
    return
}
# テストで共通に使う道具を読み込みます。「同じはず」を確かめ、違えばエラーとして止める Assert-CWEqual
# などが入っています。
. (Join-Path $PSScriptRoot 'Assert.ps1')
# このシステムの部品（src フォルダーのファイル）を、すべて読み込みます。
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
# 実際のデータでのテストが、共通に使う道具を読み込みます。ここでは、通信の処理（testReceive）と、
# 2つの一覧が同じかを確かめる Assert-TestSame を使います。
. (Join-Path $PSScriptRoot 'RealCount.ps1')

# このテスト専用のフォルダーと、Amazon Linux 2023 だけを見張る設定ファイルを作ります。
# ふだんの収集の記録（records）には触れません。
$root = New-CWTestFolder 'real-alas-vex'
$data = Join-Path $root 'data'
Write-Output ('記録の場所: ' + $root)
$settingsPath = Join-Path $root 'settings.json'
Write-CWNewFile -Path $settingsPath -Text (ConvertTo-CWJson ([ordered]@{
            Products = @([ordered]@{ Name = 'Amazon Linux 2023' }); Software = @()
            ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
        }))
# 今の収集で受け取った文書の数です。
$script:asked = 0
# 文書をこの数だけ受け取ったら、その後は AWS につながらなくします。-1 なら、何もしません。(1) で使います。
$script:cutAfter = -1
# 「はい」にすると、次にまとめて頼まれた文書の、いちばん後ろの1個だけを、受け取れなくします。(6) で使います。
$script:loseLast = $false
# テストが数えた答えです。CVE ごとに、影響ありのパッケージと、修正版の有無と、スコアを入れます。
$script:counted = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
# 文書から要る所を探すための、文字の並びの型です。上から順に、次のものを探します。
# - 影響ありの製品の一覧。例: 「"known_affected": ["amzn2023:kernel"]」
# - 修正版の有無と、その製品。例: 「"category": "none_available", "product_ids": ["amzn2023:kernel"]」。
#   2つの項目の、どちらが先に書いてあっても当たります。
# - Amazon Linux 2023 のパッケージの名前。例: 「"amzn2023:kernel"」の kernel
$script:affected = [regex]::new('"known_affected":\s*\[([^\]]*)\]', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:remedy = [regex]::new('"category":\s*"(none_available|no_fix_planned)"[^\[\]{}]*"product_ids":\s*\[([^\]]*)\]|"product_ids":\s*\[([^\]]*)\][^\[\]{}]*"category":\s*"(none_available|no_fix_planned)"', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:package = [regex]::new('"amzn2023:([^"]+)"', [Text.RegularExpressions.RegexOptions]::CultureInvariant)

function Add-TestDocument([string]$Url, [string]$Text) {
    # 文書1つから、影響ありのパッケージ、修正版の有無、スコアを数えて、テストの答えに加えます。
    # このシステムの部品は使いません。JSON として読み解かず、文字の並びだけを探します。

    # 文書の場所（URL）から、CVE の番号を取り出します。
    # 例: 「2026/cve-2026-12345.json」からは「CVE-2026-12345」を取り出す
    $cve = [regex]::Match($Url, 'cve-\d+-\d+').Value.ToUpperInvariant()
    $own = [ordered]@{ Packages = @{}; Score = '' }
    # 影響ありの製品の中から、Amazon Linux 2023 のパッケージの名前を集めます。
    foreach ($part in $script:affected.Matches($Text)) { foreach ($name in $script:package.Matches($part.Groups[1].Value)) { $own.Packages[$name.Groups[1].Value] = '' } }
    if ($own.Packages.Count -gt 0) {
        # 修正版の有無を、パッケージごとに入れます。AWS の語が none_available（まだ無い）なら Pending、
        # no_fix_planned（直す予定が無い）なら NoPlan です。Pending と NoPlan は、
        # このシステムの記録と同じ書き方です。
        foreach ($part in $script:remedy.Matches($Text)) {
            $fix = 'Pending'
            if ($part.Value.Contains('no_fix_planned')) { $fix = 'NoPlan' }
            foreach ($name in $script:package.Matches($part.Groups[2].Value + $part.Groups[3].Value)) { if ($own.Packages.ContainsKey($name.Groups[1].Value)) { $own.Packages[$name.Groups[1].Value] = $fix } }
        }
        # スコアは、文書の中で、最初に出てくる基本値（baseScore）です。
        # 例: 「"baseScore": 7.8」からは 7.8 を取り出す
        $own.Score = [double]::Parse([regex]::Match($Text, '"baseScore":\s*"?([0-9.]+)').Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture)
    }
    $script:counted[$cve] = $own
}

# 収集に渡す、通信の処理です。中で動かすのは、このシステムの通信の部品（src\Http.ps1）です。
# 応答の中身は変えません。
$fetch = {
    param($Request)
    # 要求が1つだけのときは、そのまま行います。文書の名前と時刻の一覧（changes.csv）が、これに当たります。
    if ($null -eq $Request['Urls']) { return (& $script:testReceive $Request) }
    $urls = $Request['Urls']
    # ここからは、文書をまとめて頼まれたときです。(1) の間は、決めた数を受け取った後の要求を、
    # つながらない宛先に向けます。127.0.0.1:9 は、この PC の中の、ふつうは何も動いていない宛先です。
    if ($script:cutAfter -ge 0 -and $script:asked -ge $script:cutAfter) { $urls = [string[]]@($urls | ForEach-Object { $_.Replace('alas.aws.amazon.com', '127.0.0.1:9') }) }
    # (6) の回は、いちばん後ろの文書の場所に余分な字を付けて、AWS に無いファイルにします。
    #     1回使ったら、元に戻します。
    $lost = $null
    if ($script:loseLast) { $script:loseLast = $false; $lost = $urls[-1]; $urls = [string[]]$urls.Clone(); $urls[-1] = $lost + '.critical-watch-no-such-file' }
    # 文書を受け取り、収集に返す前に、同じものをテストも数えます。
    $response = Invoke-CWHttpGetMany -Urls $urls
    # 付けた余分な字を、応答の側では取ります。収集からは、頼んだ文書そのものを受け取れなかったように見えます。
    foreach ($item in $response['Items']) { if ($null -ne $lost -and $item['Url'] -ceq $urls[-1]) { $item['Url'] = $lost } }
    $script:asked += @($response['Items']).Count
    foreach ($item in $response['Items']) { if ($null -ne $item['Text']) { Add-TestDocument $item['Url'] $item['Text'] } }
    $response
}

function Invoke-TestVex([int]$Days = 0) {
    # 収集を1回行い、VEX の調査の記録を返します。
    #
    # 受け取る値
    #   Days: 収集に渡す時計を、何日進めるか。指定が無ければ、今の時刻のまま

    # このシステムの収集を動かします。取得元は、Amazon Linux の VEX だけです。
    $script:asked = 0
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'AmazonLinuxVEX' -Fetch $fetch -Clock { [DateTimeOffset]::UtcNow.AddDays($Days) }.GetNewClosure() -Echo
    $script:collected = $result
    # 収集の記録から、VEX の調査を探し、その記録を読みます。記録の場所も path に残します。(2) で、
    # 大きさを測るためです。
    foreach ($step in (Get-CWItems (Read-CWJsonFile -Path $result.Path).Value['Steps'])) {
        if ([string]$step['Kind'] -ceq 'AmazonLinuxVEX') { $script:path = Join-Path $data ('sites\AmazonLinuxVEX\' + $step['RunId'] + '.json'); return (Read-CWJsonFile -Path $script:path).Value }
    }
    throw 'VEX の調査の記録が無い'
}

function Get-TestRowText($Rows) {
    # このシステムの記録にある行のうち、影響ありのものを、「名前=修正版の有無」を並べた1つの文にします。
    # 文どうしを比べるだけで、違いを見つけられるようにするためです。
    # 例: 「kernel=Pending kernel6.12=NoPlan」
    $texts = [string[]]@($Rows | Where-Object { [string]$_['Status'] -ceq 'Affected' } | ForEach-Object { [string]$_['Item'] + '=' + [string]$_['Fix'] })
    [Array]::Sort($texts, [StringComparer]::Ordinal)
    return ($texts -join ' ')
}

# (1) 初めの回の途中で、AWS につながらなくなったときを確かめます。文書を 1,000個受け取った所で、
#     つながらなくします。結果は「取得できず」（Failed）になるはずです。
$script:cutAfter = 1000
$cut = Invoke-TestVex
Assert-CWEqual 'Failed' $cut['Result'] '(1) 途中でつながらなくなれば、取得できず。'
# 失敗の理由に書いてある、残りの数を取り出します。
# 例: 「残り 39,619 個の文書を確かめていない」からは 39619 を取り出す
$left = [int]([regex]::Match([string]$cut['Failure'], '残り ([0-9,]+) 個').Groups[1].Value.Replace(',', ''))
# 記録の Read には、読み終えた文書が、1行に1つずつ書いてあります。ちょうど 1,000行なら、
# 読めた分がすべて残っています。残りと合わせると、AWS が出している文書の数（4万個より多い）になるはずです。
$total = ([string]$cut['Read'] -split "`n").Count + $left
Assert-CWEqual 1000 ($total - $left) '(1) 読めた 1,000 個を、記録に残す。'
Assert-CWTrue ($total -gt 40000) ('(1) 残りの数を知らせる: ' + $cut.Failure)
$failure = [string]$cut['Failure']
Write-Output ('確かめた: (1) ' + $failure)

# (2) つながるように戻して、もう一度収集します。続きから取り、最後まで読めるはずです。かかった時間も測ります。
$script:cutAfter = -1
$watch = [Diagnostics.Stopwatch]::StartNew()
$whole = Invoke-TestVex
$reason = [string]$whole['Failure']
$details = @($whole['Unread'] | ForEach-Object { [string]$_.Detail }) -join '、'
Assert-CWEqual 'Complete' $whole['Result'] ('(2) 最後まで読めた。' + $reason + $details)
# 受け取った数が (1) の残りとほぼ同じなら、残りだけを取っています。間に AWS が文書を変えることがあるので、
# 500個より少ない増えは認めます。
Assert-CWTrue ($script:asked -ge $left -and $script:asked -lt $left + 500) ('(2) 残りだけを取った: ' + $script:asked + ' 個')
# 使ったメモリーと、記録の大きさを測ります。合格かどうかには使わず、表示するだけです。
$memory = [int]([Diagnostics.Process]::GetCurrentProcess().PeakWorkingSet64 / 1MB)
$size = ([IO.FileInfo]::new($script:path).Length / 1MB).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture)
$count = $whole['Count']
Write-Output ('確かめた: (2) 文書 ' + $script:asked + ' 個、記録 ' + $count + ' 件。' + [int]$watch.Elapsed.TotalSeconds + ' 秒、記録の大きさ（MB）' + $size + '、使ったメモリーの最大（MB）' + $memory)

# (3) テストが数えた答え（(1) と (2) で受け取った文書のすべて）と、(2) の記録を比べます。
# 初めに、影響ありの CVE の顔ぶれが同じかを見ます。1,000件より多いことも確かめます。何も数えられないまま
# 「どちらも空なので同じ」と合格することを、防ぐためです。
$expected = @($script:counted.Keys | Where-Object { $script:counted[$_].Packages.Count -gt 0 })
Assert-CWTrue ($expected.Count -gt 1000) '(3) 影響ありの CVE がある（確かめが、意味を持つ）。'
$own = @($whole['Records'].Keys | Where-Object { (Get-TestRowText $whole['Records'][$_]['Rows']) -cne '' })
Assert-TestSame $expected $own '(3) 影響ありの CVE が同じ。'
# 次に、CVE ごとに、パッケージ、修正版の有無、スコアを比べます。違っていた CVE を、bad に集めます。
$rows = 0
$bad = [Collections.Generic.List[string]]::new()
foreach ($key in $expected) {
    $entry = $script:counted[$key]
    $texts = [string[]]@($entry.Packages.Keys | ForEach-Object { $_ + '=' + $entry.Packages[$_] })
    [Array]::Sort($texts, [StringComparer]::Ordinal)
    $rows += $texts.Length
    $record = $whole['Records'][$key]
    if (($texts -join ' ') -cne (Get-TestRowText $record['Rows']) -or $entry.Score -ne [double]@($record['Scores'])[0]['Score']) { $bad.Add($key) }
}
Assert-CWEqual '' ($bad.ToArray() -join '、') '(3) パッケージ、修正版の有無、スコアが同じ。'
Write-Output ('確かめた: (3) ' + $expected.Count + ' 件、' + $rows + ' 行が同じ')

# (4) すぐに、もう一度収集します。変わっていなければ、文書を取らずに終わります（Same）。
#     間に AWS が変えた文書があれば、その分だけを取ります。500個より少なければ、取り直しすぎていないとします。
$again = Invoke-TestVex
$result = [string]$again['Result']
Assert-CWTrue ($result -ceq 'Same' -or $script:asked -lt 500) ('(4) 変わっていなければ、文書を取らない: ' + $result + '、' + $script:asked + ' 個')
Write-Output ('確かめた: (4) 続けて動かした回は ' + $result + '、取った文書 ' + $script:asked + ' 個')

# 1日後と2日後の時計でも、収集します。その日の最初の収集は、変わっていなくても、文書の一覧（changes.csv）
# を受け取り直します。同じ内容だった回の記録には、中身を書きません。その次の回が、中身のある前の
# 記録までさかのぼって見つけられることも、ここで確かめます。
foreach ($day in @(1, 2)) {
    $again = Invoke-TestVex $day
    $result = [string]$again['Result']
    $reason = [string]$again['Failure']
    Assert-CWTrue ($result -cne 'Failed' -and $script:asked -lt 500) ('(4) ' + $day + '日後の収集も、変わった文書だけを取る: ' + $result + '、' + $script:asked + ' 個 ' + $reason)
}
Write-Output '確かめた: (4) 1日後と2日後の収集も、変わった文書だけを取る'

# (5) 要る文書だけを取り直すことを確かめます。
# (2) の記録を写し、読み終えた文書の一覧（Read）を変えます。400行ごとに、初めの1行の時刻を古くし、
#     次の1行を抜きます。約4万行あるので、古くしたものと抜いたものが、約100個ずつになります。
$older = [ordered]@{}
foreach ($name in $whole.Keys) { $older[[string]$name] = $whole[$name] }
$lines = [string]$whole['Read'] -split "`n"
$older['Read'] = @(for ($i = 0; $i -lt $lines.Count; $i++) { if ($i % 400 -eq 1) { continue }; if ($i % 400 -eq 0) { ($lines[$i] -split ' ')[0] + ' 2000-01-01T00:00:00Z' } else { $lines[$i] } }) -join "`n"
# 前に受け取ったときの更新時刻と印も消します。「前から変わっていれば送って」という頼み方をさせず、文書の一覧を、
# 必ず受け取らせるためです。
$older['Responses'] = @()
# 内容を見分ける値（Digest）も消します。「変わっていない」で終わらせずに、中身を書かせて比べるためです。
$older.Remove('Digest')
# 変えた記録を、新しいフォルダー（later）に置き、その続きとして収集します。
$data = Join-Path $root 'later'
Write-CWNewFile -Path (Join-Path $data ('sites\AmazonLinuxVEX\' + $whole['RunId'] + '.json')) -Text (ConvertTo-CWJson $older)
$later = Invoke-TestVex
$reason = [string]$later['Failure']
Assert-CWEqual 'Complete' $later['Result'] ('(5) 最後まで読めた。' + $reason)
# 取った数が、変えた約200個と、間に AWS が変えた分だけなら、要る文書だけを取っています。
Assert-CWTrue ($script:asked -ge 200 -and $script:asked -lt 700) ('(5) 時刻の違うものと、無いものを取る: ' + $script:asked + ' 個')
# 中身を、(2) の記録と1件ずつ比べます。間に AWS が変えた文書の CVE（moved）は、違っていてもよいので、除きます。
$was = [Collections.Generic.HashSet[string]]::new([string[]]$lines, [StringComparer]::Ordinal)
$moved = @(([string]$later['Read'] -split "`n") | Where-Object { -not $was.Contains($_) } | ForEach-Object { [regex]::Match($_, 'cve-\d+-\d+').Value.ToUpperInvariant() })
$bad.Clear()
foreach ($key in $whole['Records'].Keys) { if ($moved -cnotcontains $key -and (ConvertTo-CWJson $whole['Records'][$key]) -cne (ConvertTo-CWJson $later['Records'][$key])) { $bad.Add($key) } }
Assert-CWEqual '' ($bad.ToArray() -join '、') '(5) 変わっていない文書の記録は、同じ。'
Write-Output ('確かめた: (5) 取り直した文書 ' + $script:asked + ' 個。その間に AWS が変えたもの ' + $moved.Count + ' 個')

# (6) 最後に求めた文書だけを受け取れなかったときを確かめます。まとめて取る部品に、最後のほうで失敗した文書を試し
#     直さず、黙って抜かす誤りがあったためです（2027-01-03 に直した。設計書 12章）。
# (2) の記録を写し、読み終えた文書の一覧（Read）から、初めの3個を抜きます。次の収集は、この3個を取りに行きます。
#     間に AWS が変えた文書があれば、それも取ります。
$older['Read'] = @($lines | Select-Object -Skip 3) -join "`n"
$data = Join-Path $root 'lost'
Write-CWNewFile -Path (Join-Path $data ('sites\AmazonLinuxVEX\' + $whole['RunId'] + '.json')) -Text (ConvertTo-CWJson $older)
# いちばん後ろの1個だけを受け取れなくして、収集します。結果は「一部を読めず」（Partial）になり、その1個が、
# 読めない記録（Unread）に、AWS の答えと一緒に載るはずです。
$script:loseLast = $true
$short = Invoke-TestVex
$reason = [string]$short['Failure']
Assert-CWEqual 'Partial' $short['Result'] ('(6) 最後の文書を受け取れなければ、「最後まで読めた」とは書かない。' + $reason)
$names = @($short['Unread'] | ForEach-Object { [string]$_['Key'] })
Assert-CWEqual 1 $names.Count ('(6) 受け取れない1個が、読めない記録になる。実際: ' + ($names -join '、'))
$why = [string]$short['Unread'][0]['Detail']
Assert-CWTrue ($why.StartsWith('文書を受け取れない: HTTP 4')) ('(6) 理由に、AWS の答えを書く: ' + $why)
# もう一度収集します。今度は受け取れるので、最後まで読めるはずです（Complete）。
$next = Invoke-TestVex
$reason = [string]$next['Failure']
Assert-CWEqual 'Complete' $next['Result'] ('(6) 次の収集で、最後まで読める。' + $reason)
# その文書の行が、この回の読み終えた一覧（Read）にあり、受け取れなかった回の一覧には無いことを見ます。
# 受け取れなかったのに、読んだことにすると、次に AWS が文書を変えるまで、抜けたままになるためです。
$line = [string](@([string]$next['Read'] -split "`n") | Where-Object { $_.Contains('/' + $names[0].ToLowerInvariant() + '.json ') })
Assert-CWTrue ($line -cne '' -and @([string]$short['Read'] -split "`n") -cnotcontains $line) ('(6) 受け取れない回は、読んだことにせず、次の収集で読み直す: ' + $line)
Write-Output ('確かめた: (6) 最後に求めた文書（' + $names[0] + '）を受け取れない回は「一部を読めず」で、次の収集が読み直した')
Write-Output ('合格 Test-RealAlasVex（PowerShell ' + $PSVersionTable.PSVersion + '）')
