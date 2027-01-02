#Requires -Version 5.1
# 初めて知らせる脆弱性には、「新規」か「既公開・今回初検知」という理由の言葉が付きます。その分け方が正しいかを、
# 実際の AWS から取ったデータで確かめるテストです。
#
# 脆弱性が取得元の一覧に載るのは、公開の何日か後になることが、よくあります（実験 BP）。分け方が間違っていると、
# 公開されたばかりのものが、前からあったもののように届きます。
#
# 分け方の決まりは、次のとおりです（設計書 5.3）。
# - 公開日が、収集の日の10日前か、それより後なら「新規」
# - 収集が11日以上止まっていたときは、前の収集の日か、それより後に公開されたものも「新規」
# - どちらでもなければ「既公開・今回初検知」
#
# 確かめ方: 「脆弱性が、後から一覧に載った」という場面を、本物の記録から作ります。載るのを何日も待たずに
# 確かめるためです。使うのは、Amazon Linux の VEX（修正版がまだ無い脆弱性の、CVE ごとの文書）です。
# 1. tests\Test-RealAlasVex.ps1 が実際に取った、調査の記録を写す
# 2. その記録から、公開日から10日目までの文書、11日から20日前の文書、もっと古い文書を、それぞれ50個まで抜く
# 3. 抜いた記録を、前の収集の日の記録にする。その日の収集では、抜いた文書は、まだ載っていないことになる
# 4. 今の時刻で、もう一度収集する。抜いた文書は、今の収集で初めて載ったことになり、AWS から取り直される
#
# このシステムが付けた言葉を、テストが自分で決めた答えと比べます。答えを決めるときは、
# このシステムの判定の部品を使いません。公開日も、取り直した文書の文字から、テストが自分で読みます。
# 同じプログラムで2回決めると、同じ間違いをするので、比べても気づけないためです。
#
# 確かめること
# (1) 1日ぶりの収集では、公開されてから10日目までのものを「新規」、もっと前に公開されたものを
#     「既公開・今回初検知」として知らせます。10日目までなら、前の収集の日より前に公開されて、
#     後から載ったものも、「新規」になります。
# (2) 20日ぶりの収集では、前の収集の日から後に公開されたものも、「新規」として知らせます。
# どちらの回も、抜いた文書のうち、知らせる条件に当たるものを、すべて知らせます。知らせに書く公開日は、
# 文書の公開日と同じになります。
#
# 1つでも違えば、その場でエラーとして止まります。最後まで進めば「合格」と表示します。
#
# 動かし方: powershell.exe -NoProfile -File tests\Test-RealNew.ps1 -Online
# 先に、tests\Test-RealAlasVex.ps1 -Online を動かしておきます。約1分半かかります（ほかのテストと同時に動かすと、
# 約5分）。関係するファイルを変えたときは、GitHub の Windows が自動で動かします。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 5.3 と、11章の「実際の取得元でのテスト」にあります。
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
    Write-Output '省略 Test-RealNew（実際の AWS につなぐので、手で -Online を付けて動かす）'
    return
}
# テストで共通に使う道具を読み込みます。「同じはず」を確かめ、違えばエラーとして止める Assert-CWEqual
# などが入っています。
. (Join-Path $PSScriptRoot 'Assert.ps1')
# このシステムの部品（src フォルダーのファイル）を、すべて読み込みます。
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
# 実際のデータでのテストが、共通に使う道具を読み込みます。ここでは、前に取った VEX の記録を写す Copy-TestVex
# や、「新規」かどうかをテストが自分で決める Get-TestAgeLabel などを使います。
. (Join-Path $PSScriptRoot 'RealCount.ps1')

# このテスト専用のフォルダーと、Amazon Linux 2023 だけを見張る設定ファイルを作ります。
# ふだんの収集の記録（records）には触れません。
$root = New-CWTestFolder 'real-new'
Write-Output ('記録の場所: ' + $root)
$settingsPath = Join-Path $root 'settings.json'
Write-CWNewFile -Path $settingsPath -Text (ConvertTo-CWJson ([ordered]@{
            Products = @([ordered]@{ Name = 'Amazon Linux 2023' }); Software = @()
            ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
        }))
# 収集が AWS から取り直した文書の文字を、CVE ごとに控えます。テストが、公開日などを自分で読むのに使います。
$script:texts = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
# 「はい」の間は、「この時刻より後に変わっていれば、ください」と頼むときの時刻を、今の時刻に替えます。AWS は、
# 本物の「変わっていない」（304）を返します。前の収集の日に、抜いた文書が取り直されるのを防ぐためです。
$script:hold = $false

# 収集に渡す、通信の処理です。収集は、取得元に何かを頼むたびに、これを動かします。中で動かすのは、
# このシステムの通信の部品（src\Http.ps1）です。テストは、取り直した文書を控えるだけで、応答の中身は変えません。
$fetch = {
    param($Request)
    # 要求が1つだけのときです。文書の名前と時刻の一覧（changes.csv）が、これに当たります。
    if ($null -eq $Request['Urls']) {
        if ($script:hold -and $Request['IfModifiedSince']) { $Request['IfModifiedSince'] = [DateTimeOffset]::UtcNow.ToString('R') }
        return (& $script:testReceive $Request)
    }
    # 文書をまとめて頼まれたときです。受け取った文書を、CVE ごとに控えます。CVE の番号は、文書の場所（URL）
    # から取り出します。
    # 例: 「2026/cve-2026-12345.json」からは「CVE-2026-12345」を取り出す
    $response = Invoke-CWHttpGetMany -Urls $Request['Urls']
    foreach ($item in $response['Items']) { if ($null -ne $item['Text']) { $script:texts[[regex]::Match($item['Url'], 'cve-\d+-\d+').Value.ToUpperInvariant()] = [string]$item['Text'] } }
    $response
}

function Test-TestSerious([string]$Text) {
    # 取り直した文書が、知らせる条件に当たるかを、文書の文字から調べます。Amazon Linux 2023 のパッケージに
    # 影響があり、CVSS のスコアが 7.0 以上なら「はい」です。このシステムの部品は使いません。
    # 例: 影響ありの一覧に「"amzn2023:kernel"」があり、スコアが「"baseScore": 7.8」なら「はい」
    $packages = [regex]::Match($Text, '"known_affected":\s*\[([^\]]*)\]').Groups[1].Value
    return ($packages.Contains('"amzn2023:') -and [double]::Parse([regex]::Match($Text, '"baseScore":\s*"?([0-9.]+)').Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture) -ge 7)
}

# 前に取った記録を写し、いちばん新しいものを読みます。
Copy-TestVex (Join-Path $root 'kept')
$whole = Read-TestSite (Join-Path $root 'kept') 'AmazonLinuxVEX'
# 抜く文書を、公開日で3つの組に分けて選びます。New は公開日から10日目まで、Recent は11日から20日前、
# Old はもっと前です。影響があり、スコアが 7.0 以上のものだけを、1つの組に50個まで選びます。
# 知らせる条件に当たらないものを抜いても、確かめに使えないためです。
$today = [DateTime]::Today
$sets = [ordered]@{ New = [Collections.Generic.List[string]]::new(); Recent = [Collections.Generic.List[string]]::new(); Old = [Collections.Generic.List[string]]::new() }
foreach ($key in $whole['Records'].Keys) {
    $record = $whole['Records'][$key]
    if (@($record['Rows'] | Where-Object { [string]$_['Status'] -ceq 'Affected' }).Count -eq 0 -or [double]@($record['Scores'])[0]['Score'] -lt 7) { continue }
    $name = 'Old'
    if ((Get-TestAgeLabel ([string]$record['Published']) $today.AddDays(-20)) -ceq 'New') { $name = 'Recent' }
    if ((Get-TestAgeLabel ([string]$record['Published']) $today.AddDays(-10)) -ceq 'New') { $name = 'New' }
    if ($sets[$name].Count -lt 50) { $sets[$name].Add([string]$key) }
}
# どの組にも、1個以上あることを確かめます。無い組があると、分け方を確かめたことにならないためです。続けて、
# 抜くものすべてを taken に集めます。
foreach ($name in $sets.Keys) { Assert-CWTrue ($sets[$name].Count -gt 0) ('公開日が、10日目まで、20日前まで、もっと前のものが、どれもある（確かめが、意味を持つ）: ' + $name) }
$taken = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($set in $sets.Values) { $taken.UnionWith($set) }

# (1) と (2) を、順に確かめます。gap は、前の収集から何日空いたかです。
$number = 0
foreach ($gap in @(1, 20)) {
    $number++
    $label = '(' + $number + ') ' + $gap + '日ぶりの収集'
    $from = [DateTimeOffset]::UtcNow.AddDays(-$gap)
    # 前の収集の日の記録（older）を作ります。本物の記録を写し、時刻をその日に変えて、taken の文書を抜きます。
    # 読み終えた文書の一覧（Read）からも抜きます。
    $older = [ordered]@{}
    foreach ($name in $whole.Keys) { $older[[string]$name] = $whole[$name] }
    $older['RunId'] = Format-CWTime $from
    $older['Received'] = $older['RunId']
    $older['Records'] = [ordered]@{}
    foreach ($key in $whole['Records'].Keys) { if (-not $taken.Contains([string]$key)) { $older['Records'][[string]$key] = $whole['Records'][$key] } }
    $older['Read'] = @(([string]$whole['Read'] -split "`n") | Where-Object { -not $taken.Contains([regex]::Match($_, 'cve-\d+-\d+').Value.ToUpperInvariant()) }) -join "`n"
    # 内容を見分ける値（Digest）も、このシステムの部品を使って、抜いた後の中身から作り直します。収集は、
    # いつも記録の中身からこの値を作るためです。元の値のままだと、今の収集が「前と同じ」と答えてしまいます。
    $older['Digest'] = Get-CWSiteDigest -Records $older['Records'] -Unread (Get-CWItems $older['Unread']) -Mark $older['Read']
    # 作った記録を、この回のためのフォルダーに置きます。
    $data = Join-Path $root ('data-' + $gap)
    Write-CWNewFile -Path (Join-Path $data ('sites\AmazonLinuxVEX\' + $older['RunId'] + '.json')) -Text (ConvertTo-CWJson $older)
    # 前の収集を動かします。本当にその日に動かすのではなく、収集に渡す時計だけを gap 日戻します。
    # この収集は見張り始めなので、監視の開始を知らせます。抜いた文書は、そこに載っていないはずです。
    $script:hold = $true
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'AmazonLinuxVEX' -Fetch $fetch -Clock { [DateTimeOffset]::UtcNow.AddDays(-$gap) }.GetNewClosure() -Echo
    $script:hold = $false
    $before = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value
    Assert-CWTrue ($null -ne $before['Start']) ($label + ': 前の収集は、監視の開始を知らせる。')
    Assert-CWEqual 0 @($before['Start']['Items'] | Where-Object { $taken.Contains([string]$_['Key']) }).Count ($label + ': 前の収集は、抜いた文書を、まだ知らない。')
    # 今の収集を動かします。時計は、今の時刻のままです。抜いた文書は記録に無いので、AWS から取り直され、
    # 出来事として知らされるはずです。
    $script:texts.Clear()
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'AmazonLinuxVEX' -Fetch $fetch -Echo
    $after = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value
    # 「新規」とする、いちばん古い公開日（since）を決めます。収集の日の10日前です。前の収集の日がそれより
    # 前なら、前の収集の日にします。
    # 収集の日は、判定の実行ID から読みます。テストの途中で日付が変わっても、ずれないようにするためです。
    $since = (ConvertFrom-CWTimeId $result.JudgementId).LocalDateTime.Date.AddDays(-10)
    if ($from.LocalDateTime.Date -lt $since) { $since = $from.LocalDateTime.Date }
    # 出来事を1件ずつ、テストの答えと比べます。同時に、次の数も数えます。
    #   ages: 理由の言葉ごとの件数。New が「新規」、FirstSeen が「既公開・今回初検知」
    #   late: 前の収集の日より前に公開されていて、「新規」になった件数
    #   told: 知らせた CVE
    $ages = @{ New = 0; FirstSeen = 0 }
    $late = 0
    $told = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($event in $after['Events']) {
        $key = [string]$event['Key']
        foreach ($reason in $event['Reasons']) {
            $name = [string]$reason['Name']
            if (-not $ages.ContainsKey($name)) { continue }
            # 公開日を、取り直した文書の文字から読みます。知らせに書いてある公開日が、それと同じかを見ます。
            # 次に、理由の言葉が、テストの決めた答えと同じかを見ます。
            # 例: 「"initial_release_date": "2026-12-29…"」からは「2026-12-29…」を取り出す
            $published = [regex]::Match($script:texts[$key], '"initial_release_date":\s*"([^"]+)"').Groups[1].Value
            Assert-CWEqual $published $reason['Published'] ($label + ': 知らせに書く公開日が、文書の公開日: ' + $key)
            Assert-CWEqual (Get-TestAgeLabel $published $since) $name ($label + ': 新規か、既公開か: ' + $key + '（公開日 ' + $published + '）')
            $ages[$name]++
            # 前の収集の日より前に公開されていたのに、「新規」になったものを数えます。
            if ($name -ceq 'New' -and (Get-TestAgeLabel $published $from.LocalDateTime) -ceq 'FirstSeen') { $late++ }
            [void]$told.Add($key)
        }
    }
    # 抜いた文書のうち、知らせる条件に当たるのに、知らせていないものが無いことを確かめます。条件に当たるかは、
    # 取り直した文書で見ます。前に記録を取ってから今までの間に、AWS が文書を変えていることがあるためです。
    Assert-CWEqual '' (@($taken | Where-Object { (Test-TestSerious $script:texts[$_]) -and -not $told.Contains($_) }) -join '、') ($label + ': 一覧に載ったものを、すべて知らせる。')
    # どちらの言葉も、1件以上あったことを確かめます。片方だけでは、分け方を確かめたことにならないためです。
    # 1日ぶりの収集では、公開の何日か後に載って「新規」になったものが、1件以上あったことも確かめます。
    $newCount = $ages['New']
    $oldCount = $ages['FirstSeen']
    Assert-CWTrue ($newCount -gt 0 -and $oldCount -gt 0) ($label + ': 新規と、既公開・今回初検知の、どちらもある（確かめが、意味を持つ）。')
    if ($gap -eq 1) { Assert-CWTrue ($late -gt 0) ($label + ': 前の収集の日より前に公開されて、後から載ったものが、「新規」になる。') }
    Write-Output ('確かめた: ' + $label + ': 新規 ' + $newCount + ' 件（うち、前の収集の日より前に公開 ' + $late + ' 件）、既公開・今回初検知 ' + $oldCount + ' 件')
}
Write-Output ('合格 Test-RealNew（PowerShell ' + $PSVersionTable.PSVersion + '）')
