#Requires -Version 5.1
# 修正版の有無で知らせ方を分けることの、実際のデータでのテスト（docs/design.md 5.1 の「修正版の有無と届け方」、
# 5.3、5.5、5.8、7.1 の決まり）。
# 件数（-Part Count）: 3つの基本の製品を、実際の取得元から、収集のコードで取る。
#   (1) 監視の開始で数えるものが、テストが応答そのものから数えたものと同じ。製品ごとの修正版の有無も同じ。
#       すぐに知らせるものは、すべての名前が、監視の開始（分かれていれば、その全部）に、パッケージごとに載る。公開元の評価が
#       Critical のものは、その件数が行に載り、悪用を確認済みのものの次に並ぶ。
#       同じ一覧が CSV にもある。重要は、次の定期報告に、すべての名前が載り、その次の定期報告には、もう載らない。
# Red Hat（-Part RedHat -OldRedHat <控えた cvemap.xml の gzip>）: 前のファイル、今のファイルの順に収集する。
#   (2) その間に RHEL 8 に実際に出た修正版（同じパッケージの、2つ目からの勧告も含む）だけが、「修正版が出た」と
#       して届く。重要なものは、すぐには届かず、次の定期報告に載る。
#   (3) 前のファイル、今のファイルを、もう一度収集しても、同じ修正版を知らせない（記載が消えて、戻った）。
# RDS（-Part Rds -OldRds <前の、AWS のページの Markdown>）
#   (4) AWS のページを初めて読めた回は、前から載っていた修正版を知らせない。
#   (5) ページに後から載った修正版だけが届く。ページが取れない回と、前のページに戻った回は、何も知らせない。設定の版で、もう
#       直っていたと後から分かったものは、「直した版が、もう入っている」として、条件から外れる。
# ALAS（-Part Alas -OldAlas <前の、ALAS の RSS>）
#   (6) 前に知らせた重大の CVE に、勧告が出たとき、重大の勧告も知らせる回は、勧告の知らせにまとまる。前から知らせて
#       いた勧告に AWS が CVE を加えて、その勧告をもう一度知らせる回も、同じ。重大の勧告を知らせない回と、KEV の CVE は、
#       CVE の出来事として届く。もう一度収集しても、知らせない。
# 前の応答は、その取得元が実際に返したものを、変えずに使う。前の応答を渡さない部分は、確かめない。
# NVD のスコアと、Amazon Linux の VEX は、tests\Test-RealNvdScore.ps1 と tests\Test-RealAlasVex.ps1 が取った
# 調査の記録を使う（tests\RealCount.ps1）。
#   動かし方: tests\Test-RealFix.ps1 -Online -Part Count（部分ごとに、同時に動かせる）
param(
    [switch]$Online, [ValidateSet('All', 'Count', 'RedHat', 'Rds', 'Alas')][string]$Part = 'All',
    [string]$OldRedHat, [string]$OldRds, [string]$OldAlas
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealFix（実際の取得元につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
. (Join-Path $PSScriptRoot 'RealCount.ps1')

$script:names = @{ '*cvemap.xml' = 'RedHat'; '*AL2023/alas.rss' = 'AmazonLinux2023'; '*known_exploited_vulnerabilities.json' = 'CISAKEV'; '*MySQL.Concepts.VersionMgmt.md' = 'RdsMySQL' }
# 受け取った応答（取得元の名前か URL -> 応答）。一度受け取った応答は、同じテストの間、使い回す。取得元が途中で
# 更新されて、比べる相手が変わらないようにするため。
$script:kept = @{}
# 前の応答を使う取得元 -> ファイル。'404' なら、同じサーバーの、存在しない URL に向けて、本物の 404 を受け取る。
$script:past = @{}
$fetch = {
    param($Request)
    if ($null -ne $Request['Urls']) { return (Invoke-CWHttpGetMany -Urls $Request['Urls']) }
    $quiet = Get-TestNvdResponse ([string]$Request['Url'])
    if ($null -ne $quiet) { return $quiet }
    $url = [string]$Request['Url']
    $name = $url
    foreach ($pattern in $script:names.Keys) { if ($url -clike $pattern) { $name = $script:names[$pattern] } }
    if ($script:past.ContainsKey($name) -and $script:past[$name] -cne '404') {
        $bytes = [IO.File]::ReadAllBytes($script:past[$name])
        if ($Request['KeepGzip']) { return @{ Status = 200; Bytes = $bytes; LastModified = $null; ETag = $null } }
        return @{ Status = 200; Text = [Text.Encoding]::UTF8.GetString($bytes); LastModified = $null; ETag = $null }
    }
    $arguments = @{ Url = $url; LimitSeconds = [double]$Request['LimitSeconds']; KeepGzip = [bool]$Request['KeepGzip']; Packed = [bool]$Request['Packed'] }
    if ($script:past.ContainsKey($name)) { $arguments['Url'] = $url + '.critical-watch-no-such-file'; return (Invoke-CWHttpGet @arguments) }
    if (-not $script:kept.ContainsKey($name)) { $script:kept[$name] = Invoke-CWHttpGet @arguments }
    # 使い回す応答は、前に受け取ったものと同じなので、「変わっていない」と答える。
    elseif ($Request['IfModifiedSince'] -and [string]$Request['IfModifiedSince'] -ceq [string]$script:kept[$name]['LastModified']) { return @{ Status = 304; LastModified = $null; ETag = $null } }
    return $script:kept[$name]
}

function New-TestData([string]$Name, [string[]]$Products) {
    $script:root = New-CWTestFolder $Name
    $script:data = Join-Path $script:root 'data'
    $script:settingsPath = Join-Path $script:root 'settings.json'
    $listed = [Collections.Generic.List[object]]::new()
    foreach ($product in $Products) { $listed.Add((New-TestProduct $product)) }
    Write-CWNewFile -Path $script:settingsPath -Text (ConvertTo-CWJson ([ordered]@{
                Products = $listed.ToArray(); Software = @()
                ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
            }))
    Copy-TestNvd $script:data
    Copy-TestVex $script:data
    Read-TestNvd $script:data
    Write-Output ('記録の場所: ' + $script:root)
}

function Invoke-TestCollection {
    # 収集し、その判定の記録を返す。Days = 時計を進める日数。
    param([int]$Days = 0)
    $result = Invoke-CWCollection -DataDirectory $script:data -SettingsPath $script:settingsPath -Fetch $script:fetch -Clock { [DateTimeOffset]::UtcNow.AddDays($Days) }.GetNewClosure() -Echo
    # 前の応答が読めないと、比べるものが無いまま、合格してしまう。
    foreach ($step in $result.Steps) {
        $file = [string]$script:past[[string]$step['Kind']]
        Assert-CWTrue ($file -ceq '' -or $file -ceq '404' -or [string]$step['Result'] -cne 'Failed') ('前の応答を読めた: ' + $step.Kind + '、' + $file)
    }
    $record = (Read-CWJsonFile -Path (Join-Path $script:data ('judgements\' + $result.JudgementId + '.json'))).Value
    foreach ($message in $record['Messages']) { Assert-CWTrue ([Text.Encoding]::UTF8.GetByteCount([string]$message['Text']) -le 25600) ('メッセージの大きさが、上限までに収まる: ' + $message.Id) }
    return $record
}

function Get-TestFixes($Record) {
    # 「修正版が出た」の理由に書かれた、「記録|製品|パッケージ|勧告か版」の一覧。
    $found = [Collections.Generic.List[string]]::new()
    foreach ($event in (Get-CWItems $Record['Events'])) {
        foreach ($reason in $event['Reasons']) { if ([string]$reason['Name'] -ceq 'Fix') { foreach ($item in (Get-CWItems $reason['Items'])) { $found.Add([string]$event['Key'] + '|' + [string]$item['Product'] + '|' + [string]$item['Item'] + '|' + [string]$item['Mark']) } } }
    }
    return , $found.ToArray()
}

function Get-TestImportantKeys($Record) {
    # 判定の記録にある、重要の出来事と、監視の開始で数えた重要なもの。
    $keys = [Collections.Generic.List[string]]::new()
    foreach ($event in (Get-CWItems $Record['Events'])) { if ([string]$event['Level'] -ceq 'Important') { $keys.Add([string]$event['Key']) } }
    if ($null -ne $Record['Start']) { foreach ($item in (Get-CWItems $Record['Start']['Items'])) { if ([string]$item['Level'] -ceq 'Important') { $keys.Add([string]$item['Key']) } } }
    return , $keys.ToArray()
}

function Assert-TestQuiet($Record, [string]$Label) {
    # すぐに届くのは、重大の出来事だけ。
    $sent = @($Record['Messages'] | Where-Object { $_['Kind'] -ceq 'Event' } | ForEach-Object { [string]$_['Id'] })
    $urgent = @((Get-CWItems $Record['Events']) | Where-Object { [string]$_['Level'] -ceq 'Critical' } | ForEach-Object { [string]$_['Id'] })
    Assert-TestSame $urgent $sent ($Label + ' すぐに届くのは、重大の出来事だけ。')
    foreach ($message in $Record['Messages']) { Assert-CWTrue (@('Event', 'Start', 'Problem', 'Report') -ccontains [string]$message['Kind']) ($Label + ' 知らないメッセージが無い: ' + $message.Kind) }
}

function Assert-TestMoved($From, $To, [string[]]$Keys, [string]$Label) {
    # 前からある勧告の出来事（Keys）は、深刻度か CVE の変わったものだけ。条件に当たるかが変わったものと、重大に上がったものは、
    # 必ず届く。From と To は、Read-TestAlas で数えた、前と後の一覧。
    foreach ($key in $Keys) { Assert-CWTrue ($From.ContainsKey($key) -and $To.ContainsKey($key) -and $From[$key].Mark -cne $To[$key].Mark) ($Label + ' 出来事は、AWS が中身を変えた勧告だけ: ' + $key) }
    foreach ($key in $From.Keys) {
        if (-not $key.StartsWith('ALAS') -or -not $To.ContainsKey($key) -or $From[$key].Level -ceq $To[$key].Level) { continue }
        if ($From[$key].Level -ceq 'None' -or $To[$key].Level -cne 'Important') { Assert-CWTrue ($Keys -ccontains $key) ($Label + ' 当たるかが変わったか、重大に上がった勧告が、届く: ' + $key) }
    }
}

function Show-TestMessage($Record, [string]$Kind, [string]$Has) {
    # 文面の実物を1つ、画面に出す。
    foreach ($message in (Get-CWItems $Record['Messages'])) {
        if ([string]$message['Kind'] -cne $Kind) { continue }
        $lines = Read-TestLines $message
        if ($Has -and ($lines -join "`n").IndexOf($Has, [StringComparison]::Ordinal) -lt 0) { continue }
        Write-Output ('--- 文面の実物（' + $Kind + '）')
        foreach ($line in ($lines | Select-Object -First 32)) { Write-Output ('  ' + $line) }
        return
    }
}

if ($Part -ceq 'All' -or $Part -ceq 'Count') {
    New-TestData 'real-fix-count' @('RHEL 8', 'Amazon Linux 2023', 'MySQL')
    $record = Invoke-TestCollection
    $products = [ordered]@{
        'RHEL 8' = (Read-TestRedHat $script:kept['RedHat']['Bytes']); 'Amazon Linux 2023' = (Join-TestVex (Read-TestAlas $script:kept['AmazonLinux2023']['Text']) $script:data)
        'MySQL' = (Read-TestMySql (Read-TestSite $data 'OracleMySQL') (Read-TestRdsPage $script:kept['RdsMySQL']['Text']))
    }
    $kev = Read-TestKev $script:kept['CISAKEV']['Text']
    $expected = Get-TestExpected -Products $products -Kev $kev -Wide @($products.Keys)
    foreach ($name in $products.Keys) {
        $count = @{ Fixed = 0; Pending = 0; NoPlan = 0; Unknown = 0 }
        foreach ($key in $products[$name].Keys) { if (Test-TestProblem $products[$name][$key] $kev $key $true) { $count[$products[$name][$key].Fix]++ } }
        Write-Output ('テストが数えた ' + $name + ' の、通知の条件に当たるもの: 更新できる ' + $count.Fixed + '、修正待ち ' + $count.Pending + '、予定なし ' + $count.NoPlan + '、不明 ' + $count.Unknown)
    }
    Write-Output ('テストが数えた全体: ' + (Get-TestCountText $expected @($expected.Keys)))
    $rhel = $products['RHEL 8']
    $old = @($rhel.Keys | Where-Object { $rhel[$_].OldOnly -and $rhel[$_].Top -ge 7 })
    $by = @($old | Where-Object { $rhel[$_].Rank -lt 3 -and -not $kev.Contains($_) })
    Write-Output ('RHEL 8 で、CVSS 2.0 のスコアだけがあり、7.0 以上のもの: ' + $old.Count + ' 件（9.0 以上 ' + @($old | Where-Object { $rhel[$_].Top -ge 9 }).Count + ' 件）。そのスコアだけのために知らせるもの ' + $by.Count + ' 件')
    Assert-TestSame @($expected.Keys) @($record['Start']['Items'] | ForEach-Object { [string]$_['Key'] }) '(1) 監視の開始で数えるもの。'
    foreach ($item in $record['Start']['Items']) {
        foreach ($name in $item['Products'].Keys) { Assert-CWEqual $products[$name][[string]$item['Key']].Fix $item['Products'][$name]['Fix'] ('(1) 修正版の有無: ' + $item.Key + ' の ' + $name) }
    }
    # すぐに知らせるものは、すべての名前が、監視の開始に載る。
    $urgent = [string[]]@($expected.Keys | Where-Object { $expected[$_] -cne 'Important' })
    $light = [string[]]@($expected.Keys | Where-Object { $expected[$_] -ceq 'Important' })
    $starts = @($record['Messages'] | Where-Object { $_['Kind'] -ceq 'Start' })
    $lines = Read-TestLines $starts
    $shown = Read-TestPackages $lines
    Assert-TestSame $urgent @($shown | ForEach-Object { $_.Split('|')[3] }) '(1) 監視の開始に、名前の載ったもの。'
    foreach ($name in @('RHEL 8', 'Amazon Linux 2023')) { Assert-TestSame (Get-TestPackages $products $name $urgent) @($shown | Where-Object { $_.StartsWith($name + '|') }) ('(1) ' + $name + ' の、パッケージごとの、更新できるか。') }
    Assert-CWEqual $shown.Count @($shown | Select-Object -Unique).Count '(1) 同じ組を、2回載せない。'
    # 公開元の評価が Critical のものは、行に件数を書き、悪用を確認済みのものの次に置く。評価は、テストが応答から読んだもの。
    $rated = @{}
    foreach ($mark in $shown) {
        $words = $mark.Split('|')
        $critical = $false
        if ($words[0] -ceq 'RHEL 8') { $critical = $products['RHEL 8'][$words[3]].Rank -eq 4 }
        if ($words[0] -ceq 'Amazon Linux 2023' -and $products['Amazon Linux 2023'][$words[3]].ContainsKey('Mark')) { $critical = $script:ranks[([string]$products['Amazon Linux 2023'][$words[3]].Mark).Split(' ')[0]] -eq 4 }
        if ($critical) { $rated[$words[0] + '|' + $words[1] + '|' + $words[2]] = 1 + [int]$rated[$words[0] + '|' + $words[1] + '|' + $words[2]] }
    }
    Assert-CWTrue ($rated.Count -gt 0) '(1) 公開元の評価が Critical の行がある（確かめが、意味を持つ）。'
    $wrong = [Collections.Generic.List[string]]::new()
    # パッケージ -> @{ 最初の行の位置; 並びの段（0 = 悪用を確認済み、1 = 評価が Critical、2 = ほか）; ほかのパッケージと同じ行か }。段は、テストが応答から読んだもので決める。
    $places = [ordered]@{}
    $seen = @{}
    $at = 0
    foreach ($line in $lines) {
        $at++
        if ($line -cnotmatch '^(.+)（(RHEL 8|Amazon Linux 2023|MySQL)）  ([^・]+)・\d+件(.*)$') { continue }
        $together = $Matches[1].Split([char]'、')
        $head = $Matches[2]
        $state = $Matches[3]
        $count = 0
        if ($Matches[4] -cmatch '^(?:・最高 [0-9.]+)?・(?:Red Hat|Amazon Linux) の評価 Critical (\d+)件[。:]') { $count = [int]$Matches[1] }
        foreach ($package in $together) {
            $mark = $head + '|' + $package + '|' + $state
            $seen[$mark] = $true
            if ($count -ne [int]$rated[$mark]) { $wrong.Add('件数: ' + $line.Substring(0, [Math]::Min(120, $line.Length)) + ' / テストが数えた Critical ' + [int]$rated[$mark] + ' 件') }
            $own = $head + '|' + $package
            if (-not $places.Contains($own)) { $places[$own] = @{ At = $at; Step = 2; Shared = $false } }
            if ($rated.ContainsKey($mark)) { $places[$own].Step = [Math]::Min(1, $places[$own].Step) }
            if ($together.Length -gt 1) { $places[$own].Shared = $true }
        }
    }
    foreach ($mark in $shown) { $words = $mark.Split('|'); if ($kev.Contains($words[3]) -and $places.Contains($words[0] + '|' + $words[1])) { $places[$words[0] + '|' + $words[1]].Step = 0 } }
    foreach ($mark in $rated.Keys) { if (-not $seen.ContainsKey($mark)) { $wrong.Add('行が無い: ' + $mark) } }
    # 同じ CVE のパッケージをまとめた行は、いちばん前のものの所に出るので、並びは、1つだけの行で見る。
    $alone = @($places.Keys | Where-Object { -not $places[$_].Shared })
    for ($i = 1; $i -lt $alone.Count; $i++) { if ($places[$alone[$i]].Step -lt $places[$alone[$i - 1]].Step) { $wrong.Add('並び: ' + $alone[$i] + ' が、' + $alone[$i - 1] + ' より後にある') } }
    Assert-CWEqual 0 $wrong.Count ('(1) 評価が Critical のものの件数が行にあり、悪用を確認済みのものの次に並ぶ。違うもの: ' + (($wrong | Select-Object -First 8) -join '。') + '。並びの違い ' + @($wrong | Where-Object { $_.StartsWith('並び') }).Count + ' 個')
    $steps = @(foreach ($step in 0..2) { @($alone | Where-Object { $places[$_].Step -eq $step }).Count })
    Write-Output ('確かめた: (1) 評価が Critical のある ' + $rated.Count + ' 行に、件数が載った。並びは、悪用を確認済み ' + $steps[0] + ' 個、評価が Critical ' + $steps[1] + ' 個、ほか ' + $steps[2] + ' 個の順')
    if ($steps[1] -eq 0 -or $steps[2] -eq 0) { Write-Output '確かめていない: (1) 評価が Critical のものの並び。比べるパッケージが、今日のデータに無い' }
    Assert-CWTrue ($lines -ccontains ('重要 ' + $light.Count + '件は、次の定期報告に、名前を載せる')) '(1) 監視の開始に、重要の件数がある。'
    Assert-TestQuiet $record '(1)'
    Write-Output ('確かめた: (1) すぐに知らせるもの ' + $urgent.Count + ' 件の名前が、すべて監視の開始に載った（' + $starts.Count + ' 通、' + @($lines | Where-Object { $_ -cmatch '・\d+件' }).Count + ' 行）。定期報告に回るもの ' + $light.Count + ' 件')
    foreach ($message in ($starts | Select-Object -First 1)) { Write-Output '--- 文面の実物（監視の開始の1通目）'; foreach ($line in (Read-TestLines $message)) { Write-Output ('  ' + $line) } }
    # 同じ内容の CSV。
    $csv = Join-Path $data ('lists\' + $record['Start']['Id'] + '.csv')
    Assert-CWTrue (@($lines | Where-Object { $_.EndsWith('lists\' + $record['Start']['Id'] + '.csv') }).Count -eq 1) '(1) 監視の開始に、CSV の場所がある。'
    $mark = [IO.File]::ReadAllBytes($csv)
    Assert-CWTrue ($mark[0] -eq 0xEF -and $mark[1] -eq 0xBB -and $mark[2] -eq 0xBF) '(1) CSV は、BOM 付きの UTF-8。'
    $table = @(Import-Csv -LiteralPath $csv -Encoding UTF8)
    Assert-TestSame $urgent @($table | Where-Object { $_.'区分' -ceq 'すぐに知らせる' } | ForEach-Object { $_.'CVE か勧告' }) '(1) CSV の、すぐに知らせるもの。'
    Assert-TestSame $light @($table | Where-Object { $_.'区分' -ceq '定期報告に載せる' } | ForEach-Object { $_.'CVE か勧告' }) '(1) CSV の、定期報告に載せるもの。'
    Assert-TestSame $shown @($table | Where-Object { $_.'区分' -ceq 'すぐに知らせる' } | ForEach-Object { $_.'監視製品' + '|' + $_.'パッケージ' + '|' + $_.'更新できるか' + '|' + $_.'CVE か勧告' }) '(1) CSV と、監視の開始の本文が同じ。'
    Write-Output ('確かめた: (1) CSV に ' + $table.Count + ' 行（' + [int]($mark.Length / 1KB) + ' キロバイト）')
    foreach ($row in ($table | Select-Object -First 3)) { Write-Output ('  ' + (($row.PSObject.Properties | ForEach-Object { $_.Value }) -join ' | ')) }
    # 一部のパッケージだけ直ったものは、1件ごとの知らせに「一部だけ更新できる」と書き、直っていないパッケージを添える。
    $partial = 0
    $state = Read-CWJudgedRecords -DataDirectory $data
    $scope = Get-CWScope (Read-CWSettingsFile -Path $settingsPath).Settings
    foreach ($item in $record['Start']['Items']) {
        if (-not (Test-CWKey $item['Products'] 'RHEL 8')) { continue }
        $key = [string]$item['Key']
        $own = $products['RHEL 8'][$key]
        if ($own.Fix -cne 'Fixed' -or $own.Rest.Count -eq 0) { continue }
        $rest = @($own.Rest.Keys)
        $text = Format-CWFixLine -Name 'RHEL 8' -Product (Get-CWRecordJudgment -Sources $state['Records'][$key]['Sources'] -Scope $scope -Key $key)['Products']['RHEL 8']
        Assert-CWTrue $text.StartsWith('RHEL 8: 一部だけ更新できる。') ('(1) 1件ごとの知らせの行: ' + $text)
        if ($rest.Count -le 5) { foreach ($name in $rest) { Assert-CWTrue $text.Contains($name) ('(1) ' + $name + ' の名前がある: ' + $text) } }
        $partial++
    }
    Assert-CWTrue ($partial -gt 0) '(1) 一部だけ直ったものがある（確かめが、意味を持つ）。'
    Write-Output ('確かめた: (1) 一部だけ更新できるもの ' + $partial + ' 件')
    # 翌日の定期報告の件数。続けての収集は、判定し直さないので、過去の一覧から数える道を通る。
    $next = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'CISAKEV' -Fetch $fetch -Echo
    Assert-CWTrue (-not $next.Judged) '(1) 続けての収集は、判定し直さない。'
    $next = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $fetch -Clock { [DateTimeOffset]::UtcNow.AddDays(1) } -Echo
    Assert-CWTrue (-not $next.Judged) '(1) 翌日の収集も、内容が同じなので、判定し直さない。'
    $report = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $next.JudgementId + '.json'))).Value
    $reports = @($report['Messages'] | Where-Object { $_['Kind'] -ceq 'Report' })
    foreach ($message in $reports) { Assert-CWTrue ([Text.Encoding]::UTF8.GetByteCount([string]$message['Text']) -le 25600) ('(1) 定期報告の大きさが、上限までに収まる: ' + $message.Id) }
    $lines = Read-TestLines $reports
    # 更新では直せないもの。どちらかの製品が修正待ちなら、修正待ちに数える。
    $rest = @{ Pending = [Collections.Generic.List[string]]::new(); NoPlan = [Collections.Generic.List[string]]::new() }
    foreach ($key in $urgent) {
        $states = @(foreach ($name in $products.Keys) { if ($products[$name].ContainsKey($key) -and ($products[$name][$key].Level -ceq 'Critical' -or $kev.Contains($key))) { $products[$name][$key].Fix } })
        if ($states -ccontains 'Pending') { $rest['Pending'].Add($key) } elseif ($states -ccontains 'NoPlan') { $rest['NoPlan'].Add($key) }
    }
    $line = @($lines | Where-Object { $_.StartsWith('更新では直せないもの（知らせ済み）: ') })
    Assert-CWEqual 1 $line.Count '(1) 定期報告に、更新では直せないものの行がある。'
    foreach ($row in @(@('修正待ち ', $rest['Pending']), @('直す予定なし ', $rest['NoPlan']))) {
        Assert-CWTrue ($line[0].Contains($row[0] + $row[1].Count + '件')) ('(1) ' + $row[0] + 'は ' + $row[1].Count + ' 件: ' + $line[0])
        $firstTen = $row[1].ToArray()
        [Array]::Sort($firstTen, [StringComparer]::Ordinal)
        foreach ($key in ($firstTen | Select-Object -First 10)) { Assert-CWTrue $line[0].Contains($key) ('(1) ' + $key + ' がある: ' + $line[0]) }
    }
    foreach ($message in ($reports | Select-Object -First 1)) { Write-Output '--- 文面の実物（定期報告の1通目）'; foreach ($line in (Read-TestLines $message | ForEach-Object { $_ } | Select-Object -First 24)) { Write-Output ('  ' + $line) } }
    # 最初の定期報告に、初めての収集の重要が、すべて載る。次の定期報告には、もう載らない。
    $first = Read-TestReportKeys $lines
    Assert-CWEqual $light.Count $first.New '(1) 最初の定期報告の、新しく増えた重要なものの件数。'
    Assert-CWEqual $light.Count $first.Standing '(1) 今も当たる重要なものの件数。'
    Assert-TestSame $light $first.Keys '(1) 最初の定期報告に、名前の載ったもの。'
    $lines = Read-TestLines @((Invoke-TestCollection 2)['Messages'] | Where-Object { $_['Kind'] -ceq 'Report' })
    $second = Read-TestReportKeys $lines
    Assert-CWEqual 0 $second.New '(1) 次の定期報告には、一度載せたものを、また載せない。'
    Assert-CWEqual 0 $second.Keys.Count '(1) 次の定期報告に、重要なものの行は無い。'
    Assert-CWEqual $light.Count $second.Standing '(1) 合計の件数は、次の定期報告にも載る。'
    Write-Output ('確かめた: (1) 定期報告に、重要 ' + $light.Count + ' 件の名前が、1回だけ載る（' + $reports.Count + ' 通）')
}

if ($Part -ceq 'RedHat' -or ($Part -ceq 'All' -and $OldRedHat)) {
    Assert-CWTrue ([bool]$OldRedHat) '(2) には、前の Red Hat のファイル（-OldRedHat）が要る。'
    New-TestData 'real-fix-redhat' @('RHEL 8')
    $script:past['RedHat'] = [IO.Path]::GetFullPath($OldRedHat)
    $first = Invoke-TestCollection
    $script:past.Clear()
    $second = Invoke-TestCollection
    $old = Read-TestRedHat ([IO.File]::ReadAllBytes($OldRedHat))
    $new = Read-TestRedHat $script:kept['RedHat']['Bytes']
    $kev = Read-TestKev $script:kept['CISAKEV']['Text']
    $wanted = [Collections.Generic.List[string]]::new()
    $all = 0
    foreach ($key in $new.Keys) {
        if (-not $old.ContainsKey($key)) { continue }
        $added = @(foreach ($package in $new[$key].Packages.Keys) { foreach ($advisory in $new[$key].Packages[$package]) { if (-not $old[$key].Packages.Contains($package) -or $old[$key].Packages[$package] -cnotcontains $advisory) { $package + '|' + $advisory } } })
        $all += $added.Count
        if (-not (Test-TestProblem $old[$key] $kev $key $true) -or -not (Test-TestProblem $new[$key] $kev $key $true)) { continue }
        foreach ($package in $added) { $wanted.Add($key + '|RHEL 8|' + $package) }
    }
    Assert-CWTrue ($wanted.Count -gt 0) ('(2) 通知の条件に当たる CVE に、後から出た修正版がある（確かめが、意味を持つ。無ければ、もっと前のファイルを渡す）。条件に当たらないものを含めて ' + $all + ' 個')
    Assert-TestSame $wanted.ToArray() (Get-TestFixes $second) '(2) 後から出た、RHEL 8 の修正版。'
    Assert-TestQuiet $second '(2)'
    $repeated = @($wanted | Where-Object { $old[$_.Split('|')[0]].Packages.Contains($_.Split('|')[2]) })
    Write-Output ('後から出た修正版のうち、同じパッケージの2つ目からのもの: ' + $repeated.Count + ' 個 ' + (($repeated | Select-Object -First 5) -join '、'))
    $light = [string[]](Get-TestImportantKeys $first) + [string[]](Get-TestImportantKeys $second) | Select-Object -Unique
    $report = Invoke-TestCollection 1
    $told = Read-TestReportKeys (Read-TestLines @($report['Messages'] | Where-Object { $_['Kind'] -ceq 'Report' }))
    Assert-CWEqual $light.Count $told.New '(2) 定期報告の、新しく増えた重要なものの件数。'
    Assert-TestSame $light $told.Keys '(2) 定期報告に、名前の載ったもの。'
    Show-TestMessage $second 'Event' '修正版が出た'
    $script:past['RedHat'] = [IO.Path]::GetFullPath($OldRedHat)
    Assert-TestSame @() (Get-TestFixes (Invoke-TestCollection)) '(3) 記載が消えた回。'
    $script:past.Clear()
    Assert-TestSame @() (Get-TestFixes (Invoke-TestCollection)) '(3) 記載が戻った回。'
    Write-Output ('確かめた: (2)(3) 後から出た RHEL 8 の修正版 ' + $wanted.Count + ' 個が、1回だけ届いた')
}

if ($Part -ceq 'Rds' -or ($Part -ceq 'All' -and $OldRds)) {
    Assert-CWTrue ([bool]$OldRds) '(4) には、前の AWS のページ（-OldRds）が要る。'
    New-TestData 'real-fix-rds' @('MySQL')
    $script:past['RdsMySQL'] = '404'
    $record = Invoke-TestCollection
    Assert-CWTrue ($null -ne $record['Start']) '(4) AWS のページを取れなくても、MySQL の監視が始まる。'
    $script:past['RdsMySQL'] = [IO.Path]::GetFullPath($OldRds)
    $record = Invoke-TestCollection
    $oracle = Read-TestSite $data 'OracleMySQL'
    $kev = Read-TestKev $script:kept['CISAKEV']['Text']
    $old = Read-TestMySql $oracle (Read-TestRdsPage ([IO.File]::ReadAllText($OldRds)))
    $known = [regex]::Matches([IO.File]::ReadAllText($OldRds), 'detail/(CVE-[0-9]+-[0-9]+)\)') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique
    $before = @($known | Where-Object { $old.ContainsKey($_) -and $old[$_].Fix -ceq 'Fixed' -and (Test-TestProblem $old[$_] $kev $_ $true) })
    Assert-CWEqual 0 (Get-CWItems $record['Events']).Count '(4) 初めて読めた回は、出来事を作らない。'
    if ($before.Count -gt 0) { Write-Output ('確かめた: (4) 初めて読めた回は、前から載っていた ' + $before.Count + ' 件の修正版を知らせない') }
    else { Write-Output '確かめられなかった: (4) 前のページに、設定の版の更新先は載っていない（今のページでは、tests\Test-RealRds.ps1 の (5) が確かめる）' }
    $script:past.Clear()
    $record = Invoke-TestCollection
    $new = Read-TestMySql $oracle (Read-TestRdsPage $script:kept['RdsMySQL']['Text'])
    $wanted = @($new.Keys | Where-Object { $new[$_].Fix -ceq 'Fixed' -and $old[$_].Fix -cne 'Fixed' -and (Test-TestProblem $new[$_] $kev $_ $true) })
    # ほかの系列の版だけで直ったものが、後から載っても、知らせない（5.1）。
    $extended = @([regex]::Matches($script:kept['RdsMySQL']['Text'], 'detail/(CVE-[0-9]+-[0-9]+)\)') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique |
            Where-Object { $known -cnotcontains $_ -and $new.ContainsKey($_) -and $new[$_].Fix -cne 'Fixed' -and (Test-TestProblem $new[$_] $kev $_ $true) })
    Assert-CWTrue ($wanted.Count -gt 0) '(5) 後から載った修正版がある（確かめが、意味を持つ）。'
    Assert-TestSame @(foreach ($key in $wanted) { foreach ($version in $new[$key].Packages['MySQL Server']) { $key + '|MySQL|MySQL Server|' + $version } }) (Get-TestFixes $record) '(5) 後から載った、RDS の修正版。'
    Assert-CWEqual $wanted.Count (Get-CWItems $record['Events']).Count '(5) ほかの出来事は無い。'
    Assert-TestQuiet $record '(5)'
    Show-TestMessage $record 'Event' '修正版が出た'
    $lines = Read-TestLines @((Invoke-TestCollection 1)['Messages'] | Where-Object { $_['Kind'] -ceq 'Report' })
    $told = Read-TestReportKeys $lines
    foreach ($event in (Get-CWItems $record['Events'])) { if ([string]$event['Level'] -ceq 'Important') { Assert-CWTrue ($told.Keys -ccontains [string]$event['Key']) ('(5) 重要の修正版は、定期報告に載る: ' + $event.Key) } }
    foreach ($line in ($lines | Where-Object { $_.Contains('修正版が出た') } | Select-Object -First 5)) { Write-Output ('  ' + $line) }
    foreach ($step in @('404', [IO.Path]::GetFullPath($OldRds), '')) {
        $script:past.Clear()
        if ($step) { $script:past['RdsMySQL'] = $step }
        Assert-CWEqual 0 (Get-CWItems (Invoke-TestCollection 1)['Events']).Count ('(5) 取れない回、前のページに戻った回、今のページに戻った回は、出来事を作らない: ' + $step)
    }
    Write-Output ('確かめた: (5) 後から載った修正版 ' + $wanted.Count + ' 件が、1回だけ届いた。ほかの系列の版だけで直った ' + $extended.Count + ' 件は、知らせない')

    # 更新してから、AWS がページに載せるまでの間の動き。設定の版は、今のページにだけある 8.4.13.R5。
    $usual = $script:testVersion
    $script:testVersion = '8.4.13.R5'
    New-TestData 'real-fix-rds-own' @('MySQL')
    $script:past.Clear()
    $script:past['RdsMySQL'] = [IO.Path]::GetFullPath($OldRds)
    [void](Invoke-TestCollection)
    $script:past.Clear()
    $record = Invoke-TestCollection
    $old = Read-TestMySql $oracle (Read-TestRdsPage ([IO.File]::ReadAllText($OldRds)))
    $new = Read-TestMySql $oracle (Read-TestRdsPage $script:kept['RdsMySQL']['Text'])
    $wanted = @($old.Keys | Where-Object { (Test-TestProblem $old[$_] $kev $_ $true) -and -not $new.ContainsKey($_) })
    Assert-CWTrue ($wanted.Count -gt 0) '(5) 設定の版で直っていたと、後から分かったものがある（確かめが、意味を持つ）。'
    Assert-TestSame $wanted @((Get-CWItems $record['Events']) | ForEach-Object { [string]$_['Key'] }) '(5) 設定の版で直っていたと、後から分かったもの。'
    foreach ($event in (Get-CWItems $record['Events'])) {
        Assert-CWEqual 'Ended' ([string]$event['Kind']) ('(5) 条件から外れる: ' + $event.Key)
        Assert-CWEqual 'Ended' (@($event['Reasons'] | ForEach-Object { [string]$_['Name'] }) -join '|') ('(5) 公開元の訂正とは書かない: ' + $event.Key)
    }
    $lines = Read-TestLines @(@($record['Messages']) + @((Invoke-TestCollection 1)['Messages'] | Where-Object { $_['Kind'] -ceq 'Report' }))
    Assert-CWEqual $wanted.Count @($lines | Where-Object { $_.Contains('直した版が、もう入っている（更新済み）') }).Count '(5) 理由の文。'
    foreach ($line in ($lines | Where-Object { $_.Contains('もう入っている') } | Select-Object -First 3)) { Write-Output ('  ' + $line) }
    Write-Output ('確かめた: (5) 設定の版で、もう直っていたと後から分かった ' + $wanted.Count + ' 件が、条件から外れた')

    # 影響するかを確かめられなかったものを、AWS が、8.0 系の、設定の版より後の版か、設定の版で直した。
    foreach ($version in @('8.0.46-RDS.20260624', '8.0.46-RDS.20260908')) {
        $script:testVersion = $version
        New-TestData 'real-fix-rds-unsure' @('MySQL')
        $script:past.Clear()
        $script:past['RdsMySQL'] = [IO.Path]::GetFullPath($OldRds)
        [void](Invoke-TestCollection)
        $script:past.Clear()
        $record = Invoke-TestCollection
        $old = Read-TestMySql $oracle (Read-TestRdsPage ([IO.File]::ReadAllText($OldRds)))
        $new = Read-TestMySql $oracle (Read-TestRdsPage $script:kept['RdsMySQL']['Text'])
        $unsure = @($old.Keys | Where-Object { $old[$_].Fix -ceq 'Unsure' -and (Test-TestProblem $old[$_] $kev $_ $true) })
        $wanted = @($new.Keys | Where-Object { $new[$_].Fix -ceq 'Fixed' -and (Test-TestProblem $new[$_] $kev $_ $true) -and (-not $old.ContainsKey($_) -or $old[$_].Fix -cne 'Fixed') })
        $ended = @($unsure | Where-Object { -not $new.ContainsKey($_) })
        $moved = @($wanted | Where-Object { $unsure -ccontains $_ })
        Assert-CWTrue ($moved.Count + $ended.Count -gt 0) ('(5) 確かめられなかったものが、後から分かる（確かめが、意味を持つ）: ' + $version)
        Assert-TestSame ($wanted + $ended) @((Get-CWItems $record['Events']) | ForEach-Object { [string]$_['Key'] }) ('(5) 影響するかが、後から分かったもの: ' + $version)
        foreach ($event in (Get-CWItems $record['Events'])) {
            $wants = 'Fix'
            if ($ended -ccontains [string]$event['Key']) { $wants = 'Ended' }
            Assert-CWEqual $wants (@($event['Reasons'] | ForEach-Object { [string]$_['Name'] }) -join '|') ('(5) 影響するかを確かめられなかったものの理由は、1つだけ: ' + $event.Key)
        }
        $script:shownKind = '修正版が出た'
        if ($moved.Count -eq 0) { $script:shownKind = '条件から外れた' }
        Show-TestMessage $record 'Event' $script:shownKind
        Write-Output ('確かめた: (5) ' + $version + ' で、影響するかを確かめられなかった ' + $unsure.Count + ' 件のうち、後の版で直ったと分かった ' + $moved.Count + ' 件と、設定の版で直っていたと分かった ' + $ended.Count + ' 件が、1回だけ届いた')
    }
    $script:testVersion = $usual
}

if ($Part -ceq 'Alas' -or ($Part -ceq 'All' -and $OldAlas)) {
    Assert-CWTrue ([bool]$OldAlas) '(6) には、前の ALAS の RSS（-OldAlas）が要る。'
    New-TestData 'real-fix-alas' @('RHEL 8', 'Amazon Linux 2023')
    $script:past['AmazonLinux2023'] = [IO.Path]::GetFullPath($OldAlas)
    $record = Invoke-TestCollection
    $script:past.Clear()
    $record = Invoke-TestCollection
    $old = Join-TestVex (Read-TestAlas ([IO.File]::ReadAllText($OldAlas))) $script:data
    $new = Join-TestVex (Read-TestAlas $script:kept['AmazonLinux2023']['Text']) $script:data
    $rhel = Read-TestRedHat $script:kept['RedHat']['Bytes']
    $kev = Read-TestKev $script:kept['CISAKEV']['Text']
    # 今回、知らせる勧告。
    $advisories = @($new.Keys | Where-Object { $_.StartsWith('ALAS') -and $new[$_].Level -cne 'None' -and -not ($old.ContainsKey($_) -and $old[$_].Level -cne 'None') })
    # 前の一覧にもあって、今回も出来事になった勧告。AWS が、後から CVE を加えるか、深刻度を変えたもの。
    $moved = @($record['Events'] | ForEach-Object { [string]$_['Key'] } | Where-Object { $_.StartsWith('ALAS') -and $old.ContainsKey($_) })
    Assert-TestMoved $old $new $moved '(6) 今の一覧に替わった回'
    # CVE の修正版をまとめられる勧告 -> すぐに知らせるもの（前か今に、重大）か。
    $bundles = @{}
    foreach ($key in ($advisories + $moved)) { $bundles[$key] = $new[$key].Level -ceq 'Critical' -or ($old.ContainsKey($key) -and $old[$key].Level -ceq 'Critical') }
    $wanted = [Collections.Generic.List[string]]::new()
    $folded = [Collections.Generic.List[string]]::new()
    foreach ($key in $new.Keys) {
        # 前に知らせた CVE。Amazon Linux 2023 で条件に当たらない、重要だけのものは、数えない。
        if ($key.StartsWith('ALAS')) { continue }
        $isKev = $kev.Contains($key)
        $told = $isKev -and ($rhel.ContainsKey($key) -or $old.ContainsKey($key))
        $heavy = ($rhel.ContainsKey($key) -and $rhel[$key].Level -ceq 'Critical') -or ($old.ContainsKey($key) -and $old[$key].Level -ceq 'Critical')
        if ($heavy -or ($old.ContainsKey($key) -and $old[$key].Level -ceq 'Important')) { $told = $true }
        if (-not $told) { continue }
        foreach ($package in $new[$key].Packages.Keys) {
            foreach ($advisory in $new[$key].Packages[$package]) {
                if ($old.ContainsKey($key) -and $old[$key].Packages.Contains($package) -and $old[$key].Packages[$package] -ccontains $advisory) { continue }
                # すぐに知らせる CVE は、すぐに知らせる勧告にだけまとまる。
                if ($isKev -or -not $bundles.ContainsKey($advisory) -or ($heavy -and -not $bundles[$advisory])) { $wanted.Add($key + '|Amazon Linux 2023|' + $package + '|' + $advisory) } else { $folded.Add($advisory + '|' + $key) }
            }
        }
    }
    Assert-CWTrue ($wanted.Count + $folded.Count -gt 0) '(6) 通知の条件に当たる CVE に、後から出た修正版がある（確かめが、意味を持つ。無ければ、もっと前の RSS を渡す）。'
    Assert-TestSame $wanted.ToArray() (Get-TestFixes $record) '(6) CVE の出来事として届く修正版。'
    $shown = [Collections.Generic.List[string]]::new()
    foreach ($event in (Get-CWItems $record['Events'])) { if ($event.ContainsKey('Told')) { foreach ($cve in (Get-CWItems $event['Told'])) { $shown.Add([string]$event['Key'] + '|' + [string]$cve) } } }
    Assert-TestSame $folded.ToArray() $shown.ToArray() '(6) 勧告の知らせにまとまる CVE。'
    $began = [Collections.Generic.List[string]]::new()
    foreach ($event in (Get-CWItems $record['Events'])) { if (([string]$event['Key']).StartsWith('ALAS') -and [string]$event['Kind'] -ceq 'Became') { $began.Add([string]$event['Key']) } }
    Assert-TestSame $advisories $began.ToArray() '(6) 知らせる勧告。'
    Assert-TestQuiet $record '(6)'
    if ($folded.Count -gt 0) { Show-TestMessage $record 'Event' '前に知らせた CVE: ' } else { Write-Output '確かめられなかった: (6) 勧告にまとまる CVE が、この間に無い' }
    if ($wanted.Count -gt 0) { Show-TestMessage $record 'Event' '修正版が出た' } else { Write-Output '確かめられなかった: (6) CVE の出来事として届く修正版が、この間に無い' }
    $script:past['AmazonLinux2023'] = [IO.Path]::GetFullPath($OldAlas)
    # 中身の変わった勧告だけは、一覧が戻ると、もう一度、変わったものとして届く。
    foreach ($turn in @(@('前の一覧に戻った回', $new, $old), @('今の一覧に戻った回', $old, $new))) {
        $label = $turn[0]
        $record = Invoke-TestCollection
        $script:past.Clear()
        Assert-TestSame @() (Get-TestFixes $record) ('(6) ' + $label + 'は、修正版が出たとは知らせない。')
        Assert-TestMoved $turn[1] $turn[2] @((Get-CWItems $record['Events']) | ForEach-Object { [string]$_['Key'] }) ('(6) ' + $label)
    }
    Write-Output ('確かめた: (6) CVE の出来事 ' + $wanted.Count + ' 個、勧告にまとまったもの ' + $folded.Count + ' 個、知らせた勧告 ' + $advisories.Count + ' 件')
}
Write-Output ('合格 Test-RealFix（確かめた部分は ' + $Part + ' で、使った版は ' + $PSVersionTable.PSVersion + '）')
