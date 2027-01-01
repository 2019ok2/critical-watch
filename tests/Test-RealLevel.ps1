#Requires -Version 5.1
# 重要の通知と、通知の範囲（Level）の切り替えの、実際のデータでのテスト（docs/design.md 5.1、5.3、5.5、
# 5.8、7.3、11章の「実際の取得元でのテスト」）。
# 範囲の切り替え（-Part Level）: 3つの基本の製品を、実際の取得元から、収集のコードで取る。
#   (1) 範囲がすべて「重大だけ」のとき、監視の開始に載るのは、重大と KEV だけ。
#   (2) すべてを「重要まで」に広げると、新しく範囲に入った分だけが、監視の開始として1通で届く。
#   (3) RHEL 8 を「重大だけ」に狭めると、何も届かず、外れた件数が進行ログに出る。
#   (4) RHEL 8 の Level を消すと、「重要まで」に戻り、(3) で外れた分だけが、監視の開始として届く。
#   (6) 下限（UrgentScore）を 9.0 から 6.5 に下げると、新しく当たったものと、定期報告に載せるものから、すぐに
#       知らせるものに変わったものだけが、監視の開始として届く。9.0 に戻すと、何も届かない。
# 出来事（-Part Change -OldRedHat <控えた cvemap.xml の gzip> -OldAlas <前の、ALAS の RSS>）: 前の実際の
# 応答、今の応答の順に収集し、その間に実際に起きた変化を使う。
#   (5) 問題になったもの、問題でなくなったもの、重要から重大に上がったものが、テストが自分で決めた
#       ものと同じ。重大の出来事は、すぐに1件に1通。重要の出来事は、すぐには届かず、次の定期報告に1回だけ載る。
#       出来事の行には、理由の言葉がある。「新規」と「既公開・今回初検知」は、公開日から10日目までかで分かれている。次の日の前に MySQL の範囲を狭めて外れたものは、定期報告に載らない。
# どちらも、テストは、5.1 の決まりを、判定のコードを使わずに書いたもの（tests\RealCount.ps1）で数える。RHEL 8 は Red Hat の
# ファイルの、Amazon Linux 2023 は ALAS の、KEV は CISA の応答そのものから数える。応答は、実際の通信の
# 部品で受け取って控えるだけで、変えない。MySQL は、調査の記録から数える（Oracle の応答の読み取りは、
# tests\Test-RealOracle.ps1 が確かめる）。
#   動かし方: tests\Test-RealLevel.ps1 -Online（前の応答を渡さなければ、(5) は省く）
# NVD のスコアと、Amazon Linux の VEX は、tests\Test-RealNvdScore.ps1 と tests\Test-RealAlasVex.ps1 が取った
# 調査の記録を使う（tests\RealCount.ps1）。
param([switch]$Online, [ValidateSet('All', 'Level', 'Change')][string]$Part = 'All', [string]$OldRedHat, [string]$OldAlas)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealLevel（実際の取得元につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
. (Join-Path $PSScriptRoot 'RealCount.ps1')
$hasOld = $OldRedHat -and $OldAlas
Assert-CWTrue ($Part -cne 'Change' -or $hasOld) '出来事の確かめには、前の応答（-OldRedHat と -OldAlas）が要る。'

$script:limit = 25600
# 受け取った応答。取得元の名前 -> 応答の本文（Red Hat は、gzip のままのバイト列）。
$script:kept = @{}
# 前の応答を使うか。
$script:useOld = $false
# 取得元が更新されても、最初に取ったものを使い続けるか。
$script:hold = $false
$fetch = {
    param($Request)
    if ($null -ne $Request['Urls']) { return (Invoke-CWHttpGetMany -Urls $Request['Urls']) }
    $quiet = Get-TestNvdResponse ([string]$Request['Url'])
    if ($null -ne $quiet) { return $quiet }
    if ($script:useOld) {
        if ([string]$Request['Url'] -clike '*cvemap.xml') { return @{ Status = 200; Bytes = [IO.File]::ReadAllBytes($OldRedHat); LastModified = $null; ETag = $null } }
        if ([string]$Request['Url'] -clike '*AL2023/alas.rss') { return @{ Status = 200; Text = [IO.File]::ReadAllText($OldAlas); LastModified = $null; ETag = $null } }
    }
    $arguments = @{ Url = [string]$Request['Url']; LimitSeconds = [double]$Request['LimitSeconds']; KeepGzip = [bool]$Request['KeepGzip']; Packed = [bool]$Request['Packed'] }
    if ($Request['IfModifiedSince']) { $arguments['IfModifiedSince'] = [string]$Request['IfModifiedSince'] }
    if ($Request['IfNoneMatch']) { $arguments['IfNoneMatch'] = [string]$Request['IfNoneMatch'] }
    # Red Hat のファイルは、約1時間ごとに更新される。範囲の切り替えの途中で変わると、比べる相手が変わる。前の応答の時刻の
    # 代わりに、今の時刻より後に変わったかを尋ねると、取得元は、実際の 304（変わっていない）を返す。
    if ($script:hold -and ($arguments.Contains('IfModifiedSince') -or $arguments.Contains('IfNoneMatch'))) { $arguments.Remove('IfNoneMatch'); $arguments['IfModifiedSince'] = [DateTimeOffset]::UtcNow.ToString('R') }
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
    # Levels は、製品 -> 範囲。$null なら、Level を書かない。Urgent は、すぐに知らせるスコアの下限。$null なら、書かない。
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
    # 収集し、その判定の記録を返す。範囲を切り替えている間に取得元が更新されたら、比べる相手が変わるので、止める。
    $first = -not [IO.Directory]::Exists((Join-Path $data 'judgements'))
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $SettingsPath -Fetch $fetch -Echo
    Assert-CWTrue $result.Judged '設定ファイルが通り、判定を行った。'
    foreach ($step in $result.Steps) {
        $kind = [string]$step['Kind']
        if ($kind -ceq 'Judgement') { continue }
        Assert-CWTrue ([string]$step['Result'] -cne 'Failed') ('取得元から取れた: ' + $kind)
        Assert-CWTrue ($first -or [string]$step['Result'] -ceq 'Same') ('テストの間に、取得元が更新された（' + $kind + '）。もう一度動かす。')
    }
    $path = Join-Path $data ('judgements\' + $result.JudgementId + '.json')
    $kilobytes = [int]((Get-Item -LiteralPath $path).Length / 1KB)
    Write-Host ('収集にかかった時間: ' + [int]$watch.Elapsed.TotalSeconds + ' 秒。判定の記録の大きさ: ' + $kilobytes + ' キロバイト')
    $record = (Read-CWJsonFile -Path $path).Value
    foreach ($message in $record['Messages']) {
        $id = [string]$message['Id']
        Assert-CWTrue ([Text.Encoding]::UTF8.GetByteCount([string]$message['Text']) -le $script:limit) ('メッセージの大きさが、上限までに収まる: ' + $id)
    }
    return $record
}

function Assert-TestStart($Record, $Expected, [string[]]$Keys, [string]$Text, [string]$Label) {
    # 監視の開始の知らせが、Keys のすべてを、1回ずつ、KEV、重大、重要に分けて数えている。
    Assert-CWTrue ($null -ne $Record['Start']) ($Label + ' 監視の開始を知らせる。')
    $told = @($Record['Start']['Items'] | ForEach-Object { [string]$_['Key'] })
    Assert-TestSame $Keys $told ($Label + ' 監視の開始に載るもの。')
    Assert-CWEqual $Keys.Count $told.Count ($Label + ' 同じものを、2回数えない。')
    Assert-CWEqual 0 @($Record['Events']).Count ($Label + ' 範囲を切り替えただけで、出来事を作らない。')
    $message = @($Record['Messages'] | Where-Object { $_['Kind'] -ceq 'Start' })
    Assert-TestSame @($Keys | Where-Object { $Expected[$_] -cne 'Important' }) @((Read-TestPackages (Read-TestLines $message)) | ForEach-Object { $_.Split('|')[3] }) ($Label + ' 監視の開始に、名前の載ったもの。')
    $wanted = $Text + (Get-TestCountText $Expected $Keys)
    Assert-CWTrue (([string]$message[0]['Text']).Contains($wanted)) ($Label + ' 見出しに「' + $wanted + '」がある。')
}

if ($Part -cne 'Change') {
    $root = New-CWTestFolder 'real-level'
    $data = Join-Path $root 'data'
    Write-Output ('範囲を「重大だけ」にして、実際の取得元から収集する（記録の場所: ' + $root + '）')
    Copy-TestNvd $data
    Copy-TestVex $data
    Read-TestNvd $data
    $names = @('RHEL 8', 'Amazon Linux 2023', 'MySQL')
    $record = Invoke-TestCollection (New-TestSettings 'critical' ([ordered]@{ 'RHEL 8' = 'Critical'; 'Amazon Linux 2023' = 'Critical'; 'MySQL' = 'Critical' }))
    $script:hold = $true
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $products = [ordered]@{ 'RHEL 8' = (Read-TestRedHat $script:kept['RedHat']); 'Amazon Linux 2023' = (Join-TestVex (Read-TestAlas $script:kept['AmazonLinux2023']) $data); 'MySQL' = (Read-TestMySql (Read-TestSite $data 'OracleMySQL') (Read-TestRdsPage $script:kept['RdsMySQL'])) }
    $kev = Read-TestKev $script:kept['CISAKEV']
    Write-Output ('テストが自分で数えるのにかかった時間: ' + [int]$watch.Elapsed.TotalSeconds + ' 秒')
    $narrow = Get-TestExpected -Products $products -Kev $kev
    $wide = Get-TestExpected -Products $products -Kev $kev -Wide $names
    $mixed = Get-TestExpected -Products $products -Kev $kev -Wide @('Amazon Linux 2023', 'MySQL')
    foreach ($name in $names) {
        $counts = @{ Critical = 0; Important = 0; None = 0 }
        foreach ($entry in $products[$name].Values) { $counts[$entry.Level]++ }
        $heavy = $counts['Critical']
        $light = $counts['Important']
        Write-Output ('テストが数えた ' + $name + ': 関係あり ' + $products[$name].Count + ' 件、重大 ' + $heavy + ' 件、重要 ' + $light + ' 件')
    }
    # Red Hat のファイルの読み取り。収集の記録と、すべての CVE で同じ。
    $read = Read-TestRecords (Read-TestSite $data 'RedHat')
    $rhel = $products['RHEL 8']
    Assert-TestSame @($rhel.Keys) @($read.Keys) '(1) RHEL 8 に関係ありの CVE が、テストの数えたものと同じ。'
    Assert-CWEqual '' (@($read.Keys | Where-Object { -not $rhel[$_].Published -or $read[$_].Published -cne $rhel[$_].Published }) -join '、') '(1) 公開日が、Red Hat のファイルの PublicDate と同じ。'
    foreach ($key in $read.Keys) { if ($read[$key].Level -cne $rhel[$key].Level -or $read[$key].Fix -cne $rhel[$key].Fix) { throw ('失敗: (1) 重さか、修正版の有無が違う: ' + $key + ' は、収集の記録では ' + $read[$key].Level + '・' + $read[$key].Fix + '、テストでは ' + $rhel[$key].Level + '・' + $rhel[$key].Fix) } }

    Assert-TestStart $record $narrow @($narrow.Keys) '初めての収集で ' '(1)'
    Write-Output ('確かめた: (1) 重大だけ: ' + (Get-TestCountText $narrow @($narrow.Keys)))

    $record = Invoke-TestCollection (New-TestSettings 'important' ([ordered]@{ 'RHEL 8' = 'Important'; 'Amazon Linux 2023' = 'Important'; 'MySQL' = 'Important' }))
    $added = @($wide.Keys | Where-Object { -not $narrow.ContainsKey($_) })
    Assert-TestStart $record $wide $added 'RHEL 8、Amazon Linux 2023、MySQL の通知の範囲を、重要までに広げた。' '(2)'
    # 製品ごとの内訳。その製品で条件に当たるものだけを数える。
    foreach ($entry in $record['Start']['Breakdown']) {
        $name = [string]$entry['Product']
        $own = @($added | Where-Object { $products[$name].ContainsKey($_) -and (Test-TestProblem $products[$name][$_] $kev $_ $true) })
        Assert-CWEqual $own.Count $entry['Problems'] ('(2) 内訳の件数は、その製品で条件に当たるものだけ: ' + $name)
    }
    Assert-CWEqual 3 @($record['Start']['Breakdown']).Count '(2) 広げた製品の内訳が出る。'
    Write-Output ('確かめた: (2) 重要まで広げた: ' + (Get-TestCountText $wide $added))

    $record = Invoke-TestCollection (New-TestSettings 'mixed' ([ordered]@{ 'RHEL 8' = 'Critical'; 'Amazon Linux 2023' = 'Important'; 'MySQL' = 'Important' }))
    $gone = @($wide.Keys | Where-Object { -not $mixed.ContainsKey($_) })
    Assert-CWTrue ($gone.Count -gt 0) '(3) RHEL 8 の範囲だけで当たるものがある（確かめが、意味を持つ）。'
    Assert-CWTrue ($null -eq $record['Start'] -and @($record['Events']).Count -eq 0) '(3) 狭めても、何も知らせない。'
    $log = Read-CWText -Path (Join-Path $data ('logs\' + $record['Collection'] + '.log'))
    foreach ($text in @('RHEL 8 の通知の範囲を、重要までから、重大だけに変えた', ('通知の対象でなくなった記録 ' + (Format-CWCount $gone.Count) + ' 件'))) { Assert-CWTrue ($log.Contains($text)) ('(3) 進行ログに「' + $text + '」が出る。') }
    Write-Output ('確かめた: (3) RHEL 8 を重大だけに狭めた。外れた ' + $gone.Count + ' 件は、進行ログに出た')

    $record = Invoke-TestCollection (New-TestSettings 'default' ([ordered]@{ 'RHEL 8' = $null; 'Amazon Linux 2023' = 'Important'; 'MySQL' = 'Important' }))
    $back = @($wide.Keys | Where-Object { -not $mixed.ContainsKey($_) })
    Assert-TestStart $record $wide $back 'RHEL 8 の通知の範囲を、重要までに広げた。' '(4)'
    Write-Output ('確かめた: (4) Level を消して、重要までに戻した: ' + (Get-TestCountText $wide $back))

    $levels = [ordered]@{ 'RHEL 8' = 'Important'; 'Amazon Linux 2023' = 'Important'; 'MySQL' = 'Important' }
    $script:testUrgent = 6.5
    $low = Get-TestExpected -Kev $kev -Wide $names -Products ([ordered]@{ 'RHEL 8' = (Read-TestRedHat $script:kept['RedHat']); 'Amazon Linux 2023' = (Join-TestVex (Read-TestAlas $script:kept['AmazonLinux2023']) $data); 'MySQL' = (Read-TestMySql (Read-TestSite $data 'OracleMySQL') (Read-TestRdsPage $script:kept['RdsMySQL'])) })
    $script:testUrgent = 9.0
    $record = Invoke-TestCollection (New-TestSettings 'low' $levels 6.5)
    $risen = @($low.Keys | Where-Object { $low[$_] -cne 'Important' -and (-not $wide.ContainsKey($_) -or $wide[$_] -ceq 'Important') })
    $fresh = @($risen | Where-Object { -not $wide.ContainsKey($_) })
    Assert-CWTrue ($fresh.Count -gt 0 -and $fresh.Count -lt $risen.Count) '(6) 新しく当たったものと、定期報告から変わったものが、どちらもある（確かめが、意味を持つ）。'
    Assert-TestStart $record $low $risen 'すぐに知らせるスコアの下限を、9.0 から 6.5 に下げた。' '(6)'
    $record = Invoke-TestCollection (New-TestSettings 'high' $levels 9.0)
    Assert-CWTrue ($null -eq $record['Start'] -and @($record['Events']).Count -eq 0) '(6) 下限を上げても、何も知らせない。'
    Write-Output ('確かめた: (6) 下限を 6.5 に下げた: 監視の開始に ' + $risen.Count + ' 件（新しく当たった ' + $fresh.Count + ' 件）。9.0 に戻した回は、何も届かない')
}

if ($Part -ceq 'Change' -or ($Part -ceq 'All' -and $hasOld)) {
    $script:hold = $false
    $root = New-CWTestFolder 'real-change'
    $data = Join-Path $root 'data'
    Copy-TestNvd $data
    Copy-TestVex $data
    Read-TestNvd $data
    $OldRedHat = [IO.Path]::GetFullPath($OldRedHat)
    $OldAlas = [IO.Path]::GetFullPath($OldAlas)
    $settingsPath = New-TestSettings 'settings' ([ordered]@{ 'RHEL 8' = 'Important'; 'Amazon Linux 2023' = 'Important'; 'MySQL' = 'Important' })
    $sources = [ordered]@{ 'RHEL 8' = 'RedHat'; 'Amazon Linux 2023' = 'AmazonLinux2023'; 'MySQL' = 'OracleMySQL' }
    $wideNames = [Collections.Generic.List[string]]::new([string[]]@($sources.Keys))
    Write-Output ('前の実際の応答と、今の応答の順に収集する（記録の場所: ' + $root + '）')
    $script:useOld = $true
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $fetch -Echo
    $script:useOld = $false
    $begun = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value
    $old = [ordered]@{}
    $listed = Read-TestRdsPage $script:kept['RdsMySQL']
    foreach ($name in $sources.Keys) { $site = Read-TestSite $data $sources[$name]; if ($name -ceq 'MySQL') { $old[$name] = Read-TestMySql $site $listed } else { $old[$name] = Read-TestRecords $site } }
    $old['Amazon Linux 2023'] = Join-TestVex $old['Amazon Linux 2023'] $data
    $oldKev = [Collections.Generic.HashSet[string]]::new([string[]]@((Read-TestSite $data 'CISAKEV')['Records'].Keys), [StringComparer]::Ordinal)
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $fetch -Echo
    $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value
    # 今の重さ。今の記録に無いものは、前のまま。影響なしだけになったもの（Cleared）と、行がすべて
    # 影響なしになったものは、関係なし。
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
    $before = Get-TestExpected -Products $old -Kev $oldKev -Wide $wideNames.ToArray()
    $after = Get-TestExpected -Products $new -Kev $newKev -Wide $wideNames.ToArray()
    $isCritical = { param($Products, [string]$Key) foreach ($name in $Products.Keys) { if ($Products[$name].ContainsKey($Key) -and $Products[$name][$Key].Level -ceq 'Critical') { return $true } }; return $false }
    $still = [Collections.Generic.HashSet[string]]::new([string[]]@($after.Keys), [StringComparer]::Ordinal)
    $became = @($after.Keys | Where-Object { -not $before.ContainsKey($_) })
    $ended = @($before.Keys | Where-Object { -not $still.Contains($_) })
    $raised = @($still | Where-Object { $before.ContainsKey($_) -and (& $isCritical $new $_) -and -not (& $isCritical $old $_) })
    $events = @($record['Events'])
    Assert-CWTrue ($null -eq $record['Start']) '(5) 範囲は同じなので、監視の開始は知らせない。'
    Assert-TestSame $became @($events | Where-Object { $_['Kind'] -ceq 'Became' } | ForEach-Object { [string]$_['Key'] }) '(5) 知らせるものになったもの。'
    Assert-TestSame $ended @($events | Where-Object { $_['Kind'] -ceq 'Ended' } | ForEach-Object { [string]$_['Key'] }) '(5) 問題でなくなったもの。'
    # 初めて知らせるものの、「新規」と「既公開・今回初検知」の分け方。公開日は、その CVE か勧告に関係ありの製品の取得元のもの。
    # 収集の日は、判定の実行ID から読む。テストの途中で日付が変わっても、ずれないように。
    $dated = [ordered]@{ 'RHEL 8' = (Read-TestSite $data 'RedHat'); 'Amazon Linux 2023' = (Read-TestSite $data 'AmazonLinux2023'); 'VEX' = (Read-TestSite $data 'AmazonLinuxVEX'); 'MySQL' = (Read-TestSite $data 'OracleMySQL') }
    $since = (ConvertFrom-CWTimeId $result.JudgementId).LocalDateTime.Date.AddDays(-10)
    $ages = @{ New = 0; FirstSeen = 0 }
    foreach ($event in $events) {
        foreach ($reason in $event['Reasons']) {
            $name = [string]$reason['Name']
            if (-not $ages.ContainsKey($name)) { continue }
            $key = [string]$event['Key']
            $published = [string]$reason['Published']
            $dates = @(foreach ($site in $dated.Values) { if (Test-CWKey $site['Records'] $key) { [string]$site['Records'][$key]['Published'] } })
            Assert-CWTrue ($dates -ccontains $published) ('(5) 知らせに書く公開日が、取得元の公開日: ' + $key)
            Assert-CWEqual (Get-TestAgeLabel $published $since) $name ('(5) 新規か、既公開か: ' + $key + '（公開日 ' + $published + '）')
            $ages[$name]++
        }
    }
    $newCount = $ages['New']
    $oldCount = $ages['FirstSeen']
    Assert-CWTrue ($newCount -gt 0 -and $oldCount -gt 0) '(5) 新規と、既公開・今回初検知の、どちらもある（確かめが、意味を持つ）。'
    $lifted = @($events | Where-Object { $_['Kind'] -ceq 'Changed' -and @($_['Reasons'] | ForEach-Object { [string]$_['Name'] }) -ccontains 'Critical' } | ForEach-Object { [string]$_['Key'] })
    Assert-TestSame $raised $lifted '(5) 重要（か KEV だけ）から、重大に上がったもの。'
    # 重要だけの記録で、「対象に加わった」と知らせる製品は、前はその製品の条件に当たらず、今は当たる製品と同じ。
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
    # 重さと、届け方。
    $texts = @{}
    foreach ($message in $record['Messages']) { $texts[[string]$message['Id']] = [string]$message['Text'] }
    # 次の日の前に、MySQL の範囲を「重大だけ」に狭める。MySQL だけで重要に当たっていたものは、出来事にならずに外れ、定期報告にも載らない（5.5、5.7）。
    $settingsPath = New-TestSettings 'settings-narrow' ([ordered]@{ 'RHEL 8' = 'Important'; 'Amazon Linux 2023' = 'Important'; 'MySQL' = 'Critical' })
    $narrowed = Get-TestExpected -Products $new -Kev $newKev -Wide @('RHEL 8', 'Amazon Linux 2023')
    $dropped = @($after.Keys | Where-Object { -not $narrowed.ContainsKey($_) })
    Assert-CWTrue ($dropped.Count -gt 0) '(5) 範囲を狭めると、外れるものがある（確かめが、意味を持つ）。'
    # 次の日の収集。取得元が変わっていれば、その分の出来事も入る。
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $fetch -Clock { [DateTimeOffset]::UtcNow.AddDays(1) } -Echo
    $next = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value
    $message = @($next['Messages'] | Where-Object { $_['Kind'] -ceq 'Report' })
    Assert-CWTrue ($message.Count -gt 0) '(5) 次の日に、定期報告ができる。'
    $lines = Read-TestLines $message
    $report = Read-TestReportKeys $lines
    # 定期報告に載るはずのもの。後の回が前の回を置き換え、すぐに知らせたものは除く。
    $waits = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($item in $begun['Start']['Items']) { if ([string]$item['Level'] -ceq 'Important') { [void]$waits.Add([string]$item['Key']) } }
    foreach ($event in (@($record['Events']) + @($next['Events']))) { if ([string]$event['Level'] -ceq 'Important') { [void]$waits.Add([string]$event['Key']) } else { [void]$waits.Remove([string]$event['Key']) } }
    foreach ($key in $dropped) { [void]$waits.Remove($key) }
    Assert-CWEqual $waits.Count $report.New '(5) 定期報告の、新しく増えた重要なものの件数。'
    Assert-TestSame @($waits) $report.Keys '(5) 定期報告に、名前の載ったもの。'
    # 出来事の行は、記録の名前の次に、理由を書く（5.3、5.8）。「更新できる」などの状態は、行の終わりにある。
    $words = @{ New = '新規'; FirstSeen = '既公開・今回初検知'; Target = '対象に該当'; Confirmed = '影響の確定'; Fix = '修正版が出た'; Score = 'スコアの変化'; Ended = '条件から外れた'; Corrected = '製品との関係の訂正'; Matched = '通知の条件に当たった' }
    $latest = @{}
    foreach ($one in (@($record['Events']) + @($next['Events']))) { if ([string]$one['Level'] -ceq 'Important') { $latest[[string]$one['Key']] = $one } else { $latest.Remove([string]$one['Key']) } }
    foreach ($key in $dropped) { $latest.Remove($key) }
    foreach ($key in $latest.Keys) {
        $names = @($latest[$key]['Reasons'] | ForEach-Object { [string]$_['Name'] })
        if ($names -ccontains 'Ended') { $head = $key + '  ' + $words['Ended'] + ': ' } else { $head = $key + '  ' + (@($names | ForEach-Object { $words[$_] }) -join '・') + '  ' }
        $line = @($lines | Where-Object { $_.StartsWith($key + '  ', [StringComparison]::Ordinal) })
        Assert-CWTrue ($line.Count -eq 1 -and $line[0].StartsWith($head, [StringComparison]::Ordinal)) ('(5) 定期報告の行に、出来事の理由がある。正しい始まり: ' + $head + ' 実際の行: ' + ($line -join ' / '))
    }
    $heavy = 0
    foreach ($event in $events) {
        $key = [string]$event['Key']
        $level = 'Important'
        if ($newKev.Contains($key) -or $oldKev.Contains($key) -or (& $isCritical $new $key) -or (& $isCritical $old $key)) { $level = 'Critical' }
        Assert-CWEqual $level $event['Level'] ('(5) 出来事の重さ: ' + $key)
        if ($level -ceq 'Critical') {
            $heavy++
            Assert-CWTrue ($texts.ContainsKey([string]$event['Id'])) ('(5) 重大の出来事は、1件に1通: ' + $key)
            Assert-CWTrue ($report.Keys -cnotcontains $key) ('(5) すぐに知らせたものは、定期報告に載せない: ' + $key)
        }
        else {
            Assert-CWTrue (-not $texts.ContainsKey([string]$event['Id'])) ('(5) 重要の出来事は、すぐには送らない: ' + $key)
        }
    }
    Assert-CWTrue ($events.Count -gt $heavy) '(5) 重要の出来事が、実際に起きていた（確かめが、意味を持つ）。'
    foreach ($id in $texts.Keys) { Assert-CWTrue ([Text.Encoding]::UTF8.GetByteCount($texts[$id]) -le $script:limit) ('(5) メッセージの大きさが、上限までに収まる: ' + $id) }
    $changed = $events.Count - $became.Count - $ended.Count
    Write-Output ('確かめた: (5) 出来事 ' + $events.Count + ' 件（重大 ' + $heavy + ' 件、重要 ' + ($events.Count - $heavy) + ' 件）。知らせるものになった ' + $became.Count + ' 件、問題でなくなった ' + $ended.Count + ' 件、中身が変わった ' + $changed + ' 件（うち、重大に上がった ' + $raised.Count + ' 件）。新規 ' + $newCount + ' 件、既公開・今回初検知 ' + $oldCount + ' 件。定期報告の、理由を確かめた行 ' + $latest.Count + ' 行、範囲を狭めて載らなくなったもの ' + $dropped.Count + ' 件。定期報告に載る重要なもの ' + $waits.Count + ' 件（初めての収集の分を含む）')
}
elseif ($Part -ceq 'All') { Write-Output '省いた: (5) 出来事（前の応答を -OldRedHat と -OldAlas で渡すと確かめる）' }
Write-Output ('合格 Test-RealLevel（確かめた部分は ' + $Part + ' で、使った版は ' + $PSVersionTable.PSVersion + '）')
