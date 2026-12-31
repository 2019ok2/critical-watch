#Requires -Version 5.1
# RDS の修正版の、実際のデータでのテスト（docs/design.md 5.8、7.1 の「RDS の修正版」、11章）。
# ページ（-Part Page）:
#   (1) AWS のページから、収集のコードで読んだ版ごとの CVE が、テストが別の方法で数えたものと同じ。
#   (2) 続けての収集と、翌日の収集は、「変わっていない」で終わる。
#   (3) 監視の開始で数えるものと、その修正版の有無が、設定の版で、テストが別に数えたものと同じ。
# 版の切り替え（-Part Version）:
#   (7) 設定の版を変えると、新しい版で初めて関係ありになったものだけが、監視の開始の1通で届く。出来事は作らない。
#       Oracle が勧告に書かなくなった系列（8.0、5.7）でも、AWS が後の版で直した CVE は、関係ありにする。AWS もまだ直して
#       いなければ、「影響するかは確かめられない」とする。
# NVD のスコア（-Part NvdLater）:
#   (8) 初めの回に取れず、次の回に取れると、新しく当たったものと、重大になったものが、監視の開始で届く。
# Oracle が書かない系列（-Part Series）:
#   (9) 8.0 系で、AWS のページを初めの回に読めず、次の回に読めると、ページから関係ありと分かったものが、監視の開始で
#       届く。同じ CVE を、RHEL 8 の分として先に知らせていても、MySQL の分を落とさない。約5分。
# 接続部品（-Part Connectors）:
#   (10) 設定の Connectors に書いた部品だけを、その版と比べて知らせる。書いていない部品は知らせない。加えた部品と、変えた版で
#        初めて関係ありになったものが、監視の開始で届く。外しただけの回は、何も届かない。
# 影響するかを確かめられないもの（-Part Unsure）:
#   (11) 8.0 系と Connector/J 9.1.0 で、Oracle の2026年10月の文書を後から受け取ると、載っているものが出来事として届き、
#        確かめられないことと、その理由が、知らせと定期報告に載る。
# 知らせ（-Part Notice）:
#   （修正版が後から載ったときの「修正版が出た」は、tests\Test-RealFix.ps1 が確かめる）
#   (4) AWS のページと、Oracle の2026年11月の文書が 404 のときも、MySQL の判定は進み、RDS の修正版の
#       失敗が知らされる。
#   (5) どちらも取れるようになると、11月の CVE が出来事として届き、知らせに版が載る。失敗は復旧する。
#   (6) 続けて収集すると、判定し直さない。
# テストの数え方は、ページを <a name> の目印で切り、CVE の ID を正規表現で拾う。収集は、見出しと行の形で
# 読む。応答は、実際の通信の部品で受け取って控えるだけで、変えない。(4) と (11) の 404 は、その要求だけを、AWS と
# Oracle の、存在しない URL に向けて受け取る、本物の応答。
#   動かし方: tests\Test-RealRds.ps1 -Online（部分ごとに、同時に動かせる）
param([switch]$Online, [ValidateSet('All', 'Page', 'Notice', 'Version', 'NvdLater', 'Series', 'Connectors', 'Unsure')][string]$Part = 'All')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealRds（実際の AWS と Oracle につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
. (Join-Path $PSScriptRoot 'RealCount.ps1')

$script:page = $null
$receive = {
    param($Request)
    $response = & $script:testReceive $Request
    if ([string]$Request['Url'] -clike '*MySQL.Concepts.VersionMgmt.md' -and [int]$response['Status'] -ne 304) { $script:page = [string]$response['Text'] }
    $response
}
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
    # CVE -> 直った版の一覧（順に並べて「、」でつなぐ）。版は、目印の名前から取る。古い延長サポートの版の
    # 目印には「RDS.」が無いので、版を比べるときは、どちらからも「RDS.」を除く。
    $found = @{}
    $marks = [regex]::Matches($Text, '<a name="([^"]+)"></a>')
    for ($i = 0; $i -lt $marks.Count; $i++) {
        if ($marks[$i].Groups[1].Value -cnotmatch '(?:Supported\.Minor\.|extended-support-releases-version-)([0-9].*)$') { continue }
        $version = $Matches[1].Replace('RDS.', '')
        $end = $Text.Length
        if ($i + 1 -lt $marks.Count) { $end = $marks[$i + 1].Index }
        foreach ($hit in [regex]::Matches($Text.Substring($marks[$i].Index, $end - $marks[$i].Index), 'detail/(CVE-[0-9]+-[0-9]+)\)')) {
            $cve = $hit.Groups[1].Value
            if (-not $found.ContainsKey($cve)) { $found[$cve] = [Collections.Generic.List[string]]::new() }
            $found[$cve].Add($version)
        }
    }
    return $found
}

function Join-TestVersions($Versions) {
    $list = [Collections.Generic.List[string]]::new()
    foreach ($version in $Versions) { $list.Add(([string]$version).Replace('RDS.', '')) }
    $list.Sort([StringComparer]::Ordinal)
    return ($list.ToArray() -join '、')
}

function Read-TestStep($Result, [string]$Kind) {
    $id = $null
    foreach ($entry in $Result.Steps) { if ([string]$entry.Kind -ceq $Kind) { $id = [string]$entry.RunId } }
    Assert-CWTrue ([bool]$id) ('収集が、' + $Kind + ' の調査を行った。')
    return (Read-CWJsonFile -Path (Join-Path (Get-CWSiteFolder $data $Kind) ($id + '.json'))).Value
}

function Read-TestMessages($Result) {
    # 判定の記録のメッセージ: ID -> 文の行の一覧。
    $messages = [ordered]@{}
    foreach ($message in (Get-CWItems (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $Result.JudgementId + '.json'))).Value['Messages'])) {
        $id = [string]$message['Id']
        Assert-CWTrue ([Text.Encoding]::UTF8.GetByteCount([string]$message['Text']) -le 25600) ('大きさの上限を超えない: ' + $id)
        $lines = [Collections.Generic.List[string]]::new()
        foreach ($block in (ConvertFrom-CWJson -Text ([string]$message['Text']))['attachments'][0]['content']['body']) {
            if ($block.ContainsKey('inlines')) { $lines.Add([string]$block['inlines'][0]['text']) }
        }
        $messages[$id] = $lines.ToArray()
    }
    return $messages
}

function Get-TestTold([string]$Version = $script:testVersion) {
    # 今の調査の記録と AWS のページから、その版で知らせるもの。
    $found = Read-TestMySql (Read-TestSite $data 'OracleMySQL') (Read-TestRdsPage $script:page) $Version
    $kev = [Collections.Generic.HashSet[string]]::new([string[]]@((Read-TestSite $data 'CISAKEV')['Records'].Keys), [StringComparer]::Ordinal)
    return @{ Products = $found; Told = (Get-TestExpected -Products ([ordered]@{ 'MySQL' = $found }) -Kev $kev -Wide @('MySQL')) }
}

function Write-TestSettings([string]$Name, [string]$Version = $script:testVersion, [string[]]$Others = @()) {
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
    $script:root = New-CWTestFolder $Name
    $script:data = Join-Path $script:root 'data'
    $script:settingsPath = Write-TestSettings 'settings.json'
    Copy-TestNvd $script:data
    Read-TestNvd $script:data
    Write-Output ('記録の場所: ' + $script:root)
}

if (@('All', 'Page') -ccontains $Part) {
    New-TestData 'real-rds-page'
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'RdsMySQL' -Fetch $receive -Echo
    $site = Read-TestStep $result 'RdsMySQL'
    Assert-CWEqual 'Complete' $site['Result'] '(1) 最後まで読めた。'
    $own = Read-TestPage $script:page
    $all = [Collections.Generic.HashSet[string]]::new()
    foreach ($hit in [regex]::Matches($script:page, 'CVE-[0-9]+-[0-9]+')) { [void]$all.Add($hit.Value) }
    Assert-CWTrue ($all.Count -gt 100) '(1) ページに CVE がある。'
    Assert-CWEqual $all.Count $own.Count '(1) テストの数え方が、ページのどの CVE も落としていない。'
    Assert-CWEqual $own.Count $site['Records'].Count '(1) CVE の数が同じ。'
    $pairs = 0
    foreach ($cve in $own.Keys) {
        Assert-CWTrue (Test-CWKey $site['Records'] $cve) ('(1) ' + $cve + ' がある。')
        Assert-CWEqual (Join-TestVersions $own[$cve]) (Join-TestVersions $site['Records'][$cve]['Versions']) ('(1) ' + $cve + ' の直った版が同じ。')
        $pairs += $own[$cve].Count
    }
    Write-Output ('確かめた: (1) CVE ' + $own.Count + ' 種類、版との組 ' + $pairs + ' 個が、すべて同じ')

    $again = Read-TestStep (Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'RdsMySQL' -Fetch $receive -Echo) 'RdsMySQL'
    Assert-CWEqual 'Same' $again['Result'] '(2) 続けての収集は、「変わっていない」で終わる。'
    $script:page = $null
    $tomorrow = Read-TestStep (Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'RdsMySQL' -Fetch $receive -Clock { [DateTimeOffset]::UtcNow.AddDays(1) } -Echo) 'RdsMySQL'
    Assert-CWTrue ([bool]$script:page) '(2) 翌日の最初の収集は、本文を受け取り直す。'
    Assert-CWEqual 'Same' $tomorrow['Result'] '(2) 受け取り直しても、内容は同じ。'
    Write-Output '確かめた: (2) 続けての収集と、翌日の収集'

    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $receive -Clock { [DateTimeOffset]::UtcNow.AddDays(1) } -Echo
    Assert-CWTrue $result.Start '(3) MySQL の監視が始まった。'
    [void](Read-TestMessages $result)
    $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value
    $expected = Get-TestTold
    Assert-TestSame @($expected.Told.Keys) @($record['Start']['Items'] | ForEach-Object { [string]$_['Key'] }) '(3) 監視の開始で数えるもの。'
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
    Assert-CWTrue ($usable -gt 0) '(3) 更新できるものがある（確かめが、意味を持つ）。'
    Write-Output ('確かめた: (3) MySQL ' + $script:testVersion + ' に関係する ' + $expected.Products.Count + ' 件のうち、知らせるのは ' + $expected.Told.Count + ' 件（すぐに ' + $levels.Critical + ' 件、定期報告に ' + $levels.Important + ' 件）。更新できるもの ' + $usable + ' 件')
    # AWS のページにだけあって、Oracle の記録に無い CVE。知らせないので、数だけを出す（14章）。
    $oracle = (Read-TestStep $result 'OracleMySQL')['Records']
    $only = [Collections.Generic.List[string]]::new()
    foreach ($cve in $own.Keys) { if (-not (Test-CWKey $oracle $cve)) { $only.Add($cve) } }
    Write-Output ('AWS のページにだけある CVE: ' + $only.Count + ' 件 ' + ($only.ToArray() -join '、'))
}

if (@('All', 'Notice') -ccontains $Part) {
    New-TestData 'real-rds-notice'
    $first = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $refuse -Echo
    Assert-CWEqual 2 $script:refused '(4) 404 に向けた要求は、2つ。'
    $failed = Read-TestStep $first 'RdsMySQL'
    Assert-CWEqual 'Failed' $failed['Result'] '(4) AWS のページは、取得できず。'
    Assert-CWTrue (([string]$failed['Failure']).Contains('HTTP 404')) '(4) 理由は、本物の HTTP 404。'
    Assert-CWTrue $first.Start '(4) AWS のページを取れなくても、MySQL の監視が始まる。'
    $messages = Read-TestMessages $first
    $texts = ($messages.Values | ForEach-Object { $_ }) -join [Environment]::NewLine
    Assert-CWTrue ($texts.Contains('発生  取得元の失敗: RDS の修正版')) '(4) RDS の修正版の失敗を知らせる。'
    Assert-CWTrue ($texts.Contains('MySQL の判定は、Oracle の勧告で続けている')) '(4) 判定が続いていることを書く。'
    Assert-CWTrue ($texts.Contains('RDS の修正版 は取得できず')) '(4) 監視の開始に、確かめていない範囲として書く。'
    Write-Output '確かめた: (4) AWS のページが 404 でも、MySQL の判定は進む'

    $second = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $receive -Echo
    Assert-CWTrue ($second.Events -gt 0) '(5) 11月の文書の CVE が、出来事になる。'
    $listed = 0
    $resolved = $false
    $messages = Read-TestMessages $second
    foreach ($id in $messages.Keys) { if ($messages[$id] -ccontains '復旧  取得元の失敗: RDS の修正版') { $resolved = $true } }
    $expected = Get-TestTold
    foreach ($event in (Get-CWItems (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $second.JudgementId + '.json'))).Value['Events'])) {
        $cve = [string]$event['Key']
        $own = $expected.Products[$cve]
        Assert-TestMySqlItem $own $event['Now']['Products']['MySQL'] ('(5) ' + $cve)
        # 初めて読めた回なので、直った版があっても、「修正版が出た」とは知らせない（7.1）。
        foreach ($reason in $event['Reasons']) { Assert-CWTrue ([string]$reason['Name'] -cne 'Fix') ('(5) 初めて読めた回は、修正版が出たとは知らせない: ' + $cve) }
        $line = Get-CWRdsLine -Product $event['Now']['Products']['MySQL'] -Rds @{ Records = @{}; Failed = $false; Version = $script:testVersion }
        Assert-CWEqual ($own.Server -and $own.Fix -cne 'Fixed') ($null -ne $line) ('(5) 更新先の版が無い本体の CVE にだけ、理由の行がある: ' + $cve)
        if ($own.Fix -ceq 'Fixed') { $listed++ }
        $text = Format-CWFixLine -Name 'MySQL' -Product $event['Now']['Products']['MySQL']
        foreach ($version in $own.Packages['MySQL Server']) { Assert-CWTrue ($text.Contains($version)) ('(5) 更新先の版がある: ' + $text) }
        if ([string]$event['Level'] -ceq 'Critical') { Assert-CWTrue ($messages[[string]$event['Id']] -ccontains $text) ('(5) すぐに知らせる知らせに、更新できるかの行がある: ' + $cve) }
        else { Assert-CWTrue (-not $messages.Contains([string]$event['Id'])) ('(5) 重要は、すぐには送らない: ' + $cve) }
        Write-Output ('  ' + $cve + '  ' + $event.Level + '  ' + $text + $(if ($line) { '  ' + $line }))
    }
    Assert-CWTrue ($listed -gt 0) '(5) 更新できる出来事がある（確かめが、意味を持つ）。'
    Assert-CWTrue $resolved '(5) RDS の修正版の失敗の、復旧を知らせる。'
    Write-Output ('確かめた: (5) 出来事 ' + $second.Events + ' 件のうち、版の載ったもの ' + $listed + ' 件')

    $third = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $receive -Echo
    Assert-CWTrue (-not $third.Judged) '(6) 続けて収集すると、判定し直さない。'
    Assert-CWEqual 'Same' ((Read-TestStep $third 'RdsMySQL')['Result']) '(6) AWS のページは、変わっていない。'
    Write-Output '確かめた: (6) 続けての収集'
}
if (@('All', 'Version') -ccontains $Part) {
    New-TestData 'real-rds-version'
    [void](Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $receive -Echo)
    $before = $script:testVersion
    foreach ($version in @('8.0.44', '8.0.46-RDS.20260908', '8.4.7', '8.0.46-RDS.20261202', '5.7.44-RDS.20260902', '8.4.13', '8.4.13.R5')) {
        $was = Get-TestTold $before
        $now = Get-TestTold $version
        # 影響するかを確かめられなかった CVE は、新しい版に影響すると分かれば、もう一度知らせる。逆も同じ。
        $added = @($now.Told.Keys | Where-Object { -not $was.Products.ContainsKey($_) -or $now.Products[$_].Server -ne $was.Products[$_].Server })
        $unsure = @($added | Where-Object { $now.Products[$_].Fix -ceq 'Unsure' }).Count
        $result = Invoke-CWCollection -DataDirectory $data -SettingsPath (Write-TestSettings ('to-' + $version + '.json') $version) -Fetch $receive -Echo
        $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value
        Assert-CWTrue ($null -ne $record['Start']) ('(7) 版を変えると、監視の開始を知らせる: ' + $version)
        Assert-TestSame $added @((Get-CWItems $record['Start']['Items']) | ForEach-Object { [string]$_['Key'] }) ('(7) 新しい版で、初めて関係ありになったもの: ' + $version)
        foreach ($item in (Get-CWItems $record['Start']['Items'])) { Assert-TestMySqlItem $now.Products[[string]$item['Key']] $item['Products']['MySQL'] ('(7) ' + $version + ' の ' + $item.Key) }
        Assert-CWEqual 0 (Get-CWItems $record['Events']).Count ('(7) 版を変えただけで、出来事を作らない: ' + $version)
        $text = 'MySQL の版を、' + $before + ' から ' + $version + ' に変えた'
        Assert-CWTrue (([string]@($record['Messages'] | Where-Object { $_['Kind'] -ceq 'Start' })[0]['Text']).Contains($text)) ('(7) 見出しに「' + $text + '」がある。')
        Write-Output ('確かめた: (7) ' + $text + '。知らせるもの ' + $was.Told.Count + ' 件から ' + $now.Told.Count + ' 件。監視の開始に ' + $added.Count + ' 件（うち、影響するかは確かめられないもの ' + $unsure + ' 件）')
        $before = $version
    }
}
if (@('All', 'Connectors') -ccontains $Part) {
    New-TestData 'real-rds-connectors'
    $was = $null
    $before = [ordered]@{}
    $count = 0
    foreach ($step in @(
            @{ Set = [ordered]@{}; Has = @() }
            @{ Set = [ordered]@{ 'Connector/J' = '9.1.0' }; Has = @('MySQL の接続部品に、Connector/J 9.1.0 を加えた') }
            @{ Set = [ordered]@{ 'Connector/J' = '8.0.33'; 'Connector/ODBC' = '9.1.0' }; Has = @('MySQL の Connector/J の版を、9.1.0 から 8.0.33 に変えた', 'MySQL の接続部品に、Connector/ODBC 9.1.0 を加えた') }
            @{ Set = [ordered]@{ 'Connector/J' = @('8.0.33', '9.7.1'); 'Connector/ODBC' = '9.1.0' }; Has = @('MySQL の Connector/J の版を、8.0.33 から 8.0.33、9.7.1 に変えた') }
            @{ Set = [ordered]@{ 'Connector/J' = '9.7.1' }; Has = @() }
        )) {
        $count++
        $script:testConnectors = $step.Set
        $shown = @(foreach ($name in $step.Set.Keys) { foreach ($text in @($step.Set[$name])) { $name + ' ' + $text } }) -join '、'
        if (-not $shown) { $shown = '書かない' }
        $result = Invoke-CWCollection -DataDirectory $data -SettingsPath (Write-TestSettings ('connectors-' + $count + '.json')) -Fetch $receive -Echo
        $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value
        $now = Get-TestTold
        # 新しく知らせるもの: 加えた版に関係するもの。入れ替えた版では、外した版と同じ状態のものは、もう知らせてある。
        $new = @(foreach ($cve in $now.Told.Keys) {
                $fresh = $null -eq $was
                foreach ($name in $step.Set.Keys) {
                    $old = @($before[$name] | Where-Object { $_ })
                    $gone = @($old | Where-Object { @($step.Set[$name]) -cnotcontains $_ })
                    foreach ($text in @($step.Set[$name])) {
                        $state = [string]$now.Products[$cve].Names[$name + ' ' + $text]
                        if (-not $state -or $old -ccontains $text) { continue }
                        $told = $false
                        foreach ($other in $gone) { if ($was.Products.ContainsKey($cve) -and [string]$was.Products[$cve].Names[$name + ' ' + $other] -ceq $state) { $told = $true } }
                        if (-not $told) { $fresh = $true }
                    }
                }
                if ($fresh) { $cve }
            })
        Assert-CWEqual 0 (Get-CWItems $record['Events']).Count ('(10) 設定を変えただけで、出来事を作らない: ' + $shown)
        $started = @($record['Messages'] | Where-Object { $_['Kind'] -ceq 'Start' })
        if ($null -ne $was -and $step.Has.Count -eq 0) {
            Assert-CWTrue ($null -eq $record['Start'] -and $started.Count -eq 0 -and $new.Count -eq 0) ('(10) 外しただけの回は、何も知らせない: ' + $shown)
            Write-Output ('確かめた: (10) 接続部品を ' + $shown + ' だけにした。知らせるものは ' + $was.Told.Count + ' 件から ' + $now.Told.Count + ' 件に減り、何も届かない')
        }
        else {
            $items = Get-CWItems $record['Start']['Items']
            Assert-TestSame $new @($items | ForEach-Object { [string]$_['Key'] }) ('(10) 監視の開始で知らせるもの: ' + $shown)
            $lines = Read-TestLines $started
            foreach ($text in $step.Has) { Assert-CWTrue ($lines[0].Contains($text)) ('(10) 見出しに「' + $text + '」がある: ' + $lines[0]) }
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
            Assert-TestSame $wanted.ToArray() (Read-TestPackages $lines) ('(10) すぐに知らせるものの、名前ごとの行: ' + $shown)
            if ($null -eq $was) { Assert-CWEqual 0 ($sure + $unsure) '(10) 書いていない接続部品は、知らせない。' }
            else { Assert-CWTrue ($sure + $unsure -gt 0) ('(10) 接続部品で知らせるものがある（確かめが、意味を持つ）: ' + $shown) }
            foreach ($line in ($lines | Where-Object { $_.StartsWith('Connector') } | Select-Object -First 3)) { Write-Output ('  ' + $line) }
            Write-Output ('確かめた: (10) 接続部品 ' + $shown + '。監視の開始に ' + $new.Count + ' 件。接続部品の名前で、影響あり ' + $sure + ' 件、影響するかは確かめられない ' + $unsure + ' 件')
        }
        $was = $now
        $before = $step.Set
    }
    $script:testConnectors = [ordered]@{}
}
if (@('All', 'Unsure') -ccontains $Part) {
    $version = '8.0.46-RDS.20261202'
    $script:testConnectors = [ordered]@{ 'Connector/J' = '9.1.0' }
    New-TestData 'real-rds-unsure'
    $path = Write-TestSettings 'unsure.json' $version
    # Oracle の2026年10月の文書への要求だけを、存在しない URL に向ける。
    $hide = {
        param($Request)
        if ([string]$Request['Url'] -clike '*cpuoct2026csaf.json') { $Request = @{ Url = 'https://www.oracle.com/docs/tech/security-alerts/critical-watch-no-such-file.json'; LimitSeconds = $Request['LimitSeconds']; KeepGzip = $Request['KeepGzip']; IfModifiedSince = $null; IfNoneMatch = $null } }
        & $script:receive $Request
    }
    $first = Invoke-CWCollection -DataDirectory $data -SettingsPath $path -Fetch $hide -Echo
    $was = Get-TestTold $version
    $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $first.JudgementId + '.json'))).Value
    Assert-TestSame @($was.Told.Keys) @((Get-CWItems $record['Start']['Items']) | ForEach-Object { [string]$_['Key'] }) '(11) 初めの回に、監視の開始で知らせるもの。'
    $second = Invoke-CWCollection -DataDirectory $data -SettingsPath $path -Fetch $receive -Echo
    $now = Get-TestTold $version
    $added = @($now.Told.Keys | Where-Object { -not $was.Told.ContainsKey($_) })
    $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $second.JudgementId + '.json'))).Value
    Assert-TestSame $added @((Get-CWItems $record['Events']) | ForEach-Object { [string]$_['Key'] }) '(11) 10月の文書で加わったものが、出来事になる。'
    $messages = Read-TestMessages $second
    $report = Read-TestLines @((Read-CWJsonFile -Path (Join-Path $data ('judgements\' + (Invoke-CWCollection -DataDirectory $data -SettingsPath $path -Fetch $receive -Clock { [DateTimeOffset]::UtcNow.AddDays(1) } -Echo).JudgementId + '.json'))).Value['Messages'] | Where-Object { $_['Kind'] -ceq 'Report' })
    $why = @{ Server = 'Oracle は、サポートの終わった 8.0 系に影響するかを、勧告に書いていない。AWS が 8.0 系で直せば、もう一度知らせる'; Connector = 'Oracle は、Connector/J 9.1.0 より新しい版だけを、勧告に書いている。9.1.0 に影響しないとは限らない' }
    $levels = @{ Critical = 0; Important = 0 }
    foreach ($event in (Get-CWItems $record['Events'])) {
        $cve = [string]$event['Key']
        $own = $now.Products[$cve]
        Assert-TestMySqlItem $own $event['Now']['Products']['MySQL'] ('(11) ' + $cve)
        if ($own.Fix -cne 'Unsure') { continue }
        $levels[[string]$event['Level']]++
        $names = @($own.Names.Keys) -join '、'
        if ([string]$event['Level'] -ceq 'Critical') {
            $lines = $messages[[string]$event['Id']]
            Assert-CWTrue ($lines -ccontains ('MySQL: 影響するかは確かめられない（' + $names + '）')) ('(11) 知らせに、確かめられないことを書く: ' + $cve)
            Assert-CWTrue (@($lines | Where-Object { $_.StartsWith('MySQL: 影響するかは確かめられない。') }).Count -eq 1) ('(11) 製品の行に、影響ありとは書かない: ' + $cve)
            foreach ($name in $own.Names.Keys) { $kind = 'Connector'; if ($name.StartsWith('MySQL Server')) { $kind = 'Server' }; Assert-CWTrue ($lines -ccontains $why[$kind]) ('(11) 理由の行がある: ' + $cve + ' ' + $name) }
            foreach ($line in $lines) { Write-Output ('  ' + $line) }
        }
        else {
            $line = @($report | Where-Object { $_.StartsWith($cve + '  ') })
            Assert-CWTrue ($line.Count -eq 1 -and $line[0].Contains('MySQL（' + $names + '）') -and $line[0].Contains('影響するかは確かめられない') -and -not $line[0].Contains('調査中')) ('(11) 定期報告の行: ' + ($line -join ' / '))
            Write-Output ('  ' + $line[0])
        }
    }
    Assert-CWTrue ($levels.Critical -gt 0 -and $levels.Important -gt 0) '(11) 影響するかを確かめられない出来事が、重大にも重要にもある（確かめが、意味を持つ）。'
    $script:testConnectors = [ordered]@{}
    Write-Output ('確かめた: (11) 後から公開された ' + $added.Count + ' 件のうち、影響するかを確かめられないもの ' + ($levels.Critical + $levels.Important) + ' 件が、そう書いて届いた')
}
if (@('All', 'Series') -ccontains $Part) {
    New-TestData 'real-rds-series'
    $version = '8.0.46-RDS.20260908'
    $path = Write-TestSettings 'series.json' $version @('RHEL 8')
    # AWS のページへの要求だけを、存在しない URL に向ける。
    $closed = {
        param($Request)
        if ([string]$Request['Url'] -clike '*MySQL.Concepts.VersionMgmt.md') { $Request = @{ Url = 'https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/critical-watch-no-such-file.md'; LimitSeconds = $Request['LimitSeconds']; KeepGzip = $Request['KeepGzip']; IfModifiedSince = $null; IfNoneMatch = $null } }
        & $script:receive $Request
    }
    $first = Invoke-CWCollection -DataDirectory $data -SettingsPath $path -Fetch $closed -Echo
    Assert-CWEqual 'Failed' ((Read-TestStep $first 'RdsMySQL')['Result']) '(9) AWS のページは、取得できず。'
    Assert-CWTrue ((@(Read-TestMessages $first | ForEach-Object { $_.Values } | ForEach-Object { $_ }) -join [Environment]::NewLine).Contains('Oracle が勧告に書かない系列（8.0 など）は、この間、確かめられない')) '(9) 確かめられない系列があることを、失敗の知らせに書く。'
    $none = Read-TestMySql (Read-TestSite $data 'OracleMySQL') $null $version
    $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $first.JudgementId + '.json'))).Value
    $early = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $own = [Collections.Generic.List[string]]::new()
    foreach ($item in $record['Start']['Items']) { [void]$early.Add([string]$item['Key']); if (Test-CWKey $item['Products'] 'MySQL') { $own.Add([string]$item['Key']) } }

    $second = Invoke-CWCollection -DataDirectory $data -SettingsPath $path -Fetch $receive -Echo
    $all = Read-TestMySql (Read-TestSite $data 'OracleMySQL') (Read-TestRdsPage $script:page) $version
    $kev = [Collections.Generic.HashSet[string]]::new([string[]]@((Read-TestSite $data 'CISAKEV')['Records'].Keys), [StringComparer]::Ordinal)
    $told = Get-TestExpected -Products ([ordered]@{ 'RHEL 8' = (Read-TestRecords (Read-TestSite $data 'RedHat')); 'MySQL' = $all }) -Kev $kev -Wide @('RHEL 8', 'MySQL')
    Assert-TestSame @($none.Keys | Where-Object { $told.ContainsKey($_) }) $own.ToArray() '(9) ページを読めない間に、MySQL の分として知らせるもの。'
    $added = @($all.Keys | Where-Object { $told.ContainsKey($_) -and -not $none.ContainsKey($_) })
    $both = @($added | Where-Object { $early.Contains($_) }).Count
    Assert-CWTrue ($both -gt 0 -and $both -lt $added.Count) '(9) RHEL 8 の分として先に知らせたものも、初めて知らせるものもある（確かめが、意味を持つ）。'
    $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $second.JudgementId + '.json'))).Value
    $items = @()
    if ($null -ne $record['Start']) { $items = Get-CWItems $record['Start']['Items'] }
    Assert-TestSame $added @($items | ForEach-Object { [string]$_['Key'] }) '(9) ページから、関係ありと分かったもの。'
    foreach ($item in $items) { Assert-TestMySqlItem $all[[string]$item['Key']] $item['Products']['MySQL'] ('(9) ' + $item.Key) }
    Assert-CWEqual 0 (Get-CWItems $record['Events']).Count '(9) 初めて読めただけで、出来事を作らない。'
    Assert-CWTrue (([string]@($record['Messages'] | Where-Object { $_['Kind'] -ceq 'Start' })[0]['Text']).Contains('RDS で直った版を、初めて読めた')) '(9) 見出しに、理由がある。'
    Write-Output ('確かめた: (9) ' + $version + ' で、AWS のページから関係ありと分かった ' + $added.Count + ' 件（うち、RHEL 8 の分として先に知らせていたもの ' + $both + ' 件）を、監視の開始で知らせる')

    $third = Invoke-CWCollection -DataDirectory $data -SettingsPath $path -Fetch $receive -Echo
    Assert-CWTrue (-not $third.Judged) '(9) 続けて収集すると、判定し直さない。'
}
if (@('All', 'NvdLater') -ccontains $Part) {
    # (8) 初めの回に NVD につながらず、次の回に取れる。
    $script:root = New-CWTestFolder 'real-rds-nvd'
    $script:data = Join-Path $script:root 'data'
    $script:settingsPath = Write-TestSettings 'settings.json'
    Write-Output ('記録の場所: ' + $script:root)
    $script:testNvd = @{}
    $script:testQuiet = $false
    $cut = {
        param($Request)
        if ([string]$Request['Url'] -clike 'https://nvd.nist.gov/*') { $Request['Url'] = 'https://127.0.0.1:9/none' }
        & $receive $Request
    }
    # 写す記録より前の時刻で動かす。後の時刻の失敗があると、次の回は、すべてを取り直すため。
    $first = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $cut -Clock { [DateTimeOffset]::UtcNow.AddDays(-2) } -Echo
    Assert-CWEqual 'Failed' ((Read-TestStep $first 'NVDScore')['Result']) '(8) NVD のスコアは、取得できず。'
    $was = (Get-TestTold).Told
    $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $first.JudgementId + '.json'))).Value
    Assert-TestSame ([string[]]@($was.Keys)) @((Get-CWItems $record['Start']['Items']) | ForEach-Object { [string]$_['Key'] }) '(8) 取れない間は、Oracle の値だけで決める。'
    Copy-TestNvd $data
    Read-TestNvd $data
    $second = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $receive -Echo
    $now = (Get-TestTold).Told
    $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $second.JudgementId + '.json'))).Value
    $added = @($now.Keys | Where-Object { -not $was.ContainsKey($_) -or [string]$was[$_] -cne [string]$now[$_] })
    Assert-CWTrue ($added.Count -gt 0) '(8) NVD の値で変わったものがある（確かめが、意味を持つ）。'
    Assert-TestSame $added @((Get-CWItems $record['Start']['Items']) | ForEach-Object { [string]$_['Key'] }) '(8) 初めて取れた回に、新しく当たったものと、重大になったものを、監視の開始で知らせる。'
    Assert-CWEqual 0 (Get-CWItems $record['Events']).Count '(8) 初めて取れただけで、出来事を作らない。'
    Write-Output ('確かめた: (8) NVD のスコアが後から取れた。知らせるもの ' + $was.Count + ' 件から ' + $now.Count + ' 件。監視の開始に ' + $added.Count + ' 件')
}
Write-Output ('合格 Test-RealRds（PowerShell ' + $PSVersionTable.PSVersion + '）: 動かした部分は ' + $Part)
