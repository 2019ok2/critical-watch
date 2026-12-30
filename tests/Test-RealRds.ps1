#Requires -Version 5.1
# RDS の修正版の、実際のデータでのテスト（docs/design.md 5.8、7.1 の「RDS の修正版」、11章）。
# ページ（-Part Page）:
#   (1) AWS のページから、収集のコードで読んだ版ごとの CVE が、テストが別の方法で数えたものと同じ。
#   (2) 続けての収集と、翌日の収集は、「変わっていない」で終わる。
#   (3) 監視の開始の1件1行に、載っている CVE だけ、版が付く。
# 知らせ（-Part Notice）:
#   (4) AWS のページと、Oracle の2026年11月の文書が 404 のときも、MySQL の判定は進み、RDS の修正版の
#       失敗が知らされる。
#   (5) どちらも取れるようになると、11月の CVE が出来事として届き、知らせに版が載る。失敗は復旧する。
#   (6) 続けて収集すると、判定し直さない。
# テストの数え方は、ページを <a name> の目印で切り、CVE の ID を正規表現で拾う。収集は、見出しと行の形で
# 読む。応答は、実際の通信の部品で受け取って控えるだけで、変えない。(4) の 404 は、その要求だけを、AWS と
# Oracle の、存在しない URL に向けて受け取る、本物の応答。
#   動かし方: tests\Test-RealRds.ps1 -Online（2つの部分は、同時に動かせる）
param([switch]$Online, [ValidateSet('All', 'Page', 'Notice')][string]$Part = 'All')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealRds（実際の AWS と Oracle につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')

$script:page = $null
$receive = {
    param($Request)
    $arguments = @{ Url = [string]$Request['Url']; LimitSeconds = [double]$Request['LimitSeconds']; KeepGzip = [bool]$Request['KeepGzip'] }
    if ($Request['IfModifiedSince']) { $arguments['IfModifiedSince'] = [string]$Request['IfModifiedSince'] }
    if ($Request['IfNoneMatch']) { $arguments['IfNoneMatch'] = [string]$Request['IfNoneMatch'] }
    $response = Invoke-CWHttpGet @arguments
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

function Read-TestSite($Result, [string]$Kind) {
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

function Read-TestVersionsLine([string]$Line) {
    # 知らせの行に書かれた版を、比べられる形にする。
    $versions = [regex]::Matches($Line, '[0-9]+\.[0-9]+\.[0-9]+(?:\.R[0-9]+|-RDS\.[0-9]+)')
    return (Join-TestVersions ($versions | ForEach-Object { $_.Value }))
}

function New-TestData([string]$Name) {
    $script:root = New-CWTestFolder $Name
    $script:data = Join-Path $script:root 'data'
    $script:settingsPath = Join-Path $script:root 'settings.json'
    Write-CWNewFile -Path $script:settingsPath -Text (ConvertTo-CWJson ([ordered]@{
                Products = @([ordered]@{ Name = 'MySQL' }); Software = @()
                ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
            }))
    Write-Output ('記録の場所: ' + $script:root)
}

if ($Part -cne 'Notice') {
    New-TestData 'real-rds-page'
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'RdsMySQL' -Fetch $receive -Echo
    $site = Read-TestSite $result 'RdsMySQL'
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

    $again = Read-TestSite (Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'RdsMySQL' -Fetch $receive -Echo) 'RdsMySQL'
    Assert-CWEqual 'Same' $again['Result'] '(2) 続けての収集は、「変わっていない」で終わる。'
    $script:page = $null
    $tomorrow = Read-TestSite (Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'RdsMySQL' -Fetch $receive -Clock { [DateTimeOffset]::UtcNow.AddDays(1) } -Echo) 'RdsMySQL'
    Assert-CWTrue ([bool]$script:page) '(2) 翌日の最初の収集は、本文を受け取り直す。'
    Assert-CWEqual 'Same' $tomorrow['Result'] '(2) 受け取り直しても、内容は同じ。'
    Write-Output '確かめた: (2) 続けての収集と、翌日の収集'

    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $receive -Clock { [DateTimeOffset]::UtcNow.AddDays(1) } -Echo
    Assert-CWTrue $result.Start '(3) MySQL の監視が始まった。'
    $shown = 0
    $marked = 0
    $messages = Read-TestMessages $result
    foreach ($id in $messages.Keys) {
        if (-not $id.EndsWith('_start')) { continue }
        foreach ($line in $messages[$id]) {
            if ($line -cnotmatch '^(CVE-[0-9]+-[0-9]+)  ') { continue }
            $cve = $Matches[1]
            $shown++
            $wanted = ''
            if ($own.ContainsKey($cve)) { $wanted = Join-TestVersions $own[$cve]; $marked++ }
            Assert-CWEqual $wanted (Read-TestVersionsLine $line) ('(3) 監視の開始の行の版: ' + $line)
        }
    }
    Assert-CWTrue ($marked -gt 0 -and $marked -lt $shown) '(3) 版の付く行と、付かない行の両方がある。'
    Write-Output ('確かめた: (3) 監視の開始に載った ' + $shown + ' 件のうち、版が付いたのは ' + $marked + ' 件')
    $record = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value
    $count = (Get-CWItems $record['Start']['Items']).Count
    Write-Output ('監視の開始の件数: ' + $count)
    # AWS のページにだけあって、Oracle の記録に無い CVE。知らせないので、数だけを出す（14章）。
    $oracle = (Read-TestSite $result 'OracleMySQL')['Records']
    $only = [Collections.Generic.List[string]]::new()
    foreach ($cve in $own.Keys) { if (-not (Test-CWKey $oracle $cve)) { $only.Add($cve) } }
    Write-Output ('AWS のページにだけある CVE: ' + $only.Count + ' 件 ' + ($only.ToArray() -join '、'))
}

if ($Part -cne 'Page') {
    New-TestData 'real-rds-notice'
    $first = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $refuse -Echo
    Assert-CWEqual 2 $script:refused '(4) 404 に向けた要求は、2つ。'
    $failed = Read-TestSite $first 'RdsMySQL'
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
    $own = Read-TestPage $script:page
    Assert-CWTrue ($second.Events -gt 0) '(5) 11月の文書の CVE が、出来事になる。'
    $lined = [Collections.Generic.List[string]]::new()
    $listed = 0
    $resolved = $false
    $messages = Read-TestMessages $second
    foreach ($id in $messages.Keys) {
        $cve = $null
        foreach ($line in $messages[$id]) {
            if ($line -ceq '復旧  取得元の失敗: RDS の修正版') { $resolved = $true }
            # 重大の知らせの見出しは「理由  CVE」、重要のまとめの1件は「CVE  理由」。
            if ($line -cmatch '^(?:[^A-Z]*  )?(CVE-[0-9]+-[0-9]+)(?:  .*)?$' -or $line -cmatch '  (CVE-[0-9]+-[0-9]+)$') { $cve = $Matches[1] }
            if (-not $line.StartsWith('RDS で直った版')) { continue }
            $lined.Add([string]$cve)
            Assert-CWTrue ([bool]$cve) ('(5) RDS の行の前に、CVE の見出しがある: ' + $line)
            if ($own.ContainsKey($cve)) {
                $listed++
                Assert-CWEqual (Join-TestVersions $own[$cve]) (Read-TestVersionsLine $line) ('(5) ' + $cve + ' の直った版: ' + $line)
            }
            else { Assert-CWTrue ($line.Contains('まだ無い')) ('(5) ' + $cve + ' は、一覧に無い: ' + $line) }
            Write-Output ('  ' + $cve + '  ' + $line)
        }
    }
    # 行があるはずの出来事: AWS のページに載っているか、Oracle の記録に MySQL Server の行がある CVE。
    $oracle = (Read-TestSite $second 'OracleMySQL')['Records']
    $expected = [Collections.Generic.List[string]]::new()
    $without = [Collections.Generic.List[string]]::new()
    foreach ($event in (Get-CWItems (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $second.JudgementId + '.json'))).Value['Events'])) {
        $cve = [string]$event['Key']
        $server = $false
        foreach ($row in $oracle[$cve]['Rows']) { if ([string]$row['Item'] -ceq 'MySQL Server') { $server = $true } }
        if ($own.ContainsKey($cve) -or $server) { $expected.Add($cve) } else { $without.Add($cve) }
    }
    $expected.Sort([StringComparer]::Ordinal)
    $lined.Sort([StringComparer]::Ordinal)
    Assert-CWEqual ($expected.ToArray() -join '、') ($lined.ToArray() -join '、') '(5) RDS の行は、書くはずの出来事のすべてに、1つずつある。'
    Write-Output ('RDS の行を書かない出来事（MySQL Server の行が無い）: ' + ($without.ToArray() -join '、'))
    Assert-CWTrue ($listed -gt 0) '(5) 版の載った知らせがある。'
    Assert-CWTrue $resolved '(5) RDS の修正版の失敗の、復旧を知らせる。'
    Write-Output ('確かめた: (5) 出来事 ' + $second.Events + ' 件のうち、版の載ったもの ' + $listed + ' 件')

    $third = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $receive -Echo
    Assert-CWTrue (-not $third.Judged) '(6) 続けて収集すると、判定し直さない。'
    Assert-CWEqual 'Same' ((Read-TestSite $third 'RdsMySQL')['Result']) '(6) AWS のページは、変わっていない。'
    Write-Output '確かめた: (6) 続けての収集'
}
Write-Output ('合格 Test-RealRds（PowerShell ' + $PSVersionTable.PSVersion + '）: 動かした部分は ' + $Part)
