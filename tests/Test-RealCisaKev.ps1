#Requires -Version 5.1
# 実際の CISA KEV でのテスト（docs/design.md 7.1、11章の「実際の取得元でのテスト」）。
# 悪用が確認された脆弱性の一覧を、収集のコード（Invoke-CWCollection。取得元は CISA KEV だけ）で取り、
# 次を確かめる。
#   (1) CISA の公式サイトから取る。
#   (2) 調査の記録が、テストが自分で公式サイトから取って読んだ一覧と、件数、CVE、掲載日、開発元と
#       製品名のすべてで同じ。写しから取ると、写しが遅れている間、ここで違いが出る。
#   (3) 続けてもう一度収集すると、本文を受け取らずに「変わっていない」で終わる。
#   (4) 翌日の最初の収集（収集の時計だけを1日進める）は、本文を受け取り直す。内容が同じなら、
#       「変わっていない」で終わる。
#   (5) 個別に入れたソフトの名前（Log4j、Git）で判定すると、監視の開始に載る CVE が、テストが一覧から
#       正規表現で数えたものと同じ。KEV が「Log4j2」と書く CVE-2021-44228 に、Log4j が当たる。
# 収集に渡す通信の部品は、実際の通信の部品（Invoke-CWHttpGet）を呼び、要求と応答を控えるだけで、
# 応答は変えない。CISA への要求は、合わせて5回（一覧が途中で更新されたときは、取り直すので10回）。
#   動かし方: tests\Test-RealCisaKev.ps1 -Online
param([switch]$Online)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealCisaKev（実際の CISA につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')

$script:official = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
# 収集が送った要求。@{ Url; Status; Length = 本文の文字数 }。
$script:asked = [Collections.Generic.List[object]]::new()
$fetch = {
    param($Request)
    $arguments = @{ Url = [string]$Request['Url']; LimitSeconds = [double]$Request['LimitSeconds']; KeepGzip = [bool]$Request['KeepGzip']; Packed = [bool]$Request['Packed'] }
    if ($Request['IfModifiedSince']) { $arguments['IfModifiedSince'] = [string]$Request['IfModifiedSince'] }
    if ($Request['IfNoneMatch']) { $arguments['IfNoneMatch'] = [string]$Request['IfNoneMatch'] }
    $response = Invoke-CWHttpGet @arguments
    $length = 0
    if ([int]$response['Status'] -ne 304) { $length = ([string]$response['Text']).Length }
    $script:asked.Add([ordered]@{ Url = [string]$Request['Url']; Status = [int]$response['Status']; Length = $length })
    $response
}

function Read-TestCatalog {
    # 公式サイトの一覧を、収集のコードを通さずに取って読む。CVE -> 掲載日と、開発元と製品名。
    $client = New-Object Net.WebClient
    $client.Encoding = [Text.Encoding]::UTF8
    $client.Headers.Add('User-Agent', 'CriticalWatch')
    try { $text = $client.DownloadString($script:official) } finally { $client.Dispose() }
    $catalog = $text | ConvertFrom-Json
    $items = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($item in $catalog.vulnerabilities) { $items.Add([string]$item.cveID, [string]$item.dateAdded + ' ' + ([string]$item.vendorProject + ' ' + ([string]$item.product).Trim()).Trim()) }
    return [ordered]@{ Released = [string]$catalog.dateReleased; Count = [int]$catalog.count; Items = $items }
}

function Read-TestSite($Result) {
    # 収集が行った CISA KEV の調査の記録。
    $id = $null
    foreach ($entry in $Result.Steps) { if ([string]$entry.Kind -ceq 'CISAKEV') { $id = [string]$entry.RunId } }
    Assert-CWTrue ([bool]$id) '収集が、CISA KEV の調査を行った。'
    return (Read-CWJsonFile -Path (Join-Path (Get-CWSiteFolder $data 'CISAKEV') ($id + '.json'))).Value
}

$settingsData = [ordered]@{
    Products = @([ordered]@{ Name = 'RHEL 8'; Except = @() }); Software = @()
    ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
}
# 収集とテストの間に、CISA が一覧を更新することがある。前と後の一覧が同じ版だったときだけ、比べる。
for ($try = 1; $try -le 2; $try++) {
    $root = New-CWTestFolder 'real-kev'
    $data = Join-Path $root 'data'
    $settingsPath = Join-Path $root 'settings.json'
    Write-CWNewFile -Path $settingsPath -Text (ConvertTo-CWJson $settingsData)
    Write-Output ('実際の CISA KEV を、収集のコードで取る（記録の場所: ' + $root + '）')
    $script:asked.Clear()
    $own = Read-TestCatalog
    $first = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'CISAKEV' -Fetch $fetch -Echo
    $again = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'CISAKEV' -Fetch $fetch -Echo
    $tomorrow = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'CISAKEV' -Fetch $fetch -Clock { [DateTimeOffset]::UtcNow.AddDays(1) } -Echo
    # (5) の収集。記録を分ける。
    $namedData = Join-Path $root 'named'
    $namedPath = Join-Path $root 'named.json'
    $namedSettings = [ordered]@{
        Products = @(); Software = @([ordered]@{ Name = 'Log4j'; Except = @() }, [ordered]@{ Name = 'Git'; Except = @() })
        ScoreChange = $settingsData.ScoreChange
    }
    Write-CWNewFile -Path $namedPath -Text (ConvertTo-CWJson $namedSettings)
    $named = Invoke-CWCollection -DataDirectory $namedData -SettingsPath $namedPath -Source 'CISAKEV' -Fetch $fetch -Echo
    if ((Read-TestCatalog).Released -ceq $own.Released) { break }
    Assert-CWTrue ($try -lt 2) 'テストの間に、CISA が一覧を2回続けて更新した。時間を置いて、もう一度動かす。'
    Write-Output 'テストの間に、CISA が一覧を更新したので、取り直す'
}
Write-Output ('テストが公式サイトから読んだ一覧: ' + $own.Items.Count + ' 件（' + $own.Released + ' の版）')
Assert-CWEqual $own.Count $own.Items.Count 'テストが読んだ件数が、一覧に書いてある件数と同じ。'

# (1) 読み先と、(2) 中身。違いを先に数え、読み先が違うときも、何件足りないかを示す。
$site = Read-TestSite $first
$different = [Collections.Generic.List[string]]::new()
foreach ($cve in $own.Items.Keys) {
    if (-not (Test-CWKey $site['Records'] $cve)) { $different.Add($cve + ' が無い'); continue }
    $record = $site['Records'][$cve]
    $text = [string]$record['KevAdded'] + ' ' + [string](Get-CWItems $record['Rows'])[0]['Name']
    if ($text -cne $own.Items[$cve]) { $different.Add($cve + ' が「' + $text + '」と「' + $own.Items[$cve] + '」') }
}
foreach ($cve in $site['Records'].Keys) { if (-not $own.Items.ContainsKey([string]$cve)) { $different.Add([string]$cve + ' が余分') } }
Assert-CWEqual 0 $different.Count ('(2) 調査の記録が、公式サイトの一覧と同じ。違うもの: ' + (($different | Select-Object -First 10) -join '、'))
Assert-CWEqual 'Complete' $site['Result'] '(2) 最後まで読めた。'
foreach ($entry in $script:asked) { Assert-CWEqual $script:official $entry.Url '(1) CISA の公式サイトから取る。' }
$total = $site['Records'].Count
Write-Output ('確かめた: (1) 公式サイトから取った。(2) ' + $total + ' 件の CVE、掲載日、開発元と製品名が、すべて同じ')

# (3) 続けての収集と、(4) 翌日の最初の収集。
Assert-CWEqual 4 $script:asked.Count '(3)(4)(5) 要求は、収集ごとに1回。'
$second = Read-TestSite $again
Assert-CWEqual 304 $script:asked[1].Status '(3) 変わっていないので、本文を受け取らない。'
Assert-CWEqual 'Same' $second['Result'] '(3) 続けて収集すると、「変わっていない」で終わる。'
Assert-CWEqual ([string]$site['RunId']) ([string]$second['Same']) '(3) 1回目の記録を指す。'
$third = Read-TestSite $tomorrow
Assert-CWEqual 200 $script:asked[2].Status '(4) 翌日の最初の収集は、本文を受け取り直す。'
Assert-CWEqual 'Same' $third['Result'] '(4) 受け取り直しても、内容が同じなら「変わっていない」で終わる。'
Assert-CWEqual ([string]$site['RunId']) ([string]$third['Same']) '(4) 翌日の収集も、1回目の記録を指す。'
Write-Output ('確かめた: (3) 続けての収集は、本文なし。(4) 翌日は、本文 ' + $script:asked[2].Length + ' 文字を受け取り直した')

# (5) 個別に入れたソフトの名前。テストは、語の区切りと、続く数字を、正規表現で書いて数える。
$judged = (Read-CWJsonFile -Path (Join-Path $namedData ('judgements\' + $named.JudgementId + '.json'))).Value
$expected = [Collections.Generic.List[string]]::new()
foreach ($cve in $own.Items.Keys) {
    if ($own.Items[$cve].Substring(11) -match '(?<![a-z0-9])(log4j|git)[0-9]*(?![a-z0-9])') { $expected.Add($cve) }
}
$told = [Collections.Generic.List[string]]::new()
foreach ($item in (Get-CWItems $judged['Start']['Items'])) { $told.Add([string]$item['Key']) }
$expected.Sort([StringComparer]::Ordinal)
$told.Sort([StringComparer]::Ordinal)
Assert-CWEqual ($expected.ToArray() -join '、') ($told.ToArray() -join '、') '(5) Log4j と Git で知らせる CVE が、一覧から数えたものと同じ。'
Assert-CWTrue ($told.Contains('CVE-2021-44228')) '(5) Log4j が、KEV の Log4j2（CVE-2021-44228）に当たる。'
$gitlab = 0
foreach ($cve in $own.Items.Keys) { if ($own.Items[$cve] -match 'gitlab') { $gitlab++; Assert-CWTrue (-not $told.Contains($cve)) ('(5) Git は GitLab に当たらない: ' + $cve) } }
Assert-CWTrue ($gitlab -gt 0) '(5) 一覧に、GitLab の CVE がある。'
Write-Output ('確かめた: (5) Log4j と Git に当たった ' + $told.Count + ' 件（' + ($told.ToArray() -join '、') + '）。GitLab の ' + $gitlab + ' 件には、当たらない')
Write-Output ('合格 Test-RealCisaKev（PowerShell ' + $PSVersionTable.PSVersion + '）')
# 試し
# 試し 2
# 試し 3
# 試し 4
