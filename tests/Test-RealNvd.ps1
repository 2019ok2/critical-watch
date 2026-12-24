#Requires -Version 5.1
# 実際の NVD でのテスト（docs/design.md 7.1 の「NVD のページの読み方」、11章の「実際の取得元でのテスト」）。
# 実際の NVD から、過去 Days 日の変更分を、収集のコード（Invoke-CWCollection。取得元は NVD だけ）で
# 取り、次の3つを確かめる。
#   (1) NVD の調査が、「最後まで読めた」で終わる。
#   (2) 取りこぼしが無い。収集が終わった後で、テストが、同じ期間を自分で取り直す（前から読み、
#       総件数が最後まで変わらなかった回だけを使う）。そこにある CVE は、すべて、収集が受け取った
#       応答にある。確かめるのは、収集が応答を受け取ったところまで。応答の中身の読み取りは、
#       このテストでは確かめない。
#   (3) 収集にだけある CVE は、どれも、収集が読んだ後に更新されて、期間から出たもの。期間の
#       終わりより後の変更分を取って、確かめる。
# 収集に渡す通信の部品は、実際の通信の部品（Invoke-CWHttpGet）を呼び、受け取った応答の CVE の ID と
# 総件数を控えるだけで、応答は変えない。偽の取得元も、手で作ったデータも使わない。
# 実際の NVD に、PowerShell 7 で約20分、Windows PowerShell 5.1 で約40分つなぐので、手で動かす。
#   動かし方: tests\Test-RealNvd.ps1 -Online [-WaitMinute 10] [-Days 120]
# WaitMinute: 毎時その分になるまで待ってから始める。NVD は、毎時16〜20分ごろに記録をまとめて
#             更新するので、それをまたいで取るため。
# Days:       試すときに、範囲を短くする。収集の決まり（120日）を、この回だけ変える。
# Online が無いとき（オフラインの全テストから呼ばれたとき）は、省いたことを表示して終わる。
param([switch]$Online, [ValidateRange(-1, 59)][int]$WaitMinute = -1, [ValidateRange(1, 120)][int]$Days = 120)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealNvd（実際の NVD に長くつなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')

# 個別に入れたソフトとして想定する、よく使われるソフト。
$softwareNames = @('Apache Tomcat', 'Apache HTTP Server', 'Jenkins', 'GitLab', 'Grafana', 'Redis', 'Docker', 'Elasticsearch', 'OpenSSL', 'WordPress', 'Log4j', 'Log4j2')
# NVD への要求の間に空ける秒数（収集と同じ。API キーが無いときの制限は、30秒に5回）。
$waitSeconds = 6.5
$headPattern = [regex]::new('^\{"resultsPerPage":([0-9]+),"startIndex":([0-9]+),"totalResults":([0-9]+),')
$idPattern = [regex]::new('\{"cve":\{"id":"(CVE-[0-9]{4}-[0-9]+)"')
$timeFormat = 'HH:mm:ss'
# 収集が受け取った応答にあった CVE の ID と、要求ごとの位置、件数、総件数。
$script:seen = [Collections.Generic.HashSet[string]]::new()
$script:requests = [Collections.Generic.List[object]]::new()
$script:lastRequest = [DateTimeOffset]::MinValue

function Read-NvdResponse {
    # 応答の文から、返った件数、位置、総件数、CVE の ID を読む。形が想定と違えば、テストを止める。
    param([Parameter(Mandatory = $true)][string]$Text)
    $head = $headPattern.Match($Text)
    if (-not $head.Success) { throw 'NVD の応答の先頭が、テストの想定した形ではありません。' }
    $ids = [Collections.Generic.List[string]]::new()
    foreach ($found in $idPattern.Matches($Text)) { $ids.Add($found.Groups[1].Value) }
    $count = [int]$head.Groups[1].Value
    if ($ids.Count -ne $count) { throw ('NVD の応答から読んだ ID の数（' + $ids.Count + '）が、応答に書いてある件数（' + $count + '）と違います。') }
    return [pscustomobject]@{ Count = $count; Start = [int]$head.Groups[2].Value; Total = [int]$head.Groups[3].Value; Ids = $ids }
}

function Read-NvdWindow {
    # テストが自分で、Start から End までに変更された CVE の ID を、前から最後まで取る。要求の間は
    # 空ける。前から読むので、途中で総件数が変わると、読み飛ばす恐れがある。総件数が最後まで
    # 変わらず、ID の数が総件数と合った回だけを使い、そうでなければ、取り直す（3回まで）。
    # 返すもの: Ids、Total、Requests = 使った回の要求の数。
    param([Parameter(Mandatory = $true)][DateTimeOffset]$Start, [Parameter(Mandatory = $true)][DateTimeOffset]$End, [Parameter(Mandatory = $true)][string]$What)
    for ($try = 1; $try -le 3; $try++) {
        $ids = [Collections.Generic.HashSet[string]]::new()
        $index = 0
        $first = -1
        $stable = $true
        $count = 0
        do {
            $since = ([DateTimeOffset]::UtcNow - $script:lastRequest).TotalSeconds
            if ($since -lt $waitSeconds) { Start-Sleep -Milliseconds ([int](($waitSeconds - $since) * 1000)) }
            $script:lastRequest = [DateTimeOffset]::UtcNow
            $response = Invoke-CWHttpGet -Url (Get-CWNvdUrl -Start $Start -End $End -StartIndex $index)
            $page = Read-NvdResponse ([string]$response['Text'])
            $count++
            if ($page.Start -ne $index) { throw ('NVD が、' + $index + ' 件目からのページとして、' + $page.Start + ' 件目からのページを返しました。') }
            if ($first -lt 0) { $first = $page.Total }
            elseif ($page.Total -ne $first) { $stable = $false }
            foreach ($id in $page.Ids) { [void]$ids.Add($id) }
            $index += $page.Count
        } while ($stable -and $page.Count -gt 0 -and $index -lt $page.Total)
        if ($stable -and $ids.Count -eq $first) { return [pscustomobject]@{ Ids = $ids; Total = $first; Requests = $count } }
        Write-Host ($What + 'の ' + $try + ' 回目は、使わない。総件数が途中で変わったか、ID の数が総件数と合わなかった')
    }
    throw ($What + 'が、3回とも、NVD の更新に重なりました。確かめられませんでした。')
}

# 収集に渡す通信の部品。実際の通信の部品を呼び、応答をそのまま返す。受け取った応答の CVE の ID と
# 総件数を、控えるだけ。
$fetch = {
    param($Request)
    $arguments = @{ Url = [string]$Request['Url']; LimitSeconds = [double]$Request['LimitSeconds']; KeepGzip = [bool]$Request['KeepGzip'] }
    if ($Request['IfModifiedSince']) { $arguments['IfModifiedSince'] = [string]$Request['IfModifiedSince'] }
    if ($Request['IfNoneMatch']) { $arguments['IfNoneMatch'] = [string]$Request['IfNoneMatch'] }
    $script:lastRequest = [DateTimeOffset]::UtcNow
    $response = Invoke-CWHttpGet @arguments
    $page = Read-NvdResponse ([string]$response['Text'])
    $again = 0
    foreach ($id in $page.Ids) { if (-not $script:seen.Add($id)) { $again++ } }
    $script:requests.Add([pscustomobject]@{ At = $script:lastRequest; Start = $page.Start; Count = $page.Count; Total = $page.Total; Again = $again })
    $response
}

if ($WaitMinute -ge 0) {
    $clock = [DateTimeOffset]::UtcNow.ToString($timeFormat)
    Write-Output ('毎時 ' + $WaitMinute + ' 分になるまで待つ（いまは、世界時の ' + $clock + '）')
    while ([DateTimeOffset]::UtcNow.Minute -ne $WaitMinute) { Start-Sleep -Seconds 1 }
}
# 試すときは、範囲を短くできる。収集の決まり（120日）を、この回だけ変える。
if ($Days -ne 120) { $script:CWNvdWindowDays = $Days }

$root = New-CWTestFolder 'real-nvd'
$data = Join-Path $root 'data'
[void][IO.Directory]::CreateDirectory($data)
$settingsPath = Join-Path $root 'settings.json'
$software = [Collections.Generic.List[object]]::new()
foreach ($name in $softwareNames) { $software.Add([ordered]@{ Name = $name; Except = @() }) }
Write-CWNewFile -Path $settingsPath -Text (ConvertTo-CWJson ([ordered]@{
            Products = @(); Software = $software.ToArray()
            ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
        }))
$clock = [DateTimeOffset]::UtcNow.ToString($timeFormat)
Write-Output ('実際の NVD から、過去 ' + $Days + ' 日の変更分を、収集のコードで取る（世界時の ' + $clock + ' に開始。記録の場所: ' + $root + '）')

# 収集（取得元は NVD だけ）。
$result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'NVD' -Fetch $fetch -Echo
$step = $null
foreach ($entry in $result.Steps) { if ([string]$entry.Kind -ceq 'NVD') { $step = $entry } }
Assert-CWTrue ($null -ne $step) '収集が、NVD の調査を行った。'
$site = (Read-CWJsonFile -Path (Join-Path (Get-CWSiteFolder $data 'NVD') ([string]$step.RunId + '.json'))).Value
$outcome = [string]$site['Result']
$failure = '無い'
if (Test-CWKey $site 'Failure') { $failure = [string]$site['Failure'] }

# 収集の要求のまとめ。総件数が途中で変わっていれば、NVD の更新をまたいでいる。
$changes = 0
$again = 0
for ($i = 0; $i -lt $script:requests.Count; $i++) {
    $again += $script:requests[$i].Again
    if ($i -gt 0 -and $script:requests[$i].Total -ne $script:requests[$i - 1].Total) { $changes++ }
}
$firstTotal = -1
$lastTotal = -1
if ($script:requests.Count -gt 0) { $firstTotal = $script:requests[0].Total; $lastTotal = $script:requests[$script:requests.Count - 1].Total }
$clock = [DateTimeOffset]::UtcNow.ToString($timeFormat)
Write-Output ('収集の要求 ' + $script:requests.Count + ' 回（世界時の ' + $clock + ' まで）。総件数は、最初 ' + $firstTotal + '、最後 ' + $lastTotal + '、途中で変わった回数 ' + $changes + '。受け取った CVE ' + $script:seen.Count + ' 件（重ねて返った ' + $again + ' 件）')
if ($changes -eq 0) { Write-Output '注意: 収集の間に、総件数が変わらなかった。NVD の更新を、またいでいない' }

# (1) 最後まで読めた。
Assert-CWEqual 'Complete' $outcome ('NVD の調査が、最後まで読めた。総件数が途中で変わった回数 ' + $changes + '。失敗の理由: ' + $failure)

# (2) 取りこぼしが無い。テストが、同じ期間を自分で取り直す（総件数が変わらなかった回だけを使う）。
$start = ConvertFrom-CWTimeText ([string]$site['Start'])
$end = ConvertFrom-CWTimeText ([string]$site['End'])
$reference = Read-NvdWindow -Start $start -End $end -What '確かめ用の取り直し'
$missing = [Collections.Generic.List[string]]::new()
foreach ($id in $reference.Ids) { if (-not $script:seen.Contains($id)) { $missing.Add($id) } }
$shown = ($missing | Select-Object -First 10) -join '、'
Write-Output ('確かめ用の取り直し: 要求 ' + $reference.Requests + ' 回、いま期間にある CVE ' + $reference.Total + ' 件')
Assert-CWEqual 0 $missing.Count ('取りこぼしが無い。いま期間にある CVE は、すべて、収集が受け取った応答にある。無かったもの: ' + $shown)

# (3) 収集にだけある CVE は、読んだ後に更新されて、期間から出たもの。
$extra = [Collections.Generic.List[string]]::new()
foreach ($id in $script:seen) { if (-not $reference.Ids.Contains($id)) { $extra.Add($id) } }
$unexplained = [Collections.Generic.List[string]]::new()
if ($extra.Count -gt 0) {
    $later = Read-NvdWindow -Start $end -End ([DateTimeOffset]::UtcNow) -What '期間の終わりより後の変更分の読み取り'
    foreach ($id in $extra) { if (-not $later.Ids.Contains($id)) { $unexplained.Add($id) } }
}
$shown = ($unexplained | Select-Object -First 10) -join '、'
Assert-CWEqual 0 $unexplained.Count ('収集にだけある CVE は、読んだ後に更新されて、期間から出たものだけ。説明のつかないもの: ' + $shown)

Write-Output ('合格 Test-RealNvd（PowerShell ' + $PSVersionTable.PSVersion + '）: 過去 ' + $Days + ' 日、収集の要求 ' + $script:requests.Count + ' 回、総件数の変化 ' + $changes + ' 回、取りこぼし 0 件、収集にだけある CVE ' + $extra.Count + ' 件（どれも、期間から出たもの）')
