#Requires -Version 5.1
# NVD のスコアの調査の、実際の NVD でのテスト（docs/design.md 7.1 の「NVD のスコア」）。約260 MB を受け取るので、時間がかかる。
# WithSoftware を付けると、個別に入れたソフトを1つ加えて動かす。NVD の調査と、スコアの調査が、1回の取得を分け合うことを確かめる。
#   (1) 初めの回: 3時間前の時計で、年ごとのファイルのすべてと、その後の変更を取り、最後まで読める。年が明けて、今の年のファイルが
#       まだ無い間（404）は、前の年の11月1日からの変更を取る。
#   (2) 続けて動かすと、間が空いていないので、NVD に何も要求しない。
#   (3) 2回目: 今の時計で、その3時間の変更だけを取る。
#   (4) 重ねた値が、テストが JSON として読んだもの（2002年と2003年のファイルと、NVD が別に配っている、直近8日の変更の
#       ファイル）と、すべての CVE で同じ。変更のファイルが作られた後の変更は、テストが NVD に聞いて、JSON として読む。悪用の状況が
#       書かれた CVSS 4.0 の採点は、基本値で決めている。NVD が、同じ基本の指標のほかの CVE に付けた値と比べる。kernel の CVE の、
#       直したファイルの名前も、同じように比べる。
#   (5) NVD につながらない回は、「取得できず」で終わり、前の値と、続きの位置が残る。
# 取った記録は、ほかのテストが使う（tests\RealCount.ps1 の Copy-TestNvd）。
#   動かし方: tests\Test-RealNvdScore.ps1 -Online [-WithSoftware]
param([switch]$Online, [switch]$WithSoftware)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealNvdScore（実際の NVD につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
. (Join-Path $PSScriptRoot 'RealCount.ps1')
. (Join-Path $PSScriptRoot 'NvdAnswer.ps1')

$root = New-CWTestFolder 'real-nvd-score'
$data = Join-Path $root 'data'
Write-Output ('記録の場所: ' + $root)
$settingsPath = Join-Path $root 'settings.json'
$product = [ordered]@{ Name = 'RHEL 8' }
$software = @()
$source = @{ Source = 'NVDScore' }
# 取得元は、1つしか選べない。2つの調査を動かすので、すべての取得元につなぐ。製品は、取得元が小さい MySQL にする。
if ($WithSoftware) { $product = [ordered]@{ Name = 'MySQL'; Version = '8.4.13' }; $software = @([ordered]@{ Name = 'Apache Tomcat'; Version = '9.0.113' }); $source = @{} }
Write-CWNewFile -Path $settingsPath -Text (ConvertTo-CWJson ([ordered]@{
            Products = @($product); Software = $software
            ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
        }))
$script:asked = [Collections.Generic.List[string]]::new()
$script:kept = @{}
# NVD が、まだ無い（404）と答えた年。
$script:absent = 0
$script:cut = $false
$fetch = {
    param($Request)
    $url = [string]$Request['Url']
    if ($url.Contains('nvd.nist.gov/')) { $script:asked.Add($url) }
    if ($script:cut) { $url = 'https://127.0.0.1:9/none' }
    try { $response = Invoke-CWHttpGet -Url $url -LimitSeconds ([double]$Request['LimitSeconds']) -KeepGzip:([bool]$Request['KeepGzip']) -Packed:([bool]$Request['Packed']) }
    catch {
        if ([string]$_.Exception.GetBaseException().Data['CWAnswered'] -clike 'HTTP 404*' -and $url -cmatch '-([0-9]{4})\.json\.gz$') { $script:absent = [int]$Matches[1] }
        throw
    }
    if ($url -cmatch '-(2002|2003)\.json\.gz$') { $script:kept[$Matches[1]] = $response['Bytes'] }
    $response
}
$script:shift = [TimeSpan]::FromHours(-3)
$clock = { [DateTimeOffset]::UtcNow + $script:shift }

function Invoke-TestScore {
    # 1回収集し、その調査の記録（調査をしなかった回は $null）を返す。
    $script:asked.Clear()
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath @source -Fetch $fetch -Clock $clock -Echo
    foreach ($step in (Get-CWItems (Read-CWJsonFile -Path $result.Path).Value['Steps'])) {
        if ([string]$step['Kind'] -ceq 'NVDScore') { return (Read-CWJsonFile -Path (Join-Path $data ('sites\NVDScore\' + $step['RunId'] + '.json'))).Value }
    }
    return $null
}

function Get-TestScore($Cve) {
    # JSON として読んだ CVE の、いちばん高いスコア（無ければ空。比べられなければ「?」）。CVSS 2.0 は、ほかの方式が無いときだけ使う。
    if ($Cve['vulnStatus'] -ceq 'Rejected') { return '' }
    $best = @{ Old = -1.0; New = -1.0 }
    foreach ($name in @($Cve['metrics'].Keys)) {
        if ($name -cnotlike 'cvssMetric*') { continue }
        foreach ($metric in $Cve['metrics'][$name]) {
            $kind = 'New'
            if ($name -ceq 'cvssMetricV2') { $kind = 'Old' }
            $base = Get-TestBase $metric['cvssData']
            if ($base -lt 0) { return '?' }
            if ($base -gt [double]$metric['cvssData']['baseScore']) { $script:raised++ }
            $best[$kind] = [Math]::Max($best[$kind], $base)
        }
    }
    $top = $best['New']
    if ($top -lt 0) { $top = $best['Old'] }
    if ($top -lt 0) { return '' }
    return $top.ToString('0.0', [Globalization.CultureInfo]::InvariantCulture)
}

function Get-TestFiles($Cve) {
    # JSON として読んだ CVE の、kernel の直したファイルの名前（無ければ空）。
    $names = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
    foreach ($entry in $Cve['affected']) {
        foreach ($item in $entry['affectedData']) { if ($item['vendor'] -ceq 'Linux' -and $item['product'] -ceq 'Linux') { foreach ($name in $item['programFiles']) { [void]$names.Add($name) } } }
    }
    return ($names -join ' ')
}

function Get-TestTold([string]$Key) {
    # 収集の記録の、スコアと、直したファイルの名前。
    $parts = @('', '')
    if ($scores.ContainsKey($Key)) { $parts[0] = $scores[$Key].Split(' ')[0] }
    if ($files.ContainsKey($Key)) { $parts[1] = $files[$Key] }
    return ($parts -join '|')
}

function Read-TestChanges([DateTimeOffset]$From, [DateTimeOffset]$To) {
    # From から To までに変わった CVE を、NVD に聞いて、JSON として読む。一覧が縮んでも読み飛ばさないように、後ろのページから読む。
    $start = $From.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture)
    $first = Get-TestNvdAnswer -Url (Get-CWNvdUrl -Start $From -End $To -StartIndex 0) -From $start
    for ($index = 2000 * [int][Math]::Floor([Math]::Max(0, $first.Total - 1) / 2000); $index -ge 0; $index -= 2000) {
        $page = $first
        if ($first.Total -gt 2000) { $page = Get-TestNvdAnswer -Url (Get-CWNvdUrl -Start $From -End $To -StartIndex $index) -From $start }
        foreach ($item in (ConvertFrom-CWJson -Text $page.Text)['vulnerabilities']) { $item['cve'] }
    }
}

function Read-TestFeed([byte[]]$Bytes) { return (ConvertFrom-CWJson -Text ([Text.Encoding]::UTF8.GetString((Expand-CWHttpGzip $Bytes)))) }

$watch = [Diagnostics.Stopwatch]::StartNew()
# 収集の時計の年。年が明けてから3時間は、前の年になる。
$year = ([DateTimeOffset]::UtcNow + $script:shift).UtcDateTime.Year
$whole = Invoke-TestScore
$reason = [string]$whole['Failure']
Assert-CWEqual 'Complete' $whole['Result'] ('(1) 最後まで読めた。' + $reason)
Assert-CWTrue ([bool]$whole['Whole'] -and [string]$whole['Base'] -ceq [string]$whole['RunId']) '(1) すべての CVE の記録。'
$feeds = @($script:asked | Where-Object { $_ -clike '*.json.gz' }).Count
Assert-CWEqual ($year - 2001) $feeds '(1) 2002年から今の年までのファイルを、1回ずつ取った。'
if ($script:absent -ne 0) {
    Assert-CWEqual $year $script:absent '(1) まだ無いファイルは、今の年のものだけ。'
    Assert-CWEqual ([string]($year - 1) + '-11-01T00:00:00') ([string]$whole['Start']).Substring(0, 19) '(1) 今の年のファイルが無い間は、前の年の11月1日からの変更を取る。'
    Write-Output ('確かめた: (1) ' + $year + '年のファイルは、まだ無い。前の年の11月1日からの変更を取った')
}
if ($WithSoftware) {
    $named = (Read-CWJsonFile -Path @(Get-ChildItem -LiteralPath (Join-Path $data 'sites\NVD') -Filter '*.json' -File)[0].FullName).Value
    $hits = $named['Records'].Count
    Assert-CWTrue ([string]$named['Result'] -ceq 'Complete' -and $hits -gt 300 -and [string]$named['Position'] -ceq [string]$whole['Position']) ('(1) 同じ取得で、NVD の調査も、最後まで読めた。名前に当たった CVE ' + $hits + ' 件')
    Write-Output ('確かめた: (1) NVD の調査とスコアの調査が、1回の取得を分け合った。名前に当たった CVE ' + $hits + ' 件')
}
$total = $whole['Count']
$memory = [int]([Diagnostics.Process]::GetCurrentProcess().PeakWorkingSet64 / 1MB)
Write-Output ('確かめた: (1) スコアのある CVE ' + $total + ' 件。' + [int]$watch.Elapsed.TotalSeconds + ' 秒、API の要求 ' + ($script:asked.Count - $feeds) + ' 回、使ったメモリーの最大（MB）' + $memory)

Assert-CWTrue ($null -eq (Invoke-TestScore)) '(2) 続けて動かした回は、調査をしない。'
Assert-CWEqual 0 $script:asked.Count '(2) NVD への要求も、しない。'
Write-Output '確かめた: (2) 続けて動かすと、取らない'

$script:shift = [TimeSpan]::Zero
$next = Invoke-TestScore
$reason = [string]$next['Failure']
Assert-CWEqual 'Complete' $next['Result'] ('(3) 最後まで読めた。' + $reason)
Assert-CWTrue (-not $next['Whole'] -and [string]$next['Base'] -ceq [string]$whole['RunId'] -and [string]$next['Start'] -ceq [string]$whole['Position']) '(3) 前の続きから、変更分だけを取った。'
Assert-CWEqual 0 @($script:asked | Where-Object { $_ -clike '*.json.gz' }).Count '(3) ファイルは、取らない。'
$total = $next['Count']
Write-Output ('確かめた: (3) 変更分 ' + $total + ' 件')

$table = Read-CWNvdScoreTable -DataDirectory $data -Id $next['RunId']
$scores = $table.Scores
$files = $table.Files
$expected = @{}
$named = 0
$script:raised = 0
$modified = (Invoke-CWHttpGet -Url 'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz' -Packed)['Bytes']
Add-TestBases ([Text.Encoding]::UTF8.GetString((Expand-CWHttpGzip $modified)))
foreach ($name in @('2002', '2003')) { foreach ($item in (Read-TestFeed $script:kept[$name])['vulnerabilities']) { $expected[[string]$item['cve']['id']] = (Get-TestScore $item['cve']) + '|' + (Get-TestFiles $item['cve']) } }
$recent = Read-TestFeed $modified
$end = ConvertFrom-CWTimeText ([string]$next['End'])
$used = 0
foreach ($item in $recent['vulnerabilities']) {
    if ((ConvertFrom-CWTimeText ([string]$item['cve']['lastModified'])) -gt $end) { continue }
    $own = Get-TestFiles $item['cve']
    if ($own) { $named++ }
    $expected[[string]$item['cve']['id']] = (Get-TestScore $item['cve']) + '|' + $own
    $used++
}
Assert-CWTrue ($used -gt 1000) '(4) 直近8日の変更がある（確かめが、意味を持つ）。'
# 変更のファイルが作られた後の変更。作られた時刻は、米国東部時間で、世界時として読むと、4〜5時間早くなる。
$late = 0
foreach ($cve in (Read-TestChanges (ConvertFrom-CWTimeText ([string]$recent['timestamp'])) $end)) {
    $expected[[string]$cve['id']] = (Get-TestScore $cve) + '|' + (Get-TestFiles $cve)
    $late++
}
Assert-CWTrue ($named -gt 0 -and $files.Count -gt 15000) ('(4) 直したファイルの名前のある CVE が、直近8日の変更にある: ' + $named + ' 件。すべてで ' + $files.Count + ' 件')
$different = [Collections.Generic.List[string]]::new()
$unsure = 0
foreach ($key in $expected.Keys) {
    if ($expected[$key].StartsWith('?')) { $unsure++; continue }
    if ((Get-TestTold $key) -cne $expected[$key]) { $different.Add($key) }
}
if ($different.Count -gt 0) {
    # 調査の後に、また変わったものは、調査のときの中身を、もう聞けないので、比べられない。
    $after = [string[]]@(foreach ($cve in (Read-TestChanges $end ([DateTimeOffset]::UtcNow))) { [string]$cve['id'] })
    foreach ($key in $different.ToArray()) { if ($after -ccontains $key) { Write-Output ('  比べられない（調査の後に、また変わった）: ' + $key); [void]$different.Remove($key) } }
}
$shown = @(foreach ($key in ($different | Select-Object -First 5)) { $key + '（収集 ' + (Get-TestTold $key) + '、テスト ' + $expected[$key] + '）' }) -join '、'
Assert-CWEqual 0 $different.Count ('(4) 重ねた値が、テストが JSON として読んだものと同じ。違うもの: ' + $shown)
Assert-CWTrue ($script:raised -gt 100) '(4) 基本値が、NVD の値より高い CVSS 4.0 の採点がある（確かめが、意味を持つ）。'
Write-Output ('確かめた: (4) ' + ($expected.Count - $unsure) + ' 件（うち、直近8日の変更 ' + $used + ' 件。名前のあるもの ' + $named + ' 件）のスコアと、直したファイルの名前が同じ。変更のファイルが作られた後の変更 ' + $late + ' 件も比べた。基本値が NVD の値より高い採点 ' + $script:raised + ' 件。同じ基本の指標の採点が無く、比べられないもの ' + $unsure + ' 件')

$script:cut = $true
$script:shift = [TimeSpan]::FromHours(2)
$failed = Invoke-TestScore
Assert-CWEqual 'Failed' $failed['Result'] '(5) つながらなければ、取得できず。'
Assert-CWEqual ([string]$next['Position'] + '|' + $next['Base']) ([string]$failed['Position'] + '|' + $failed['Base']) '(5) 続きの位置と、初めの回の記録は、前のまま。'
$left = Read-CWNvdScoreTable -DataDirectory $data -Id $failed['RunId']
Assert-CWEqual ([string]$scores.Count + '|' + $files.Count) ([string]$left.Scores.Count + '|' + $left.Files.Count) '(5) 前の値が残る。'
Write-Output '確かめた: (5) つながらない回'
Write-Output ('合格 Test-RealNvdScore（PowerShell ' + $PSVersionTable.PSVersion + '）')
