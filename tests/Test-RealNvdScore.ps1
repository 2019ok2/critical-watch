#Requires -Version 5.1
# NVD のスコアの調査の、実際の NVD でのテスト（docs/design.md 7.1 の「NVD のスコア」）。約260 MB を受け取るので、時間がかかる。
# WithSoftware を付けると、個別に入れたソフトを1つ加えて動かす。NVD の調査と、スコアの調査が、1回の取得を分け合うことを確かめる。
#   (1) 初めの回: 3時間前の時計で、年ごとのファイルのすべてと、その後の変更を取り、最後まで読める。
#   (2) 続けて動かすと、間が空いていないので、NVD に何も要求しない。
#   (3) 2回目: 今の時計で、その3時間の変更だけを取る。
#   (4) 重ねた値が、テストが JSON として読んだもの（2002年と2003年のファイルと、NVD が別に配っている、直近8日の変更の
#       ファイル）と、すべての CVE で同じ。違うものは、NVD に1件ずつ問い合わせて、今の値と比べる。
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
$script:cut = $false
$fetch = {
    param($Request)
    $url = [string]$Request['Url']
    if ($url.Contains('nvd.nist.gov/')) { $script:asked.Add($url) }
    if ($script:cut) { $url = 'https://127.0.0.1:9/none' }
    $response = Invoke-CWHttpGet -Url $url -LimitSeconds ([double]$Request['LimitSeconds']) -KeepGzip:([bool]$Request['KeepGzip']) -Packed:([bool]$Request['Packed'])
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
    # JSON として読んだ CVE の、いちばん高いスコア（無ければ空）。CVSS 2.0 は、ほかの方式が無いときだけ使う。
    if ($Cve['vulnStatus'] -ceq 'Rejected') { return '' }
    $best = @{ Old = -1.0; New = -1.0 }
    foreach ($name in @($Cve['metrics'].Keys)) {
        if ($name -cnotlike 'cvssMetric*') { continue }
        foreach ($metric in $Cve['metrics'][$name]) {
            $kind = 'New'
            if ($name -ceq 'cvssMetricV2') { $kind = 'Old' }
            $best[$kind] = [Math]::Max($best[$kind], [double]$metric['cvssData']['baseScore'])
        }
    }
    $top = $best['New']
    if ($top -lt 0) { $top = $best['Old'] }
    if ($top -lt 0) { return '' }
    return $top.ToString('0.0', [Globalization.CultureInfo]::InvariantCulture)
}

function Read-TestFeed([byte[]]$Bytes) { return (ConvertFrom-CWJson -Text ([Text.Encoding]::UTF8.GetString((Expand-CWHttpGzip $Bytes)))) }

$watch = [Diagnostics.Stopwatch]::StartNew()
$whole = Invoke-TestScore
$reason = [string]$whole['Failure']
Assert-CWEqual 'Complete' $whole['Result'] ('(1) 最後まで読めた。' + $reason)
Assert-CWTrue ([bool]$whole['Whole'] -and [string]$whole['Base'] -ceq [string]$whole['RunId']) '(1) すべての CVE の記録。'
$years = [DateTime]::UtcNow.Year - 2001
$feeds = @($script:asked | Where-Object { $_ -clike '*.json.gz' }).Count
Assert-CWEqual $years $feeds '(1) 2002年から今の年までのファイルを、1回ずつ取った。'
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

$scores = (Read-CWNvdScoreTable -DataDirectory $data -Id $next['RunId']).Scores
$expected = @{}
foreach ($year in @('2002', '2003')) { foreach ($item in (Read-TestFeed $script:kept[$year])['vulnerabilities']) { $expected[[string]$item['cve']['id']] = Get-TestScore $item['cve'] } }
$recent = Read-TestFeed (Invoke-CWHttpGet -Url 'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz' -Packed)['Bytes']
$end = ConvertFrom-CWTimeText ([string]$next['End'])
$used = 0
foreach ($item in $recent['vulnerabilities']) {
    if ((ConvertFrom-CWTimeText ([string]$item['cve']['lastModified'])) -gt $end) { continue }
    $expected[[string]$item['cve']['id']] = Get-TestScore $item['cve']
    $used++
}
Assert-CWTrue ($used -gt 1000) '(4) 直近8日の変更がある（確かめが、意味を持つ）。'
$different = [Collections.Generic.List[string]]::new()
foreach ($key in $expected.Keys) {
    $own = ''
    if ($scores.ContainsKey($key)) { $own = $scores[$key].Split(' ')[0] }
    if ($own -cne $expected[$key]) { $different.Add($key) }
}
Assert-CWTrue ($different.Count -le 40) ('(4) 違うものが、多すぎない: ' + $different.Count + ' 件')
foreach ($key in $different) {
    # 変更のファイルが作られた後に、また変わったもの。NVD の今の値と比べる。
    Start-Sleep -Milliseconds 6500
    $cve = (ConvertFrom-CWJson -Text (Invoke-CWHttpGet -Url ('https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=' + $key))['Text'])['vulnerabilities'][0]['cve']
    $own = ''
    if ($scores.ContainsKey($key)) { $own = $scores[$key].Split(' ')[0] }
    if ((ConvertFrom-CWTimeText ([string]$cve['lastModified'])) -gt $end) { Write-Output ('  比べられない（調査の後に、また変わった）: ' + $key); continue }
    Assert-CWEqual (Get-TestScore $cve) $own ('(4) NVD の今の値と同じ: ' + $key)
}
Write-Output ('確かめた: (4) ' + $expected.Count + ' 件（うち、直近8日の変更 ' + $used + ' 件）のスコアが同じ。1件ずつ問い合わせたもの ' + $different.Count + ' 件')

$script:cut = $true
$script:shift = [TimeSpan]::FromHours(2)
$failed = Invoke-TestScore
Assert-CWEqual 'Failed' $failed['Result'] '(5) つながらなければ、取得できず。'
Assert-CWEqual ([string]$next['Position'] + '|' + $next['Base']) ([string]$failed['Position'] + '|' + $failed['Base']) '(5) 続きの位置と、初めの回の記録は、前のまま。'
$left = (Read-CWNvdScoreTable -DataDirectory $data -Id $failed['RunId']).Scores
Assert-CWEqual $scores.Count $left.Count '(5) 前の値が残る。'
Write-Output '確かめた: (5) つながらない回'
Write-Output ('合格 Test-RealNvdScore（PowerShell ' + $PSVersionTable.PSVersion + '）')
