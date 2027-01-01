#Requires -Version 5.1
# 「新規」と「既公開・今回初検知」の分け方の、実際の AWS でのテスト（docs/design.md 5.3、11章の「実際の取得元でのテスト」）。
# 公開されたばかりの脆弱性が、公開の何日か後に、取得元の一覧に載ったときを、Amazon Linux の VEX で確かめる。
# tests\Test-RealAlasVex.ps1 が実際に取った調査の記録から、公開日から10日目までの文書、11日から20日前の文書、もっと古い文書を、
# 50個ずつ抜いて、前の収集の日の記録にする。その日の収集では、まだ載っておらず、今の収集で載ったことになる。
#   (1) 1日ぶりの収集: 公開日から10日目までのものを「新規」、それより前のものを「既公開・今回初検知」として知らせる。
#   (2) 20日ぶりの収集: 前の収集の日から後に公開されたものも、「新規」として知らせる。
# どちらの回も、抜いたものを、すべて知らせる。公開日は、今の収集が取り直した文書の文字から、正規表現で読む。
#   動かし方: tests\Test-RealNew.ps1 -Online（先に、tests\Test-RealAlasVex.ps1 -Online を動かしておく）
param([switch]$Online)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealNew（実際の AWS につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
. (Join-Path $PSScriptRoot 'RealCount.ps1')

$root = New-CWTestFolder 'real-new'
Write-Output ('記録の場所: ' + $root)
$settingsPath = Join-Path $root 'settings.json'
Write-CWNewFile -Path $settingsPath -Text (ConvertTo-CWJson ([ordered]@{
            Products = @([ordered]@{ Name = 'Amazon Linux 2023' }); Software = @()
            ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
        }))
# CVE -> 取り直した文書の文字。
$script:texts = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
# 前の時刻の代わりに、今の時刻より後に変わったかを聞くか。AWS は、本物の「変わっていない」（304）を返す。
$script:hold = $false
$fetch = {
    param($Request)
    if ($null -eq $Request['Urls']) {
        if ($script:hold -and $Request['IfModifiedSince']) { $Request['IfModifiedSince'] = [DateTimeOffset]::UtcNow.ToString('R') }
        return (& $script:testReceive $Request)
    }
    $response = Invoke-CWHttpGetMany -Urls $Request['Urls']
    foreach ($item in $response['Items']) { if ($null -ne $item['Text']) { $script:texts[[regex]::Match($item['Url'], 'cve-\d+-\d+').Value.ToUpperInvariant()] = [string]$item['Text'] } }
    $response
}

function Test-TestSerious([string]$Text) {
    # 文書の文字で、Amazon Linux 2023 に影響があり、CVSS 7.0 以上か。
    $packages = [regex]::Match($Text, '"known_affected":\s*\[([^\]]*)\]').Groups[1].Value
    return ($packages.Contains('"amzn2023:') -and [double]::Parse([regex]::Match($Text, '"baseScore":\s*"?([0-9.]+)').Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture) -ge 7)
}

Copy-TestVex (Join-Path $root 'kept')
$whole = Read-TestSite (Join-Path $root 'kept') 'AmazonLinuxVEX'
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
foreach ($name in $sets.Keys) { Assert-CWTrue ($sets[$name].Count -gt 0) ('公開日が、10日目まで、20日前まで、もっと前のものが、どれもある（確かめが、意味を持つ）: ' + $name) }
$taken = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($set in $sets.Values) { $taken.UnionWith($set) }

$number = 0
foreach ($gap in @(1, 20)) {
    $number++
    $label = '(' + $number + ') ' + $gap + '日ぶりの収集'
    $from = [DateTimeOffset]::UtcNow.AddDays(-$gap)
    $older = [ordered]@{}
    foreach ($name in $whole.Keys) { $older[[string]$name] = $whole[$name] }
    $older['RunId'] = Format-CWTime $from
    $older['Received'] = $older['RunId']
    $older['Records'] = [ordered]@{}
    foreach ($key in $whole['Records'].Keys) { if (-not $taken.Contains([string]$key)) { $older['Records'][[string]$key] = $whole['Records'][$key] } }
    $older['Read'] = @(([string]$whole['Read'] -split "`n") | Where-Object { -not $taken.Contains([regex]::Match($_, 'cve-\d+-\d+').Value.ToUpperInvariant()) }) -join "`n"
    # 収集は、内容の目印を、いつも中身から作る。抜いた後の中身の目印にしないと、今の収集が「前と同じ」と答える。
    $older['Digest'] = Get-CWSiteDigest -Records $older['Records'] -Unread (Get-CWItems $older['Unread']) -Mark $older['Read']
    $data = Join-Path $root ('data-' + $gap)
    Write-CWNewFile -Path (Join-Path $data ('sites\AmazonLinuxVEX\' + $older['RunId'] + '.json')) -Text (ConvertTo-CWJson $older)
    $script:hold = $true
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'AmazonLinuxVEX' -Fetch $fetch -Clock { [DateTimeOffset]::UtcNow.AddDays(-$gap) }.GetNewClosure() -Echo
    $script:hold = $false
    $before = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value
    Assert-CWTrue ($null -ne $before['Start']) ($label + ': 前の収集は、監視の開始を知らせる。')
    Assert-CWEqual 0 @($before['Start']['Items'] | Where-Object { $taken.Contains([string]$_['Key']) }).Count ($label + ': 前の収集は、抜いた文書を、まだ知らない。')
    $script:texts.Clear()
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'AmazonLinuxVEX' -Fetch $fetch -Echo
    $after = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value
    # この日に公開されたものからが、「新規」。収集の日は、判定の実行ID から読む。テストの途中で日付が変わっても、ずれないように。
    $since = (ConvertFrom-CWTimeId $result.JudgementId).LocalDateTime.Date.AddDays(-10)
    if ($from.LocalDateTime.Date -lt $since) { $since = $from.LocalDateTime.Date }
    $ages = @{ New = 0; FirstSeen = 0 }
    $late = 0
    $told = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($event in $after['Events']) {
        $key = [string]$event['Key']
        foreach ($reason in $event['Reasons']) {
            $name = [string]$reason['Name']
            if (-not $ages.ContainsKey($name)) { continue }
            $published = [regex]::Match($script:texts[$key], '"initial_release_date":\s*"([^"]+)"').Groups[1].Value
            Assert-CWEqual $published $reason['Published'] ($label + ': 知らせに書く公開日が、文書の公開日: ' + $key)
            Assert-CWEqual (Get-TestAgeLabel $published $since) $name ($label + ': 新規か、既公開か: ' + $key + '（公開日 ' + $published + '）')
            $ages[$name]++
            # 前の収集の日より前に公開されていて、「新規」になったもの。
            if ($name -ceq 'New' -and (Get-TestAgeLabel $published $from.LocalDateTime) -ceq 'FirstSeen') { $late++ }
            [void]$told.Add($key)
        }
    }
    Assert-CWEqual '' (@($taken | Where-Object { (Test-TestSerious $script:texts[$_]) -and -not $told.Contains($_) }) -join '、') ($label + ': 一覧に載ったものを、すべて知らせる。')
    $newCount = $ages['New']
    $oldCount = $ages['FirstSeen']
    Assert-CWTrue ($newCount -gt 0 -and $oldCount -gt 0) ($label + ': 新規と、既公開・今回初検知の、どちらもある（確かめが、意味を持つ）。')
    if ($gap -eq 1) { Assert-CWTrue ($late -gt 0) ($label + ': 前の収集の日より前に公開されて、後から載ったものが、「新規」になる。') }
    Write-Output ('確かめた: ' + $label + ': 新規 ' + $newCount + ' 件（うち、前の収集の日より前に公開 ' + $late + ' 件）、既公開・今回初検知 ' + $oldCount + ' 件')
}
Write-Output ('合格 Test-RealNew（PowerShell ' + $PSVersionTable.PSVersion + '）')
