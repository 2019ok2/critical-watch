#Requires -Version 5.1
# NVD の API から読めないときに、変更分のファイルで補うことの、実際の NVD でのテスト（docs/design.md 7.1 の「API から読めないとき」）。約260 MB を受け取るので、時間がかかる。
# 監視製品は、取得元が小さい MySQL と、個別に入れたソフト。NVD の調査と、NVD のスコアの調査の、両方を動かす。
#   (1) 初めの回: 収集の時計を3日前にして、年ごとのファイルのすべてを取る。続きの位置は、ファイルが作られた時刻の1日前になる。
#   (2) API にだけつながらない回: どちらの調査も、変更分のファイルを1つの応答で分け合い、「一部を読めず」で終わる。API には、1つ目の調査だけが
#       聞く。続きの位置は進まない。取得元の失敗ではなく、取得元の警告として知らせる。
#   (3) 調査の記録が、テストがファイルを JSON として読んだものと同じ。続きの位置より後に変わった CVE のうち、名前に当たるものと、スコアの表の CVE。
#   (4) ファイルに、変更が抜けていない。続きの位置から、ファイルのいちばん新しい更新日時までの件数を、API の総件数と比べる。総件数は、NVD の機械が
#       古くても、正しい（15章の実験 BR）。ファイルが作られた後に、また変わった CVE は、API の期間から出るので、その数までは、ファイルのほうが多い。
#   (5) API にもつなぐ回: 同じ続きの位置から読み直し、最後まで読め、位置が進み、警告が終わる。そのときの NVD が古い応答しか返さなければ、ファイルで
#       補って終わることだけを確かめる。
#   (6) API にも、ファイルにもつながらない回: 「取得できず」で終わり、続きの位置は、前のまま。
#   (7) 収集の時計を2日後にして、API にだけつながらない回: ファイルも24時間を超えて新しくないので、入っている最後の変更の時刻を、警告に書く。
#   動かし方: tests\Test-RealNvdChanges.ps1 -Online
param([switch]$Online)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealNvdChanges（実際の NVD につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
. (Join-Path $PSScriptRoot 'NvdAnswer.ps1')

$softwareNames = @('Apache Tomcat', 'Apache HTTP Server', 'Jenkins', 'GitLab', 'Grafana', 'Redis', 'Docker', 'OpenSSL', 'WordPress', 'Node.js', 'Linux', 'Windows', 'Chrome')
$root = New-CWTestFolder 'real-nvd-changes'
$data = Join-Path $root 'data'
Write-Output ('記録の場所: ' + $root)
$settingsPath = Join-Path $root 'settings.json'
Write-CWNewFile -Path $settingsPath -Text (ConvertTo-CWJson ([ordered]@{
            Products = @([ordered]@{ Name = 'MySQL'; Version = '8.4.13' }); Software = [object[]]@(foreach ($name in $softwareNames) { [ordered]@{ Name = $name; Except = @() } })
            ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
        }))
$script:asked = [Collections.Generic.List[string]]::new()
$script:cut = ''
$script:changes = $null
$fetch = {
    param($Request)
    $url = [string]$Request['Url']
    if ($url.Contains('nvd.nist.gov/')) { $script:asked.Add($url) }
    if ($script:cut -and $url -clike $script:cut) { $url = 'https://127.0.0.1:9/none' }
    $response = Invoke-CWHttpGet -Url $url -LimitSeconds ([double]$Request['LimitSeconds']) -KeepGzip:([bool]$Request['KeepGzip']) -Packed:([bool]$Request['Packed'])
    if ($url -clike '*-modified.json.gz') { $script:changes = $response['Bytes'] }
    $response
}
$script:shift = [TimeSpan]::FromDays(-3)
$clock = { [DateTimeOffset]::UtcNow + $script:shift }

function Invoke-TestTurn {
    # 1回収集し、@{ Nvd; Score = 調査の記録; Problems = 続いている問題; Api、File = API と、ファイルへの要求の数 } を返す。
    $script:asked.Clear()
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $fetch -Clock $clock -Echo
    $turn = @{ Nvd = $null; Score = $null; Problems = @{}; Api = @($script:asked | Where-Object { $_ -clike 'https://services.nvd.nist.gov/*' }).Count; File = @($script:asked | Where-Object { $_ -clike '*.json.gz' }).Count }
    foreach ($step in $result.Steps) {
        $kind = [string]$step.Kind
        if (@('NVD', 'NVDScore') -ccontains $kind) { $turn[@{ NVD = 'Nvd'; NVDScore = 'Score' }[$kind]] = (Read-CWJsonFile -Path (Join-Path (Get-CWSiteFolder $data $kind) ([string]$step.RunId + '.json'))).Value }
    }
    foreach ($problem in (Get-CWItems (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value['Problems'])) { $turn.Problems[[string]$problem['Type'] + ' ' + [string]$problem['Subject']] = [string]$problem['Detail'] }
    return $turn
}

function Get-TestPlace($Record) { return ([string]$Record['Position'] + '|' + [string]$Record['Base']) }

function Assert-TestFile($Turn, [string]$Part, [string[]]$Names, $Before) {
    # ファイルで補って終わった調査（Names）。Before = 続きの位置を比べる、前の回。
    foreach ($name in $Names) {
        $record = $Turn[$name]
        $reason = [string]$record['Failure']
        Assert-CWEqual 'Partial' $record['Result'] ($Part + ' ファイルで補って、「一部を読めず」で終わった: ' + $name + '。' + $reason)
        Assert-CWTrue $reason ($Part + ' API から読めなかった理由が、記録にある: ' + $name)
        Assert-CWEqual (Get-TestPlace $Before[$name]) (Get-TestPlace $record) ($Part + ' 続きの位置と、すべてを取った回は、前のまま: ' + $name)
        $source = @{ Nvd = 'NVD'; Score = 'NVDScore' }[$name]
        Assert-CWTrue ($Turn.Problems.ContainsKey('SourceWarning ' + $source) -and -not $Turn.Problems.ContainsKey('SourceFailed ' + $source)) ($Part + ' 取得元の失敗ではなく、取得元の警告にする: ' + $name)
    }
    Assert-CWEqual 1 $Turn.File ($Part + ' ファイルは、1回だけ取る。')
}

# (1) すべてを取る。
$whole = Invoke-TestTurn
foreach ($name in @('Nvd', 'Score')) {
    $reason = [string]$whole[$name]['Failure']
    Assert-CWEqual 'Complete' $whole[$name]['Result'] ('(1) 最後まで読めた: ' + $name + '。' + $reason)
}
$place = [string]$whole.Nvd['Position']
$from = ConvertFrom-CWTimeText $place
Assert-CWEqual $place ([string]$whole.Score['Position']) '(1) 2つの調査の、続きの位置が同じ。'
Write-Output ('確かめた: (1) すべてを取った。続きの位置（世界時） ' + $place + '、API への要求 ' + $whole.Api + ' 回')

# (2) API にだけつながらない。
$script:shift = [TimeSpan]::Zero
$script:cut = 'https://services.nvd.nist.gov/*'
$turn = Invoke-TestTurn
Assert-TestFile $turn '(2)' @('Nvd', 'Score') $whole
Assert-CWEqual 1 $turn.Api '(2) API には、1つ目の調査だけが聞く。'
$warning = $turn.Problems['SourceWarning NVD']
Write-Output ('確かめた: (2) API につながらない回。警告: ' + $warning)

# (3) 記録と、JSON として読んだファイル。
$phrases = [string[]]@(@(foreach ($name in $softwareNames) { ConvertTo-CWNameWords $name }) + @('moby', 'nodejs node', 'apache http'))
$file = ConvertFrom-CWJson -Text ([Text.Encoding]::UTF8.GetString((Expand-CWHttpGzip $script:changes)))
$times = @{}
$hits = @{}
foreach ($item in $file['vulnerabilities']) {
    $cve = $item['cve']
    if ((ConvertFrom-CWTimeText ([string]$cve['lastModified'])) -lt $from) { continue }
    $times[[string]$cve['id']] = [string]$cve['lastModified']
    if (Test-CWNvdNames -Names (Get-CWNvdNames $cve) -Phrases $phrases) { $hits[[string]$cve['id']] = [string]$cve['lastModified'] }
}
Assert-CWTrue ($hits.Count -gt 0) '(3) 続きの位置より後に変わった CVE に、名前に当たるものがある（確かめが、意味を持つ）。'
$records = $turn.Nvd['Records']
$different = @(@(foreach ($key in $hits.Keys) { if (-not (Test-CWKey $records $key) -or [string]$records[$key]['Modified'] -cne $hits[$key]) { $key } }) + @(foreach ($key in $records.Keys) { if (-not $hits.ContainsKey([string]$key)) { $key } }))
Assert-CWEqual 0 $different.Count ('(3) 名前に当たる CVE と、その更新日時が、ファイルと同じ。違うもの: ' + (($different | Select-Object -First 10) -join '、'))
$told = [Collections.Generic.HashSet[string]]::new([string[]]@(foreach ($line in ([string]$turn.Score['Table']).Split([char]10)) { $line.Split(' ')[0] }), [StringComparer]::Ordinal)
Assert-CWTrue ($told.SetEquals([string[]]@($times.Keys))) ('(3) スコアの表の CVE が、ファイルと同じ。表 ' + $told.Count + ' 件、ファイル ' + $times.Count + ' 件')
Write-Output ('確かめた: (3) 続きの位置より後の ' + $times.Count + ' 件と、名前に当たる ' + $hits.Count + ' 件が、ファイルと同じ')

# (4) ファイルの件数と、API の総件数。
function Get-TestTotal([DateTimeOffset]$Start, [DateTimeOffset]$End) {
    Start-Sleep -Milliseconds 6500
    return (Read-TestNvdAnswer ([string](Invoke-CWHttpGet -Url (Get-CWNvdUrl -Start $Start -End $End -StartIndex 0) -WaitSeconds 10, 30, 60, 120, 240, 480, 900)['Text'])).Total
}
$sorted = [string[]]@($times.Values)
[Array]::Sort($sorted, [StringComparer]::Ordinal)
$newest = ConvertFrom-CWTimeText $sorted[-1]
Assert-CWEqual (Format-CWTimeText $newest) ([string]$turn.Nvd['End']) '(4) 記録の終わりが、ファイルのいちばん新しい更新日時。'
$before = Get-TestTotal $from $newest
$later = Get-TestTotal $newest.AddMilliseconds(1) ([DateTimeOffset]::UtcNow)
Assert-CWTrue ($times.Count -ge $before -and $times.Count -le $before + $later) ('(4) ファイルに、変更が抜けていない。ファイル ' + $times.Count + ' 件、API の総件数 ' + $before + ' 件、その後の変更 ' + $later + ' 件')
$shown = Format-CWTimeText $newest
Write-Output ('確かめた: (4) ' + $shown + '（世界時）までの変更は、ファイル ' + $times.Count + ' 件、API の総件数 ' + $before + ' 件。その後の変更 ' + $later + ' 件')

# (5) API にもつなぐ。
$script:cut = ''
$again = Invoke-TestTurn
$partial = [string[]]@(@('Nvd', 'Score') | Where-Object { $again[$_]['Result'] -ceq 'Partial' })
foreach ($name in @(@('Nvd', 'Score') | Where-Object { $partial -cnotcontains $_ })) {
    $reason = [string]$again[$name]['Failure']
    Assert-CWEqual 'Complete' $again[$name]['Result'] ('(5) API から、最後まで読めた: ' + $name + '。' + $reason)
    Assert-CWEqual ([string]$whole[$name]['Position']) ([string]$again[$name]['Start']) ('(5) 前と同じ位置から読み直した: ' + $name)
    Assert-CWEqual ([string]$again[$name]['End']) ([string]$again[$name]['Position']) ('(5) 続きの位置が進んだ: ' + $name)
    $source = @{ Nvd = 'NVD'; Score = 'NVDScore' }[$name]
    Assert-CWTrue (-not $again.Problems.ContainsKey('SourceWarning ' + $source) -and -not $again.Problems.ContainsKey('SourceFailed ' + $source)) ('(5) 警告が終わった: ' + $name)
    Write-Output ('確かめた: (5) API から、同じ続きの位置から読み直し、警告が終わった: ' + $name)
}
if ($partial.Count -gt 0) {
    $shown = $partial -join '、'
    Assert-TestFile $again '(5)' $partial $whole
    Write-Output ('確かめた: (5) NVD が、そろった応答を返さなかったので、ファイルで補った: ' + $shown + '。API への要求 ' + $again.Api + ' 回')
    Write-Output ('確かめていない: (5) API から読めるようになった回に、同じ続きの位置から読み直し、警告が終わること: ' + $shown)
}

# (6) どちらにもつながらない。
$script:cut = 'https://*nvd.nist.gov/*'
$script:shift = [TimeSpan]::FromHours(2)
$failed = Invoke-TestTurn
foreach ($name in @('Nvd', 'Score')) {
    Assert-CWEqual 'Failed' $failed[$name]['Result'] ('(6) どちらにもつながらなければ、取得できず: ' + $name)
    Assert-CWEqual (Get-TestPlace $again[$name]) (Get-TestPlace $failed[$name]) ('(6) 続きの位置は、前のまま: ' + $name)
}
$reason = [string]$failed.Nvd['Failure']
Write-Output ('確かめた: (6) どちらにもつながらない回。理由: ' + $reason)

# (7) API につながらず、ファイルも古い。
$script:cut = 'https://services.nvd.nist.gov/*'
$script:shift = [TimeSpan]::FromDays(2)
$old = Invoke-TestTurn
Assert-TestFile $old '(7)' @('Nvd', 'Score') $again
$shown = Format-CWShownTime -Time ([string]$old.Nvd['End']) -Zone ([TimeZoneInfo]::Local)
$warning = $old.Problems['SourceWarning NVD']
Assert-CWTrue $warning.Contains($shown) ('(7) ファイルに入っている最後の変更（' + $shown + '）を、警告に書く。警告: ' + $warning)
Assert-CWTrue (-not $turn.Problems['SourceWarning NVD'].Contains($shown.Substring(0, 10))) '(7) ファイルが新しい回の警告には、時刻を書かない。'
Write-Output ('確かめた: (7) ファイルも古い回。警告: ' + $warning)
Write-Output ('合格 Test-RealNvdChanges（PowerShell ' + $PSVersionTable.PSVersion + '）')
