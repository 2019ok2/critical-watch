#Requires -Version 5.1
# Amazon Linux の VEX の調査の、実際の AWS でのテスト（docs/design.md 7.1 の「Amazon Linux の VEX」）。約4万個の文書を取るので、
# 時間がかかる。文書は、収集に渡すのと同じものを、テストも別の読み方（正規表現）で数える。
#   (1) 途中で AWS につながらなくなった初めの回: 「取得できず」で終わり、残りの数を知らせ、読めたものは次に使う。
#   (2) 続きの回: 残りだけを取り、最後まで読める。時間、メモリー、記録の大きさを測る。
#   (3) CVE、パッケージ、修正版の有無、スコアが、テストが数えたものと、すべて同じ。
#   (4) 続けて動かすと、変わっていないので、文書を取らない。1日後と2日後の収集も、変わったものだけを取る。
#   (5) 読んだ時刻が違う文書と、読んでいない文書を、もう一度取り、同じ内容になる（前の記録の時刻だけを変えて確かめる）。
#   (6) 最後に求めた文書だけが受け取れない回: その文書が、黙って抜けずに、読めない記録になり、次の収集で読み直す。その1個の要求だけを、
#       AWS の、存在しないファイルに向けて、本物の失敗の応答を受け取る。
# 取った記録は、ほかのテストが使う（tests\RealCount.ps1 の Copy-TestVex）。
#   動かし方: tests\Test-RealAlasVex.ps1 -Online
param([switch]$Online)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealAlasVex（実際の AWS につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
. (Join-Path $PSScriptRoot 'RealCount.ps1')

$root = New-CWTestFolder 'real-alas-vex'
$data = Join-Path $root 'data'
Write-Output ('記録の場所: ' + $root)
$settingsPath = Join-Path $root 'settings.json'
Write-CWNewFile -Path $settingsPath -Text (ConvertTo-CWJson ([ordered]@{
            Products = @([ordered]@{ Name = 'Amazon Linux 2023' }); Software = @()
            ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
        }))
$script:asked = 0
$script:cutAfter = -1
$script:loseLast = $false
$script:counted = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
$script:affected = [regex]::new('"known_affected":\s*\[([^\]]*)\]', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:remedy = [regex]::new('"category":\s*"(none_available|no_fix_planned)"[^\[\]{}]*"product_ids":\s*\[([^\]]*)\]|"product_ids":\s*\[([^\]]*)\][^\[\]{}]*"category":\s*"(none_available|no_fix_planned)"', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:package = [regex]::new('"amzn2023:([^"]+)"', [Text.RegularExpressions.RegexOptions]::CultureInvariant)

function Add-TestDocument([string]$Url, [string]$Text) {
    # 1つの文書を、JSON として読まずに数える。
    $cve = [regex]::Match($Url, 'cve-\d+-\d+').Value.ToUpperInvariant()
    $own = [ordered]@{ Packages = @{}; Score = '' }
    foreach ($part in $script:affected.Matches($Text)) { foreach ($name in $script:package.Matches($part.Groups[1].Value)) { $own.Packages[$name.Groups[1].Value] = '' } }
    if ($own.Packages.Count -gt 0) {
        foreach ($part in $script:remedy.Matches($Text)) {
            $fix = 'Pending'
            if ($part.Value.Contains('no_fix_planned')) { $fix = 'NoPlan' }
            foreach ($name in $script:package.Matches($part.Groups[2].Value + $part.Groups[3].Value)) { if ($own.Packages.ContainsKey($name.Groups[1].Value)) { $own.Packages[$name.Groups[1].Value] = $fix } }
        }
        $own.Score = [double]::Parse([regex]::Match($Text, '"baseScore":\s*"?([0-9.]+)').Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture)
    }
    $script:counted[$cve] = $own
}
$fetch = {
    param($Request)
    if ($null -eq $Request['Urls']) { return (& $script:testReceive $Request) }
    $urls = $Request['Urls']
    if ($script:cutAfter -ge 0 -and $script:asked -ge $script:cutAfter) { $urls = [string[]]@($urls | ForEach-Object { $_.Replace('alas.aws.amazon.com', '127.0.0.1:9') }) }
    $lost = $null
    if ($script:loseLast) { $script:loseLast = $false; $lost = $urls[-1]; $urls = [string[]]$urls.Clone(); $urls[-1] = $lost + '.critical-watch-no-such-file' }
    $response = Invoke-CWHttpGetMany -Urls $urls
    foreach ($item in $response['Items']) { if ($null -ne $lost -and $item['Url'] -ceq $urls[-1]) { $item['Url'] = $lost } }
    $script:asked += @($response['Items']).Count
    foreach ($item in $response['Items']) { if ($null -ne $item['Text']) { Add-TestDocument $item['Url'] $item['Text'] } }
    $response
}

function Invoke-TestVex([int]$Days = 0) {
    # 1回収集し、その調査の記録を返す。Days = 時計を進める日数。
    $script:asked = 0
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'AmazonLinuxVEX' -Fetch $fetch -Clock { [DateTimeOffset]::UtcNow.AddDays($Days) }.GetNewClosure() -Echo
    $script:collected = $result
    foreach ($step in (Get-CWItems (Read-CWJsonFile -Path $result.Path).Value['Steps'])) {
        if ([string]$step['Kind'] -ceq 'AmazonLinuxVEX') { $script:path = Join-Path $data ('sites\AmazonLinuxVEX\' + $step['RunId'] + '.json'); return (Read-CWJsonFile -Path $script:path).Value }
    }
    throw 'VEX の調査の記録が無い'
}

function Get-TestRowText($Rows) {
    # 影響ありの行の「名前=修正版の有無」。
    $texts = [string[]]@($Rows | Where-Object { [string]$_['Status'] -ceq 'Affected' } | ForEach-Object { [string]$_['Item'] + '=' + [string]$_['Fix'] })
    [Array]::Sort($texts, [StringComparer]::Ordinal)
    return ($texts -join ' ')
}

$script:cutAfter = 1000
$cut = Invoke-TestVex
Assert-CWEqual 'Failed' $cut['Result'] '(1) 途中でつながらなくなれば、取得できず。'
$left = [int]([regex]::Match([string]$cut['Failure'], '残り ([0-9,]+) 個').Groups[1].Value.Replace(',', ''))
$total = ([string]$cut['Read'] -split "`n").Count + $left
Assert-CWEqual 1000 ($total - $left) '(1) 読めた 1,000 個を、記録に残す。'
Assert-CWTrue ($total -gt 40000) ('(1) 残りの数を知らせる: ' + $cut.Failure)
$failure = [string]$cut['Failure']
Write-Output ('確かめた: (1) ' + $failure)

$script:cutAfter = -1
$watch = [Diagnostics.Stopwatch]::StartNew()
$whole = Invoke-TestVex
$reason = [string]$whole['Failure']
$details = @($whole['Unread'] | ForEach-Object { [string]$_.Detail }) -join '、'
Assert-CWEqual 'Complete' $whole['Result'] ('(2) 最後まで読めた。' + $reason + $details)
Assert-CWTrue ($script:asked -ge $left -and $script:asked -lt $left + 500) ('(2) 残りだけを取った: ' + $script:asked + ' 個')
$memory = [int]([Diagnostics.Process]::GetCurrentProcess().PeakWorkingSet64 / 1MB)
$size = ([IO.FileInfo]::new($script:path).Length / 1MB).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture)
$count = $whole['Count']
Write-Output ('確かめた: (2) 文書 ' + $script:asked + ' 個、記録 ' + $count + ' 件。' + [int]$watch.Elapsed.TotalSeconds + ' 秒、記録の大きさ（MB）' + $size + '、使ったメモリーの最大（MB）' + $memory)

$expected = @($script:counted.Keys | Where-Object { $script:counted[$_].Packages.Count -gt 0 })
Assert-CWTrue ($expected.Count -gt 1000) '(3) 影響ありの CVE がある（確かめが、意味を持つ）。'
$own = @($whole['Records'].Keys | Where-Object { (Get-TestRowText $whole['Records'][$_]['Rows']) -cne '' })
Assert-TestSame $expected $own '(3) 影響ありの CVE が同じ。'
$rows = 0
$bad = [Collections.Generic.List[string]]::new()
foreach ($key in $expected) {
    $entry = $script:counted[$key]
    $texts = [string[]]@($entry.Packages.Keys | ForEach-Object { $_ + '=' + $entry.Packages[$_] })
    [Array]::Sort($texts, [StringComparer]::Ordinal)
    $rows += $texts.Length
    $record = $whole['Records'][$key]
    if (($texts -join ' ') -cne (Get-TestRowText $record['Rows']) -or $entry.Score -ne [double]@($record['Scores'])[0]['Score']) { $bad.Add($key) }
}
Assert-CWEqual '' ($bad.ToArray() -join '、') '(3) パッケージ、修正版の有無、スコアが同じ。'
Write-Output ('確かめた: (3) ' + $expected.Count + ' 件、' + $rows + ' 行が同じ')

$again = Invoke-TestVex
$result = [string]$again['Result']
Assert-CWTrue ($result -ceq 'Same' -or $script:asked -lt 500) ('(4) 変わっていなければ、文書を取らない: ' + $result + '、' + $script:asked + ' 個')
Write-Output ('確かめた: (4) 続けて動かした回は ' + $result + '、取った文書 ' + $script:asked + ' 個')

# 1日に1回は、変わっていなくても changes.csv を受け取り直す。同じ内容だった回の記録は短いので、その次の回が、前の全体を
# 見つけられることも確かめる。
foreach ($day in @(1, 2)) {
    $again = Invoke-TestVex $day
    $result = [string]$again['Result']
    $reason = [string]$again['Failure']
    Assert-CWTrue ($result -cne 'Failed' -and $script:asked -lt 500) ('(4) ' + $day + '日後の収集も、変わった文書だけを取る: ' + $result + '、' + $script:asked + ' 個 ' + $reason)
}
Write-Output '確かめた: (4) 1日後と2日後の収集も、変わった文書だけを取る'

# (5) 同じ記録から、100個の時刻を古くし、100個を抜いたものを、別のフォルダーに置いて続ける。
$older = [ordered]@{}
foreach ($name in $whole.Keys) { $older[[string]$name] = $whole[$name] }
$lines = [string]$whole['Read'] -split "`n"
$older['Read'] = @(for ($i = 0; $i -lt $lines.Count; $i++) { if ($i % 400 -eq 1) { continue }; if ($i % 400 -eq 0) { ($lines[$i] -split ' ')[0] + ' 2000-01-01T00:00:00Z' } else { $lines[$i] } }) -join "`n"
$older['Responses'] = @()
# 内容の目印を外し、「変わっていない」で終わらせずに、中身を書かせて比べる。
$older.Remove('Digest')
$data = Join-Path $root 'later'
Write-CWNewFile -Path (Join-Path $data ('sites\AmazonLinuxVEX\' + $whole['RunId'] + '.json')) -Text (ConvertTo-CWJson $older)
$later = Invoke-TestVex
$reason = [string]$later['Failure']
Assert-CWEqual 'Complete' $later['Result'] ('(5) 最後まで読めた。' + $reason)
Assert-CWTrue ($script:asked -ge 200 -and $script:asked -lt 700) ('(5) 時刻の違うものと、無いものを取る: ' + $script:asked + ' 個')
$was = [Collections.Generic.HashSet[string]]::new([string[]]$lines, [StringComparer]::Ordinal)
$moved = @(([string]$later['Read'] -split "`n") | Where-Object { -not $was.Contains($_) } | ForEach-Object { [regex]::Match($_, 'cve-\d+-\d+').Value.ToUpperInvariant() })
$bad.Clear()
foreach ($key in $whole['Records'].Keys) { if ($moved -cnotcontains $key -and (ConvertTo-CWJson $whole['Records'][$key]) -cne (ConvertTo-CWJson $later['Records'][$key])) { $bad.Add($key) } }
Assert-CWEqual '' ($bad.ToArray() -join '、') '(5) 変わっていない文書の記録は、同じ。'
Write-Output ('確かめた: (5) 取り直した文書 ' + $script:asked + ' 個。その間に AWS が変えたもの ' + $moved.Count + ' 個')

# (6) 同じ記録から、初めの3個を抜いて続ける。最後に求めた1個だけが、受け取れない。
$older['Read'] = @($lines | Select-Object -Skip 3) -join "`n"
$data = Join-Path $root 'lost'
Write-CWNewFile -Path (Join-Path $data ('sites\AmazonLinuxVEX\' + $whole['RunId'] + '.json')) -Text (ConvertTo-CWJson $older)
$script:loseLast = $true
$short = Invoke-TestVex
$reason = [string]$short['Failure']
Assert-CWEqual 'Partial' $short['Result'] ('(6) 最後の文書を受け取れなければ、「最後まで読めた」とは書かない。' + $reason)
$names = @($short['Unread'] | ForEach-Object { [string]$_['Key'] })
Assert-CWEqual 1 $names.Count ('(6) 受け取れない1個が、読めない記録になる。実際: ' + ($names -join '、'))
$why = [string]$short['Unread'][0]['Detail']
Assert-CWTrue ($why.StartsWith('文書を受け取れない: HTTP 4')) ('(6) 理由に、AWS の答えを書く: ' + $why)
$next = Invoke-TestVex
$reason = [string]$next['Failure']
Assert-CWEqual 'Complete' $next['Result'] ('(6) 次の収集で、最後まで読める。' + $reason)
$line = [string](@([string]$next['Read'] -split "`n") | Where-Object { $_.Contains('/' + $names[0].ToLowerInvariant() + '.json ') })
Assert-CWTrue ($line -cne '' -and @([string]$short['Read'] -split "`n") -cnotcontains $line) ('(6) 受け取れない回は、読んだことにせず、次の収集で読み直す: ' + $line)
Write-Output ('確かめた: (6) 最後に求めた文書（' + $names[0] + '）を受け取れない回は「一部を読めず」で、次の収集が読み直した')
Write-Output ('合格 Test-RealAlasVex（PowerShell ' + $PSVersionTable.PSVersion + '）')
