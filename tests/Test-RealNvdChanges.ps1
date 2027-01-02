#Requires -Version 5.1
# NVD の API から読めないときに、変更分のファイルで補うことの、実際の NVD でのテスト（docs/design.md 7.1 の「API から読めないとき」）。約260 MB を受け取るので、時間がかかる。
# 監視製品は、取得元が小さい MySQL と、個別に入れたソフト。NVD の調査と、NVD のスコアの調査の、両方を動かす。
#   (1) 初めの回: 年ごとのファイルのすべてを取る。API を使わずに済むように、収集の時計を3日前にする。11月か12月になるなら、10月31日にする（その2か月は、
#       API も使うので。7.1 の「年の変わり目」）。続きの位置は、ファイルが作られた時刻の1日前になる。
#   (2) API にだけつながらない回: どちらの調査も、変更分のファイルを1つの応答で分け合い、「取得できず」で終わる。API には、1つ目の調査だけが聞く。続きの
#       位置は進まない。取得元の失敗の知らせに、ファイルで補っていることを書く。ファイルの中身を、判定に使う。続けて
#       もう一度動かすと、同じファイルなので、何も足さず、判定し直さない。
#   (3) 調査の記録が、テストがファイルを JSON として読んだものと同じ。続きの位置より後に変わった CVE のうち、名前に当たるものと、スコアの表の CVE。
#   (4) ファイルに、変更が抜けていない。続きの位置から、ファイルのいちばん新しい更新日時までの件数を、API の総件数と比べる。総件数は、NVD の機械が
#       古くても、正しい（15章の実験 BR）。ファイルが作られた後に、また変わった CVE は、API の期間から出るので、その数までは、抜けを見分けられない。NVD が失敗の応答
#       （HTTP の500番台）しか返さなければ、比べられないので、「確かめていない」と出して進む。止めると、故障中に、(5) から後を確かめられない。
#   (5) 続けて、API にも、ファイルにもつながらない回: 前に補えたファイルが、配られてから6時間以内なので、補えているままにして、もう一度は知らせない。
#   (6) API にもつなぐ回: 同じ続きの位置から読み直し、最後まで読め、位置が進み、失敗が終わる。そのときの NVD が古い応答しか返さなければ、本物の故障で、
#       ファイルに切り替わることを確かめる。
#   (7) 収集の時計を7時間後にして、どちらにもつながらない回: 観測の無い「取得できず」で終わり、続きの位置は、前のまま。補えなくなったことを知らせる。
#   (8) 収集の時計を2日後にして、API にだけつながらない回: ファイルが作り直されていないので、補えていないものとする。
#   (9) 続きの位置が、ファイルのいちばん古い変更より前なら、抜けがあるので、補えていないとする。前の調査がもう読んだ更新日時より前のものは、渡さない。
#       同じファイルでも、途中までしか読んでいないか、外した名前の分だけ読んでいなければ、続きを渡す。読み終えていれば、何も渡さない。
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

# 監視するソフト。ファイルで補った重大な CVE が、判定に届くかも確かめるために、今のファイルで、直近の1日に変わった、スコアが 9.0 以上の CVE の製品も、5つまで入れる。
$softwareNames = [Collections.Generic.List[string]]::new([string[]]@('Apache Tomcat', 'Jenkins', 'GitLab', 'Grafana', 'WordPress'))
$softwareKeys = [Collections.Generic.HashSet[string]]::new([string[]]@(foreach ($name in $softwareNames) { ConvertTo-CWNameWords $name }), [StringComparer]::Ordinal)
$file = ConvertFrom-CWJson -Text ([Text.Encoding]::UTF8.GetString((Expand-CWHttpGzip (Invoke-CWHttpGet -Url ($script:CWNvdFeedUrl + 'modified.json.gz') -Packed)['Bytes'])))
foreach ($item in ($file['vulnerabilities'] | Sort-Object { [string]$_['cve']['lastModified'] } -Descending)) {
    $cve = $item['cve']
    if ($softwareNames.Count -ge 10 -or (ConvertFrom-CWTimeText ([string]$cve['lastModified'])) -lt [DateTimeOffset]::UtcNow.AddDays(-1)) { break }
    if ([string]$cve['vulnStatus'] -ceq 'Rejected' -or -not (Test-CWKey $cve 'affected') -or -not (Test-CWKey $cve 'metrics')) { continue }
    $top = 0
    foreach ($list in $cve['metrics'].Values) { foreach ($metric in $list) { if (Test-CWKey $metric 'cvssData') { $top = [Math]::Max($top, [double]$metric['cvssData']['baseScore']) } } }
    if ($top -lt 9) { continue }
    foreach ($source in $cve['affected']) {
        if (-not (Test-CWKey $source 'affectedData')) { continue }
        foreach ($entry in $source['affectedData']) {
            if ($softwareNames.Count -ge 10 -or -not (Test-CWKey $entry 'product')) { continue }
            $product = [string]$entry['product']
            # 1語の名前は、ほかの製品にも多く当たり、時間がかかるので、選ばない。MySQL は、基本の製品として書いてある。
            if ($product -cnotmatch '^[A-Za-z0-9.-]+( [A-Za-z0-9.-]+)+$' -or $product -match 'mysql') { continue }
            # 収集が、ほかの名前でも当てるもの（「Server」で終わる名前など）は、(3) の比べに使えない。
            $key = ConvertTo-CWNameWords $product
            if ((Get-CWNamePhrases $key).Length -eq 1 -and $softwareKeys.Add($key)) { $softwareNames.Add($product) }
        }
    }
}
$shown = $softwareNames -join '、'
Write-Output ('監視するソフト: ' + $shown)
$sources = [ordered]@{ Nvd = 'NVD'; Score = 'NVDScore' }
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
$first = [DateTimeOffset]::UtcNow.AddDays(-3)
if ($first.Month -ge 11) { $first = [DateTimeOffset]::new($first.Year, 10, 31, 12, 0, 0, [TimeSpan]::Zero) }
$script:shift = $first - [DateTimeOffset]::UtcNow
$clock = { [DateTimeOffset]::UtcNow + $script:shift }

function Invoke-TestTurn {
    # 1回収集し、@{ Nvd; Score = 調査の記録; Judged = 脆弱性を判定したか; Judgement = 判定の記録; Api、File = API と、ファイルへの要求の数 } を返す。
    $script:asked.Clear()
    $result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $fetch -Clock $clock -Echo
    $turn = @{ Nvd = $null; Score = $null; Judged = $result.Judged; Judgement = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value }
    $turn['Api'] = @($script:asked | Where-Object { $_ -clike 'https://services.nvd.nist.gov/*' }).Count
    $turn['File'] = @($script:asked | Where-Object { $_ -clike '*.json.gz' }).Count
    foreach ($step in $result.Steps) { foreach ($name in $sources.Keys) { if ([string]$step.Kind -ceq $sources[$name]) { $turn[$name] = Read-CWSiteRecord -DataDirectory $data -Source $sources[$name] -Id ([string]$step.RunId) } } }
    return $turn
}

function Get-TestPlace($Record) { return ([string]$Record['Position'] + '|' + [string]$Record['Base']) }

function Get-TestFailure($Turn, [string]$Name) {
    # 続いている「取得元の失敗」。無ければ $null。
    foreach ($problem in (Get-CWItems $Turn.Judgement['Problems'])) { if ([string]$problem['Type'] -ceq 'SourceFailed' -and [string]$problem['Subject'] -ceq $sources[$Name]) { return $problem } }
    return $null
}

function Get-TestRaised($Turn) {
    # その回に知らせた「取得元の失敗」の発生の数。
    $count = 0
    foreach ($event in (Get-CWItems $Turn.Judgement['ProblemEvents'])) { if ([string]$event['Type'] -ceq 'SourceFailed' -and [string]$event['State'] -ceq 'Raised') { $count++ } }
    return $count
}

function Assert-TestFailed($Turn, [string]$Part, [string[]]$Names, $Before, [bool]$Covered) {
    # 「取得できず」で終わった調査（Names）。Before = 続きの位置を比べる、前の回。Covered = ファイルで補えた回か。
    foreach ($name in $Names) {
        $record = $Turn[$name]
        $reason = [string]$record['Failure']
        Assert-CWEqual 'Failed' $record['Result'] ($Part + ' 取得できず、で終わった: ' + $name + '。' + $reason)
        Assert-CWEqual (Get-TestPlace $Before[$name]) (Get-TestPlace $record) ($Part + ' 続きの位置と、すべてを取った回は、前のまま: ' + $name)
        $problem = Get-TestFailure $Turn $name
        Assert-CWTrue ($null -ne $problem) ($Part + ' 取得元の失敗が続いている: ' + $name)
        Assert-CWEqual $Covered $problem['Continues'] ($Part + ' ファイルで補えているか: ' + $name + '。' + $reason)
    }
}

# (1) すべてを取る。
$whole = Invoke-TestTurn
foreach ($name in $sources.Keys) {
    $reason = [string]$whole[$name]['Failure']
    Assert-CWEqual 'Complete' $whole[$name]['Result'] ('(1) 最後まで読めた: ' + $name + '。' + $reason)
}
$place = [string]$whole.Nvd['Position']
$from = ConvertFrom-CWTimeText $place
Assert-CWEqual $place ([string]$whole.Score['Position']) '(1) 2つの調査の、続きの位置が同じ。'
Assert-CWEqual 0 $whole.Api '(1) API を使わない。'
Write-Output ('確かめた: (1) すべてを取った。続きの位置（世界時） ' + $place)

# (2) API にだけつながらない。
$script:shift = [TimeSpan]::Zero
$script:cut = 'https://services.nvd.nist.gov/*'
$turn = Invoke-TestTurn
Assert-TestFailed $turn '(2)' @('Nvd', 'Score') $whole $true
Assert-CWEqual 1 $turn.File '(2) ファイルは、1回だけ取る。'
Assert-CWEqual 1 $turn.Api '(2) API には、1つ目の調査だけが聞く。'
$messages = @(foreach ($message in (Get-CWItems $turn.Judgement['Messages'])) { if ([string]$message['Id'] -clike '*_source-failed-*_raised') { $message } })
Assert-CWEqual 2 $messages.Count '(2) 取得元の失敗を、調査ごとに1回知らせる。'
foreach ($message in $messages) {
    $shown = @(foreach ($block in (ConvertFrom-CWJson -Text ([string]$message['Text']))['attachments'][0]['content']['body']) { [string]$block['inlines'][0]['text'] }) -join ' / '
    Assert-CWTrue $shown.Contains('変更分のファイルを読む') ('(2) 知らせに、ファイルで補っていることを書く。' + $shown)
    $address = $shown.IndexOf('https://', [StringComparison]::Ordinal)
    $cause = $shown.IndexOf('応答なし', [StringComparison]::Ordinal)
    Assert-CWTrue ($cause -ge 0 -and ($address -lt 0 -or $cause -lt $address)) ('(2) 知らせに、API から読めない理由が、長い URL より前に見える。' + $shown)
    Write-Output ('確かめた: (2) 知らせ: ' + $shown)
}

# (3) 記録と、JSON として読んだファイル。
$phrases = [string[]]@(foreach ($name in $softwareNames) { ConvertTo-CWNameWords $name })
$file = ConvertFrom-CWJson -Text ([Text.Encoding]::UTF8.GetString((Expand-CWHttpGzip $script:changes)))
$all = @{}
$times = @{}
$hits = @{}
foreach ($item in $file['vulnerabilities']) {
    $cve = $item['cve']
    $all[[string]$cve['id']] = ConvertFrom-CWTimeText ([string]$cve['lastModified'])
    if ($all[[string]$cve['id']] -lt $from) { continue }
    $times[[string]$cve['id']] = [string]$cve['lastModified']
    if (Test-CWNvdNames -Names (Get-CWNvdNames $cve) -Phrases $phrases) { $hits[[string]$cve['id']] = [string]$cve['lastModified'] }
}
Assert-CWTrue ($hits.Count -gt 0) '(3) 続きの位置より後に変わった CVE に、名前に当たるものがある（確かめが、意味を持つ）。'
$records = $turn.Nvd['Records']
$different = @(@(foreach ($key in $hits.Keys) { if (-not (Test-CWKey $records $key) -or [string]$records[$key]['Modified'] -cne $hits[$key]) { $key } }) + @(foreach ($key in $records.Keys) { if (-not $hits.ContainsKey([string]$key)) { $key } }))
Assert-CWEqual 0 $different.Count ('(3) 名前に当たる CVE と、その更新日時が、ファイルと同じ。違うもの: ' + (($different | Select-Object -First 10) -join '、'))
$lines = [string[]]([string]$turn.Score['Table']).Split([char]10)
$told = [Collections.Generic.HashSet[string]]::new([string[]]@(foreach ($line in $lines) { $line.Split(' ')[0] }), [StringComparer]::Ordinal)
Assert-CWTrue ($told.SetEquals([string[]]@($times.Keys))) ('(3) スコアの表の CVE が、ファイルと同じ。表 ' + $told.Count + ' 件、ファイル ' + $times.Count + ' 件')
# 判定が使う値。初めの回の記録に、ファイルで補った回の記録が、重なっている。
$scores = (Read-CWNvdScoreTable -DataDirectory $data -Id ([string]$turn.Judgement['Inputs']['NVDScore'])).Scores
$different = @(foreach ($line in $lines) { $words = $line.Split([char[]]@(' '), 2); $value = ''; if ($words.Length -gt 1) { $value = $words[1] }; if (-not $scores.ContainsKey($words[0]) -or $scores[$words[0]] -cne $value) { $words[0] } })
Assert-CWEqual 0 $different.Count ('(3) 判定が使うスコアが、ファイルの値になっている。違うもの: ' + (($different | Select-Object -First 10) -join '、'))
Assert-CWEqual ([string]$turn.Nvd['RunId']) ([string]$turn.Judgement['Inputs']['NVD']) '(3) 判定が、ファイルで補った回の記録まで使った。'
# 判定の記録には、中身が変わったものは Changed に、同じだったものは Seen に入る（docs/design.md 7.2）。
$judged = [Collections.Generic.HashSet[string]]::new([string[]]@($turn.Judgement['Changed'].Keys), [StringComparer]::Ordinal)
if (Test-CWKey $turn.Judgement['Seen'] 'NVD') { foreach ($list in $turn.Judgement['Seen']['NVD'].Values) { $judged.UnionWith([string[]](Get-CWItems $list)) } }
$high = [string[]]@(foreach ($key in $hits.Keys) { if ($scores[$key] -and [double]::Parse($scores[$key].Split(' ')[0], [Globalization.CultureInfo]::InvariantCulture) -ge 9) { $key } })
$lost = [string[]]@(foreach ($key in $high) { if (-not $judged.Contains($key)) { $key } })
Assert-CWEqual 0 $lost.Length ('(3) スコアが 9.0 以上のものが、判定に残った。残っていないもの: ' + ($lost -join '、'))
if ($high.Length -eq 0) { Write-Output '確かめていない: (3) ファイルで補った CVE が、判定に残ること（スコアが 9.0 以上のものが、無かった）' }
Write-Output ('確かめた: (3) 続きの位置より後の ' + $times.Count + ' 件と、名前に当たる ' + $hits.Count + ' 件が、ファイルと同じ。スコアが 9.0 以上の ' + $high.Length + ' 件が、判定に残った')

# (4) ファイルの件数と、API の総件数。
$script:refused = ''
function Get-TestTotal([DateTimeOffset]$Start, [DateTimeOffset]$End) {
    # API の総件数。失敗の応答（HTTP の500番台）しか無ければ、$null を返し、その応答を $script:refused に残す。ほかの失敗では、止まる。
    Start-Sleep -Milliseconds 6500
    try { $text = [string](Invoke-CWHttpGet -Url (Get-CWNvdUrl -Start $Start -End $End -StartIndex 0) -WaitSeconds 10, 30, 60, 120)['Text'] }
    catch {
        $script:refused = [string]$_.Exception.GetBaseException().Data['CWAnswered']
        if ($script:refused -cnotmatch '^HTTP 5[0-9]{2}(、HTTP 5[0-9]{2})*$') { throw }
        return $null
    }
    return (Read-TestNvdAnswer $text).Total
}
$sorted = [DateTimeOffset[]]@($all.Values)
[Array]::Sort($sorted)
$oldest = $sorted[0]
$newest = $sorted[-1]
Assert-CWEqual (Format-CWTimeText $newest) ([string]$turn.Nvd['End']) '(4) 記録の終わりが、ファイルのいちばん新しい更新日時。'
$before = Get-TestTotal $from $newest
$later = $null
if ($null -ne $before) {
    Assert-CWTrue ($times.Count -ge $before) ('(4) ファイルに、変更が抜けていない。ファイル ' + $times.Count + ' 件、API の総件数 ' + $before + ' 件')
    $later = Get-TestTotal $newest.AddMilliseconds(1) ([DateTimeOffset]::UtcNow)
}
$shown = Format-CWTimeText $newest
if ($null -eq $before) { Write-Output ('確かめていない: (4) ファイルに、変更が抜けていないこと（API が、総件数を答えない。' + $script:refused + '）') }
elseif ($null -eq $later) {
    Write-Output ('確かめた: (4) ' + $shown + '（世界時）までの変更は、ファイル ' + $times.Count + ' 件、API の総件数 ' + $before + ' 件')
    Write-Output ('確かめていない: (4) ファイルの抜けが 0 件であること。その後の変更の件数を、API が答えないので、その数までの抜けは、見分けられない（' + $script:refused + '）')
}
else {
    Assert-CWTrue ($times.Count -le $before + $later) ('(4) ファイルの件数が、多すぎない。ファイル ' + $times.Count + ' 件、API の総件数 ' + $before + ' 件、その後の変更 ' + $later + ' 件')
    Write-Output ('確かめた: (4) ' + $shown + '（世界時）までの変更は、ファイル ' + $times.Count + ' 件、API の総件数 ' + $before + ' 件。その後の変更 ' + $later + ' 件')
    $most = $before + $later - $times.Count
    if ($most -gt 0) { Write-Output ('確かめていない: (4) ファイルの抜けが 0 件であること。その後の変更のうち、ファイルに前の中身があるものの数が分からないので、多くて ' + $most + ' 件の抜けは、見分けられない') }
}

# (2) の続き。同じファイルを、もう一度読む。
$same = Invoke-TestTurn
Assert-TestFailed $same '(2) 続けて' @('Nvd', 'Score') $whole $true
Assert-CWEqual 0 (Get-TestRaised $same) '(2) 続けて補えた回は、もう一度は知らせない。'
if ([string]$same.Nvd['Made'] -ceq [string]$turn.Nvd['Made']) {
    foreach ($name in $sources.Keys) { Assert-CWEqual 0 $same[$name]['Count'] ('(2) 同じファイルからは、何も足さない: ' + $name) }
    Assert-CWTrue (-not $same.Judged) '(2) 同じファイルを続けて読んだ回は、判定し直さない。'
    Write-Output '確かめた: (2) 同じファイルを続けて読んだ回は、何も足さず、判定し直さない'
}
else { Write-Output '確かめていない: (2) 同じファイルを続けて読んだ回に、判定し直さないこと（間に、新しいファイルが配られた）' }

# (5) どちらにもつながらないが、前のファイルが新しい。
$script:cut = 'https://*nvd.nist.gov/*'
$kept = Invoke-TestTurn
Assert-TestFailed $kept '(5)' @('Nvd', 'Score') $whole $true
Assert-CWEqual 0 (Get-TestRaised $kept) '(5) ファイルの受け取りが失敗しただけでは、もう一度は知らせない。'
foreach ($name in $sources.Keys) { Assert-CWEqual 0 $kept[$name]['Count'] ('(5) 観測が無い: ' + $name) }
$reason = [string]$kept.Nvd['Failure']
Write-Output ('確かめた: (5) 前のファイルが新しいあいだは、補えているままにした。理由: ' + $reason)

# (6) API にもつなぐ。
$script:cut = ''
$again = Invoke-TestTurn
$failed = [string[]]@($sources.Keys | Where-Object { $again[$_]['Result'] -ceq 'Failed' })
foreach ($name in @($sources.Keys | Where-Object { $failed -cnotcontains $_ })) {
    Assert-CWEqual 'Complete' $again[$name]['Result'] ('(6) API から、最後まで読めた: ' + $name)
    Assert-CWEqual $place ([string]$again[$name]['Start']) ('(6) 前と同じ位置から読み直した: ' + $name)
    Assert-CWEqual ([string]$again[$name]['End']) ([string]$again[$name]['Position']) ('(6) 続きの位置が進んだ: ' + $name)
    Assert-CWTrue ($null -eq (Get-TestFailure $again $name)) ('(6) 取得元の失敗が終わった: ' + $name)
    Write-Output ('確かめた: (6) API から、同じ続きの位置から読み直し、失敗が終わった: ' + $name)
}
if ($failed.Count -gt 0) {
    $shown = $failed -join '、'
    Assert-TestFailed $again '(6)' $failed $whole $true
    foreach ($name in $failed) { Assert-CWEqual ([string]$kept[$name]['Reached']) ([string]$again[$name]['Start']) ('(6) 前にファイルで読んだ所から、読んだ: ' + $name) }
    $reason = [string]$again[$failed[0]]['Failure']
    Write-Output ('確かめた: (6) NVD の API から読めなかったので、ファイルで補った: ' + $shown + '。API への要求 ' + $again.Api + ' 回。' + $reason)
    Write-Output ('確かめていない: (6) API から読めるようになった回に、同じ続きの位置から読み直し、失敗が終わること: ' + $shown)
}

# (7) どちらにもつながらないまま、時間がたつ。
$script:cut = 'https://*nvd.nist.gov/*'
$script:shift = [TimeSpan]::FromHours(7)
$none = Invoke-TestTurn
Assert-TestFailed $none '(7)' @('Nvd', 'Score') $again $false
foreach ($name in $sources.Keys) { Assert-CWTrue (-not (Test-CWKey $none[$name] 'Records') -and -not (Test-CWKey $none[$name] 'Table')) ('(7) 観測が無い: ' + $name) }
Assert-CWEqual 2 (Get-TestRaised $none) '(7) 補えなくなったことを、調査ごとに1回知らせる。'
$reason = [string]$none.Nvd['Failure']
Write-Output ('確かめた: (7) どちらにもつながらない回。理由: ' + $reason)

# (8) API につながらず、ファイルも作り直されていない。
$script:cut = 'https://services.nvd.nist.gov/*'
$script:shift = [TimeSpan]::FromDays(2)
$old = Invoke-TestTurn
Assert-TestFailed $old '(8)' @('Nvd', 'Score') $again $false
$reason = [string]$old.Nvd['Failure']
Assert-CWTrue $reason.Contains('作り直されていない') ('(8) 理由に、ファイルが古いことを書く。理由: ' + $reason)
Assert-CWEqual 0 (Get-TestRaised $old) '(8) 補えないままなので、もう一度は知らせない。'
Write-Output ('確かめた: (8) ファイルも古い回。理由: ' + $reason)

# (9) 抜けと、もう読んだもの。
$script:shift = [TimeSpan]::Zero
$passed = [Collections.Generic.List[string]]::new()
$context = [ordered]@{ Fetch = $fetch; Clock = $clock; Wait = { param($Seconds) Start-Sleep -Seconds $Seconds }; Echo = $true; Log = [IO.StreamWriter]::new([IO.Stream]::Null); Zone = [TimeZoneInfo]::Local }
# テストのあいだに、新しいファイルが配られることがある。比べるものを、ここで使うファイルから作り直す。下の2つは、同じ応答を使う（Context の NvdChanges）。
$made = (Read-CWNvdChanges -Context $context -From ([DateTimeOffset]::UtcNow) -Each { param([string[]]$Ids, [string[]]$Bodies) }).Made
$file = ConvertFrom-CWJson -Text ([Text.Encoding]::UTF8.GetString((Expand-CWHttpGzip $script:changes)))
$all = @{}
foreach ($item in $file['vulnerabilities']) { $all[[string]$item['cve']['id']] = ConvertFrom-CWTimeText ([string]$item['cve']['lastModified']) }
$sorted = [DateTimeOffset[]]@($all.Values)
[Array]::Sort($sorted)
$oldest = $sorted[0]
$newest = $sorted[-1]
$middle = $sorted[[int]($sorted.Length / 2)]
$end = $newest.AddMinutes(-$script:CWNvdLagMinutes)
# Place = 続きの位置。Read = 前の調査がもう読んだ更新日時。Same = 前の調査も、同じファイルを読んだ。Done = それを読み終えている。
$cases = @(
    @{ Name = '抜けがある'; Place = $oldest.AddDays(-1); Read = $null; Same = $false; Done = $false; Covered = $false; Next = $oldest.AddDays(-1) }
    @{ Name = '同じファイルの、途中まで読んだ'; Place = $oldest.AddMilliseconds(1); Read = $middle; Same = $true; Done = $false; Covered = $true; Next = $end }
    @{ Name = '同じファイルを、読み終えている'; Place = $oldest.AddMilliseconds(1); Read = $end; Same = $true; Done = $true; Covered = $true; Next = $end }
    @{ Name = '同じファイルを、外した名前の分だけ読んでいない'; Place = $end; Read = $null; Same = $true; Done = $false; Covered = $true; Next = $end }
)
foreach ($case in $cases) {
    $passed.Clear()
    $was = [ordered]@{ Position = (Format-CWTimeText $case.Place) }
    $begin = $case.Place
    if ($null -ne $case.Read) { $begin = $case.Read; $was['Reached'] = Format-CWTimeText $begin }
    if ($case.Same) { $was['Made'] = Format-CWTimeText $made }
    $read = Read-CWNvdNext -Context $context -Previous $was -End ([DateTimeOffset]::UtcNow) -Label $case.Name -Each { param([string[]]$Ids, [string[]]$Bodies) $passed.AddRange($Ids) } -Clear { $passed.Clear() }
    $want = [string[]]@(foreach ($key in $all.Keys) { if (-not $case.Done -and $all[$key] -ge $begin) { $key } })
    Assert-CWTrue ([Collections.Generic.HashSet[string]]::new($want)).SetEquals($passed) ('(9) 渡したものが、ファイルの ' + $want.Count + ' 件と同じ: ' + $case.Name + '。渡した ' + $passed.Count + ' 件')
    Assert-CWEqual $case.Covered $read.Place['Covered'] ('(9) 補えたか: ' + $case.Name + '。' + $read.Failure)
    $next = ConvertFrom-CWTimeText ([string]$read.Place['Reached'])
    Assert-CWTrue ($next -eq $case.Next) ('(9) 次に読む所: ' + $case.Name)
    Write-Output ('確かめた: (9) ' + $case.Name + '。渡した ' + $passed.Count + ' 件。' + $read.Failure)
}
Write-Output ('合格 Test-RealNvdChanges（PowerShell ' + $PSVersionTable.PSVersion + '）')
