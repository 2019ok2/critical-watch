#Requires -Version 5.1
# 実際の Oracle でのテスト（docs/design.md 7.1、11章の「実際の取得元でのテスト」）。
# 実際の Oracle から、RSS と、載っているすべての文書を、収集のコード（Invoke-CWCollection。取得元は
# Oracle の MySQL だけ）で取り、次を確かめる。
#   (1) 調査が、読めない文書が無ければ「最後まで読めた」、あれば「一部を読めず」で終わる。読めない
#       記録になった文書は、テストが自分で読めなかった文書と同じ。
#   (2) 読めた文書の MySQL の CVE と、いちばん高いスコアと、文書の製品の一覧にあるサーバー本体の系列が、テストが自分で
#       数えたものと同じ。
#   (3) 読めない文書があれば、その名前を、運用の問題（読めない記録）として知らせる。
#   (4) 続けてもう一度収集すると、「変わっていない」で終わる。読めない文書の知らせは、続く。
#       翌日の最初の収集（収集の時計だけを1日進める）は、すべてを受け取り直す。前の記録の記載を
#       加えて合わせても、内容は前の記録と同じで、「変わっていない」で終わる。
#   (5) 読めていた文書が読めなくなっても、前の記録の記載を加えて合わせるので、どの CVE の行も
#       スコアも減らない。実際の文書を、1つずつ除いて確かめる。
#   (6) 1つの文書だけが受け取れない（404）ときは、その文書だけが読めない記録になり、ほかの文書と、
#       前の記録の記載が使われる。続けて収集すると「変わっていない」で終わり、受け取れるように
#       なると、読み直す。
#   (7) 文書のサーバーが応答しないときは、1つ目の文書でやめて、「取得できず」になる。
#   (8) 読めない文書が続いている間に、取得できない回が来て、その回に通知の範囲を広げても、監視の開始の「確かめていない範囲」に、
#       取得できないことと、読めない文書の数を書く。「全件」を確かめたとは書かない。
# 収集に渡す通信の部品は、実際の通信の部品（Invoke-CWHttpGet）を呼び、受け取った応答を控える
# だけで、応答は変えない。偽の取得元も、手で作ったデータも使わない。
# (5) の、文書が途中から読めなくなることは、実際には起きるのを待てない。実際の文書を1つ除いて
# 合わせることで、その代わりにする。
# (6) と (8) は、文書1つの要求だけを、Oracle の、存在しない URL に向けて、本物の 404 を受け取る。(7) と (8) は、
# 文書の要求を、つながらない宛先（この PC の、使っていないポート）に向ける。応答は作らない。
#   動かし方: tests\Test-RealOracle.ps1 -Online
param([switch]$Online)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealOracle（実際の Oracle につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')

# 収集が受け取った応答の文。URL -> 文。
$script:received = [ordered]@{}
$fetch = {
    param($Request)
    $arguments = @{ Url = [string]$Request['Url']; LimitSeconds = [double]$Request['LimitSeconds']; KeepGzip = [bool]$Request['KeepGzip']; Packed = [bool]$Request['Packed'] }
    if ($Request['IfModifiedSince']) { $arguments['IfModifiedSince'] = [string]$Request['IfModifiedSince'] }
    if ($Request['IfNoneMatch']) { $arguments['IfNoneMatch'] = [string]$Request['IfNoneMatch'] }
    $response = Invoke-CWHttpGet @arguments
    if ([int]$response['Status'] -ne 304) { $script:received[[string]$Request['Url']] = [string]$response['Text'] }
    $response
}

# MySQL Server に記載のある CVE -> 載せた文書の製品の一覧にある、MySQL Server の系列（8.4 など）。Read-TestDocument が加える。
$script:series = @{}

function Read-TestDocument {
    # 文書の文から、MySQL Server と MySQL Connectors に記載のある CVE と、そのいちばん高いスコア（無ければ -1）を、
    # 収集のコードを通さずに読む。文書として読めなければ $null。
    param([Parameter(Mandatory = $true)][string]$Text)
    $reader = New-Object Web.Script.Serialization.JavaScriptSerializer
    $reader.MaxJsonLength = [int]::MaxValue
    $reader.RecursionLimit = 1000
    $top = $null
    try { $top = $reader.DeserializeObject($Text) } catch [ArgumentException] { return $null }
    if ($top -isnot [Collections.IDictionary] -or -not $top.ContainsKey('document') -or -not $top.ContainsKey('product_tree')) { return $null }
    # 製品の枝をたどり、MySQL の系統の枝の下の、2つの製品の ID を集める。
    $ids = [Collections.Generic.HashSet[string]]::new()
    $servers = [Collections.Generic.HashSet[string]]::new()
    $listed = [Collections.Generic.HashSet[string]]::new()
    $stack = [Collections.Generic.Stack[object]]::new()
    foreach ($branch in $top['product_tree']['branches']) { $stack.Push(@($branch, $false, $false)) }
    while ($stack.Count -gt 0) {
        $pair = $stack.Pop()
        $branch = $pair[0]
        $inside = $pair[1] -or ($branch['category'] -eq 'product_family' -and $branch['name'] -match '^(Oracle )?MySQL')
        $chosen = $pair[2] -or ($inside -and $branch['category'] -eq 'product_name' -and @('MySQL Server', 'MySQL Connectors') -contains $branch['name'])
        if ($chosen -and $branch.ContainsKey('product')) {
            [void]$ids.Add([string]$branch['product']['product_id'])
            if ([string]$branch['product']['name'] -match '^MySQL Server.* Version (\d+\.\d+)') { [void]$servers.Add([string]$branch['product']['product_id']); [void]$listed.Add($Matches[1]) }
        }
        if ($branch.ContainsKey('branches')) { foreach ($next in $branch['branches']) { $stack.Push(@($next, $inside, $chosen)) } }
    }
    $found = @{}
    if (-not $top.ContainsKey('vulnerabilities')) { return $found }
    foreach ($vulnerability in $top['vulnerabilities']) {
        $named = $false
        if ($vulnerability.ContainsKey('product_status')) {
            foreach ($status in $vulnerability['product_status'].Keys) {
                if ($status -eq 'recommended') { continue }
                foreach ($id in $vulnerability['product_status'][$status]) {
                    if ($ids.Contains([string]$id)) { $named = $true }
                    if (-not $servers.Contains([string]$id)) { continue }
                    $cve = [string]$vulnerability['cve']
                    if (-not $script:series.ContainsKey($cve)) { $script:series[$cve] = [Collections.Generic.HashSet[string]]::new() }
                    $script:series[$cve].UnionWith($listed)
                }
            }
        }
        $best = -1.0
        if ($vulnerability.ContainsKey('scores')) {
            foreach ($score in $vulnerability['scores']) {
                $applies = $false
                foreach ($id in $score['products']) { if ($ids.Contains([string]$id)) { $applies = $true } }
                if (-not $applies) { continue }
                foreach ($field in $score.Keys) { if ($field -like 'cvss_v*' -and [double]$score[$field]['baseScore'] -gt $best) { $best = [double]$score[$field]['baseScore'] } }
            }
        }
        if ($named -or $best -ge 0) { $found[[string]$vulnerability['cve']] = $best }
    }
    return $found
}

function Get-TestTop($Observation) {
    # 観測の、いちばん高いスコア（無ければ -1）。
    $best = -1.0
    foreach ($score in $Observation['Scores']) { if ([double]$score['Score'] -gt $best) { $best = [double]$score['Score'] } }
    return $best
}

function Get-TestMarks($Observation) {
    # 観測の行とスコアを、比べるための文の一覧にする。
    $marks = [Collections.Generic.List[string]]::new()
    foreach ($row in $Observation['Rows']) { $marks.Add('行 ' + $row['Name'] + ' ' + $row['Status']) }
    foreach ($score in $Observation['Scores']) { $marks.Add('スコア ' + $score['Version'] + ' ' + ([double]$score['Score'])) }
    if (Test-CWKey $Observation 'Series') { foreach ($series in $Observation['Series']) { $marks.Add('系列 ' + $series) } }
    return , $marks.ToArray()
}

function Read-TestSite($Result) {
    # 収集が行った Oracle の調査の記録。
    $id = $null
    foreach ($entry in $Result.Steps) { if ([string]$entry.Kind -ceq 'OracleMySQL') { $id = [string]$entry.RunId } }
    Assert-CWTrue ([bool]$id) '収集が、Oracle の調査を行った。'
    return (Read-CWJsonFile -Path (Join-Path (Get-CWSiteFolder $data 'OracleMySQL') ($id + '.json'))).Value
}

$root = New-CWTestFolder 'real-oracle'
$data = Join-Path $root 'data'
$settingsPath = Join-Path $root 'settings.json'
Write-CWNewFile -Path $settingsPath -Text (ConvertTo-CWJson ([ordered]@{
            Products = @([ordered]@{ Name = 'MySQL'; Version = '8.4.13'; Except = @() }); Software = @()
            ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
        }))
Write-Output ('実際の Oracle から、収集のコードで取る（記録の場所: ' + $root + '）')
$result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'OracleMySQL' -Fetch $fetch -Echo
$site = Read-TestSite $result

# テストが自分で読む。
$own = [ordered]@{}
$broken = [Collections.Generic.List[string]]::new()
foreach ($url in $script:received.Keys) {
    if ($url -like '*.xml') { continue }
    $read = Read-TestDocument $script:received[$url]
    if ($null -eq $read) { $broken.Add(([string]$url).Split('/')[-1]) } else { $own[[string]$url] = $read }
}
$expected = @{}
foreach ($url in $own.Keys) {
    foreach ($cve in $own[$url].Keys) { if (-not $expected.ContainsKey($cve) -or $own[$url][$cve] -gt $expected[$cve]) { $expected[$cve] = $own[$url][$cve] } }
}
$brokenText = $broken.ToArray() -join '、'
Write-Output ('受け取った文書 ' + ($own.Count + $broken.Count) + ' 個。テストが読めた文書 ' + $own.Count + ' 個、MySQL の CVE ' + $expected.Count + ' 件。読めなかった文書 ' + $broken.Count + ' 個: ' + $brokenText)

# (1) 結果と、読めない記録になった文書。
$outcome = [string]$site['Result']
$failure = '無い'
if (Test-CWKey $site 'Failure') { $failure = [string]$site['Failure'] }
$wanted = 'Complete'
if ($broken.Count -gt 0) { $wanted = 'Partial' }
Assert-CWEqual $wanted $outcome ('(1) 読めない文書があっても、読めた文書は使う。失敗の理由: ' + $failure)
$unread = [Collections.Generic.List[string]]::new()
foreach ($entry in (Get-CWItems $site['Unread'])) { $unread.Add([string]$entry['Key']) }
$unread.Sort([StringComparer]::Ordinal)
$broken.Sort([StringComparer]::Ordinal)
Assert-CWEqual ($broken.ToArray() -join '、') ($unread.ToArray() -join '、') '(1) 読めない記録は、テストが自分で読めなかった文書と同じ。'
Write-Output ('確かめた: (1) 結果は ' + $outcome)

# (2) 読めた文書の中身。
$different = [Collections.Generic.List[string]]::new()
foreach ($cve in $expected.Keys) {
    if (-not (Test-CWKey $site['Records'] $cve)) { $different.Add($cve + ' が無い'); continue }
    $top = Get-TestTop $site['Records'][$cve]
    if ($top -ne $expected[$cve]) { $different.Add($cve + ' のスコアが ' + $top + ' と ' + $expected[$cve]) }
    $listed = @()
    if ($script:series.ContainsKey($cve)) { $listed = @($script:series[$cve]) }
    $read = @()
    if (Test-CWKey $site['Records'][$cve] 'Series') { $read = @($site['Records'][$cve]['Series']) }
    if ((@($listed | Sort-Object) -join '、') -cne (@($read | Sort-Object) -join '、')) { $different.Add($cve + ' の系列が ' + ($read -join '、') + ' と ' + ($listed -join '、')) }
}
Assert-CWTrue ($script:series.Count -gt 100) ('(2) サーバー本体の系列を、テストが読めた: ' + $script:series.Count + ' 件')
Assert-CWEqual 0 $different.Count ('(2) テストが自分で数えた CVE とスコアが、調査の記録と同じ。違うもの: ' + (($different | Select-Object -First 10) -join '、'))
Assert-CWEqual $expected.Count $site['Records'].Count '(2) 調査の記録に、余分な CVE が無い。'
Write-Output ('確かめた: (2) MySQL の CVE ' + $expected.Count + ' 件と、いちばん高いスコアと、サーバー本体の系列（' + $script:series.Count + ' 件）が同じ')

# (3) 読めない文書の知らせ。(4) 続けてもう一度収集する。
function Assert-Problem($Result, [string]$Label) {
    $details = [Collections.Generic.List[string]]::new()
    foreach ($problem in (Get-CWItems (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $Result.JudgementId + '.json'))).Value['Problems'])) {
        $details.Add([string]$problem['Type'] + ' ' + [string]$problem['Detail'])
    }
    $text = $details.ToArray() -join '。'
    if ($broken.Count -eq 0) { Assert-CWEqual '' $text ($Label + ' 運用の問題は無い。'); return }
    Assert-CWEqual 1 $details.Count ($Label + ' 運用の問題は、読めない記録の1つだけ。実際: ' + $text)
    Assert-CWTrue ($text.StartsWith('SourceUnread ')) ($Label + ' 運用の問題は、読めない記録。実際: ' + $text)
    foreach ($name in $broken) { Assert-CWTrue ($text.Contains($name)) ($Label + ' 知らせに、読めない文書の名前 ' + $name + ' がある。実際: ' + $text) }
    Write-Output ('知らせの文 ' + $Label + ': ' + $text)
}
Assert-Problem $result '(3)'
Assert-CWTrue $result.Start '(3) 読めない文書があっても、MySQL の監視が始まった。'
$texts = $script:received
$script:received = [ordered]@{}
$again = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'OracleMySQL' -Fetch $fetch -Echo
$second = Read-TestSite $again
Assert-CWEqual 'Same' $second['Result'] '(4) 続けて収集すると、「変わっていない」で終わる。'
Assert-CWEqual ([string]$site['RunId']) ([string]$second['Same']) '(4) 1回目の記録を指す。'
Assert-Problem $again '(4)'
$repeated = $script:received.Count
$tomorrow = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'OracleMySQL' -Fetch $fetch -Clock { [DateTimeOffset]::UtcNow.AddDays(1) } -Echo
$third = Read-TestSite $tomorrow
Assert-CWEqual $texts.Count ($script:received.Count - $repeated) '(4) 翌日の最初の収集は、すべてを受け取り直す。'
Assert-CWEqual 'Same' $third['Result'] '(4) 受け取り直して、前の記載を加えて合わせても、内容は前の記録と同じ。'
Assert-CWEqual ([string]$site['RunId']) ([string]$third['Same']) '(4) 翌日の収集も、1回目の記録を指す。'
Assert-Problem $tomorrow '(4)'
Write-Output ('確かめた: (3) 読めない文書の知らせ、(4) 続けての収集。受け取った本文は、1回目 ' + $texts.Count + ' 個、2回目 ' + $repeated + ' 個、翌日 ' + ($script:received.Count - $repeated) + ' 個')

# (5) 文書を1つずつ除いて、前の記録の記載を加えて合わせる。
$documents = [ordered]@{}
foreach ($url in $own.Keys) { $documents[$url] = ConvertFrom-CWOracleCsaf -Text $texts[$url] -Url $url }
$before = Get-CWOracleEarlierDocument -Context @{ DataDirectory = $data }
Assert-CWTrue ($null -ne $before) '(5) 前の記録の記載がある。'
$lost = 0
$lowered = [Collections.Generic.List[string]]::new()
foreach ($url in $documents.Keys) {
    $rest = [Collections.Generic.List[object]]::new()
    foreach ($other in $documents.Keys) { if ($other -cne $url) { $rest.Add($documents[$other]) } }
    $without = (Merge-CWOracleDocuments -Documents $rest.ToArray()).Records
    $rest.Add($before)
    $with = (Merge-CWOracleDocuments -Documents $rest.ToArray()).Records
    foreach ($cve in $site['Records'].Keys) {
        $marks = Get-TestMarks $site['Records'][$cve]
        Assert-CWTrue ($with.Contains($cve)) ('(5) ' + $url + ' が読めなくなっても、' + $cve + ' の観測がある。')
        $now = Get-TestMarks $with[$cve]
        foreach ($mark in $marks) { Assert-CWTrue ($now -ccontains $mark) ('(5) ' + $url + ' が読めなくなっても、' + $cve + ' の記載が残る: ' + $mark) }
        # 前の記載を加えなければ、減る CVE。この確かめが、意味を持つことを示す。
        if (-not $without.Contains($cve)) { $lost++; continue }
        if ((Get-TestTop $without[$cve]) -lt (Get-TestTop $site['Records'][$cve])) { $lowered.Add($cve) }
    }
}
Assert-CWTrue ($lowered.Count -gt 0) '(5) 前の記載を加えなければ、スコアが下がる CVE がある（確かめが、意味を持つ）。'
Write-Output ('確かめた: (5) 文書 ' + $documents.Count + ' 個を1つずつ除いても、行とスコアは減らない。前の記載を加えなければ、消える記載 ' + $lost + ' 件、スコアが下がる ' + $lowered.Count + ' 件')

# (6) 読めていた文書の1つが、404 になる。時計は2日進め、すべてを受け取り直させる。
$script:turned = @([string[]]$own.Keys)[-1]
$turnedName = $script:turned.Split('/')[-1]
$script:nowhere = 'https://www.oracle.com/docs/tech/security-alerts/critical-watch-no-such-file.json'
$script:asked = 0
# $fetch とだけ書くと、Invoke-CWCollection の引数 -Fetch（この部品そのもの）を指し、自分を呼び続ける。
$turn = {
    param($Request)
    if ([string]$Request['Url'] -like '*.json') { $script:asked++ }
    if ([string]$Request['Url'] -ceq $script:turned) { $Request = @{ Url = $script:nowhere; LimitSeconds = $Request['LimitSeconds']; KeepGzip = $Request['KeepGzip']; IfModifiedSince = $Request['IfModifiedSince']; IfNoneMatch = $Request['IfNoneMatch'] } }
    & $script:fetch $Request
}
function Get-TestUnread($Site) {
    $keys = [Collections.Generic.List[string]]::new()
    foreach ($entry in (Get-CWItems $Site['Unread'])) { $keys.Add([string]$entry['Key']) }
    $keys.Sort([StringComparer]::Ordinal)
    return ($keys.ToArray() -join '、')
}
$later = { [DateTimeOffset]::UtcNow.AddDays(2) }
$fourth = Read-TestSite (Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'OracleMySQL' -Fetch $turn -Clock $later -Echo)
$failure = ''
if (Test-CWKey $fourth 'Failure') { $failure = [string]$fourth['Failure'] }
Assert-CWEqual 'Partial' $fourth['Result'] ('(6) 文書の1つが 404 でも、読めた文書は使う。失敗の理由: ' + $failure)
$names = [Collections.Generic.List[string]]::new($broken)
$names.Add($turnedName)
$names.Sort([StringComparer]::Ordinal)
Assert-CWEqual ($names.ToArray() -join '、') (Get-TestUnread $fourth) '(6) 読めない記録に、受け取れない文書が加わる。'
foreach ($entry in (Get-CWItems $fourth['Unread'])) {
    if ([string]$entry['Key'] -cne $turnedName) { continue }
    $detail = [string]$entry['Detail']
    Assert-CWTrue ($detail.Contains('HTTP 404')) ('(6) 理由に HTTP 404 がある: ' + $detail)
}
foreach ($cve in $site['Records'].Keys) {
    Assert-CWTrue (Test-CWKey $fourth['Records'] $cve) ('(6) ' + $cve + ' の観測が残る。')
    $now = Get-TestMarks $fourth['Records'][$cve]
    foreach ($mark in (Get-TestMarks $site['Records'][$cve])) { Assert-CWTrue ($now -ccontains $mark) ('(6) ' + $cve + ' の記載が残る: ' + $mark) }
}
$fifth = Read-TestSite (Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'OracleMySQL' -Fetch $turn -Clock $later -Echo)
Assert-CWEqual 'Same' $fifth['Result'] '(6) 受け取れないままなら、「変わっていない」で終わる。'
Assert-CWEqual ([string]$fourth['RunId']) ([string]$fifth['Same']) '(6) 404 になった回の記録を指す。'
$sixth = Read-TestSite (Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'OracleMySQL' -Fetch $fetch -Clock $later -Echo)
Assert-CWEqual $wanted $sixth['Result'] '(6) 受け取れるようになった文書を、同じ日のうちに読み直す。'
Assert-CWEqual ($broken.ToArray() -join '、') (Get-TestUnread $sixth) '(6) 読めない記録から、受け取れた文書が消える。'
Write-Output ('確かめた: (6) ' + $turnedName + ' だけが 404 のとき')

# (7) 文書のサーバーが応答しない。
$script:asked = 0
$silence = {
    param($Request)
    if ([string]$Request['Url'] -like '*.json') { $script:asked++; $Request = @{ Url = 'https://127.0.0.1:9/none.json'; LimitSeconds = $Request['LimitSeconds']; KeepGzip = $Request['KeepGzip'] } }
    & $script:fetch $Request
}
$seventh = Read-TestSite (Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'OracleMySQL' -Fetch $silence -Clock { [DateTimeOffset]::UtcNow.AddDays(3) } -Echo)
Assert-CWEqual 'Failed' $seventh['Result'] '(7) 応答が無ければ、「取得できず」。'
Assert-CWEqual 1 $script:asked '(7) 応答が無ければ、次の文書を求めない。'
Write-Output '確かめた: (7) 応答が無いときは、1つ目の文書でやめる'

# (8) 文書の1つが 404 の回の後、応答しない回に、すぐに知らせるスコアの下限を下げる。
$eighth = Read-TestSite (Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Source 'OracleMySQL' -Fetch $turn -Clock { [DateTimeOffset]::UtcNow.AddDays(4) } -Echo)
Assert-CWEqual ($names.ToArray() -join '、') (Get-TestUnread $eighth) '(8) 読めない記録に、受け取れない文書がある。'
$widePath = Join-Path $root 'settings-wide.json'
Write-CWNewFile -Path $widePath -Text (ConvertTo-CWJson ([ordered]@{
            Products = @([ordered]@{ Name = 'MySQL'; Version = '8.4.13'; Except = @() }); Software = @(); UrgentScore = 7.0
            ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
        }))
$wide = Invoke-CWCollection -DataDirectory $data -SettingsPath $widePath -Source 'OracleMySQL' -Fetch $silence -Clock { [DateTimeOffset]::UtcNow.AddDays(5) } -Echo
Assert-CWEqual 'Failed' (Read-TestSite $wide)['Result'] '(8) 下限を下げた回は、「取得できず」。'
Assert-CWTrue $wide.Start '(8) 下限を下げたので、監視の開始を知らせる。'
$ranges = [Collections.Generic.List[string]]::new()
foreach ($message in (Get-CWItems (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $wide.JudgementId + '.json'))).Value['Messages'])) {
    foreach ($block in (ConvertFrom-CWJson -Text ([string]$message['Text']))['attachments'][0]['content']['body']) {
        if ($block.ContainsKey('inlines') -and [string]$block['inlines'][0]['text'] -cmatch '^確かめ(た|ていない)範囲: ') { $ranges.Add([string]$block['inlines'][0]['text']) }
    }
}
$shown = $ranges.ToArray() -join [Environment]::NewLine
Assert-CWEqual 2 $ranges.Count ('(8) 監視の開始に、確かめた範囲と、確かめていない範囲がある。実際: ' + $shown)
Write-Output ('監視の開始の文 (8):' + [Environment]::NewLine + $shown)
Assert-CWTrue ($ranges[1].Contains('Oracle の読めない記録 ' + $names.Count + '件')) '(8) 取得できない回でも、続いている読めない文書の数を書く。'
Assert-CWTrue ($ranges[1] -cmatch 'Oracle は \d{4}-\d{2}-\d{2} \d{2}:\d{2} から取得できず（前に取れた内容を使った）') '(8) 取得できないことを、確かめていない範囲に書く。'
Assert-CWTrue (-not $ranges[0].Contains('Oracle')) '(8) 取得できない取得元を、「全件」を確かめたと書かない。'
Write-Output '確かめた: (8) 取得できない回の、監視の開始の「確かめていない範囲」'

Write-Output ('合格 Test-RealOracle（PowerShell ' + $PSVersionTable.PSVersion + '）: 文書 ' + ($own.Count + $broken.Count) + ' 個、読めない文書 ' + $broken.Count + ' 個、MySQL の CVE ' + $expected.Count + ' 件')
