#Requires -Version 5.1
# 自動で動かすための部分のテスト（docs/design.md 4.1、5.6、5.7、7.1、11章の「実際の取得元でのテスト」）。
# 実際の CISA KEV、Amazon Linux 2023、NVD から取ったデータで、次を確かめる。
#   (1) 予定の計算。平日の 10:00 から 17:00 まで、30分おきの15回になる。土日には無い。
#   (2) 監視を始めた回は、そのことを1つだけ表示する。何も変わらない回は、表示も、書き込みもしない。
#   (3) 判定の記録の知らせを、1回ずつ表示する。件数は、判定の記録を別に数えたものと同じ。
#   (4) 予定を15分過ぎても収集が無いと、止まりを1回だけ表示する。収集が終わると、復旧を表示する。
#       収集が途中で止まったときと、タスクが見つからないときも、止まりとして表示する。
#   (5) Teams に送れなかったことを表示し、直ると、復旧を表示する。
#   (6) 5つを超えてたまった知らせは、1つにまとめる。
#   (7) 定期報告は、日付が変わった最初の収集だけが作る。収集の回数は、記録のファイルの数と同じ。
#   (8) 収集が動いている間は、次の収集を始めない。何も書かない。
#   (9) NVD は、前の調査から約2時間たつまで取らない。
#   (10) 個別に入れたソフトの範囲を、重大だけから重要までに広げると、増えた分だけを知らせる。
# 時計だけは、進めたり戻したりして渡す。予定の時刻まで待てないため。取得元の応答は変えない。
# タスクの登録と、本物の Windows 通知の表示は、しない（4.1）。表示の代わりに、内容を控える。
#   動かし方: tests\Test-RealMonitor.ps1 -Online [-Part Monitor|Nvd]（約4分）
# Part: Monitor は (1) から (8) だけ、Nvd は (9) と (10) だけ。互いに頼らないので、別々の窓で同時に動かせる。
param([switch]$Online, [ValidateSet('', 'Monitor', 'Nvd')][string]$Part = '')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealMonitor（実際の取得元につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
. (Join-Path $PSScriptRoot 'RealCount.ps1')

$tokyo = [TimeZoneInfo]::FindSystemTimeZoneById('Tokyo Standard Time')
$root = New-CWTestFolder 'monitor'
$data = Join-Path $root 'records'
$settingsPath = Join-Path $root 'settings.json'
# NVD のスコアと、Amazon Linux の VEX は、実際に取った調査の記録を使う（tests\RealCount.ps1）。
Copy-TestNvd $data
Copy-TestVex $data
# 設定は、見本（config\settings.sample.json）と同じ形。通知の範囲は、重大だけにする。
$scoreChange = '"ScoreChange":{"Notify":true,"Direction":"Both","MinimumDifference":0.1,"NotifyNewScorer":true}'
$products = '{"Products":[{"Name":"Amazon Linux 2023","Level":"Critical","Except":[]}],'
Write-CWNewFile -Path $settingsPath -Text ($products + '"Software":[],' + $scoreChange + '}')

# 基準の日は、明日より後の、最初の月曜から木曜。次の日も平日になる。今日にしないのは、(5) で保存する
# 送り先（本当の時刻で保存される）が、どの判定よりも前になるようにするため（5.7）。
$day = [TimeZoneInfo]::ConvertTime([DateTimeOffset]::UtcNow, $tokyo).Date.AddDays(1)
while (@('Monday', 'Tuesday', 'Wednesday', 'Thursday') -cnotcontains [string]$day.DayOfWeek) { $day = $day.AddDays(1) }
$script:offset = [TimeSpan]::Zero
$clock = { [DateTimeOffset]::UtcNow + $script:offset }
function Set-TestTime {
    # 渡す時計を、Date の Time（日本時間）に合わせる。そこから先は、実際の時間と同じに進む。
    param([Parameter(Mandatory = $true)][datetime]$Date, [Parameter(Mandatory = $true)][string]$Time)
    $target = [DateTimeOffset]::new([DateTime]::SpecifyKind($Date.Date + [TimeSpan]::Parse($Time), [DateTimeKind]::Unspecified), [TimeSpan]::FromHours(9))
    $script:offset = $target - [DateTimeOffset]::UtcNow
}
# 人が、タスク スケジューラの画面で登録する形（README）: 平日の 10:00 から30分おきに7時間と、17:00。
$first = $day.AddDays(-7).ToString('yyyy-MM-dd', $script:CWInvariant)
$plan = [ordered]@{ Name = 'CriticalWatch-Collect'; Found = $true; Enabled = $true; Triggers = @(
        [ordered]@{ Start = $first + 'T10:00:00'; Days = 62; IntervalMinutes = 30; DurationMinutes = 420 },
        [ordered]@{ Start = $first + 'T17:00:00'; Days = 62; IntervalMinutes = 0; DurationMinutes = 0 }
    )
}
$script:captured = [Collections.Generic.List[object]]::new()
$show = { param($Toast) $script:captured.Add($Toast) }
function Invoke-TestMonitor {
    # 監視を1回動かし、表示した知らせだけを返す。
    param($UsePlan = $plan, $Watching = $null)
    $script:captured.Clear()
    [void](Invoke-CWMonitor -DataDirectory $data -Plan $UsePlan -Clock $clock -Show $show -Zone $tokyo -Watching $Watching)
    return , $script:captured.ToArray()
}
function Invoke-TestCollection {
    param([string]$SecretDirectory = '')
    return Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Clock $clock -Zone $tokyo -SecretDirectory $SecretDirectory -Wait { param($Seconds) } -Fetch $script:testReceive
}
function Get-TestFileCount {
    param([Parameter(Mandatory = $true)][string]$Folder)
    $path = Join-Path $data $Folder
    if (-not [IO.Directory]::Exists($path)) { return 0 }
    return [IO.Directory]::GetFiles($path).Length
}
function Read-TestJudgement {
    param([Parameter(Mandatory = $true)][string]$Id)
    return (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $Id + '.json'))).Value
}

if ($Part -cne 'Nvd') {
# (1) 予定の計算。
$monday = $day.AddDays( - (([int]$day.DayOfWeek + 6) % 7))
$from = [DateTimeOffset]::new($monday, [TimeSpan]::FromHours(9))
$times = [DateTimeOffset[]](Get-CWPlannedTimes -Plan $plan -From $from -To $from.AddDays(7) -Zone $tokyo)
Assert-CWEqual 75 $times.Length '1週間の予定は、平日の5日に15回ずつ'
$shown = [Collections.Generic.List[string]]::new()
foreach ($time in $times) { if ([TimeZoneInfo]::ConvertTime($time, $tokyo).Date -eq $monday) { $shown.Add([TimeZoneInfo]::ConvertTime($time, $tokyo).ToString('HH:mm', $script:CWInvariant)) } }
Assert-CWEqual '10:00 10:30 11:00 11:30 12:00 12:30 13:00 13:30 14:00 14:30 15:00 15:30 16:00 16:30 17:00' ($shown.ToArray() -join ' ') '1日の予定の時刻'
$missing = Get-CWTaskPlan -Name 'CriticalWatch-NoSuchTask'
Assert-CWTrue (-not $missing.Found) '登録されていない名前のタスクは、見つからない'
Write-Output '合格 (1) 予定の計算'

# (2) 監視を始めた回。
Set-TestTime $day '09:50:00'
$toasts = Invoke-TestMonitor
Assert-CWEqual 1 $toasts.Length '監視を始めた回は、1つだけ表示する'
Assert-CWEqual 'Critical Watch: 監視を始めた' $toasts[0]['Title'] '監視を始めたことの見出し'
Set-TestTime $day '09:55:00'
Assert-CWEqual 0 (Invoke-TestMonitor).Length '何も変わらない回は、表示しない'
Assert-CWEqual 1 (Get-TestFileCount 'windows') '何も変わらない回は、書き込まない'
Write-Output '合格 (2) 監視の始まり'

# (3) 最初の収集。実際の取得元から取る。
Set-TestTime $day '10:00:03'
$one = Invoke-TestCollection
$record = Read-TestJudgement $one.JudgementId
Assert-CWTrue ($null -ne $record['Start'] -and [int]$record['Start']['Count'] -gt 0) '最初の収集は、実際のデータから、監視の開始の知らせを作る'
Assert-CWEqual $day.ToString('yyyyMMdd', $script:CWInvariant) $record['Report']['Day'] '最初の収集は、定期報告の起点の日付を書く'
foreach ($message in $record['Messages']) { Assert-CWTrue ([string]$message['Kind'] -cne 'Report') '最初の収集は、定期報告を作らない' }
Set-TestTime $day '10:05:00'
$toasts = Invoke-TestMonitor
$expected = 1 + @($record['ProblemEvents']).Count
Assert-CWEqual $expected $toasts.Length '監視の開始と、運用の問題の数だけ表示する'
Assert-CWTrue ($toasts[0]['Title'].StartsWith('Critical Watch: 監視の開始 ' + [int]$record['Start']['Count'] + '件', [StringComparison]::Ordinal)) '監視の開始の件数は、判定の記録と同じ'
Assert-CWEqual 0 (Invoke-TestMonitor).Length '同じ知らせを、2回表示しない'
$startCount = [int]$record['Start']['Count']
Write-Output ('合格 (3) 判定の知らせ（監視の開始 ' + $startCount + ' 件）')

# (4) 収集の止まりと復旧。
Set-TestTime $day '10:30:03'
$two = Invoke-TestCollection
foreach ($message in (Read-TestJudgement $two.JudgementId)['Messages']) { Assert-CWTrue ([string]$message['Kind'] -cne 'Report') '同じ日の2回目の収集は、定期報告を作らない' }
[void](Invoke-TestMonitor)
Set-TestTime $day '11:14:00'
Assert-CWEqual 0 (Invoke-TestMonitor).Length '予定から15分たつまでは、止まりとしない'
Set-TestTime $day '11:16:00'
Assert-CWEqual 0 (Invoke-TestMonitor -Watching (& $clock).AddMinutes(-5)).Length '監視が動き始めてから15分たつまでは、止まりとしない'
$toasts = Invoke-TestMonitor -Watching (& $clock).AddMinutes(-16)
Assert-CWEqual 1 $toasts.Length '予定を15分過ぎたら、止まりを1つ表示する'
Assert-CWEqual 'Critical Watch: 発生 収集の止まり' $toasts[0]['Title'] '止まりの見出し'
Assert-CWEqual '11:00 の予定の後に、終えた収集が無い' $toasts[0]['Lines'][0] '止まりの1行目'
Set-TestTime $day '11:46:00'
Assert-CWEqual 0 (Invoke-TestMonitor).Length '続いている止まりは、繰り返さない'
Set-TestTime $day '12:00:03'
$three = Invoke-TestCollection
$toasts = Invoke-TestMonitor
Assert-CWEqual 'Critical Watch: 復旧 収集の止まり' $toasts[$toasts.Length - 1]['Title'] '収集が終わったら、復旧を表示する'
# 途中で止まった収集。時計の部品が続かなくなったところで、収集は、記録を残せずに終わる。
Set-TestTime $day '12:30:03'
$script:calls = 0
$broken = { $script:calls++; if ($script:calls -gt 6) { throw '時計を読めません。' }; [DateTimeOffset]::UtcNow + $script:offset }
[void](Assert-CWThrows { Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Clock $broken -Zone $tokyo -Fetch $script:testReceive } '途中で止まる収集')
Set-TestTime $day '12:46:00'
$toasts = Invoke-TestMonitor
Assert-CWEqual 1 $toasts.Length '途中で止まった収集を、1つ表示する'
Assert-CWEqual '12:30 に始まった収集が、途中で止まった' $toasts[0]['Lines'][0] '途中で止まったことの1行目'
Set-TestTime $day '13:00:03'
[void](Invoke-TestCollection)
[void](Invoke-TestMonitor)
$gone = [ordered]@{ Name = 'CriticalWatch-Collect'; Found = $false; Enabled = $false; Triggers = @() }
$toasts = Invoke-TestMonitor $gone
Assert-CWEqual 1 $toasts.Length 'タスクが見つからないことを、1つ表示する'
Assert-CWEqual 'タスク CriticalWatch-Collect が見つからない' $toasts[0]['Lines'][0] '見つからないことの1行目'
Assert-CWEqual 'Critical Watch: 復旧 収集の止まり' (Invoke-TestMonitor)[0]['Title'] 'タスクが見つかれば、復旧を表示する'
Write-Output '合格 (4) 収集の止まりと復旧'

# (5) Teams への送信の失敗。つながらない送り先を、テスト用のフォルダーに保存する。本物の送り先は使わない。
$secrets = Join-Path $root 'secrets'
Set-TestTime $day '13:10:00'
[void](Save-CWSecret -Folder $secrets -Kind 'TeamsWebhook' -Value 'https://127.0.0.1:9/teams')
# 設定を通らない形にして、送る知らせ（設定の問題）を1つ作る。直すと、復旧の知らせも加わる。
$badSettings = Join-Path $root 'settings-bad.json'
Write-CWNewFile -Path $badSettings -Text ($products + '"Software":[],' + $scoreChange + ',}')
Set-TestTime $day '13:30:03'
$failed = Invoke-CWCollection -DataDirectory $data -SettingsPath $badSettings -Clock $clock -Zone $tokyo -SecretDirectory $secrets -Wait { param($Seconds) } -Fetch $script:testReceive
Assert-CWTrue ($null -ne $failed.Teams -and $null -ne $failed.Teams.Failure) 'つながらない送り先には、送れない'
$titles = [Collections.Generic.List[string]]::new()
foreach ($toast in (Invoke-TestMonitor)) { $titles.Add([string]$toast['Title']) }
Assert-CWEqual 'Critical Watch: 発生 設定の問題|Critical Watch: 発生 Teams への送信の失敗' ($titles.ToArray() -join '|') '設定の問題と、送信の失敗を表示する'
Set-TestTime $day '14:00:03'
[void](Invoke-TestCollection)
$titles.Clear()
foreach ($toast in (Invoke-TestMonitor)) { $titles.Add([string]$toast['Title']) }
Assert-CWEqual 'Critical Watch: 復旧 設定の問題|Critical Watch: 復旧 Teams への送信の失敗' ($titles.ToArray() -join '|') '直ったことを表示する'
Write-Output '合格 (5) Teams への送信の失敗'

# (6) たまった知らせ。設定の問題の発生と復旧を、3回ずつ起こしてから、監視を動かす。
foreach ($hour in @('14', '15', '16')) {
    Set-TestTime $day ($hour + ':30:03')
    [void](Invoke-CWCollection -DataDirectory $data -SettingsPath $badSettings -Clock $clock -Zone $tokyo -Fetch $script:testReceive)
    Set-TestTime $day ($hour + ':45:03')
    [void](Invoke-TestCollection)
}
$toasts = Invoke-TestMonitor
Assert-CWEqual 1 $toasts.Length '5つを超えた知らせは、1つにまとめる'
Assert-CWEqual 'Critical Watch: たまっていた知らせ 6件' $toasts[0]['Title'] 'まとめた件数'
Assert-CWEqual '運用の問題: 発生 3件、復旧 3件' $toasts[0]['Lines'][1] 'まとめた運用の問題の件数'
Assert-CWEqual 0 (Invoke-TestMonitor).Length 'まとめた後は、繰り返さない'
Write-Output '合格 (6) たまった知らせ'

# (7) 定期報告。次の日の最初の収集。
Set-TestTime $day.AddDays(1) '10:00:03'
$four = Invoke-TestCollection
$record = Read-TestJudgement $four.JudgementId
$last = @($record['Messages'] | Where-Object { [string]$_['Kind'] -ceq 'Report' })[0]
Assert-CWEqual ('report_' + $day.AddDays(1).ToString('yyyyMMdd', $script:CWInvariant)) $last['Id'] '日付が変わった最初の収集は、定期報告を作る'
Assert-CWEqual 'Report' $record['Messages'][$record['Messages'].Length - 1]['Kind'] '定期報告は、最後に送る'
# 最初の収集を除いた、すべての収集の記録の数。
$runs = (Get-TestFileCount 'runs') - 1
Assert-CWTrue (([string]$last['Text']).Contains('収集 ' + $runs + '回')) ('定期報告の収集の回数は、記録のファイルの数（' + $runs + '）と同じ')
# 期間の中の、すぐに知らせた出来事を、判定の記録から、別に数える。
$events = 0
foreach ($path in [IO.Directory]::GetFiles((Join-Path $data 'judgements'))) { $events += @((Read-CWJsonFile -Path $path).Value['Events'] | Where-Object { [string]$_['Level'] -ceq 'Critical' }).Count }
Assert-CWTrue (([string]$last['Text']).Contains('すぐに知らせたもの: ' + $events + '件')) ('定期報告の出来事の件数は、判定の記録の数（' + $events + '）と同じ')
Assert-CWTrue (([string]$last['Text']).Contains('通知の範囲: 重大だけ（Amazon Linux 2023）')) '定期報告に、範囲を狭めている製品が載る'
Set-TestTime $day.AddDays(1) '10:30:03'
$five = Invoke-TestCollection
foreach ($message in (Read-TestJudgement $five.JudgementId)['Messages']) { Assert-CWTrue ([string]$message['Kind'] -cne 'Report') '次の収集は、定期報告を重ねて作らない' }
$reportId = [string]$last['Id']
Write-Output ('合格 (7) 定期報告（' + $reportId + '。収集 ' + $runs + ' 回、出来事 ' + $events + ' 件）')

# (8) 二重に動かさない。収集が取得元につなぐところで、もう1つの収集を始める。
Set-TestTime $day.AddDays(1) '11:00:03'
$script:second = $null
$script:counts = @()
$nested = {
    param($Request)
    if ($null -eq $script:second) {
        $before = @((Get-TestFileCount 'logs'), (Get-TestFileCount 'judgements'), (Get-TestFileCount 'runs'))
        $script:second = Assert-CWThrows { Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Clock $clock -Zone $tokyo } '動いている間の、2つ目の収集'
        $script:counts = @(($before -join ','), ((Get-TestFileCount 'logs'), (Get-TestFileCount 'judgements'), (Get-TestFileCount 'runs') -join ','))
    }
    & $script:testReceive $Request
}
$six = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Clock $clock -Zone $tokyo -Fetch $nested
Assert-CWTrue ($null -ne $script:second -and $script:second.Message.Contains('前の収集が、まだ動いています')) '2つ目の収集は、前の収集が動いていることを理由に、始まらない'
Assert-CWEqual $script:counts[0] $script:counts[1] '2つ目の収集は、何も書かない'
Assert-CWTrue ([IO.File]::Exists($six.Path)) '1つ目の収集は、最後まで進む'
Write-Output '合格 (8) 二重に動かさない'

}
if ($Part -ceq 'Monitor') { Write-Output '合格 Test-RealMonitor（(1) から (8)）'; return }

# (9) NVD の間隔。過去の時刻で動かす（NVD は、先の時刻の範囲を返せないため）。始めの回は、すべての年のファイルを取る。
$data = Join-Path $root 'nvd'
$nvdSettings = Join-Path $root 'settings-nvd.json'
Write-CWNewFile -Path $nvdSettings -Text ($products + '"Software":[{"Name":"Apache Tomcat","Level":"Critical"},{"Name":"OpenSSL","Level":"Critical"},{"Name":"WordPress","Level":"Critical"}],' + $scoreChange + '}')
$results = [Collections.Generic.List[string]]::new()
$begin = [DateTimeOffset]::UtcNow.AddHours(-4)
foreach ($step in @(@(0, 0), @(30, 0), @(90, 0), @(120, -2), @(150, 0))) {
    $script:offset = $begin.AddMinutes($step[0]).AddSeconds($step[1]) - [DateTimeOffset]::UtcNow
    $run = Invoke-CWCollection -DataDirectory $data -SettingsPath $nvdSettings -Clock $clock -Zone $tokyo -Source 'NVD'
    $took = '取らない'
    foreach ($entry in $run.Steps) { if ([string]$entry['Kind'] -ceq 'NVD') { $took = [string]$entry['Result'] } }
    $results.Add($took)
    $narrow = [string[]]@((Read-TestJudgement $run.JudgementId)['Others'])
    Assert-CWEqual 0 $run.Problems 'NVD を取らなかった回を、問題にしない'
}
Assert-CWEqual 'Complete 取らない 取らない Complete 取らない' ($results.ToArray() -join ' ') 'NVD は、始めと、約2時間後にだけ取る'
Write-Output '合格 (9) NVD の間隔'

# (10) 個別に入れたソフトの、通知の範囲を広げる。NVD からは取り直さない。増えた分は、調査の記録の、直近2か月に変更された、
# スコアが 7.0 以上 9.0 未満の CVE と同じ（版を書いていないソフトなので。調査の記録には、名前に当たる CVE だけが載る）。
# 増えた分は、1件ずつ知らせるものと、ほかの開発元の製品だけなので、判定の記録の Others に加えるものの、どちらか1つにある。
$wideSettings = Join-Path $root 'settings-nvd-wide.json'
Write-CWNewFile -Path $wideSettings -Text ($products + '"Software":[{"Name":"Apache Tomcat"},{"Name":"OpenSSL"},{"Name":"WordPress","Level":"Important"}],' + $scoreChange + '}')
$script:offset = $begin.AddMinutes(160) - [DateTimeOffset]::UtcNow
$run = Invoke-CWCollection -DataDirectory $data -SettingsPath $wideSettings -Clock $clock -Zone $tokyo -Source 'NVD'
$judged = Read-TestJudgement $run.JudgementId
$start = $judged['Start']
$latest = @{}
$paths = [IO.Directory]::GetFiles((Join-Path $data 'sites\NVD'))
[Array]::Sort($paths, [StringComparer]::Ordinal)
$since = ''
foreach ($path in $paths) { $site = (Read-CWJsonFile -Path $path).Value; if (Test-CWKey $site 'Records') { $since = [string]$site['Targets'][0]['Since']; foreach ($key in $site['Records'].Keys) { $latest[[string]$key] = $site['Records'][$key] } } }
Assert-CWTrue ([DateTimeOffset]::Parse($since, $script:CWInvariant) -lt $begin.AddDays(-61)) '直近2か月の始めが、始めの回の2か月前'
$wanted = [Collections.Generic.List[string]]::new()
foreach ($key in $latest.Keys) {
    $top = Get-TestTop $latest[$key]['Scores']
    # 名前に当たる、影響ありの行があるか。製品の記載が無い CVE は、説明文に名前があるので、調査の記録にある。
    $listed = @($latest[$key]['Rows']).Count -eq 0
    foreach ($row in $latest[$key]['Rows']) {
        # CPE は、開発元と製品名だけを見る。WordPress のプラグインの CPE には、動く先として wordpress が入っている。
        $words = [string]$row['Name']
        if ($words -clike 'cpe:*') { $words = $words.Split(':')[3..4] -join ' ' }
        if ($row['Status'] -cne 'NotAffected' -and (' ' + [regex]::Replace($words.ToLowerInvariant(), '[^a-z0-9]+', ' ') + ' ') -cmatch ' (?:apache tomcat|openssl|wordpress)[0-9]* ') { $listed = $true }
    }
    # 変更日は、同じ書き方の世界時なので、文のまま比べられる。
    if ($latest[$key]['Rejected'] -ne $true -and $listed -and [string]::CompareOrdinal([string]$latest[$key]['Modified'], $since) -ge 0 -and $top -ge 7 -and $top -lt 9) { $wanted.Add($key) }
}
$wanted.Sort([StringComparer]::Ordinal)
Assert-CWTrue ($wanted.Count -gt 0) '名前に当たる、スコアが 7.0 以上 9.0 未満の CVE がある（確かめが、意味を持つ）'
Assert-CWTrue ($null -ne $start) '範囲を広げると、監視の開始を知らせる'
$told = [Collections.Generic.List[string]]::new()
foreach ($item in $start['Items']) { $told.Add([string]$item['Key']) }
$grouped = [string[]]@($judged['Others'] | Where-Object { $narrow -cnotcontains $_ })
Assert-CWEqual 0 @($grouped | Where-Object { $told.Contains([string]$_) }).Count '1件ずつ知らせたものは、まとめるものに入れない'
Assert-CWTrue ($grouped.Count -gt 0 -and $told.Count -gt 0) '1件ずつ知らせるものと、まとめるものの、どちらもある（確かめが、意味を持つ）'
$grown = [Collections.Generic.List[string]]::new([string[]]@($told.ToArray() + $grouped))
$grown.Sort([StringComparer]::Ordinal)
Assert-CWEqual ($wanted.ToArray() -join ' ') ($grown.ToArray() -join ' ') '広げて増えたものは、調査の記録から数えたものと同じ'
Assert-CWEqual $grouped.Count ([int]$start['Others']) '監視の開始の知らせに書く、まとめるものの件数'
Assert-CWEqual 'Apache Tomcat OpenSSL WordPress' (@($start['Widened']) -join ' ') '広げたソフトの名前'
Write-Output ('合格 (10) ソフトの範囲を広げる（増えた ' + $grown.Count + ' 件。1件ずつ知らせたもの ' + $told.Count + ' 件、ほかの開発元の製品としてまとめたもの ' + $grouped.Count + ' 件）')
Write-Output ('合格 Test-RealMonitor。記録: ' + $root)
