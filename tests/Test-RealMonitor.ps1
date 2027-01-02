#Requires -Version 5.1
# 収集を自動で動かすための部分が、正しく働くかを確かめるテストです。収集が止まったことに監視が気づくか、
# 画面に出す通知（Windows 通知）の中身が正しいか、定期報告が1日に1回だけ作られるか、などを見ます。
#
# ここが間違っていると、収集が止まっていても、だれも気づけません。知らせが来ないことを、「急ぐ脆弱性は無い」
# と受け取ってしまいます。
#
# 確かめ方: 実際の CISA KEV、Amazon Linux 2023、NVD からデータを取り、収集と監視を、
# 平日の1日の流れのとおりに動かします。
# 例: 9:50 に監視を始め、10:00 と 10:30 に収集し、11:00 の収集は、わざと動かさない
#
# 画面に出るはずだった通知と、残った記録を、テストに書いた正しい答えと比べます。件数は、残った記録から、
# テストが自分で数えます。数えるときに使うこのシステムの部品は、記録のファイルを読む部品だけです。
# 判定や報告の部品は使いません。同じプログラムで2回数えると、同じ間違いをするので、比べても気づけないためです。
#
# 本物と違う所
# - 時刻: 本当に何時間も待つのではありません。収集と監視に渡す時計だけを、進めたり戻したりします。
#   例: 時計を 11:16 に合わせて監視を動かすと、「11:00 の予定を16分過ぎた」場面になる
# - Windows 通知: 画面には出しません。出すはずだった中身を控えて、それを調べます（設計書 4.1）。
# - 収集のタスク: PC に登録しません。登録したときと同じ形の予定を、監視に渡します（設計書 4.1）。
# - Teams: 本物には送りません。つながらない送り先を使い、送れなかったときの動きだけを見ます。
#   本物の Teams に送る確かめは、tests\Test-RealTeams.ps1 がします。
# 取得元から届いた応答の中身は、変えません。
#
# 確かめること
# (1) 予定の計算: 平日の 10:00 から 17:00 まで、30分おきの15回になります。土曜と日曜には、ありません。
# (2) 監視の始まり: 初めて動かした回は、「監視を始めた」と1つだけ知らせます。何も変わらない回は、
#     知らせることも、記録を書くこともしません。
# (3) 判定の知らせ: 収集が見つけたことを、1回ずつ知らせます。件数は、判定の記録と同じです。
# (4) 収集の止まり: 予定を15分過ぎても、終わった収集が無ければ、「収集の止まり」を1回だけ知らせます。
#     収集が終わると、「復旧」を知らせます。収集が途中で止まったときと、タスクが見つからないときも、同じです。
#     予定を過ぎていても、監視が動き始めてから15分たつまでは、止まりと決めません。タスクが見つからないときは、
#     15分を待たずに知らせます。
# (5) Teams に送れないとき: 送れなかったことを知らせ、直ると「復旧」を知らせます。
# (6) たまった知らせ: まだ出していない知らせが5つを超えたら、1つにまとめます。
# (7) 定期報告: 日付が変わって最初の収集だけが作ります。報告に書く収集の回数は、収集の記録のファイルの数と
#     同じです。いちばん最初の収集だけは、数えません。
# (8) 二重に動かさない: 収集が動いている間に次の収集を始めると、次の収集は、何も書かずに止まります。
# (9) NVD の間隔: 前の調査から約2時間たつまで、NVD からは取りません。
# (10) 通知の範囲を広げたとき: 個別に入れたソフトの範囲を、「重大だけ」から「重要まで」に変えると、
#      増えた分だけを知らせます。
#
# 1つでも違えば、その場でエラーとして止まります。最後まで進めば「合格」と表示します。
#
# 先に、tests\Test-RealNvdScore.ps1 と tests\Test-RealAlasVex.ps1 を動かしておきます。2つが残した調査の記録を、
# 写して使うためです。
#
# 動かし方: powershell.exe -NoProfile -File tests\Test-RealMonitor.ps1 -Online
# 約4分かかります。関係するファイルを変えたときは、GitHub の Windows が自動で動かします。
# -Part Monitor を付けると (1) から (8) だけ、-Part Nvd を付けると (9) と (10) だけを動かします。2つは、
# 互いの結果を使わないので、別々の窓で同時に動かせます。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 4.1、5.6、5.7、7.1 と、11章の「実際の取得元での
# テスト」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# -Online を付けたときだけ、実際の取得元につなぎます。付けなければ、何も確かめずに終わります。-Part は、
# 上の「動かし方」に書いたとおりです。
param([switch]$Online, [ValidateSet('', 'Monitor', 'Nvd')][string]$Part = '')
# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# 名前の書き間違いなどを、見過ごさずにエラーにします。
Set-StrictMode -Version 2.0
# 取得元につながないテストをまとめて動かす Test-CriticalWatch.ps1 は、-Online を付けずに、
# このファイルも動かします。そのときは、省いたことだけを表示して終わります。
if (-not $Online) {
    Write-Output '省略 Test-RealMonitor（実際の取得元につなぐので、手で -Online を付けて動かす）'
    return
}
# テストで共通に使う道具を読み込みます。「同じはず」を確かめ、違えばエラーとして止める Assert-CWEqual
# などが入っています。
. (Join-Path $PSScriptRoot 'Assert.ps1')
# このシステムの部品（src フォルダーのファイル）を、すべて読み込みます。
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
# 実際のデータでのテストが、共通に使う道具を読み込みます。ここでは、前に取った記録を写す Copy-TestNvd と
# Copy-TestVex、通信の処理 testReceive、いちばん高いスコアを選ぶ Get-TestTop を使います。
. (Join-Path $PSScriptRoot 'RealCount.ps1')

# 時刻は、いつも日本の時刻で数えます。動かす PC の時刻の設定が違っても、同じ結果になるようにするためです。
$tokyo = [TimeZoneInfo]::FindSystemTimeZoneById('Tokyo Standard Time')
# このテスト専用のフォルダーを、新しく作ります。その中の records が、このテストの記録の置き場所です。
# ふだんの収集の記録（records）には触れません。
$root = New-CWTestFolder 'monitor'
$data = Join-Path $root 'records'
$settingsPath = Join-Path $root 'settings.json'
# NVD のスコアと、Amazon Linux の VEX（修正版がまだ無い脆弱性の、CVE ごとの文書）は、ほかのテストが実際に取った
# 調査の記録を写して使います。スコアは約260 MB、VEX は約4万個の文書があり、動かすたびに取り直さないためです。
Copy-TestNvd $data
Copy-TestVex $data
# 設定ファイルを作ります。形は、見本（config\settings.sample.json）と同じです。見張るのは Amazon Linux 2023 で、
# 通知の範囲は「重大だけ」にします（Level が Critical）。
$scoreChange = '"ScoreChange":{"Notify":true,"Direction":"Both","MinimumDifference":0.1,"NotifyNewScorer":true}'
$products = '{"Products":[{"Name":"Amazon Linux 2023","Level":"Critical","Except":[]}],'
Write-CWNewFile -Path $settingsPath -Text ($products + '"Software":[],' + $scoreChange + '}')

# 基準の日（day）を決めます。明日か、それより後の、最初の月曜から木曜です。金曜を除くのは、(7) で使う次の日も、
# 平日にするためです。
# 今日にしないのは、(5) で保存する送り先を、どの判定よりも前のものにするためです。送り先は、
# テストの時計ではなく、本当の時刻で保存されます。このシステムが Teams に送るのは、送り先を保存した後の
# 判定だけです（設計書 5.7）。
$day = [TimeZoneInfo]::ConvertTime([DateTimeOffset]::UtcNow, $tokyo).Date.AddDays(1)
while (@('Monday', 'Tuesday', 'Wednesday', 'Thursday') -cnotcontains [string]$day.DayOfWeek) { $day = $day.AddDays(1) }
# 収集と監視に渡す時計です。本当の時刻に、差（offset）を足した時刻を答えます。
# 例: 差が2時間なら、本当の時刻が 9:00 のとき、11:00 と答える
$script:offset = [TimeSpan]::Zero
$clock = { [DateTimeOffset]::UtcNow + $script:offset }
function Set-TestTime {
    # 渡す時計を、Date の日の、Time の時刻に合わせます（日本の時刻）。合わせた後は、実際の時間と同じに進みます。
    # 例: Time に「11:16:00」を渡すと、すぐ後に動かす監視には 11:16 と答え、1分後には 11:17 と答える
    param([Parameter(Mandatory = $true)][datetime]$Date, [Parameter(Mandatory = $true)][string]$Time)
    $target = [DateTimeOffset]::new([DateTime]::SpecifyKind($Date.Date + [TimeSpan]::Parse($Time), [DateTimeKind]::Unspecified), [TimeSpan]::FromHours(9))
    $script:offset = $target - [DateTimeOffset]::UtcNow
}
# 監視に渡す、収集のタスクの予定です。人が、タスク スケジューラの画面で登録する形（README）と同じにします。
# 1つ目は、10:00 から30分おきに、7時間（420分）くり返す予定です。2つ目は、17:00 の予定です。Days の 62 は、
# 月曜から金曜を表します（数え方は src\Schedule.ps1）。
# 始まる日（first）は、基準の日の7日前にします。始まる日より前の予定は、数えられないためです。
$first = $day.AddDays(-7).ToString('yyyy-MM-dd', $script:CWInvariant)
$plan = [ordered]@{ Name = 'CriticalWatch-Collect'; Found = $true; Enabled = $true; Triggers = @(
        [ordered]@{ Start = $first + 'T10:00:00'; Days = 62; IntervalMinutes = 30; DurationMinutes = 420 },
        [ordered]@{ Start = $first + 'T17:00:00'; Days = 62; IntervalMinutes = 0; DurationMinutes = 0 }
    )
}
# 画面に出す代わりに、通知の中身を captured に控えます。監視は、通知を1つ出すたびに、下の show を動かします。
$script:captured = [Collections.Generic.List[object]]::new()
$show = { param($Toast) $script:captured.Add($Toast) }
function Invoke-TestMonitor {
    # 監視を1回動かし、その回に出した通知だけを、一覧にして返します。
    #
    # 受け取る値
    #   UsePlan: 監視に渡す予定。指定が無ければ、上の plan
    #   Watching: 監視が、途切れずに見続けている時間の始まり。指定が無ければ、これは考えない
    param($UsePlan = $plan, $Watching = $null)
    $script:captured.Clear()
    [void](Invoke-CWMonitor -DataDirectory $data -Plan $UsePlan -Clock $clock -Show $show -Zone $tokyo -Watching $Watching)
    return , $script:captured.ToArray()
}
function Invoke-TestCollection {
    # 収集を1回動かします。実際の取得元につなぎます。ただし、NVD の変更分だけは、「変更は0件」
    # という本物の応答で済ませます（tests\RealCount.ps1 の testReceive）。スコアは、上で写した記録を
    # 使うためです。決められた秒数を待つ所は、待たずに進めます。
    # SecretDirectory（Teams の送り先を保存したフォルダー）を渡さなければ、Teams には送りません。
    param([string]$SecretDirectory = '')
    return Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Clock $clock -Zone $tokyo -SecretDirectory $SecretDirectory -Wait { param($Seconds) } -Fetch $script:testReceive
}
function Get-TestFileCount {
    # 記録のフォルダーの中にある、Folder という名前のフォルダーの、ファイルの数を返します。
    # フォルダーがまだ無ければ 0 です。
    # 例: 「runs」なら、収集の記録の数。「windows」なら、出した通知の記録の数
    param([Parameter(Mandatory = $true)][string]$Folder)
    $path = Join-Path $data $Folder
    if (-not [IO.Directory]::Exists($path)) { return 0 }
    return [IO.Directory]::GetFiles($path).Length
}
function Read-TestJudgement {
    # 判定の記録を1つ読みます。このシステムが残した記録で、テストが確かめる相手です。
    param([Parameter(Mandatory = $true)][string]$Id)
    return (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $Id + '.json'))).Value
}

# ここから (1) から (8) です。-Part Nvd を付けたときは、とばします。
if ($Part -cne 'Nvd') {

# 最初は、(1) 予定の計算です。基準の日と同じ週の、月曜 0:00 から1週間の予定を、このシステムに計算させます。
# 平日の5日に15回ずつで、75回になるはずです。
$monday = $day.AddDays( - (([int]$day.DayOfWeek + 6) % 7))
$from = [DateTimeOffset]::new($monday, [TimeSpan]::FromHours(9))
$times = [DateTimeOffset[]](Get-CWPlannedTimes -Plan $plan -From $from -To $from.AddDays(7) -Zone $tokyo)
Assert-CWEqual 75 $times.Length '1週間の予定は、平日の5日に15回ずつ'
# 月曜の分だけを取り出し、時刻の並びを、テストに書いた15個と比べます。
$shown = [Collections.Generic.List[string]]::new()
foreach ($time in $times) { if ([TimeZoneInfo]::ConvertTime($time, $tokyo).Date -eq $monday) { $shown.Add([TimeZoneInfo]::ConvertTime($time, $tokyo).ToString('HH:mm', $script:CWInvariant)) } }
Assert-CWEqual '10:00 10:30 11:00 11:30 12:00 12:30 13:00 13:30 14:00 14:30 15:00 15:30 16:00 16:30 17:00' ($shown.ToArray() -join ' ') '1日の予定の時刻'
# 登録していない名前のタスクを、この PC のタスク スケジューラから探させます。「見つからない」と答えるはずです。
# 登録されているタスクを読むだけで、何も変えません。
$missing = Get-CWTaskPlan -Name 'CriticalWatch-NoSuchTask'
Assert-CWTrue (-not $missing.Found) '登録されていない名前のタスクは、見つからない'
Write-Output '合格 (1) 予定の計算'

# 次は、(2) 監視の始まりです。9:50 に、初めて監視を動かします。「監視を始めた」という通知が、
# 1つだけ出るはずです。
Set-TestTime $day '09:50:00'
$toasts = Invoke-TestMonitor
Assert-CWEqual 1 $toasts.Length '監視を始めた回は、1つだけ表示する'
Assert-CWEqual 'Critical Watch: 監視を始めた' $toasts[0]['Title'] '監視を始めたことの見出し'
# 5分後に、もう一度動かします。何も変わっていないので、通知は出ないはずです。通知の記録も、
# 初めの回の1つのままで、増えていないはずです。
Set-TestTime $day '09:55:00'
Assert-CWEqual 0 (Invoke-TestMonitor).Length '何も変わらない回は、表示しない'
Assert-CWEqual 1 (Get-TestFileCount 'windows') '何も変わらない回は、書き込まない'
Write-Output '合格 (2) 監視の始まり'

# 次は、(3) 判定の知らせです。10:00 に、最初の収集をします。初めてなので、今ある脆弱性をまとめて知らせる「監視の
# 開始」を作ります。定期報告は、まだ作りません。次の日から作るために、この日の日付だけを、判定の記録に書きます。
Set-TestTime $day '10:00:03'
$one = Invoke-TestCollection
$record = Read-TestJudgement $one.JudgementId
Assert-CWTrue ($null -ne $record['Start'] -and [int]$record['Start']['Count'] -gt 0) '最初の収集は、実際のデータから、監視の開始の知らせを作る'
Assert-CWEqual $day.ToString('yyyyMMdd', $script:CWInvariant) $record['Report']['Day'] '最初の収集は、定期報告の起点の日付を書く'
foreach ($message in $record['Messages']) { Assert-CWTrue ([string]$message['Kind'] -cne 'Report') '最初の収集は、定期報告を作らない' }
# 5分後の監視は、それを画面に出すはずです。数は、監視の開始の1つと、運用の問題の数（取得元につながらなかった、
# など）を足したものです。実際の取得元を使うので、運用の問題は、起きることも、起きないこともあります。
Set-TestTime $day '10:05:00'
$toasts = Invoke-TestMonitor
$expected = 1 + @($record['ProblemEvents']).Count
Assert-CWEqual $expected $toasts.Length '監視の開始と、運用の問題の数だけ表示する'
Assert-CWTrue ($toasts[0]['Title'].StartsWith('Critical Watch: 監視の開始 ' + [int]$record['Start']['Count'] + '件', [StringComparison]::Ordinal)) '監視の開始の件数は、判定の記録と同じ'
# すぐに、もう一度動かします。同じ知らせは、出ないはずです。
Assert-CWEqual 0 (Invoke-TestMonitor).Length '同じ知らせを、2回表示しない'
$startCount = [int]$record['Start']['Count']
Write-Output ('合格 (3) 判定の知らせ（監視の開始 ' + $startCount + ' 件）')

# 次は、(4) 収集の止まりと復旧です。まず、10:30 に2回目の収集をします。同じ日なので、定期報告は作りません。
# この回の知らせは、監視を1回動かして、出し終えておきます。
Set-TestTime $day '10:30:03'
$two = Invoke-TestCollection
foreach ($message in (Read-TestJudgement $two.JudgementId)['Messages']) { Assert-CWTrue ([string]$message['Kind'] -cne 'Report') '同じ日の2回目の収集は、定期報告を作らない' }
[void](Invoke-TestMonitor)
# 次の 11:00 の収集は、わざと動かしません。11:14 は、予定の時刻からまだ15分たっていないので、
# 止まりとは決めないはずです。
Set-TestTime $day '11:14:00'
Assert-CWEqual 0 (Invoke-TestMonitor).Length '予定から15分たつまでは、止まりとしない'
# 11:16 は、予定を16分過ぎています。ただし、監視が動き始めて5分しかたっていなければ、まだ決めないはずです。
# サインインしたすぐ後は、逃した予定の収集が、遅れて始まることがあるためです（設計書 5.7）。
# 動き始めて16分たっていれば、止まりを1つ知らせるはずです。
Set-TestTime $day '11:16:00'
Assert-CWEqual 0 (Invoke-TestMonitor -Watching (& $clock).AddMinutes(-5)).Length '監視が動き始めてから15分たつまでは、止まりとしない'
$toasts = Invoke-TestMonitor -Watching (& $clock).AddMinutes(-16)
Assert-CWEqual 1 $toasts.Length '予定を15分過ぎたら、止まりを1つ表示する'
Assert-CWEqual 'Critical Watch: 発生 収集の止まり' $toasts[0]['Title'] '止まりの見出し'
Assert-CWEqual '11:00 の予定の後に、終えた収集が無い' $toasts[0]['Lines'][0] '止まりの1行目'
# 30分後も、まだ止まったままです。同じ知らせを、くり返さないはずです。
Set-TestTime $day '11:46:00'
Assert-CWEqual 0 (Invoke-TestMonitor).Length '続いている止まりは、繰り返さない'
# 12:00 に収集が終わると、復旧を知らせるはずです。この収集が見つけたことの知らせがあれば、先に出るので、
# いちばん後ろの通知を見ます。
Set-TestTime $day '12:00:03'
$three = Invoke-TestCollection
$toasts = Invoke-TestMonitor
Assert-CWEqual 'Critical Watch: 復旧 収集の止まり' $toasts[$toasts.Length - 1]['Title'] '収集が終わったら、復旧を表示する'
# ここからは、収集が途中で止まる場合です。12:30 の収集に、6回まで答えて、7回目からエラーになる時計（broken）
# を渡します。収集は、始めた後で進めなくなり、収集の記録を残せずに終わります。
Set-TestTime $day '12:30:03'
$script:calls = 0
$broken = { $script:calls++; if ($script:calls -gt 6) { throw '時計を読めません。' }; [DateTimeOffset]::UtcNow + $script:offset }
[void](Assert-CWThrows { Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Clock $broken -Zone $tokyo -Fetch $script:testReceive } '途中で止まる収集')
# 12:46 の監視は、12:30 の収集が途中で止まったことを知らせるはずです。収集を始めたことだけは、
# 進行ログに残っています。
Set-TestTime $day '12:46:00'
$toasts = Invoke-TestMonitor
Assert-CWEqual 1 $toasts.Length '途中で止まった収集を、1つ表示する'
Assert-CWEqual '12:30 に始まった収集が、途中で止まった' $toasts[0]['Lines'][0] '途中で止まったことの1行目'
# 13:00 の収集で、元に戻します。止まりの復旧などの知らせは、監視を1回動かして、出し終えておきます。次に、
# 「タスクが見つからない」という予定（gone）を監視に渡すと、そのことを1つ知らせるはずです。元の予定を渡すと、
# 復旧を知らせるはずです。
Set-TestTime $day '13:00:03'
[void](Invoke-TestCollection)
[void](Invoke-TestMonitor)
$gone = [ordered]@{ Name = 'CriticalWatch-Collect'; Found = $false; Enabled = $false; Triggers = @() }
$toasts = Invoke-TestMonitor $gone
Assert-CWEqual 1 $toasts.Length 'タスクが見つからないことを、1つ表示する'
Assert-CWEqual 'タスク CriticalWatch-Collect が見つからない' $toasts[0]['Lines'][0] '見つからないことの1行目'
Assert-CWEqual 'Critical Watch: 復旧 収集の止まり' (Invoke-TestMonitor)[0]['Title'] 'タスクが見つかれば、復旧を表示する'
Write-Output '合格 (4) 収集の止まりと復旧'

# 次は、(5) Teams に送れないときです。つながらない送り先を、このテスト専用のフォルダーに保存します。
# 本物の送り先は使いません。127.0.0.1 は、この PC 自身を表す宛先で、「:9」は、その中の受付の番号です。
# この番号で待っているプログラムは、ふつうは無いので、つながりません。
$secrets = Join-Path $root 'secrets'
Set-TestTime $day '13:10:00'
[void](Save-CWSecret -Folder $secrets -Kind 'TeamsWebhook' -Value 'https://127.0.0.1:9/teams')
# 設定ファイルも、わざと読めない形にします。終わりに、余分な「,」があります。収集は、前に読めた設定で続け、
# 「設定の問題」を知らせます（設計書 7.3）。こうすると、送る知らせが、この回に必ず1つできます。
# 後で正しい設定に戻すと、「復旧」の知らせも1つできます。
$badSettings = Join-Path $root 'settings-bad.json'
Write-CWNewFile -Path $badSettings -Text ($products + '"Software":[],' + $scoreChange + ',}')
Set-TestTime $day '13:30:03'
$failed = Invoke-CWCollection -DataDirectory $data -SettingsPath $badSettings -Clock $clock -Zone $tokyo -SecretDirectory $secrets -Wait { param($Seconds) } -Fetch $script:testReceive
Assert-CWTrue ($null -ne $failed.Teams -and $null -ne $failed.Teams.Failure) 'つながらない送り先には、送れない'
# 監視は、設定の問題と、Teams に送れなかったことを、1つずつ知らせるはずです。
$titles = [Collections.Generic.List[string]]::new()
foreach ($toast in (Invoke-TestMonitor)) { $titles.Add([string]$toast['Title']) }
Assert-CWEqual 'Critical Watch: 発生 設定の問題|Critical Watch: 発生 Teams への送信の失敗' ($titles.ToArray() -join '|') '設定の問題と、送信の失敗を表示する'
# 30分後に、正しい設定で収集します。設定の問題は、これで「復旧」になります。Teams のほうは、送り先を渡さず、
# 送らない収集にします。監視が見るのは、いちばん新しい収集の記録に、「送れなかった」と書いてあるかどうかです。
# 送らなかった回には書いていないので、こちらも「復旧」になるはずです。
Set-TestTime $day '14:00:03'
[void](Invoke-TestCollection)
$titles.Clear()
foreach ($toast in (Invoke-TestMonitor)) { $titles.Add([string]$toast['Title']) }
Assert-CWEqual 'Critical Watch: 復旧 設定の問題|Critical Watch: 復旧 Teams への送信の失敗' ($titles.ToArray() -join '|') '直ったことを表示する'
Write-Output '合格 (5) Teams への送信の失敗'

# 次は、(6) たまった知らせです。監視を動かさない間に、設定の問題を3回起こし、3回直します。
# 14:30 に起こして 14:45 に直し、15時台と16時台も、同じにします。知らせは6つたまり、5つを超えるので、
# 1つにまとめるはずです。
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
# まとめて知らせた後は、もう出すものが無いはずです。
Assert-CWEqual 0 (Invoke-TestMonitor).Length 'まとめた後は、繰り返さない'
Write-Output '合格 (6) たまった知らせ'

# 次は、(7) 定期報告です。次の日の 10:00 に、その日の最初の収集をします。日付が変わったので、
# 定期報告を作るはずです。定期報告は、その回に送るもののうち、いちばん後ろに並びます。
Set-TestTime $day.AddDays(1) '10:00:03'
$four = Invoke-TestCollection
$record = Read-TestJudgement $four.JudgementId
$last = @($record['Messages'] | Where-Object { [string]$_['Kind'] -ceq 'Report' })[0]
Assert-CWEqual ('report_' + $day.AddDays(1).ToString('yyyyMMdd', $script:CWInvariant)) $last['Id'] '日付が変わった最初の収集は、定期報告を作る'
Assert-CWEqual 'Report' $record['Messages'][$record['Messages'].Length - 1]['Kind'] '定期報告は、最後に送る'
# 報告に書いてある収集の回数を、収集の記録のファイルの数と比べます。いちばん最初の収集は、
# 報告では数えないので、1つ引きます。
$runs = (Get-TestFileCount 'runs') - 1
Assert-CWTrue (([string]$last['Text']).Contains('収集 ' + $runs + '回')) ('定期報告の収集の回数は、記録のファイルの数（' + $runs + '）と同じ')
# すぐに知らせた脆弱性の件数も比べます。判定の記録から、すぐに知らせるもの（Level が Critical）を、
# テストが自分で数えます。実際のデータなので、0件のこともあります（実験 AD では、0件でした）。
$events = 0
foreach ($path in [IO.Directory]::GetFiles((Join-Path $data 'judgements'))) { $events += @((Read-CWJsonFile -Path $path).Value['Events'] | Where-Object { [string]$_['Level'] -ceq 'Critical' }).Count }
Assert-CWTrue (([string]$last['Text']).Contains('すぐに知らせたもの: ' + $events + '件')) ('定期報告の出来事の件数は、判定の記録の数（' + $events + '）と同じ')
# 通知の範囲を「重大だけ」に狭めた製品の名前が、報告に載っているはずです。
Assert-CWTrue (([string]$last['Text']).Contains('通知の範囲: 重大だけ（Amazon Linux 2023）')) '定期報告に、範囲を狭めている製品が載る'
# 同じ日の2回目の収集は、報告を重ねて作らないはずです。
Set-TestTime $day.AddDays(1) '10:30:03'
$five = Invoke-TestCollection
foreach ($message in (Read-TestJudgement $five.JudgementId)['Messages']) { Assert-CWTrue ([string]$message['Kind'] -cne 'Report') '次の収集は、定期報告を重ねて作らない' }
$reportId = [string]$last['Id']
Write-Output ('合格 (7) 定期報告（' + $reportId + '。収集 ' + $runs + ' 回、出来事 ' + $events + ' 件）')

# 次は、(8) 二重に動かさないことです。1つ目の収集が取得元につなぐところで、2つ目の収集を始めます。1つ目は、
# まだ終わっていません。
Set-TestTime $day.AddDays(1) '11:00:03'
$script:second = $null
$script:counts = @()
# 1つ目の収集に渡す、通信の処理です。初めて動いたときだけ、2つ目の収集を始め、その前と後で、
# 記録のファイルを数えます。その後は、いつもどおりに取得元につなぎます。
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
# 2つ目は、「前の収集が、まだ動いています」という理由で止まり、ファイルを1つも書かないはずです。1つ目は、
# 最後まで進むはずです。
Assert-CWTrue ($null -ne $script:second -and $script:second.Message.Contains('前の収集が、まだ動いています')) '2つ目の収集は、前の収集が動いていることを理由に、始まらない'
Assert-CWEqual $script:counts[0] $script:counts[1] '2つ目の収集は、何も書かない'
Assert-CWTrue ([IO.File]::Exists($six.Path)) '1つ目の収集は、最後まで進む'
Write-Output '合格 (8) 二重に動かさない'

}
# -Part Monitor を付けたときは、ここで終わります。
if ($Part -ceq 'Monitor') { Write-Output '合格 Test-RealMonitor（(1) から (8)）'; return }

# 次は、(9) NVD の間隔です。NVD は、自動で取るのは2時間に1回までにするよう、求めています。そこで、
# このシステムは、前の調査を始めてから115分たつまで、NVD からは取りません（src\investigations\Nvd.ps1）。
# ここからは、別の記録のフォルダーを使い、本物の NVD につなぎます。始めの回は、すべての年のファイルを取ります。
$data = Join-Path $root 'nvd'
# 設定には、個別に入れたソフトを3つ書きます。通知の範囲は、どれも「重大だけ」です。使っている版は書きません。
$nvdSettings = Join-Path $root 'settings-nvd.json'
Write-CWNewFile -Path $nvdSettings -Text ($products + '"Software":[{"Name":"Apache Tomcat","Level":"Critical"},{"Name":"OpenSSL","Level":"Critical"},{"Name":"WordPress","Level":"Critical"}],' + $scoreChange + '}')
# 時計は、本当の今から4時間前を始まりにします。先の時刻にすると、まだ来ていない期間の変更を、
# NVD に頼むことになるためです。
# 始まりから、0分、30分、90分、2時間の2秒前、2時間30分の5回、収集します。取るのは、始めと、2時間の2秒前の、
# 2回だけのはずです。ちょうど2時間にしないのは、収集の始まる時刻が少し早まっても、取ることを見るためです。
$results = [Collections.Generic.List[string]]::new()
$begin = [DateTimeOffset]::UtcNow.AddHours(-4)
foreach ($step in @(@(0, 0), @(30, 0), @(90, 0), @(120, -2), @(150, 0))) {
    $script:offset = $begin.AddMinutes($step[0]).AddSeconds($step[1]) - [DateTimeOffset]::UtcNow
    $run = Invoke-CWCollection -DataDirectory $data -SettingsPath $nvdSettings -Clock $clock -Zone $tokyo -Source 'NVD'
    $took = '取らない'
    foreach ($entry in $run.Steps) { if ([string]$entry['Kind'] -ceq 'NVD') { $took = [string]$entry['Result'] } }
    $results.Add($took)
    # 1件ずつは知らせず、件数にまとめるものの一覧（Others。くわしくは (10)）を、回ごとに控えます。(10) で、
    # 範囲を広げた後と比べるためです。
    # 取らなかった回を、運用の問題として数えないことも見ます。
    $narrow = [string[]]@((Read-TestJudgement $run.JudgementId)['Others'])
    Assert-CWEqual 0 $run.Problems 'NVD を取らなかった回を、問題にしない'
}
Assert-CWEqual 'Complete 取らない 取らない Complete 取らない' ($results.ToArray() -join ' ') 'NVD は、始めと、約2時間後にだけ取る'
Write-Output '合格 (9) NVD の間隔'

# 最後は、(10) 通知の範囲を広げたときです。始まりから160分後に、3つのソフトの範囲を、「重大だけ」
# から「重要まで」に変えて、収集します。前に取ってから40分しかたっていないので、NVD からは取り直しません。
# 前に取ったものの中から、増えた分だけを知らせるはずです。設定に Level を書かなければ「重要まで」になるので、
# 2つのソフトには書かず、1つには書いて、どちらの書き方も試します。
#
# 増えるはずのものは、テストが、調査の記録から自分で数えます。直近2か月に変更された、スコアが 7.0 以上 9.0
# 未満の CVE です。直近2か月だけなのは、設定に版を書いていないソフトだからです（設計書 7.1）。調査の記録には、
# ソフトの名前に当たる CVE だけが載っています。
#
# 増えたものは、次の2つの、どちらか1つに入ります。
# - 1件ずつ知らせるもの
# - 1件ずつは知らせず、件数にまとめるもの（Others）。ソフトの名前の一部だけが同じで、開発元が違う製品の CVE。
#   例: WordPress のプラグイン
$wideSettings = Join-Path $root 'settings-nvd-wide.json'
Write-CWNewFile -Path $wideSettings -Text ($products + '"Software":[{"Name":"Apache Tomcat"},{"Name":"OpenSSL"},{"Name":"WordPress","Level":"Important"}],' + $scoreChange + '}')
$script:offset = $begin.AddMinutes(160) - [DateTimeOffset]::UtcNow
$run = Invoke-CWCollection -DataDirectory $data -SettingsPath $wideSettings -Clock $clock -Zone $tokyo -Source 'NVD'
$judged = Read-TestJudgement $run.JudgementId
$start = $judged['Start']
# NVD の調査の記録を、古い順に読みます。同じ CVE が何度も載っていれば、いちばん新しい中身を残します。since は、
# 直近2か月の始まりの時刻です。調査の記録に書いてあるものを使います。
$latest = @{}
$paths = [IO.Directory]::GetFiles((Join-Path $data 'sites\NVD'))
[Array]::Sort($paths, [StringComparer]::Ordinal)
$since = ''
foreach ($path in $paths) { $site = (Read-CWJsonFile -Path $path).Value; if (Test-CWKey $site 'Records') { $since = [string]$site['Targets'][0]['Since']; foreach ($key in $site['Records'].Keys) { $latest[[string]$key] = $site['Records'][$key] } } }
# その時刻が、始めの回の約2か月前になっているかを見ます。このシステムは、2か月を62日として数えます。
# 1日の余裕を見て、61日前よりも前なら、正しいとします。
Assert-CWTrue ([DateTimeOffset]::Parse($since, $script:CWInvariant) -lt $begin.AddDays(-61)) '直近2か月の始めが、始めの回の2か月前'
# 増えるはずのもの（wanted）を数えます。ここでは、このシステムの判定の部品を使いません。
$wanted = [Collections.Generic.List[string]]::new()
foreach ($key in $latest.Keys) {
    $top = Get-TestTop $latest[$key]['Scores']
    # 3つのソフトのどれかの名前で、「影響なし」ではない行があるかを調べます（listed）。
    # 製品の行が1つも無い CVE は、「ある」とします。調査の記録に載っているのは、説明の文に、
    # ソフトの名前があったためです。
    $listed = @($latest[$key]['Rows']).Count -eq 0
    foreach ($row in $latest[$key]['Rows']) {
        # 名前が「cpe:」で始まるとき（製品を表す決まった形の名前。「:」で区切る）は、開発元と製品名の所だけを
        # 見ます。WordPress のプラグインでは、後ろのほうに、動かす先として「wordpress」が入っているためです。
        # 例: 「cpe:2.3:a:acme:forms:1.2:*:*:*:*:wordpress:*:*」からは「acme forms」を取り出すので、
        #     WordPress には当たらない
        $words = [string]$row['Name']
        if ($words -clike 'cpe:*') { $words = $words.Split(':')[3..4] -join ' ' }
        # 小文字にして、英字と数字のほかを空白に替えてから、ソフトの名前を、語の単位で探します。
        # 後ろに数字が付いた名前も、当たりとします。
        # 例: 「OpenSSL11」は「 openssl11 」になるので、当たる。「MyOpenSSL」は、前に空白が無いので、当たらない
        if ($row['Status'] -cne 'NotAffected' -and (' ' + [regex]::Replace($words.ToLowerInvariant(), '[^a-z0-9]+', ' ') + ' ') -cmatch ' (?:apache tomcat|openssl|wordpress)[0-9]* ') { $listed = $true }
    }
    # 条件に当たる CVE だけを残します。NVD が取り消したものは、除きます。変更の時刻（Modified）と since は、
    # どちらも UTC（世界で共通の時刻）で、同じ書き方なので、文字の並びのまま、前か後かを比べられます。
    # 例: 「2026-12-30T03:15…」は「2026-11-01T02:00…」より後
    if ($latest[$key]['Rejected'] -ne $true -and $listed -and [string]::CompareOrdinal([string]$latest[$key]['Modified'], $since) -ge 0 -and $top -ge 7 -and $top -lt 9) { $wanted.Add($key) }
}
$wanted.Sort([StringComparer]::Ordinal)
# 増えるはずのものが1件も無ければ、エラーとして止めます。0件どうしを比べても、確かめたことにならないためです。
Assert-CWTrue ($wanted.Count -gt 0) '名前に当たる、スコアが 7.0 以上 9.0 未満の CVE がある（確かめが、意味を持つ）'
Assert-CWTrue ($null -ne $start) '範囲を広げると、監視の開始を知らせる'
# このシステムが知らせたものを、2つに分けて取り出します。told は、1件ずつ知らせたものです。grouped は、
# 件数にまとめたもの（Others）のうち、範囲を広げる前には無かったものです。同じ CVE が、
# 両方に入っていてはいけません。
$told = [Collections.Generic.List[string]]::new()
foreach ($item in $start['Items']) { $told.Add([string]$item['Key']) }
$grouped = [string[]]@($judged['Others'] | Where-Object { $narrow -cnotcontains $_ })
Assert-CWEqual 0 @($grouped | Where-Object { $told.Contains([string]$_) }).Count '1件ずつ知らせたものは、まとめるものに入れない'
# どちらも1件以上あることを、確かめます。片方だけでは、確かめたことにならないためです。
Assert-CWTrue ($grouped.Count -gt 0 -and $told.Count -gt 0) '1件ずつ知らせるものと、まとめるものの、どちらもある（確かめが、意味を持つ）'
# 2つを合わせると、テストが数えた wanted と、ちょうど同じになるはずです。
$grown = [Collections.Generic.List[string]]::new([string[]]@($told.ToArray() + $grouped))
$grown.Sort([StringComparer]::Ordinal)
Assert-CWEqual ($wanted.ToArray() -join ' ') ($grown.ToArray() -join ' ') '広げて増えたものは、調査の記録から数えたものと同じ'
# 監視の開始の知らせに書いた、まとめた件数と、範囲を広げたソフトの名前も比べます。
Assert-CWEqual $grouped.Count ([int]$start['Others']) '監視の開始の知らせに書く、まとめるものの件数'
Assert-CWEqual 'Apache Tomcat OpenSSL WordPress' (@($start['Widened']) -join ' ') '広げたソフトの名前'
Write-Output ('合格 (10) ソフトの範囲を広げる（増えた ' + $grown.Count + ' 件。1件ずつ知らせたもの ' + $told.Count + ' 件、ほかの開発元の製品としてまとめたもの ' + $grouped.Count + ' 件）')
Write-Output ('合格 Test-RealMonitor。記録: ' + $root)
