# 「監視」の1回分の仕事をする部品です。監視の入口（Watch-CriticalWatch.ps1）が、5分おきに動かします。
#
# 1回の監視で、次の3つを調べ、知らせることがあれば Windows 通知で出します。
# - まだ画面に出していない知らせがあるか。収集が残した「判定の記録」から探します。
# - 知らせを Teams に送れているか。いちばん新しい「収集の記録」を見ます。
# - 収集が、予定どおりに終わっているか。タスクの予定と、進行ログと、収集の記録を比べます。
# 見るのは、この PC にある記録と予定だけです。取得元にはつながず、収集も動かしません。
#
# 知らせを1つ出すたびに、何を出したかを、records\windows フォルダーに、新しいファイルで残します。
# このファイルを「表示記録」と呼びます。次の回は、いちばん新しい表示記録を1つ読めば、どこまで出したかと、
# まだ直っていない問題が分かります。出すものが無い回は、何も書きません。
#
# 使う部品は、src フォルダーの Store.ps1、Judge.ps1、Messages.ps1、Schedule.ps1、Collect.ps1 です。
# 「設計書」は docs/design.md です。くわしい決まりは、その 5.6 と 5.7 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 監視で使う、3つの数です。そう決めた理由の全体は、設計書 5.7 にあります。
# - 15分: 予定の時刻からこの時間がたつまでは、収集が止まっているとは決めません。PC が予定の時刻に
#   動いていなかったとき、Windows は、10分待ってから遅れて収集を動かすためです。
# - 2時間: 収集がこの時間を超えて動いていたら、止まっているとします。ソフトを69個書いた設定の、
#   初めての収集でも、約79分で終わりました（実験 AZ）。
# - 5つ: まだ出していない知らせがこの数を超えたら、1つにまとめます。サインアウトしていた間の分が、
#   続けて出るのを防ぐためです。5つなら、続けて出しても30秒ほどで済みます（測った数ではなく、決めた数）。
$script:CWStopGraceMinutes = 15
$script:CWStopRunHours = 2
$script:CWToastLimit = 5
# 予定を、何日前までさかのぼって調べるかです。14日あれば、連休の後でも、休みに入る前の最後の予定が見つかります。
$script:CWPlanLookBackDays = 14
# 表示記録に必ず書いてある項目の名前です。どれかが無ければ、書きかけの記録とみなします。
$script:CWShownFields = @('Id', 'Judgement', 'Remaining', 'Problems', 'Since')

function Read-CWLatestShown {
    # いちばん新しい表示記録を読んで返します。1つも無ければ、値なし（$null）を返します。
    # 書きかけの表示記録は、とばします。知らせを出し終えたことの証拠にならないためです。
    param([Parameter(Mandatory = $true)][string]$Folder)
    $ids = Get-CWStoredIds -Folder $Folder -Extension '.json' -Pattern $script:CWOperationIdPattern
    # 新しいものから順に開き、最後まで書けているものが見つかったら、それを返します。
    for ($i = $ids.Length - 1; $i -ge 0; $i--) {
        $read = Read-CWJsonFile -Path (Join-Path $Folder ($ids[$i] + '.json'))
        $good = $read.Ok
        if ($good) { foreach ($field in $script:CWShownFields) { if (-not (Test-CWKey $read.Value $field)) { $good = $false } } }
        if ($good -and [string]$read.Value['Id'] -ceq $ids[$i]) { return $read.Value }
    }
    return $null
}

function Get-CWJudgementToasts {
    # 判定の記録1つから、画面に出す知らせを作ります。
    # - すぐに知らせる脆弱性（重大か、悪用が確認されたもの）と、監視の開始は、まとめて1つの知らせにします。
    # - 運用の問題（取得元につながらない、など）は、発生と復旧ごとに、1つずつの知らせにします。
    # 「重要」の脆弱性は、定期報告で知らせるので、画面には出しません。
    #
    # 返す値: 知らせの一覧。1つの知らせは、次のものを持つ表
    #   Toast: 見出し（Title）と文（Lines）
    #   Events、Kev、Starts: 脆弱性の件数、そのうち悪用が確認されたものの件数、監視の開始があれば 1
    #   State: 運用の問題なら、Raised（発生）か Resolved（復旧）。ほかは空
    # Events から State までは、知らせがたまったときに、1つにまとめるために使います（下の New-CWSummaryToast）。
    param([Parameter(Mandatory = $true)]$Record, [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone)
    $list = [Collections.Generic.List[object]]::new()
    $urgent = [Collections.Generic.List[object]]::new()
    # すぐに知らせるものだけを選びます。記録の中では、Level が Critical になっています。
    foreach ($event in (Get-CWItems $Record['Events'])) { if ([string]$event['Level'] -ceq 'Critical') { $urgent.Add($event) } }
    $events = $urgent.ToArray()
    # 選んだ脆弱性と監視の開始から、知らせを1つ作ります。どちらも無ければ、作りません。
    $toast = New-CWRunToast -Events $events -Start $Record['Start']
    if ($null -ne $toast) {
        $kev = 0
        foreach ($event in $events) { if ($event['Now']['KevAdded']) { $kev++ } }
        $list.Add([ordered]@{ Toast = $toast; Events = $events.Length; Kev = $kev; Starts = [int]($null -ne $Record['Start']); State = '' })
    }
    # 運用の問題の、発生と復旧の知らせを加えます。
    foreach ($problem in (Get-CWItems $Record['ProblemEvents'])) {
        $list.Add([ordered]@{ Toast = (New-CWProblemToast -Problem $problem -Zone $Zone); Events = 0; Kev = 0; Starts = 0; State = [string]$problem['State'] })
    }
    return , $list.ToArray()
}

function Get-CWCollectionState {
    # 収集が、予定どおりに終わっているかを調べます（設計書 5.6）。
    #
    # 受け取る値
    #   DataDirectory: 記録のフォルダー
    #   Plan: 収集のタスクの予定（src/Schedule.ps1 の Get-CWTaskPlan が返す表）
    #   Since: 監視を初めて動かした時刻。これより前の予定は、調べない
    #   Now: 今の時刻
    #   Zone: どの国の時刻で、予定を数え、文に書くか
    #   Watching: 監視が、途切れずに見続けている時間の始まり。値なし（$null）なら、これは考えない
    # 返す値（表）
    #   State: Ok は、予定どおり。Running は、収集が動いているか、まだ決められない。Stopped は、止まっている
    #   Detail: 止まっているときに、何が起きているかを書いた文。ほかのときは、値なし（$null）
    param(
        [Parameter(Mandatory = $true)][string]$DataDirectory, [Parameter(Mandatory = $true)]$Plan, [Parameter(Mandatory = $true)][DateTimeOffset]$Since,
        [Parameter(Mandatory = $true)][DateTimeOffset]$Now, [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone, [AllowNull()]$Watching
    )
    # 初めに、タスクそのものを見ます。タスクが見つからない、無効にしてある、予定が1つも無い、のどれかなら、
    # 収集は動きません。
    if (-not $Plan.Found) { return [ordered]@{ State = 'Stopped'; Detail = ('タスク ' + $Plan.Name + ' が見つからない') } }
    if (-not $Plan.Enabled) { return [ordered]@{ State = 'Stopped'; Detail = ('タスク ' + $Plan.Name + ' が無効になっている') } }
    if (@($Plan.Triggers).Count -eq 0) { return [ordered]@{ State = 'Stopped'; Detail = ('タスク ' + $Plan.Name + ' に、曜日と時刻の予定が無い') } }
    # いちばん新しい進行ログと、いちばん新しい収集の記録を見つけます。収集は、始めるときに進行ログを、
    # 終わるときに収集の記録を作ります。どちらにも、同じ実行ID の名前が付きます。
    $logs = Get-CWStoredIds -Folder (Join-Path $DataDirectory 'logs') -Extension '.log' -Pattern $script:CWRunIdPattern
    $runs = Get-CWStoredIds -Folder (Join-Path $DataDirectory 'runs') -Extension '.json' -Pattern $script:CWRunIdPattern
    $log = ''
    $run = ''
    if ($logs.Length -gt 0) { $log = $logs[$logs.Length - 1] }
    if ($runs.Length -gt 0) { $run = $runs[$runs.Length - 1] }
    # 進行ログのほうが新しければ、その収集の記録は、まだありません。今も動いているか、途中で止まったかの、
    # どちらかです。進行ログが書き込みのために開いたままなら、動いています。2時間までは待ち、超えていたら、
    # 止まっているとします。
    $open = [string]::CompareOrdinal($log, $run) -gt 0
    if ($open -and (Test-CWFileInUse -Path (Join-Path $DataDirectory ('logs\' + $log + '.log')))) {
        if (($Now - (ConvertFrom-CWTimeId $log)).TotalHours -le $script:CWStopRunHours) { return [ordered]@{ State = 'Running'; Detail = $null } }
        return [ordered]@{ State = 'Stopped'; Detail = ((Format-CWShownTime -Time $log -Zone $Zone -Format 'HH:mm') + ' に始まった収集が、' + $script:CWStopRunHours + '時間たっても終わらない') }
    }
    # 調べる予定を1つ決めます。今から15分前までの予定のうち、いちばん新しいものです。さかのぼるのは、
    # 14日前までです。監視を初めて動かしたのがそれより後なら、その時刻までにします。当てはまる予定が無ければ、
    # 問題はありません。
    # 例（平日の 10:00 から 17:00 まで、30分おきの予定のとき）: 月曜の 10:20 なら、10:00 の予定を調べる。
    # 月曜の 10:10 なら、前の金曜の 17:00 の予定を調べる
    $from = $Now.AddDays(-$script:CWPlanLookBackDays)
    if ($Since -gt $from) { $from = $Since }
    $times = Get-CWPlannedTimes -Plan $Plan -From $from -To $Now.AddMinutes(-$script:CWStopGraceMinutes) -Zone $Zone
    if ($times.Length -eq 0) { return [ordered]@{ State = 'Ok'; Detail = $null } }
    $due = $times[$times.Length - 1]
    # その予定の時刻か、それより後に終わった収集があれば、予定どおりです。まず、いちばん新しい収集を始めた
    # 時刻を、予定の時刻と比べます。
    if ($run) {
        $finished = ConvertFrom-CWTimeId $run
        # 予定の前に始まった収集でも、終わったのが予定の後なら、その予定の分とします。収集が動いている間は、
        # 次の予定の時刻が来ても、新しい収集は始まらないためです。
        if ($finished -lt $due) {
            $read = Read-CWJsonFile -Path (Join-Path $DataDirectory ('runs\' + $run + '.json'))
            if ($read.Ok -and (Test-CWKey $read.Value 'Finished')) { $finished = ConvertFrom-CWTimeText ([string]$read.Value['Finished']) }
        }
        if ($finished -ge $due) { return [ordered]@{ State = 'Ok'; Detail = $null } }
    }
    # ここまで来たら、その予定の後に終わった収集は、ありません。ただし、サインインした後や、
    # PC がスリープから戻った後の15分間は、まだ決めません。逃した予定の収集が、遅れて始まるのを
    # 待つためです（設計書 5.7）。
    if ($null -ne $Watching -and ($Now - [DateTimeOffset]$Watching).TotalMinutes -lt $script:CWStopGraceMinutes) { return [ordered]@{ State = 'Running'; Detail = $null } }
    # 止まっていると決めたので、何が起きているかを文にします。予定の後に始まった収集の進行ログがあれば、
    # 途中で止まっています。
    if ($open -and (ConvertFrom-CWTimeId $log) -ge $due) { return [ordered]@{ State = 'Stopped'; Detail = ((Format-CWShownTime -Time $log -Zone $Zone -Format 'HH:mm') + ' に始まった収集が、途中で止まった') } }
    # そうでなければ、予定の後に始まった収集がありません。文には、予定の時刻を書きます。今日の予定でなければ、
    # 月と日も付けます。
    $format = 'HH:mm'
    if ([TimeZoneInfo]::ConvertTime($due, $Zone).Date -ne [TimeZoneInfo]::ConvertTime($Now, $Zone).Date) { $format = 'MM/dd HH:mm' }
    return [ordered]@{ State = 'Stopped'; Detail = ((Format-CWShownTime -Time (Format-CWTime $due) -Zone $Zone -Format $format) + ' の予定の後に、終えた収集が無い') }
}

function Get-CWTeamsState {
    # 知らせを Teams に送れているかを、いちばん新しい収集の記録から調べます。
    # 返す値の形は、上の Get-CWCollectionState と同じです。送れなかったら Stopped、
    # 収集の記録が書きかけなら Running（まだ決められない）、ほかは Ok です。送るものが無かったときと、
    # 送り先の URL が無いときも、Ok にします。
    param([Parameter(Mandatory = $true)][string]$DataDirectory)
    $runs = Get-CWStoredIds -Folder (Join-Path $DataDirectory 'runs') -Extension '.json' -Pattern $script:CWRunIdPattern
    if ($runs.Length -eq 0) { return [ordered]@{ State = 'Ok'; Detail = $null } }
    $read = Read-CWJsonFile -Path (Join-Path $DataDirectory ('runs\' + $runs[$runs.Length - 1] + '.json'))
    # 書きかけの収集の記録からは、何も決めません。
    if (-not $read.Ok) { return [ordered]@{ State = 'Running'; Detail = $null } }
    # 送れなかったときは、収集の記録の Teams の所に、理由（Failure）が書いてあります。残っている数と理由を、
    # 文にして返します。
    $teams = $read.Value['Teams']
    if ($null -eq $teams -or $null -eq $teams['Failure']) { return [ordered]@{ State = 'Ok'; Detail = $null } }
    return [ordered]@{ State = 'Stopped'; Detail = ('残り ' + [int]$teams['Unsent'] + ' 通。' + [string]$teams['Failure']['Detail']) }
}

function New-CWSummaryToast {
    # たまっていた知らせを、1つにまとめます（設計書 5.7）。1件ずつの中身は書かず、件数を足して書きます。
    # 例: 「脆弱性 7件（うち KEV 2件）、監視の開始 1件」と「運用の問題: 発生 1件、復旧 1件」の2行
    param([Parameter(Mandatory = $true)][object[]]$Items)
    $sum = @{ Events = 0; Kev = 0; Starts = 0; Raised = 0; Resolved = 0 }
    foreach ($item in $Items) {
        foreach ($name in @('Events', 'Kev', 'Starts')) { $sum[$name] += [int]$item[$name] }
        if ($item['State']) { $sum[[string]$item['State']]++ }
    }
    $line = '脆弱性 ' + $sum.Events + '件（うち KEV ' + $sum.Kev + '件）'
    if ($sum.Starts -gt 0) { $line += '、監視の開始 ' + $sum.Starts + '件' }
    return [ordered]@{ Title = ('Critical Watch: たまっていた知らせ ' + $Items.Length + '件'); Lines = @($line, ('運用の問題: 発生 ' + $sum.Raised + '件、復旧 ' + $sum.Resolved + '件')) }
}

function Invoke-CWMonitor {
    # 監視の1回分の仕事をします（設計書 5.7）。次の順に進めます。
    # 1. 前に出した所の続きから、まだ画面に出していない知らせを集めます。
    # 2. Teams に送れているかと、収集が止まっていないかを調べ、知らせることがあれば加えます。
    # 3. 集めた知らせを、古い順に1つずつ画面に出し、そのたびに表示記録を残します。
    # 画面に出せなければ、エラーとして止めます。その回はそこで終わり、次の回が、続きから出します。
    #
    # 受け取る値
    #   DataDirectory: 記録のフォルダー
    #   Plan: 収集のタスクの予定（src/Schedule.ps1 の Get-CWTaskPlan が返す表）
    #   Show: 知らせを1つ受け取って、画面に出す処理。知らせは、Title（見出し）と Lines（文の一覧）を入れた表
    #   Clock: 今の時刻を答える処理。指定が無ければ、PC の時計を使う。テストでは、進めた時刻を答えるものを渡す
    #   Zone: どの国の時刻で、予定を数え、文に書くか。指定が無ければ、この PC の時刻
    #   Watching: 監視が、途切れずに見続けている時間の始まり（上の Get-CWCollectionState に渡す）
    # 返す値: 出した知らせの数（Shown）を入れた表
    param(
        [Parameter(Mandatory = $true)][string]$DataDirectory, [Parameter(Mandatory = $true)]$Plan, [Parameter(Mandatory = $true)][scriptblock]$Show,
        [scriptblock]$Clock = { [DateTimeOffset]::UtcNow }, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local, [AllowNull()]$Watching
    )
    # 前に出した所を知るために、いちばん新しい表示記録を読みます。判定の記録は、ここでは番号だけを集めます。
    $folder = Join-Path $DataDirectory 'windows'
    $now = & $Clock
    $last = Read-CWLatestShown -Folder $folder
    $judgements = Get-CWStoredIds -Folder (Join-Path $DataDirectory 'judgements') -Extension '.json' -Pattern $script:CWRunIdPattern
    # これから出す知らせを入れる一覧と、監視が見つけて、まだ直っていない問題を入れる表です。
    $items = [Collections.Generic.List[object]]::new()
    $problems = [ordered]@{}
    if ($null -eq $last) {
        # 初めての回です。これまでの判定の知らせは、出しません。いちばん新しい判定までを、
        # もう出したことにします。代わりに「監視を始めた」と出します。通知が画面に出ることを、
        # その場で確かめられるようにするためです。
        $position = ''
        if ($judgements.Length -gt 0) { $position = $judgements[$judgements.Length - 1] }
        $since = $now
        $items.Add([ordered]@{
                Toast = [ordered]@{ Title = 'Critical Watch: 監視を始めた'; Lines = @('脆弱性の知らせと、収集の止まりを、この通知で知らせる', '5分ごとに確かめる') }
                Events = 0; Kev = 0; Starts = 0; State = ''; Judgement = $position; Remaining = 0; Problems = @()
            })
    }
    else {
        # 2回目からです。表示記録から、どの判定まで出したか、監視を初めて動かした時刻、
        # まだ直っていない問題を読みます。
        $position = [string]$last['Judgement']
        $since = ConvertFrom-CWTimeText ([string]$last['Since'])
        foreach ($problem in (Get-CWItems $last['Problems'])) { $problems[[string]$problem['Type']] = $problem }
        # 判定の記録を、古い順に見ます。もう出し終えた判定は、とばします。Remaining は、その判定の知らせのうち、
        # まだ出していない数です。0 なら、出し終えています。
        foreach ($id in $judgements) {
            $order = [string]::CompareOrdinal($id, $position)
            if ($order -lt 0 -or ($order -eq 0 -and [int]$last['Remaining'] -eq 0)) { continue }
            $read = Read-CWJsonFile -Path (Join-Path $DataDirectory ('judgements\' + $id + '.json'))
            # 書きかけの記録は、判定が最後まで終わっていないので、とばします（設計書 4.2）。その分は、
            # 次の収集が判定し直して、知らせます。
            if (-not (Test-CWJudgementRecord -Read $read -Id $id)) { continue }
            $toasts = Get-CWJudgementToasts -Record $read.Value -Zone $Zone
            # 途中まで出した判定なら、残りから出します。例: 5つのうち、まだ出していないのが
            # 2つなら、4つ目から出す
            $begin = 0
            if ($order -eq 0) { $begin = $toasts.Length - [int]$last['Remaining'] }
            # 知らせごとに、どの判定のものか、その判定の残りがいくつか、まだ直っていない問題は何かを付けます。
            # 後で、表示記録に書くためです。
            for ($i = $begin; $i -lt $toasts.Length; $i++) {
                $item = $toasts[$i]
                $item['Judgement'] = $id
                $item['Remaining'] = $toasts.Length - 1 - $i
                $item['Problems'] = @($problems.Values)
                $items.Add($item)
                $position = $id
            }
        }
        # 監視が自分で見つける問題は、2つです（設計書 5.6）。TeamsFailed は、Teams に送れていないこと。
        # CollectionNotStarted は、収集が止まっていることです。
        $states = [ordered]@{
            TeamsFailed = (Get-CWTeamsState -DataDirectory $DataDirectory)
            CollectionNotStarted = (Get-CWCollectionState -DataDirectory $DataDirectory -Plan $Plan -Since $since -Now $now -Zone $Zone -Watching $Watching)
        }
        # 前の回に無かった問題が起きていれば「発生」を、前の回からの問題が直っていれば「復旧」を知らせます。
        # 問題が続いている間は、くり返しません。まだ決められないとき（Running）は、何も知らせません。
        foreach ($type in $states.Keys) {
            $state = $states[$type]
            $event = $null
            if ($state.State -ceq 'Stopped' -and -not $problems.Contains($type)) {
                # Since（いつから）には、監視が見つけた時刻を書きます。起きた時刻ではありません。
                $event = [ordered]@{ State = 'Raised'; Type = $type; Subject = ''; Since = (Format-CWTime $now); Until = $null; Detail = $state.Detail }
                $problems[$type] = $event
            }
            elseif ($state.State -ceq 'Ok' -and $problems.Contains($type)) {
                # 直ったので、まだ直っていない問題の表から除きます。
                $was = $problems[$type]
                $event = [ordered]@{ State = 'Resolved'; Type = $type; Subject = ''; Since = [string]$was['Since']; Until = (Format-CWTime $now); Detail = [string]$was['Detail'] }
                $problems.Remove($type)
            }
            if ($null -eq $event) { continue }
            $items.Add([ordered]@{
                    Toast = (New-CWProblemToast -Problem $event -Zone $Zone); Events = 0; Kev = 0; Starts = 0; State = $event.State
                    Judgement = $position; Remaining = 0; Problems = @($problems.Values)
                })
        }
    }
    # 5つを超えてたまっていたら、1つにまとめます。どこまで出したかは、いちばん新しい知らせのものを使います。
    if ($items.Count -gt $script:CWToastLimit) {
        $newest = $items[$items.Count - 1]
        $merged = [ordered]@{ Toast = (New-CWSummaryToast -Items $items.ToArray()); Judgement = $newest['Judgement']; Remaining = $newest['Remaining']; Problems = $newest['Problems'] }
        $items.Clear()
        $items.Add($merged)
    }
    # 古い順に、画面に出してから、表示記録を残します。この順番なので、出していない知らせを「出した」
    # と記録することはありません。出した直後に止まると、次の回にもう一度出ますが、知らせが漏れるよりよいと
    # 決めています（設計書 10章）。
    foreach ($item in $items) {
        & $Show $item['Toast']
        $id = New-CWOperationId -Folder $folder -Extension '.json' -NowUtc (& $Clock)
        Write-CWNewFile -Path (Join-Path $folder ($id + '.json')) -Text (ConvertTo-CWJson ([ordered]@{
                    Id = $id; Title = [string]$item['Toast']['Title']; Lines = @($item['Toast']['Lines']); Judgement = $item['Judgement']; Remaining = $item['Remaining']
                    Problems = @($item['Problems']); Since = (Format-CWTimeText $since); Account = [Environment]::UserDomainName + '\' + [Environment]::UserName
                }))
    }
    return [pscustomobject]@{ Shown = $items.Count }
}
