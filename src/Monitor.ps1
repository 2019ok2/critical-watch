# 監視（docs/design.md 5.6、5.7）。監視の入口（Watch-CriticalWatch.ps1）が、5分おきに動かす。まだ表示していない知らせを、Windows 通知で
# 表示し、Teams への送信の失敗と、収集の止まりを見つける。取得元にはつながず、収集も動かさない。
# 表示するたびに、windows\ に新しいファイルを1つ作る。どこまで表示したかと、続いている問題は、
# いちばん新しい1つから分かる。表示するものが無い回は、何も書かない。
# 要る部品: src/Store.ps1、Judge.ps1、Messages.ps1、Schedule.ps1、Collect.ps1。

# 予定の時刻からこの分数がたつまでは、止まりとしない。収集がこの時間を超えて動いていれば、止まりとする。
# これを超えてたまった知らせは、1つにまとめる（どれも、値の理由は 5.7）。
$script:CWStopGraceMinutes = 15
$script:CWStopRunHours = 2
$script:CWToastLimit = 5
# 予定をさかのぼる日数。連休の後でも、直前の予定が入る長さ。
$script:CWPlanLookBackDays = 14
$script:CWShownFields = @('Id', 'Judgement', 'Remaining', 'Problems', 'Since')

function Read-CWLatestShown {
    # いちばん新しい、読める表示記録。無ければ $null。書きかけのものは、表示し終えたことを示さないので飛ばす。
    param([Parameter(Mandatory = $true)][string]$Folder)
    $ids = Get-CWStoredIds -Folder $Folder -Extension '.json' -Pattern $script:CWOperationIdPattern
    for ($i = $ids.Length - 1; $i -ge 0; $i--) {
        $read = Read-CWJsonFile -Path (Join-Path $Folder ($ids[$i] + '.json'))
        $good = $read.Ok
        if ($good) { foreach ($field in $script:CWShownFields) { if (-not (Test-CWKey $read.Value $field)) { $good = $false } } }
        if ($good -and [string]$read.Value['Id'] -ceq $ids[$i]) { return $read.Value }
    }
    return $null
}

function Get-CWJudgementToasts {
    # 判定の記録1つから、表示する知らせ。すぐに知らせる出来事と監視の開始をまとめた1つと、運用の問題の発生と復旧ごとに1つ。
    param([Parameter(Mandatory = $true)]$Record, [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone)
    $list = [Collections.Generic.List[object]]::new()
    $urgent = [Collections.Generic.List[object]]::new()
    foreach ($event in (Get-CWItems $Record['Events'])) { if ([string]$event['Level'] -ceq 'Critical') { $urgent.Add($event) } }
    $events = $urgent.ToArray()
    $toast = New-CWRunToast -Events $events -Start $Record['Start']
    if ($null -ne $toast) {
        $kev = 0
        foreach ($event in $events) { if ($event['Now']['KevAdded']) { $kev++ } }
        $list.Add([ordered]@{ Toast = $toast; Events = $events.Length; Kev = $kev; Starts = [int]($null -ne $Record['Start']); State = '' })
    }
    foreach ($problem in (Get-CWItems $Record['ProblemEvents'])) {
        $list.Add([ordered]@{ Toast = (New-CWProblemToast -Problem $problem -Zone $Zone); Events = 0; Kev = 0; Starts = 0; State = [string]$problem['State'] })
    }
    return , $list.ToArray()
}

function Get-CWCollectionState {
    # 収集が、予定どおりに終わっているか（5.6）。
    # Watching = 監視が、途切れずに見続けている時間の始まり（$null なら、考えない）。
    # 返すもの: @{ State = Ok か、Running（動いているか、まだ決めない）か、Stopped; Detail = 止まりの内容 }。
    param(
        [Parameter(Mandatory = $true)][string]$DataDirectory, [Parameter(Mandatory = $true)]$Plan, [Parameter(Mandatory = $true)][DateTimeOffset]$Since,
        [Parameter(Mandatory = $true)][DateTimeOffset]$Now, [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone, [AllowNull()]$Watching
    )
    if (-not $Plan.Found) { return [ordered]@{ State = 'Stopped'; Detail = ('タスク ' + $Plan.Name + ' が見つからない') } }
    if (-not $Plan.Enabled) { return [ordered]@{ State = 'Stopped'; Detail = ('タスク ' + $Plan.Name + ' が無効になっている') } }
    if (@($Plan.Triggers).Count -eq 0) { return [ordered]@{ State = 'Stopped'; Detail = ('タスク ' + $Plan.Name + ' に、曜日と時刻の予定が無い') } }
    $logs = Get-CWStoredIds -Folder (Join-Path $DataDirectory 'logs') -Extension '.log' -Pattern $script:CWRunIdPattern
    $runs = Get-CWStoredIds -Folder (Join-Path $DataDirectory 'runs') -Extension '.json' -Pattern $script:CWRunIdPattern
    $log = ''
    $run = ''
    if ($logs.Length -gt 0) { $log = $logs[$logs.Length - 1] }
    if ($runs.Length -gt 0) { $run = $runs[$runs.Length - 1] }
    # 収集の記録が無い進行ログは、動いている収集か、途中で止まった収集。
    $open = [string]::CompareOrdinal($log, $run) -gt 0
    if ($open -and (Test-CWFileInUse -Path (Join-Path $DataDirectory ('logs\' + $log + '.log')))) {
        if (($Now - (ConvertFrom-CWTimeId $log)).TotalHours -le $script:CWStopRunHours) { return [ordered]@{ State = 'Running'; Detail = $null } }
        return [ordered]@{ State = 'Stopped'; Detail = ((Format-CWShownTime -Time $log -Zone $Zone -Format 'HH:mm') + ' に始まった収集が、' + $script:CWStopRunHours + '時間たっても終わらない') }
    }
    $from = $Now.AddDays(-$script:CWPlanLookBackDays)
    if ($Since -gt $from) { $from = $Since }
    $times = Get-CWPlannedTimes -Plan $Plan -From $from -To $Now.AddMinutes(-$script:CWStopGraceMinutes) -Zone $Zone
    if ($times.Length -eq 0) { return [ordered]@{ State = 'Ok'; Detail = $null } }
    $due = $times[$times.Length - 1]
    if ($run) {
        $finished = ConvertFrom-CWTimeId $run
        # 予定の前に始まり、予定の後に終わった収集も、その予定の分とする（その予定の起動は、行われない）。
        if ($finished -lt $due) {
            $read = Read-CWJsonFile -Path (Join-Path $DataDirectory ('runs\' + $run + '.json'))
            if ($read.Ok -and (Test-CWKey $read.Value 'Finished')) { $finished = ConvertFrom-CWTimeText ([string]$read.Value['Finished']) }
        }
        if ($finished -ge $due) { return [ordered]@{ State = 'Ok'; Detail = $null } }
    }
    # サインインやスリープの明けのすぐ後は、逃した予定の収集が、遅れて始まるのを待つ（5.7）。
    if ($null -ne $Watching -and ($Now - [DateTimeOffset]$Watching).TotalMinutes -lt $script:CWStopGraceMinutes) { return [ordered]@{ State = 'Running'; Detail = $null } }
    if ($open -and (ConvertFrom-CWTimeId $log) -ge $due) { return [ordered]@{ State = 'Stopped'; Detail = ((Format-CWShownTime -Time $log -Zone $Zone -Format 'HH:mm') + ' に始まった収集が、途中で止まった') } }
    $format = 'HH:mm'
    if ([TimeZoneInfo]::ConvertTime($due, $Zone).Date -ne [TimeZoneInfo]::ConvertTime($Now, $Zone).Date) { $format = 'MM/dd HH:mm' }
    return [ordered]@{ State = 'Stopped'; Detail = ((Format-CWShownTime -Time (Format-CWTime $due) -Zone $Zone -Format $format) + ' の予定の後に、終えた収集が無い') }
}

function Get-CWTeamsState {
    # いちばん新しい収集の記録から、Teams に送れているか。
    param([Parameter(Mandatory = $true)][string]$DataDirectory)
    $runs = Get-CWStoredIds -Folder (Join-Path $DataDirectory 'runs') -Extension '.json' -Pattern $script:CWRunIdPattern
    if ($runs.Length -eq 0) { return [ordered]@{ State = 'Ok'; Detail = $null } }
    $read = Read-CWJsonFile -Path (Join-Path $DataDirectory ('runs\' + $runs[$runs.Length - 1] + '.json'))
    # 書きかけの収集の記録からは、何も決めない。
    if (-not $read.Ok) { return [ordered]@{ State = 'Running'; Detail = $null } }
    $teams = $read.Value['Teams']
    if ($null -eq $teams -or $null -eq $teams['Failure']) { return [ordered]@{ State = 'Ok'; Detail = $null } }
    return [ordered]@{ State = 'Stopped'; Detail = ('残り ' + [int]$teams['Unsent'] + ' 通。' + [string]$teams['Failure']['Detail']) }
}

function New-CWSummaryToast {
    # たまった知らせをまとめた1つ（5.7）。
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
    # 1回の監視（5.7）。Plan = 収集タスクの予定（Get-CWTaskPlan）。Show = 知らせ（@{ Title; Lines }）を受け取って
    # 表示する。Watching = 監視が、途切れずに見続けている時間の始まり。表示できなければ例外を投げる。その回はそこで終わり、次の回が続きから表示する。
    # 返すもの: @{ Shown = 表示した数 }。
    param(
        [Parameter(Mandatory = $true)][string]$DataDirectory, [Parameter(Mandatory = $true)]$Plan, [Parameter(Mandatory = $true)][scriptblock]$Show,
        [scriptblock]$Clock = { [DateTimeOffset]::UtcNow }, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local, [AllowNull()]$Watching
    )
    $folder = Join-Path $DataDirectory 'windows'
    $now = & $Clock
    $last = Read-CWLatestShown -Folder $folder
    $judgements = Get-CWStoredIds -Folder (Join-Path $DataDirectory 'judgements') -Extension '.json' -Pattern $script:CWRunIdPattern
    $items = [Collections.Generic.List[object]]::new()
    $problems = [ordered]@{}
    if ($null -eq $last) {
        # 初めての回。それより前の判定の分は、表示しない。
        $position = ''
        if ($judgements.Length -gt 0) { $position = $judgements[$judgements.Length - 1] }
        $since = $now
        $items.Add([ordered]@{
                Toast = [ordered]@{ Title = 'Critical Watch: 監視を始めた'; Lines = @('脆弱性の知らせと、収集の止まりを、この通知で知らせる', '5分ごとに確かめる') }
                Events = 0; Kev = 0; Starts = 0; State = ''; Judgement = $position; Remaining = 0; Problems = @()
            })
    }
    else {
        $position = [string]$last['Judgement']
        $since = ConvertFrom-CWTimeText ([string]$last['Since'])
        foreach ($problem in (Get-CWItems $last['Problems'])) { $problems[[string]$problem['Type']] = $problem }
        foreach ($id in $judgements) {
            $order = [string]::CompareOrdinal($id, $position)
            if ($order -lt 0 -or ($order -eq 0 -and [int]$last['Remaining'] -eq 0)) { continue }
            $read = Read-CWJsonFile -Path (Join-Path $DataDirectory ('judgements\' + $id + '.json'))
            # 書きかけの記録は、確定していない判定なので飛ばす（4.2）。知らせるのは、次の収集。
            if (-not (Test-CWJudgementRecord -Read $read -Id $id)) { continue }
            $toasts = Get-CWJudgementToasts -Record $read.Value -Zone $Zone
            $begin = 0
            if ($order -eq 0) { $begin = $toasts.Length - [int]$last['Remaining'] }
            for ($i = $begin; $i -lt $toasts.Length; $i++) {
                $item = $toasts[$i]
                $item['Judgement'] = $id
                $item['Remaining'] = $toasts.Length - 1 - $i
                $item['Problems'] = @($problems.Values)
                $items.Add($item)
                $position = $id
            }
        }
        # 監視が見つける問題（5.6）。続いている間は、繰り返さない。
        $states = [ordered]@{
            TeamsFailed = (Get-CWTeamsState -DataDirectory $DataDirectory)
            CollectionNotStarted = (Get-CWCollectionState -DataDirectory $DataDirectory -Plan $Plan -Since $since -Now $now -Zone $Zone -Watching $Watching)
        }
        foreach ($type in $states.Keys) {
            $state = $states[$type]
            $event = $null
            if ($state.State -ceq 'Stopped' -and -not $problems.Contains($type)) {
                $event = [ordered]@{ State = 'Raised'; Type = $type; Subject = ''; Since = (Format-CWTime $now); Until = $null; Detail = $state.Detail }
                $problems[$type] = $event
            }
            elseif ($state.State -ceq 'Ok' -and $problems.Contains($type)) {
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
    if ($items.Count -gt $script:CWToastLimit) {
        $newest = $items[$items.Count - 1]
        $merged = [ordered]@{ Toast = (New-CWSummaryToast -Items $items.ToArray()); Judgement = $newest['Judgement']; Remaining = $newest['Remaining']; Problems = $newest['Problems'] }
        $items.Clear()
        $items.Add($merged)
    }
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
