# 収集が「いつ動く予定か」を調べる部品です。
#
# 人が Windows の「タスク スケジューラ」の画面で登録したタスクから、予定を読み取ります。
# 予定の時刻を過ぎても収集が動いていないことに、監視が気づけるようにするためです。使うのは、
# 監視（src\Monitor.ps1）だけです。
# 予定は読むだけです。タスクの登録、変更、削除、起動はしません。プログラムがタスクを操作すると、
# ウイルス対策ソフトに疑われるためです（設計書 4.1）。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 4.1 と 5.7 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 収集のタスクの名前です。人がタスクを登録するときに、この名前を付けます（README）。
$script:CWCollectTaskName = 'CriticalWatch-Collect'
# タスクの予定に書いてある日時の形です。例: 2027-01-04T10:00:00
$script:CWTaskTimeFormat = 'yyyy-MM-ddTHH:mm:ss'

function ConvertFrom-CWTaskSpan {
    # タスクの設定に書いてある時間の長さを、分の数に直します。
    # Windows は、長さを「PT30M」（30分）、「PT7H」（7時間）、「P1D」（1日）のように書きます。
    # たとえば「PT7H」なら、420 を返します。何も書いていなければ、0 を返します。
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if (-not $Text) { return 0 }
    return [int][Xml.XmlConvert]::ToTimeSpan($Text).TotalMinutes
}

function ConvertTo-CWTaskPlan {
    # Windows から読んだタスク1つを、このシステムで使う予定の表に直します。
    #
    # 使うのは、毎週か毎日くり返す、有効な予定だけです。「2週間おき」のような予定は、使いません。
    # README の登録のしかたに無いためです。
    #
    # 返す値（表）
    #   Name: タスクの名前
    #   Found: タスクが見つかったか。ここでは、いつも「はい」
    #   Enabled: タスクが有効か。画面で「無効」にしてあれば「いいえ」
    #   Triggers: 予定の一覧。1つの予定は、次の4つを持つ
    #     Start: 始める日時（PC の時刻）
    #     Days: 動かす曜日を、1つの数にまとめたもの。日曜を1、月曜を2、火曜を4、水曜を8、のように倍にしていき、
    #       動かす曜日の分を足す。月曜から金曜までなら 62
    #     IntervalMinutes: 何分おきにくり返すか。くり返さなければ 0
    #     DurationMinutes: 何分の間くり返すか。くり返さなければ 0
    param([Parameter(Mandatory = $true)]$Task)
    $triggers = [Collections.Generic.List[object]]::new()
    # タスクに登録してある予定を、1つずつ見ます。
    foreach ($trigger in $Task.Triggers) {
        # 無効にしてある予定と、始める日時の無い予定は、とばします。
        if ($null -eq $trigger -or -not $trigger.Enabled -or -not $trigger.StartBoundary) { continue }
        # 動かす曜日を決めます。毎週の予定なら、登録してある曜日です。毎日の予定なら、
        # 7つの曜日の数をすべて足した 127 です。
        $days = 0
        $kind = [string]$trigger.CimClass.CimClassName
        if ($kind -ceq 'MSFT_TaskWeeklyTrigger' -and [int]$trigger.WeeksInterval -eq 1) { $days = [int]$trigger.DaysOfWeek }
        elseif ($kind -ceq 'MSFT_TaskDailyTrigger' -and [int]$trigger.DaysInterval -eq 1) { $days = 127 }
        # 曜日が決まらなかった予定（2週間おき、1回だけ、など）は、使いません。
        if ($days -eq 0) { continue }
        # 「30分おきに、7時間の間くり返す」という設定があれば、それも読みます。
        $interval = 0
        $duration = 0
        if ($null -ne $trigger.Repetition) {
            $interval = ConvertFrom-CWTaskSpan $trigger.Repetition.Interval
            $duration = ConvertFrom-CWTaskSpan $trigger.Repetition.Duration
        }
        # 始める日時の初めの19文字だけを使います。「2027-01-04T10:00:00+09:00」のように、
        # 後ろに時差が付くことがあるためです。
        $start = ([string]$trigger.StartBoundary).Substring(0, 19)
        $triggers.Add([ordered]@{ Start = $start; Days = $days; IntervalMinutes = $interval; DurationMinutes = $duration })
    }
    return [ordered]@{ Name = [string]$Task.TaskName; Found = $true; Enabled = ([string]$Task.State -cne 'Disabled'); Triggers = $triggers.ToArray() }
}

function Get-CWTaskPlan {
    # この PC に登録してある、収集のタスクの予定を返します。
    # その名前のタスクが無ければ、Found が「いいえ」の表を返します。監視は、それを見て「タスクが
    # 見つからない」と知らせます。
    param([string]$Name = $script:CWCollectTaskName)
    # タスク スケジューラの、いちばん上の場所に登録してあるタスクの中から、名前が同じものを探します。
    # その下に作ったフォルダーの中は、探しません。
    $task = $null
    foreach ($entry in (Get-ScheduledTask -TaskPath '\' -ErrorAction Stop)) { if ([string]$entry.TaskName -eq $Name) { $task = $entry } }
    if ($null -eq $task) { return [ordered]@{ Name = $Name; Found = $false; Enabled = $false; Triggers = @() } }
    return ConvertTo-CWTaskPlan -Task $task
}

function Get-CWPlannedTimes {
    # ある時刻から別の時刻までの間に、収集が動くはずだった時刻を、古い順に並べて返します。
    #
    # 監視は、この答えと、実際に動いた収集の記録を比べて、収集が止まっていないかを決めます。
    # くり返しの、ちょうど終わりの時刻は、数えません。Windows の版や混み具合によって、
    # 動かないことがあるためです。その時刻にも動かしたいときは、別の予定として登録します（README）。
    #
    # 受け取る値
    #   Plan: 予定の表（上の Get-CWTaskPlan が返したもの）
    #   From、To: 調べる範囲。From より後で、To までの時刻を返す
    #   Zone: どの国の時刻で数えるか。指定が無ければ、この PC の時刻
    param(
        [Parameter(Mandatory = $true)]$Plan, [Parameter(Mandatory = $true)][DateTimeOffset]$From,
        [Parameter(Mandatory = $true)][DateTimeOffset]$To, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local
    )
    # 見つけた時刻を入れる場所です。同じ時刻は1つにまとまり、いつも古い順に並びます。
    $found = [Collections.Generic.SortedSet[DateTimeOffset]]::new()
    # 調べる日の範囲を決めます。前の日の予定が、日付をまたいで続くことがあるので、1日前から調べます。
    $firstDay = [TimeZoneInfo]::ConvertTime($From, $Zone).Date.AddDays(-1)
    $lastDay = [TimeZoneInfo]::ConvertTime($To, $Zone).Date
    foreach ($trigger in $Plan.Triggers) {
        $start = [DateTime]::ParseExact([string]$trigger['Start'], $script:CWTaskTimeFormat, $script:CWInvariant, [Globalization.DateTimeStyles]::None)
        # 予定ごとに、範囲の中の日を1日ずつ見ていきます。
        for ($day = $firstDay; $day -le $lastDay; $day = $day.AddDays(1)) {
            # 予定が始まる前の日と、動かす曜日でない日は、とばします。
            # 曜日は、上の Days の数に、その曜日の分が入っているかで決めます。
            if ($day -lt $start.Date -or ([int]$trigger['Days'] -band (1 -shl [int]$day.DayOfWeek)) -eq 0) { continue }
            # その日の時刻を、始めの時刻から、くり返しの間隔ずつ進めながら集めます。
            # たとえば「10:00 から、30分おきに、7時間の間」なら、10:00、10:30、11:00 と進み、
            # 16:30 で終わります。
            $minutes = 0
            do {
                $local = $day.Add($start.TimeOfDay).AddMinutes($minutes)
                $time = [DateTimeOffset]::new($local, $Zone.GetUtcOffset($local))
                # 調べる範囲に入る時刻だけを残します。
                if ($time -gt $From -and $time -le $To) { [void]$found.Add($time) }
                $minutes += [int]$trigger['IntervalMinutes']
            } while ([int]$trigger['IntervalMinutes'] -gt 0 -and $minutes -lt [int]$trigger['DurationMinutes'])
        }
    }
    return , [Linq.Enumerable]::ToArray($found)
}
