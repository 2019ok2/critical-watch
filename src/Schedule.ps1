# 収集の予定（docs/design.md 4.1、5.7）。人がタスク スケジューラの画面で登録したタスクから、予定を読む。
# 読むだけで、タスクの登録、変更、削除、起動はしない。使うのは、監視タスクだけ。

# 人が登録するタスクの名前（README）。
$script:CWCollectTaskName = 'CriticalWatch-Collect'
$script:CWTaskTimeFormat = 'yyyy-MM-ddTHH:mm:ss'

function ConvertFrom-CWTaskSpan {
    # タスクの設定にある長さ（PT30M、PT7H、P1D）を、分にする。無ければ 0。
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if (-not $Text) { return 0 }
    return [int][Xml.XmlConvert]::ToTimeSpan($Text).TotalMinutes
}

function ConvertTo-CWTaskPlan {
    # Windows から読んだタスクを、予定の形にする。
    # 返すもの: @{ Name; Found; Enabled; Triggers = @{ Start = 開始の日時（PC の時刻）; Days = 曜日
    # （日曜を1とするビット）; IntervalMinutes; DurationMinutes（繰り返さなければ 0） } の一覧 }。
    # 読むのは、毎週か毎日の、有効な予定だけ。何週か、何日かおきのものは、使わない（README の登録のしかたに無い）。
    param([Parameter(Mandatory = $true)]$Task)
    $triggers = [Collections.Generic.List[object]]::new()
    foreach ($trigger in $Task.Triggers) {
        if ($null -eq $trigger -or -not $trigger.Enabled -or -not $trigger.StartBoundary) { continue }
        $days = 0
        $kind = [string]$trigger.CimClass.CimClassName
        if ($kind -ceq 'MSFT_TaskWeeklyTrigger' -and [int]$trigger.WeeksInterval -eq 1) { $days = [int]$trigger.DaysOfWeek }
        elseif ($kind -ceq 'MSFT_TaskDailyTrigger' -and [int]$trigger.DaysInterval -eq 1) { $days = 127 }
        if ($days -eq 0) { continue }
        $interval = 0
        $duration = 0
        if ($null -ne $trigger.Repetition) {
            $interval = ConvertFrom-CWTaskSpan $trigger.Repetition.Interval
            $duration = ConvertFrom-CWTaskSpan $trigger.Repetition.Duration
        }
        $start = ([string]$trigger.StartBoundary).Substring(0, 19)
        $triggers.Add([ordered]@{ Start = $start; Days = $days; IntervalMinutes = $interval; DurationMinutes = $duration })
    }
    return [ordered]@{ Name = [string]$Task.TaskName; Found = $true; Enabled = ([string]$Task.State -cne 'Disabled'); Triggers = $triggers.ToArray() }
}

function Get-CWTaskPlan {
    # 登録されているタスクの予定。その名前のタスクが無ければ、Found が偽。
    param([string]$Name = $script:CWCollectTaskName)
    $task = $null
    foreach ($entry in (Get-ScheduledTask -TaskPath '\' -ErrorAction Stop)) { if ([string]$entry.TaskName -eq $Name) { $task = $entry } }
    if ($null -eq $task) { return [ordered]@{ Name = $Name; Found = $false; Enabled = $false; Triggers = @() } }
    return ConvertTo-CWTaskPlan -Task $task
}

function Get-CWPlannedTimes {
    # From より後、To までの、予定の時刻。古い順。同じ時刻は1つにする。
    # 繰り返しの長さの、ちょうど終わりの時刻は、数えない。Windows の版と負荷によって、動かないことがあるため。
    # その時刻にも動かすときは、別の予定として登録する（README）。
    param(
        [Parameter(Mandatory = $true)]$Plan, [Parameter(Mandatory = $true)][DateTimeOffset]$From,
        [Parameter(Mandatory = $true)][DateTimeOffset]$To, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local
    )
    $found = [Collections.Generic.SortedSet[DateTimeOffset]]::new()
    $firstDay = [TimeZoneInfo]::ConvertTime($From, $Zone).Date.AddDays(-1)
    $lastDay = [TimeZoneInfo]::ConvertTime($To, $Zone).Date
    foreach ($trigger in $Plan.Triggers) {
        $start = [DateTime]::ParseExact([string]$trigger['Start'], $script:CWTaskTimeFormat, $script:CWInvariant, [Globalization.DateTimeStyles]::None)
        for ($day = $firstDay; $day -le $lastDay; $day = $day.AddDays(1)) {
            if ($day -lt $start.Date -or ([int]$trigger['Days'] -band (1 -shl [int]$day.DayOfWeek)) -eq 0) { continue }
            $minutes = 0
            do {
                $local = $day.Add($start.TimeOfDay).AddMinutes($minutes)
                $time = [DateTimeOffset]::new($local, $Zone.GetUtcOffset($local))
                if ($time -gt $From -and $time -le $To) { [void]$found.Add($time) }
                $minutes += [int]$trigger['IntervalMinutes']
            } while ([int]$trigger['IntervalMinutes'] -gt 0 -and $minutes -lt [int]$trigger['DurationMinutes'])
        }
    }
    return , [Linq.Enumerable]::ToArray($found)
}
