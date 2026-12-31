# NVD の調査（docs/design.md 7.1 の「個別に入れたソフト」）: 前の続きの位置より後に変更された CVE を
# 取り、設定の個別に入れたソフト（Software）の名前に当たったものだけを、調査の記録に書く。
# 設定にソフトの名前が加わった回（初めての回を含む）と、ソフトの Except から名前が外れた回は、
# 続きの位置ではなく、期間の終わりの2か月前から取る。NVD の記録は変更分だけを持ち、判定は、
# 残さなかった記録を、前の記録までさかのぼって読み直さないため。
# 期間の終わりは、調査を始めた時刻の5分前。更新されたばかりの記録は、NVD の応答に遅れて現れ、
# 取っている間に、一覧の途中に加わるため（7.1 の「NVD のページの読み方」）。
# 続きの位置を進めるのは、最後まで取れ、読めない記録が無かった回だけ。取得できなかった調査と、
# 読めない記録があった調査では、続きの位置と、使ったソフトの名前（Targets）を、前の記録のままに
# する。次の調査が、同じ範囲を取り直す。
# 2ページ以上あるときは、後ろのページから前へ読む（7.1 の「NVD のページの読み方」）。NVD は、
# 取っている間にも記録を更新する。更新された記録は範囲から出て、後ろの記録が手前へずれる。
# 前から読むと、ずれた分を読み飛ばす。後ろから読めば、同じ記録をもう一度読むだけで済む。
# 応答の読み方は、src/sources/Nvd.ps1 にある。src/Investigate.ps1、src/Names.ps1 と、それが要る。

# 応答を受け取り終えてから、次の要求までに空ける秒数（API キーが無いときの制限は、30秒に5回）、
# 1回の範囲の上限の日数、名前が加わった回にさかのぼる日数（2か月。7月と8月、12月と1月が、いちばん長くて62日）、
# 期間の終わりを、調査を始めた時刻の何分前にするか。
$script:CWNvdWaitSeconds = 6.5
$script:CWNvdWindowDays = 120
$script:CWNvdFirstDays = 62
$script:CWNvdLagMinutes = 5
# 前の調査から、この分数がたつまで、次の調査をしない。NVD は、自動の要求を2時間に1回までにするよう
# 求めている。5分短いのは、起動の時刻が秒の単位でずれても、2時間後の収集で取るため（7.1）。
$script:CWNvdIntervalMinutes = 115

function Read-CWNvdRange {
    # Start から End までに変更された CVE を、Parse（応答の文を受け取り、ConvertFrom-CWNvdPage の形を返す）で読む。
    # Label は、進行ログに出す名前。120日を超える範囲は分ける。
    # 範囲ごとに、まず先頭のページを取って、総件数（totalResults）を知る。1ページに収まらなければ、
    # いちばん後ろのページから前へ読み、最後に、先頭のページをもう一度取る。総件数が途中で
    # 減っても、失敗にしない。増えたら、失敗にする。加わった記録に押し出された記録を、取りこぼす
    # ため。返った件数が、総件数と位置に合わないページは、失敗にする。
    # 返すもの: @{ Total = 範囲にあった CVE の数（最後に読んだページの総件数）; Records; Unread }。
    param(
        [Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)][DateTimeOffset]$Start,
        [Parameter(Mandatory = $true)][DateTimeOffset]$End, [Parameter(Mandatory = $true)][scriptblock]$Parse, [string]$Label = 'NVD の調査'
    )
    $plan = [ordered]@{ Conditional = $false; Responses = @{} }
    $records = [ordered]@{}
    # 読めない記録。同じ記録が2回返っても、1件として数える（ID と理由で見分ける）。
    $unread = [ordered]@{}
    $from = $Start
    # 前の応答を受け取り終えた時刻。同じ収集の中の、もう1つの NVD の調査とも、間を空ける。
    $received = $Context['NvdReceived']
    $all = 0
    while ($from -lt $End) {
        $to = $End
        if (($End - $from).TotalDays -gt $script:CWNvdWindowDays) { $to = $from.AddDays($script:CWNvdWindowDays) }
        # index は、要求する位置。upper は、そこから後ろを読み終えた位置（先頭のページを取るまでは $null）。
        # before は、前の応答の総件数。
        $index = 0
        $upper = $null
        $before = $null
        while ($true) {
            if ($null -ne $received) {
                # ページを読むのにかかった時間も、空けた時間に含める。
                $left = $script:CWNvdWaitSeconds - ((& $Context.Clock) - $received).TotalSeconds
                if ($left -gt 0) { & $Context.Wait ([Math]::Min($left, $script:CWNvdWaitSeconds)) }
            }
            $response = Get-CWSiteResponse -Context $Context -Plan $plan -Url (Get-CWNvdUrl -Start $from -End $to -StartIndex $index)
            $received = & $Context.Clock
            $Context['NvdReceived'] = $received
            $page = & $Parse $response.Text
            if ($page.Start -ne $index) { throw ('NVD が、' + $index + ' 件目からのページとして、' + $page.Start + ' 件目からのページを返しました。') }
            $total = $page.Total
            if ($null -ne $before -and $total -gt $before) { throw ('NVD の総件数が、取っている間に、' + $before + ' 件から ' + $total + ' 件に増えました。読み飛ばした記録があるかもしれません。') }
            $before = $total
            # 返る件数は、総件数と位置から決まる（1ページ分か、残りの件数。一覧が縮んで、位置より
            # 後ろに記録が無ければ、0）。合わないページには、返らなかった記録がある。
            $expected = [Math]::Min($script:CWNvdPageSize, [Math]::Max(0, $total - $index))
            if ($page.Count -ne $expected) { throw ('NVD が、' + $total + ' 件のうち ' + $index + ' 件目からのページを、' + $page.Count + ' 件で返しました（合う件数は ' + $expected + ' 件）。') }
            # 同じ CVE が2回返ったときは、後に読んだほうを使う。
            foreach ($key in $page.Records.Keys) { $records[$key] = $page.Records[$key] }
            foreach ($entry in $page.Unread) { $unread[[string]$entry['Key'] + ' ' + [string]$entry['Detail']] = $entry }
            if ($null -eq $upper) {
                # 先頭のページだけで全部なら、終わり（ふだんの調査）。
                if ($page.Count -ge $total) { break }
                $upper = $total
                Write-CWProgress $Context ($Label + ': ' + (Format-CWCount $total) + ' 件ある。後ろのページから、前へ読む')
            }
            else {
                $upper = $index
                Write-CWProgress $Context ($Label + ': ' + (Format-CWCount $total) + ' 件のうち、' + (Format-CWCount $index) + ' 件目から後ろを読んだ')
            }
            if ($upper -le 0) { break }
            $index = [Math]::Max(0, $upper - $script:CWNvdPageSize)
        }
        $all += $total
        $from = $to
    }
    $unread = @($unread.Values)
    Remove-CWUnreadRecords $records $unread
    return [ordered]@{ Total = $all; Records = $records; Unread = $unread }
}

function Test-CWNvdTooSoon {
    # 前の調査が最後まで読めていて、まだ間が空いていないか（7.1）。空いていなければ、進行ログに書く。
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Previous, [Parameter(Mandatory = $true)][DateTimeOffset]$Started, [Parameter(Mandatory = $true)][string]$Label)
    if ([string]$Previous['Result'] -cne 'Complete') { return $false }
    $last = ConvertFrom-CWTimeText ([string]$Previous['Started'])
    $next = $last.AddMinutes($script:CWNvdIntervalMinutes)
    # 時計が戻って、前の調査が先の時刻になっているときは、待たずに取る。
    if ($Started -ge $next -or $Started -lt $last) { return $false }
    Write-CWProgress $Context ($Label + ': 今回は取らない。前に取ったのは ' + (Format-CWLogTime $Context ([string]$Previous['Started'])) + '。約2時間おきに取る（次は ' + (Format-CWLogTime $Context (Format-CWTimeText $next)) + ' より後の収集）')
    return $true
}

function Invoke-CWNvdInvestigation {
    # 1回の調査。Settings は、その回の設定（個別に入れたソフトが、1つ以上ある）。
    # 調査の記録を保存し、@{ RunId; Source; Result } を返す。前の調査から間が空いていなければ、
    # 取らずに、何も返さない（7.1）。
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Settings)
    $started = & $Context.Clock
    $id = New-CWStepId $Context
    $record = New-CWSiteRecord -Context $Context -Source 'NVD' -Id $id -Started $started
    $previous = $null
    $usable = $false
    $line = $null
    try {
        $previous = Read-CWLatestSite -DataDirectory $Context.DataDirectory -Source 'NVD'
        # 前の記録の続きを使えるか。「使わない」の後は、初めてのときと同じに取る（5.5）。
        $usable = $null -ne $previous -and [string]$previous['Result'] -cne 'Unused' -and [bool]$previous['Position'] -and (Test-CWKey $previous 'Targets')
        $old = @{}
        if ($usable) { foreach ($entry in (Get-CWItems $previous['Targets'])) { $old[(ConvertTo-CWNameWords ([string]$entry['Name']))] = $entry } }
        # 名前が加わったか、Except から名前が外れたソフト。その名前は、2か月前から確かめ直す。
        $fresh = [Collections.Generic.List[string]]::new()
        $names = [Collections.Generic.List[string]]::new()
        foreach ($target in $Settings.Software) {
            $names.Add([string]$target.Name)
            $key = [string]$target.Key
            if (-not $old.ContainsKey($key)) { $fresh.Add($key); continue }
            foreach ($name in (Get-CWItems $old[$key]['Except'])) {
                if (@($target.ExceptKeys) -cnotcontains (ConvertTo-CWNameWords ([string]$name)) -and -not $fresh.Contains($key)) { $fresh.Add($key) }
            }
        }
        $full = -not $usable -or $fresh.Count -gt 0
        if (-not $full -and (Test-CWNvdTooSoon -Context $Context -Previous $previous -Started $started -Label 'NVD の調査')) { return $null }
        $end = $started.AddMinutes(-$script:CWNvdLagMinutes)
        if ($full) {
            $start = $end.AddDays(-$script:CWNvdFirstDays)
            $range = '過去' + $script:CWNvdFirstDays + '日（' + (Format-CWShownTime -Time (Format-CWTimeText $start) -Zone $Context.Zone -Format 'yyyy-MM-dd') + ' から）の変更'
            Write-CWProgress $Context ('NVD の調査: 過去' + $script:CWNvdFirstDays + '日に変更された CVE を、すべて取る（初めてか、ソフトの名前が加わったか、Except から名前が外れた）。要求の間を ' + $script:CWNvdWaitSeconds + ' 秒空けるので、時間がかかる')
        }
        else {
            $start = ConvertFrom-CWTimeText ([string]$previous['Position'])
            $range = (Format-CWLogTime $Context ([string]$previous['Position'])) + ' からの変更'
        }
        $record['Start'] = Format-CWTimeText $start
        $record['End'] = Format-CWTimeText $end
        $read = Read-CWNvdRange -Context $Context -Start $start -End $end -Parse { param($Text) ConvertFrom-CWNvdPage -Text $Text -Names $names.ToArray() }
        $records = Get-CWSortedRecords $read.Records
        $unread = Get-CWItems $read.Unread
        $record['Count'] = $records.Count
        $record['Records'] = $records
        $record['Unread'] = $unread
        $summary = $range + ' ' + (Format-CWCount $read.Total) + ' 件のうち、名前に当たった ' + (Format-CWCount $records.Count) + ' 件を記録'
        if ($unread.Count -eq 0) {
            $record['Result'] = 'Complete'
            # 時計が戻るか、前の調査のすぐ後に動かして、範囲が空だった回は、位置を戻さない。
            $record['Position'] = $record['Start']
            if ($end -gt $start) { $record['Position'] = $record['End'] }
            $targets = [Collections.Generic.List[object]]::new()
            foreach ($target in $Settings.Software) {
                $since = $record['Start']
                if ($usable -and -not $fresh.Contains([string]$target.Key)) { $since = [string]$old[[string]$target.Key]['Since'] }
                $targets.Add([ordered]@{ Name = [string]$target.Name; Except = @($target.Except); Since = $since })
            }
            $record['Targets'] = $targets.ToArray()
            $line = '最後まで読めた。' + $summary
        }
        else {
            $record['Result'] = 'Partial'
            if ($usable) { $record['Position'] = $previous['Position']; $record['Targets'] = $previous['Targets'] }
            $line = '一部を読めず。読めない記録 ' + (Format-CWCount $unread.Count) + ' 件。' + $summary + '。続きの位置は進めない'
        }
    }
    catch {
        $failed = New-CWSiteRecord -Context $Context -Source 'NVD' -Id $id -Started $started
        $failed['Result'] = 'Failed'
        $failed['Failure'] = $_.Exception.Message
        if ($usable) { $failed['Position'] = $previous['Position']; $failed['Targets'] = $previous['Targets'] }
        $record = $failed
        $line = '取得できず。' + $_.Exception.Message
    }
    return Save-CWSiteRecord -Context $Context -Record $record -Line $line
}
