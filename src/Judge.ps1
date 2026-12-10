# 判定（docs/design.md 5.1〜5.5）: 取得元の記載から、何が重大か、各記録が監視製品とどう関係
# するか、その回にどの出来事が確定するかを決める。ファイルも時計も読まない。収集が、前回の
# 状態とその回の観測を渡し、ここが返したものを保存する。
#
# 観測は、1つの取得元が1つの記録（CVE か、CVE の無いアドバイザリ）について記載したこと:
# Published    ISO の時刻か $null      Description  文字列か $null    Url  文字列か $null
# Scores       @{ Scorer; Version; Score } の一覧    CVSS の基本スコア
# Ratings      @{ Rater; Level } の一覧              公開元の深刻度
# KevAdded     日付か $null（CISA KEV だけ）          Rejected  NVD が却下したら $true
# Rows         @{ Name; Scope; Status } の一覧   製品の行。製品名か CPE、対象の版やパッケージ
#              （取得元が示さなければ $null）、Affected、NotAffected、UnderInvestigation か、
#              取得元が使う、判定の知らない語
# 応答に記載が無かったとき、Scores、Ratings、Rows は $null になる（7.1）。その取得元は前の記載を
# 保つ。「スコアが無い」でも「製品が無い」でもない（5.2）。
# 状態は @{ Records; Completed; Targets }:
# Records    キー -> @{ Sources = 取得元 -> @{ Content; FirstSeen; LastChecked; RowsChecked }; Baseline }
#            RowsChecked は、応答が行を記載した最後の回（どの回も記載していなければ $null）
# Completed  取得元 -> その取得元を最後まで読んだ、最後の実行ID
# Targets    前回の監視製品。製品の追加や変更を見つけるため（5.5）
# src/Store.ps1（ID）が要る。

$script:CWJudgeSources = @('NVD', 'RedHat', 'AmazonLinux2023', 'OracleMySQL', 'CISAKEV')
# 毎回すべてを読む取得元。最後まで読んだときに無い記録は、事実として扱う（7.1）。
$script:CWWholeListSources = @('CISAKEV')
$script:CWKnownRowStatuses = @('Affected', 'NotAffected', 'UnderInvestigation')
$script:CWRatingRanks = @{ Low = 1; Moderate = 2; Medium = 2; High = 3; Important = 3; Critical = 4 }
# 理由。docs/design.md 5.3 の表の順に並べる。
$script:CWReasonOrder = @('New', 'FirstSeen', 'Critical', 'Target', 'Confirmed', 'Kev', 'NotAffectedStated', 'Score', 'Ended', 'Corrected', 'Matched')
# この理由のときは、確認状態が未確認に戻る（docs/design.md 6章）。
$script:CWReviewResetReasons = @('Target', 'Confirmed', 'Kev', 'Score')

function New-CWJudgeState {
    return [ordered]@{ Records = [ordered]@{}; Completed = [ordered]@{}; Targets = @() }
}

function Test-CWKey {
    # 辞書が Key を持つか。Windows PowerShell 5.1 が JSON から作る辞書には、それ自身の Contains が
    # 無く、[ordered] の辞書には ContainsKey が無い。どれも IDictionary を通せば答える。
    param([Parameter(Mandatory = $true)][AllowNull()]$Map, [Parameter(Mandatory = $true)][string]$Key)
    if ($null -eq $Map) { return $false }
    return ([Collections.IDictionary]$Map).Contains($Key)
}

function Get-CWItems {
    # JSON の一覧か無しの中身を、$null に展開されない配列にする。
    param($Value)
    if ($null -eq $Value) { return , @() }
    if ($Value -is [string] -or $Value -is [Collections.IDictionary]) { return , @($Value) }
    $list = [Collections.Generic.List[object]]::new()
    foreach ($item in $Value) { $list.Add($item) }
    return , $list.ToArray()
}

function Get-CWOrdered {
    # Order の文字列で、序数の順に並べた項目。両方のエンジンで同じ順になる。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Items)
    $keys = [string[]]::new($Items.Length)
    for ($i = 0; $i -lt $Items.Length; $i++) { $keys[$i] = [string]$Items[$i].Order }
    $sorted = [object[]]$Items.Clone()
    # 型を変えないと、PowerShell は、キーだけを並べて項目を並べないオーバーロードを選ぶ。
    [Array]::Sort([Array]$keys, [Array]$sorted, [Collections.IComparer][StringComparer]::Ordinal)
    return , $sorted
}

function Get-CWSortedKeys {
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Map)
    $keys = [Collections.Generic.List[string]]::new()
    foreach ($key in $Map.Keys) { $keys.Add([string]$key) }
    $sorted = $keys.ToArray()
    [Array]::Sort($sorted, [StringComparer]::Ordinal)
    return , $sorted
}

function Get-CWRowRelation {
    # 製品の行が示す関係（5.2）。影響ありの行が1つあれば足りる。次は、調査中の行か、判定の
    # 知らない語の行。すべての行が影響なしと言うときだけ、NotAffected にする。
    param([object[]]$Statuses)
    if ($Statuses.Count -eq 0) { return 'None' }
    if ($Statuses -ccontains 'Affected') { return 'Affected' }
    foreach ($status in $Statuses) { if ($status -cne 'NotAffected') { return 'UnderInvestigation' } }
    return 'NotAffected'
}

function Get-CWRecordJudgment {
    # 1つの記録の 5.1 と 5.2。設定で使う取得元ごとの、最新の観測から決める。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Sources, [Parameter(Mandatory = $true)]$Settings)
    $scores = [ordered]@{}
    $scoreList = [Collections.Generic.List[object]]::new()
    $ratings = [ordered]@{}
    $kevAdded = $null
    $description = $null
    $published = $null
    $links = [ordered]@{}
    $rowsBySource = @{}
    $unknown = [Collections.Generic.List[object]]::new()
    foreach ($source in $script:CWJudgeSources) {
        if ($Settings.Sources -cnotcontains $source -or -not (Test-CWKey $Sources $source)) { continue }
        $content = $Sources[$source]['Content']
        $links[$source] = $content['Url']
        # NVD が CVE を却下した: NVD 自身の根拠は数えない。ほかの取得元の根拠は数える（5.3）。
        if ($content['Rejected'] -eq $true) { continue }
        if ($null -eq $description -and $content['Description']) { $description = [string]$content['Description'] }
        if ($null -eq $published -and $content['Published']) { $published = [string]$content['Published'] }
        foreach ($score in (Get-CWItems $content['Scores'])) {
            $value = [decimal]$score['Score']
            $name = [string]$score['Scorer'] + '|' + [string]$score['Version']
            if (-not (Test-CWKey $scores $name) -or $value -gt $scores[$name]) { $scores[$name] = $value }
        }
        foreach ($rating in (Get-CWItems $content['Ratings'])) {
            $rater = [string]$rating['Rater']
            $level = [string]$rating['Level']
            if (-not (Test-CWKey $ratings $rater) -or $script:CWRatingRanks[$level] -gt $script:CWRatingRanks[$ratings[$rater]]) { $ratings[$rater] = $level }
        }
        if ($content['KevAdded']) { $kevAdded = [string]$content['KevAdded'] }
        $rowsBySource[$source] = Get-CWItems $content['Rows']
    }
    foreach ($name in $scores.Keys) {
        $parts = $name.Split('|')
        $scoreList.Add([ordered]@{ Scorer = $parts[0]; Version = $parts[1]; Score = $scores[$name] })
    }
    $basis = [Collections.Generic.List[object]]::new()
    $high = $false
    $ranked = [Collections.Generic.List[object]]::new()
    foreach ($item in $scoreList) {
        $ranked.Add([ordered]@{ Order = [string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0:000.0}|{1}|{2}', (100 - $item.Score), $item.Scorer, $item.Version); Item = $item })
    }
    foreach ($entry in (Get-CWOrdered $ranked.ToArray())) {
        $item = $entry.Item
        if ($item.Score -ge 9) { $basis.Add([ordered]@{ Kind = 'Score'; Scorer = $item.Scorer; Version = $item.Version; Score = $item.Score }) }
        elseif ($item.Score -ge 7) { $high = $true }
    }
    foreach ($rater in $ratings.Keys) {
        $rank = $script:CWRatingRanks[$ratings[$rater]]
        if ($rank -eq 4) { $basis.Add([ordered]@{ Kind = 'Rating'; Rater = $rater; Level = $ratings[$rater] }) }
        elseif ($rank -eq 3) { $high = $true }
    }
    if ($kevAdded) { $basis.Add([ordered]@{ Kind = 'Kev'; Added = $kevAdded }) }
    $critical = $basis.Count -gt 0

    $relations = [ordered]@{}
    $target = $false
    foreach ($product in $Settings.Targets) {
        $statuses = [Collections.Generic.List[object]]::new()
        $evidence = [Collections.Generic.List[string]]::new()
        # 当たった行を、取得元が書いたとおりに、影響ありを先にして並べる（5.2、5.8）。同じ取得元が
        # 記載した、ほかの製品の名前も添える。
        $rows = @{ Affected = ([Collections.Generic.List[object]]::new()); Other = ([Collections.Generic.List[object]]::new()); NotAffected = ([Collections.Generic.List[object]]::new()) }
        $others = [Collections.Generic.List[string]]::new()
        # 根拠を最後に読んだ時: 当たった行を応答が記載した、最新の回。
        $checked = $null
        foreach ($source in $script:CWJudgeSources) {
            if (-not $rowsBySource.ContainsKey($source)) { continue }
            if (@($product.Sources).Count -gt 0 -and @($product.Sources) -cnotcontains $source) { continue }
            foreach ($row in $rowsBySource[$source]) {
                $rowName = [string]$row['Name']
                $matched = $false
                foreach ($pattern in $product.Patterns) {
                    if ([regex]::IsMatch($rowName, $pattern, [Text.RegularExpressions.RegexOptions]::IgnoreCase)) { $matched = $true; break }
                }
                if (-not $matched) {
                    if (-not $others.Contains($rowName)) { $others.Add($rowName) }
                    continue
                }
                $status = [string]$row['Status']
                $statuses.Add($status)
                $group = 'Other'
                if ($status -ceq 'Affected' -or $status -ceq 'NotAffected') { $group = $status }
                $rows[$group].Add([ordered]@{ Source = $source; Name = $rowName; Scope = $row['Scope']; Status = $status })
                if (-not $evidence.Contains($source)) { $evidence.Add($source) }
                $seen = [string]$Sources[$source]['RowsChecked']
                if ($seen -and ($null -eq $checked -or [string]::CompareOrdinal($seen, $checked) -gt 0)) { $checked = $seen }
                if ($script:CWKnownRowStatuses -cnotcontains $status) { $unknown.Add([ordered]@{ Source = $source; Product = $product.Name; Row = $rowName; Status = $status }) }
            }
        }
        $value = Get-CWRowRelation $statuses.ToArray()
        if ($value -ceq 'Affected' -or $value -ceq 'UnderInvestigation') { $target = $true }
        $relations[$product.Name] = [ordered]@{
            Value = $value; Sources = $evidence.ToArray(); Checked = $checked
            Rows = ($rows.Affected.ToArray() + $rows.Other.ToArray() + $rows.NotAffected.ToArray()); Others = $others.ToArray()
        }
    }
    $maxScore = $null
    foreach ($item in $scoreList) { if ($null -eq $maxScore -or $item.Score -gt $maxScore) { $maxScore = $item.Score } }
    return [ordered]@{
        Critical = $critical; High = ((-not $critical) -and $high); Target = $target
        Basis = $basis.ToArray(); Scores = $scoreList.ToArray(); MaxScore = $maxScore; Ratings = $ratings; KevAdded = $kevAdded
        Relations = $relations; Published = $published; Description = $description; Links = $links; Unknown = $unknown.ToArray()
    }
}

function Test-CWMayBeKept {
    # 記録が、重大か高になり得るか。どの取得元の観測にも、7.0 以上のスコア、High 以上の深刻度、
    # KEV の掲載が無ければ、判定するまでもなく、重大でも高でもない（5.1）。取得元が返す記録の
    # 大半は残さない記録なので、判定の前にここで外す。設定と却下は見ない。なり得る記録は、
    # 判定が決める。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Sources)
    foreach ($source in $Sources.Keys) {
        $content = $Sources[$source]['Content']
        if ($content['KevAdded']) { return $true }
        foreach ($score in $content['Scores']) { if ([decimal]$score['Score'] -ge 7) { return $true } }
        foreach ($rating in $content['Ratings']) { if ($script:CWRatingRanks[[string]$rating['Level']] -ge 3) { return $true } }
    }
    return $false
}

function Get-CWCarriedContent {
    # その回の観測。記載の無かった Scores、Ratings、Rows は、その取得元の前の観測から取る（5.2、7.1）。
    # 写しを返し、観測そのものは受け取ったままにする。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Content, [Parameter(Mandatory = $true)][Collections.IDictionary]$Previous)
    if ($null -ne $Content['Scores'] -and $null -ne $Content['Ratings'] -and $null -ne $Content['Rows']) { return $Content }
    $copy = [ordered]@{}
    foreach ($name in $Content.Keys) { $copy[[string]$name] = $Content[$name] }
    foreach ($part in @('Scores', 'Ratings', 'Rows')) { if ($null -eq $copy[$part]) { $copy[$part] = $Previous[$part] } }
    return $copy
}

function Merge-CWObservations {
    # その回の後の記録。Use の取得元（最後まで読んだもの）は、返した記録ごとに観測を置き換える。
    # ただし、応答に記載の無かった部分は前のものを保つ。外した取得元は、前の記載を保つ（7.1）。
    # 記録が無いことを事実にするのは、一覧全体を返す取得元だけ。そのときは観測が終わる。
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Records,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Observed,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Use,
        [Parameter(Mandatory = $true)][string]$RunId
    )
    $merged = [ordered]@{}
    foreach ($key in $Records.Keys) {
        $sources = [ordered]@{}
        foreach ($source in $Records[$key]['Sources'].Keys) { $sources[$source] = $Records[$key]['Sources'][$source] }
        $merged[$key] = [ordered]@{ Sources = $sources; Baseline = $Records[$key]['Baseline'] }
    }
    foreach ($source in $Use) {
        $returned = $Observed[$source]['Records']
        foreach ($key in $returned.Keys) {
            if (-not (Test-CWKey $merged $key)) { $merged[$key] = [ordered]@{ Sources = [ordered]@{}; Baseline = $null } }
            $content = $returned[$key]
            $firstSeen = $RunId
            $rowsChecked = $RunId
            if ($null -eq $content['Rows']) { $rowsChecked = $null }
            if ((Test-CWKey $merged[$key]['Sources'] $source)) {
                $previous = $merged[$key]['Sources'][$source]
                $firstSeen = $previous['FirstSeen']
                if ($null -eq $content['Rows']) { $rowsChecked = $previous['RowsChecked'] }
                $content = Get-CWCarriedContent -Content $content -Previous $previous['Content']
            }
            $merged[$key]['Sources'][$source] = [ordered]@{ Content = $content; FirstSeen = $firstSeen; LastChecked = $RunId; RowsChecked = $rowsChecked }
        }
        if ($script:CWWholeListSources -ccontains $source) {
            foreach ($key in $merged.Keys) {
                if ((Test-CWKey $merged[$key]['Sources'] $source) -and -not (Test-CWKey $returned $key)) { $merged[$key]['Sources'].Remove($source) }
            }
        }
    }
    return $merged
}

function Get-CWValues {
    # スコアの変化を測る基準の値（5.4）。
    param([Parameter(Mandatory = $true)]$Judgment)
    $scores = [ordered]@{}
    foreach ($item in $Judgment.Scores) { $scores[$item.Scorer + '|' + $item.Version] = $item.Score }
    $ratings = [ordered]@{}
    foreach ($rater in $Judgment.Ratings.Keys) { $ratings[$rater] = $Judgment.Ratings[$rater] }
    return [ordered]@{ Scores = $scores; Ratings = $ratings }
}

function Compare-CWScores {
    # 基準値からの変化のうち、設定が決めた範囲を超えるもの（5.4）。範囲に届かない変化では
    # 基準値を変えないので、小さな変化が積み重なれば届く。
    param($Baseline, [Parameter(Mandatory = $true)]$Current, [Parameter(Mandatory = $true)]$ScoreChange)
    $changes = [Collections.Generic.List[object]]::new()
    if (-not $ScoreChange.Notify -or $null -eq $Baseline) { return , $changes.ToArray() }
    $minimum = [decimal]$ScoreChange.MinimumDifference
    $upOnly = $ScoreChange.Direction -ceq 'Up'
    $names = [Collections.Generic.List[string]]::new()
    foreach ($name in $Baseline['Scores'].Keys) { $names.Add([string]$name) }
    foreach ($name in $Current['Scores'].Keys) { if (-not $names.Contains([string]$name)) { $names.Add([string]$name) } }
    foreach ($name in $names) {
        $parts = $name.Split('|')
        $before = $null; $after = $null
        if ((Test-CWKey $Baseline['Scores'] $name)) { $before = [decimal]$Baseline['Scores'][$name] }
        if ((Test-CWKey $Current['Scores'] $name)) { $after = [decimal]$Current['Scores'][$name] }
        $report = $false
        if ($null -eq $before) { $report = [bool]$ScoreChange.NotifyNewScorer }
        elseif ($null -eq $after) { $report = -not $upOnly }
        elseif ([Math]::Abs($after - $before) -ge $minimum) { $report = ($after -gt $before) -or -not $upOnly }
        if ($report) { $changes.Add([ordered]@{ Scorer = $parts[0]; Version = $parts[1]; Before = $before; After = $after }) }
    }
    $raters = [Collections.Generic.List[string]]::new()
    foreach ($rater in $Baseline['Ratings'].Keys) { $raters.Add([string]$rater) }
    foreach ($rater in $Current['Ratings'].Keys) { if (-not $raters.Contains([string]$rater)) { $raters.Add([string]$rater) } }
    foreach ($rater in $raters) {
        $before = $null; $after = $null
        if ((Test-CWKey $Baseline['Ratings'] $rater)) { $before = [string]$Baseline['Ratings'][$rater] }
        if ((Test-CWKey $Current['Ratings'] $rater)) { $after = [string]$Current['Ratings'][$rater] }
        $beforeRank = 0; $afterRank = 0
        if ($before) { $beforeRank = [int]$script:CWRatingRanks[$before] }
        if ($after) { $afterRank = [int]$script:CWRatingRanks[$after] }
        if ($beforeRank -eq $afterRank) { continue }
        $report = $afterRank -gt $beforeRank -or -not $upOnly
        if ($null -eq $before) { $report = [bool]$ScoreChange.NotifyNewScorer }
        if ($report) { $changes.Add([ordered]@{ Rater = $rater; Before = $before; After = $after }) }
    }
    return , $changes.ToArray()
}

function Test-CWSameTarget {
    param($A, $B)
    return ($A.Name -ceq $B.Name -and (@($A.Patterns) -join "`n") -ceq (@($B.Patterns) -join "`n") -and (@($A.Sources) -join ',') -ceq (@($B.Sources) -join ','))
}

function Get-CWRelatedProducts {
    param([Parameter(Mandatory = $true)]$Judgment)
    $names = [Collections.Generic.List[string]]::new()
    foreach ($name in $Judgment.Relations.Keys) {
        $value = $Judgment.Relations[$name].Value
        if ($value -ceq 'Affected' -or $value -ceq 'UnderInvestigation') { $names.Add([string]$name) }
    }
    return , $names.ToArray()
}

function Get-CWChangeReasons {
    # 問題のままか、問題になった記録が、Before から After にどう変わったかを示す理由（5.3）。
    # 製品との関係、影響の確認か影響なしの記載、KEV への掲載。
    param([Parameter(Mandatory = $true)]$Before, [Parameter(Mandatory = $true)]$After)
    $reasons = [Collections.Generic.List[object]]::new()
    $added = [Collections.Generic.List[string]]::new()
    $confirmed = [Collections.Generic.List[string]]::new()
    $stated = [Collections.Generic.List[string]]::new()
    $corrected = [Collections.Generic.List[string]]::new()
    foreach ($name in $After.Relations.Keys) {
        $was = 'None'
        if ((Test-CWKey $Before.Relations $name)) { $was = $Before.Relations[$name].Value }
        $now = $After.Relations[$name].Value
        $wasRelated = $was -ceq 'Affected' -or $was -ceq 'UnderInvestigation'
        $nowRelated = $now -ceq 'Affected' -or $now -ceq 'UnderInvestigation'
        if ($nowRelated -and -not $wasRelated) { $added.Add($name) }
        elseif ($was -ceq 'UnderInvestigation' -and $now -ceq 'Affected') { $confirmed.Add($name) }
        elseif ($wasRelated -and -not $nowRelated) { $corrected.Add($name) }
        elseif ($was -ceq 'None' -and $now -ceq 'NotAffected') { $stated.Add($name) }
    }
    if ($added.Count -gt 0) { $reasons.Add([ordered]@{ Name = 'Target'; Products = $added.ToArray() }) }
    if ($confirmed.Count -gt 0) { $reasons.Add([ordered]@{ Name = 'Confirmed'; Products = $confirmed.ToArray() }) }
    if ($After.KevAdded -and -not $Before.KevAdded) { $reasons.Add([ordered]@{ Name = 'Kev'; Added = $After.KevAdded }) }
    if ($stated.Count -gt 0) { $reasons.Add([ordered]@{ Name = 'NotAffectedStated'; Products = $stated.ToArray() }) }
    if ($corrected.Count -gt 0) { $reasons.Add([ordered]@{ Name = 'Corrected'; Products = $corrected.ToArray() }) }
    return , $reasons.ToArray()
}

function Get-CWJudgedValues {
    # 記録が示していたもの。出来事に、前の値として添えて保つ（5.3）。
    param([Parameter(Mandatory = $true)]$Judgment)
    return [ordered]@{ Scores = $Judgment.Scores; Ratings = $Judgment.Ratings; KevAdded = $Judgment.KevAdded; Basis = $Judgment.Basis }
}

function Get-CWNoticeOrder {
    # KEV を先に、次にスコアの高い順、最後にキーの順に並べる（5.5、5.8）。
    param([Parameter(Mandatory = $true)]$Judgment, [Parameter(Mandatory = $true)][string]$Key)
    $kev = 1
    if ($Judgment.KevAdded) { $kev = 0 }
    $score = [decimal]0
    if ($null -ne $Judgment.MaxScore) { $score = [decimal]$Judgment.MaxScore }
    return [string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0}|{1:000.0}|{2}', $kev, (100 - $score), $Key)
}

function Invoke-CWJudge {
    # 1回の収集: その回の観測を前回の状態に合わせ、すべての記録を判定し、新しい状態、出来事
    # （5.3）、監視の開始（5.5）を返す。
    # Observed: 取得元 -> @{ Complete = 最後まで読んだら $true; Records = キー -> 観測 }。
    # Reviews: キー -> 有効な確認状態（Unreviewed、InProgress、Done）。
    param(
        [Parameter(Mandatory = $true)]$Previous,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Observed,
        [Parameter(Mandatory = $true)]$Settings,
        [Parameter(Mandatory = $true)][string]$RunId,
        [Collections.IDictionary]$Reviews = @{}
    )
    $use = @($Settings.Sources)
    $complete = [Collections.Generic.List[string]]::new()
    foreach ($source in $use) { if ((Test-CWKey $Observed $source) -and $Observed[$source]['Complete'] -eq $true) { $complete.Add($source) } }
    $first = $Previous.Completed.Count -eq 0
    # 初めて最後まで読んだ取得元は、監視を始める。それが示すものは、変化ではなく監視の開始
    # （5.5）。設定で製品を加えたり変えたりしたときも同じ。
    $startedSources = [Collections.Generic.List[string]]::new()
    $existingSources = [Collections.Generic.List[string]]::new()
    foreach ($source in $complete) {
        if ((Test-CWKey $Previous.Completed $source)) { $existingSources.Add($source) } else { $startedSources.Add($source) }
    }
    $startedProducts = [Collections.Generic.List[string]]::new()
    foreach ($product in $Settings.Targets) {
        $same = $false
        foreach ($old in @($Previous.Targets)) { if (Test-CWSameTarget $product $old) { $same = $true; break } }
        if (-not $same) { $startedProducts.Add($product.Name) }
    }

    $empty = [ordered]@{}
    $current = Merge-CWObservations -Records $Previous.Records -Observed $Observed -Use $complete.ToArray() -RunId $RunId
    # 始めた取得元だけを合わせた記録と、前から監視している取得元だけを合わせた記録。始めた取得元が
    # 無い回（ほとんどの回）は、前者は前回の記録、後者はその回の記録と同じなので、作らない。
    $started = $startedSources.Count -gt 0
    $base = $null
    $existing = $null
    if ($started) {
        $base = Merge-CWObservations -Records $Previous.Records -Observed $Observed -Use $startedSources.ToArray() -RunId $RunId
        $existing = Merge-CWObservations -Records $Previous.Records -Observed $Observed -Use $existingSources.ToArray() -RunId $RunId
    }

    $records = [ordered]@{}
    $events = [Collections.Generic.List[object]]::new()
    $startItems = [Collections.Generic.List[object]]::new()
    $warnings = [Collections.Generic.List[object]]::new()
    foreach ($key in (Get-CWSortedKeys $current)) {
        $record = $current[$key]
        $known = (Test-CWKey $Previous.Records $key)
        # 残す記録: どの製品でも重大なもの、監視製品の高いもの、前から残している記録。前から残して
        # いる記録は、取得元が返し続ける間、追い続ける（7.1）。
        if (-not $known -and -not (Test-CWMayBeKept $record['Sources'])) { continue }
        $now = Get-CWRecordJudgment -Sources $record['Sources'] -Settings $Settings
        if (-not ($known -or $now.Critical -or ($now.High -and $now.Target))) { continue }
        $before = Get-CWRecordJudgment -Sources $empty -Settings $Settings
        if ($known) { $before = Get-CWRecordJudgment -Sources $Previous.Records[$key]['Sources'] -Settings $Settings }
        $scoped = $before
        $fromExisting = $now.Critical
        if ($started) {
            $scoped = Get-CWRecordJudgment -Sources $empty -Settings $Settings
            if ((Test-CWKey $base $key)) { $scoped = Get-CWRecordJudgment -Sources $base[$key]['Sources'] -Settings $Settings }
            $fromExisting = $false
            if ((Test-CWKey $existing $key)) { $fromExisting = (Get-CWRecordJudgment -Sources $existing[$key]['Sources'] -Settings $Settings).Critical }
        }
        foreach ($item in $now.Unknown) { $warnings.Add([ordered]@{ Key = $key; Source = $item.Source; Product = $item.Product; Row = $item.Row; Status = $item.Status }) }

        $kind = $null
        $reasons = [Collections.Generic.List[object]]::new()
        if ($now.Critical -and -not $before.Critical -and ($fromExisting -or -not $scoped.Critical)) {
            # 前から監視している取得元によって問題になった。その回に始めた取得元だけが重大にした
            # 記録は、監視の開始に入る。
            $kind = 'Became'
            if (-not $known) {
                $name = 'FirstSeen'
                foreach ($source in $complete) {
                    if (-not (Test-CWKey $record['Sources'] $source) -or $record['Sources'][$source]['LastChecked'] -cne $RunId) { continue }
                    $when = $record['Sources'][$source]['Content']['Published']
                    $last = $Previous.Completed[$source]
                    if (-not $when -or -not $last) { continue }
                    # オフセットの無い時刻は UTC とする。NVD がそう書くため。
                    $published = [DateTimeOffset]::Parse([string]$when, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal)
                    if ($published -gt (ConvertFrom-CWTimeId $last)) { $name = 'New' }
                }
                $reasons.Add([ordered]@{ Name = $name; Published = $now.Published })
                if ($now.KevAdded) { $reasons.Add([ordered]@{ Name = 'Kev'; Added = $now.KevAdded }) }
            }
            else {
                $reasons.Add([ordered]@{ Name = 'Critical'; Before = (Get-CWJudgedValues $before) })
                foreach ($reason in (Get-CWChangeReasons -Before $scoped -After $now)) { $reasons.Add($reason) }
            }
            if ($reasons.Count -eq 0) { $reasons.Add([ordered]@{ Name = 'Matched'; Before = (Get-CWJudgedValues $before) }) }
        }
        elseif ($now.Critical -and $scoped.Critical) {
            foreach ($reason in (Get-CWChangeReasons -Before $scoped -After $now)) { $reasons.Add($reason) }
            # 使っている取得元が示す範囲の基準値に、その回に始めた取得元が示すものを加える。監視する
            # 範囲の変化は、記録の変化ではない。
            $baseline = $record['Baseline']
            $scopedValues = Get-CWValues $scoped
            if ($null -eq $baseline) { $baseline = $scopedValues }
            $from = [ordered]@{ Scores = [ordered]@{}; Ratings = [ordered]@{} }
            foreach ($part in @('Scores', 'Ratings')) {
                foreach ($name in $scopedValues[$part].Keys) {
                    $from[$part][$name] = $scopedValues[$part][$name]
                    if (Test-CWKey $baseline[$part] $name) { $from[$part][$name] = $baseline[$part][$name] }
                }
            }
            $changes = Compare-CWScores -Baseline $from -Current (Get-CWValues $now) -ScoreChange $Settings.ScoreChange
            if ($changes.Count -gt 0) { $reasons.Add([ordered]@{ Name = 'Score'; Changes = $changes }) }
            if ($reasons.Count -gt 0) { $kind = 'Changed' }
        }
        elseif ($before.Critical -and -not $now.Critical) {
            $kind = 'Ended'
            $reasons.Add([ordered]@{ Name = 'Ended'; Before = (Get-CWJudgedValues $before) })
            foreach ($reason in (Get-CWChangeReasons -Before $scoped -After $now)) { if ($reason.Name -ceq 'Corrected') { $reasons.Add($reason) } }
        }

        $reviewWas = $null
        if ((Test-CWKey $Reviews $key) -and @('InProgress', 'Done') -ccontains [string]$Reviews[$key]) { $reviewWas = [string]$Reviews[$key] }
        $baselineNow = $record['Baseline']
        if ($null -ne $kind) {
            $ordered = [Collections.Generic.List[object]]::new()
            foreach ($name in $script:CWReasonOrder) { foreach ($reason in $reasons) { if ($reason.Name -ceq $name) { $ordered.Add($reason) } } }
            $resets = $kind -ceq 'Became'
            foreach ($reason in $ordered) { if ($script:CWReviewResetReasons -ccontains $reason.Name) { $resets = $true } }
            $reviewReset = $null
            if ($resets) { $reviewReset = $reviewWas }
            $events.Add([ordered]@{
                    Id = $RunId + '_' + $key; Key = $key; RunId = $RunId; Kind = $kind; Reasons = $ordered.ToArray()
                    Now = $now; ReviewWas = $reviewReset; Order = (Get-CWNoticeOrder -Judgment $now -Key $key)
                })
            $baselineNow = Get-CWValues $now
        }
        elseif ($now.Critical) {
            # 監視の開始: 始めた取得元や製品によって問題と示された記録と、初回のすべての問題（5.5）。
            $observedByStarted = $false
            foreach ($source in $startedSources) {
                if ((Test-CWKey $record['Sources'] $source) -and $record['Sources'][$source]['LastChecked'] -ceq $RunId) { $observedByStarted = $true }
            }
            $relatedToStarted = $false
            foreach ($name in (Get-CWRelatedProducts $now)) { if ($startedProducts.Contains($name)) { $relatedToStarted = $true } }
            if ($first -or $observedByStarted -or $relatedToStarted) {
                $startReview = $reviewWas
                $startItems.Add([ordered]@{ Key = $key; Now = $now; ReviewWas = $startReview; Order = (Get-CWNoticeOrder -Judgment $now -Key $key) })
                $baselineNow = Get-CWValues $now
            }
            elseif ($null -eq $baselineNow) { $baselineNow = Get-CWValues $now }
        }
        $records[$key] = [ordered]@{ Sources = $record['Sources']; Baseline = $baselineNow }
    }

    $start = $null
    # 取得元を最後まで読むまでは、まだ何も監視していない。最後まで読んだ最初の回が、監視の
    # 開始になる（5.5）。
    if ($startedSources.Count -gt 0 -or (-not $first -and $startedProducts.Count -gt 0)) {
        $sorted = Get-CWOrdered $startItems.ToArray()
        $kevCount = @($sorted | Where-Object { $_.Now.KevAdded }).Count
        $start = [ordered]@{
            Id = $RunId + '_start'; RunId = $RunId; First = $first
            Sources = $startedSources.ToArray(); Products = $startedProducts.ToArray()
            Count = $sorted.Count; KevCount = $kevCount; Items = $sorted
        }
    }
    # 設定で使わなくなった取得元は忘れる。もう一度使えば、もう一度監視を始める。
    $completed = [ordered]@{}
    foreach ($source in $Previous.Completed.Keys) { if ($use -ccontains $source) { $completed[$source] = $Previous.Completed[$source] } }
    foreach ($source in $complete) { $completed[$source] = $RunId }
    $targets = [Collections.Generic.List[object]]::new()
    foreach ($product in $Settings.Targets) { $targets.Add([ordered]@{ Name = $product.Name; Sources = @($product.Sources); Patterns = @($product.Patterns) }) }
    $sortedEvents = Get-CWOrdered $events.ToArray()
    return [ordered]@{
        State = [ordered]@{ Records = $records; Completed = $completed; Targets = $targets.ToArray() }
        Events = $sortedEvents; Start = $start; Warnings = $warnings.ToArray()
    }
}
