# 判定（docs/design.md 5.1〜5.5）: 取得元の記載から、監視製品ごとの関係と重大を決め、その回に
# どの出来事が確定するかを決める。ファイルも時計も読まない。収集が、前回の状態と、判定が使う
# 調査の記録の観測を渡し、ここが返したものを保存する。
#
# 観測は、1つの取得元が1つの記録（CVE か、CVE の無い勧告）について記載したこと（src/Observations.ps1）。
# 応答に記載が無かった Scores、Ratings、Rows は $null で、その取得元の前の記載を保つ（5.2）。
# 状態は @{ Records; Completed; Since; Settings }:
# Records    キー -> @{ Sources = 取得元 -> @{ Content; FirstSeen; LastChecked; RowsChecked; Cleared };
#            Baseline = 製品 -> @{ Scores; Rating; Rater } }
#            LastChecked は、その観測を読んだ調査の実行ID。RowsChecked は、行の記載があった最後の
#            調査の実行ID（どの回も記載していなければ $null）。Cleared は、Red Hat が、その製品の
#            行をすべて影響なしにしたとき $true。
# Completed  取得元 -> その取得元を最後まで取れた、最後の調査の実行ID
# Since      個別に入れたソフト（そろえた名前）-> NVD で確かめた範囲の始め
# Settings   前の判定が使った設定（無ければ $null）
# 監視の範囲: 製品ごとに、見てよい取得元（See）と、通知の範囲（Level。7.3）を持つ。前から監視して
# いる範囲（前の判定でも今も確かめている取得元、どちらの設定でも除いていない行、どちらの設定でも
# 知らせる重さ）での変化だけを、出来事にする。
# 範囲が広がったことで初めて当たった記録は、監視の開始にまとめる（5.3、5.5）。
# src/Store.ps1（ID）、src/Names.ps1、src/Settings.ps1（取得元の順、設定の比べ方）が要る。

$script:CWKnownRowStatuses = @('Affected', 'NotAffected', 'UnderInvestigation')
$script:CWRatingRanks = @{ Low = 1; Moderate = 2; Medium = 2; High = 3; Important = 3; Critical = 4 }
# 評価を付ける取得元の、評価元としての名前。
$script:CWRaterNames = @{ RedHat = 'Red Hat'; AmazonLinux2023 = 'Amazon Linux' }
# 理由。docs/design.md 5.3 の表の順に並べる。
$script:CWReasonOrder = @('New', 'FirstSeen', 'Critical', 'Target', 'Confirmed', 'Kev', 'Score', 'Ended', 'Corrected', 'Matched')
# この理由のときは、確認状態が未確認に戻る（docs/design.md 6章）。
$script:CWReviewResetReasons = @('Critical', 'Target', 'Confirmed', 'Kev', 'Score')
# 監視の開始の知らせに、製品ごとに載せる、行の名前の数（5.5）。
$script:CWStartNames = 10
$script:CWJudgeInvariant = [Globalization.CultureInfo]::InvariantCulture

function New-CWJudgeState {
    return [ordered]@{ Records = [ordered]@{}; Completed = [ordered]@{}; Since = [ordered]@{}; Settings = $null }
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
    # Order の文字列で、序数の順に並べた項目。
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

function Get-CWScope {
    # 設定の監視製品を、判定の範囲にする。製品ごとに、見てよい取得元（See）を持つ。基本の製品は
    # その製品の取得元、個別に入れたソフトは NVD。どの製品も、CISA KEV を見る（5.1）。
    # 返すもの: @{ Targets = @{ Name; Key; Kind; Source; Level; ExceptKeys; See } の一覧; Kev = KEV を見るか }。
    param([AllowNull()]$Settings)
    $targets = [Collections.Generic.List[object]]::new()
    if ($null -ne $Settings) {
        foreach ($target in $Settings.Targets) {
            $own = 'NVD'
            if ([string]$target.Kind -ceq 'Product') { $own = [string]$target.Source }
            $targets.Add([ordered]@{ Name = [string]$target.Name; Key = [string]$target.Key; Kind = [string]$target.Kind; Source = $own; Level = [string]$target.Level; ExceptKeys = [string[]]@($target.ExceptKeys); See = [string[]]@($own, 'CISAKEV') })
        }
    }
    return [ordered]@{ Targets = $targets.ToArray(); Kev = $true }
}

function Get-CWTargetCover {
    # 製品が、今、確かめられている取得元（5.5）。基本の製品は、その取得元を最後まで取れていれば。
    # 個別に入れたソフトは、NVD がその名前で確かめていれば（Since にある）。CISA KEV は、最後まで
    # 取れていれば。
    param([Parameter(Mandatory = $true)]$Target, [AllowNull()]$Completed, [AllowNull()]$Since)
    $cover = [Collections.Generic.List[string]]::new()
    if ([string]$Target.Kind -ceq 'Product') { if (Test-CWKey $Completed ([string]$Target.Source)) { $cover.Add([string]$Target.Source) } }
    elseif (Test-CWKey $Since ([string]$Target.Key)) { $cover.Add('NVD') }
    if (Test-CWKey $Completed 'CISAKEV') { $cover.Add('CISAKEV') }
    return , $cover.ToArray()
}

function Get-CWRecordJudgment {
    # 1つの記録の 5.1 と 5.2。取得元ごとの最新の観測（Sources）を、範囲（Scope。Get-CWScope の形）で
    # 判定する。関係、評価、スコアは、製品ごとに、その製品の取得元の値だけで決める。
    #   関係あり: その製品の行（設定の Except で除いた行は、無いものとする）に、影響ありか調査中がある
    #   重大:     関係ありの製品で、評価が Critical。または、スコアが 9.0 以上で、評価が Moderate でも
    #             Low でもない
    #   重要:     重大ではなく、関係ありの製品で、評価が Important か High。評価が無ければ、スコアが 7.0 以上
    #   問題:     関係ありの製品があり、そのどれかで重大か、CISA KEV に載っているか、範囲（Level）が
    #             Important の製品で重要。製品ごとの Problem は、その製品だけで見たもの
    #   高:       問題ではないが、関係ありの製品で、スコアが 7.0 以上か、評価が High か Important
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Sources, [Parameter(Mandatory = $true)]$Scope)
    $unknown = [Collections.Generic.List[object]]::new()
    $products = [ordered]@{}
    $related = [Collections.Generic.List[string]]::new()
    $problem = $false
    $critical = $false
    $high = $false
    $maxScore = $null
    $kevAdded = $null
    $kevName = $null
    if ($Scope.Kev -and (Test-CWKey $Sources 'CISAKEV')) {
        $content = $Sources['CISAKEV']['Content']
        if ($content['KevAdded']) {
            $kevAdded = [string]$content['KevAdded']
            foreach ($row in (Get-CWItems $content['Rows'])) { if ($null -eq $kevName) { $kevName = [string]$row['Name'] } }
        }
    }
    foreach ($target in $Scope.Targets) {
        $kept = [Collections.Generic.List[object]]::new()
        $excluded = [ordered]@{}
        $evidence = [Collections.Generic.List[string]]::new()
        $scores = @()
        $rating = $null
        $rater = $null
        $cleared = $false
        $checked = $null
        foreach ($source in $target.See) {
            if (-not (Test-CWKey $Sources $source)) { continue }
            $entry = $Sources[$source]
            $content = $entry['Content']
            $own = $source -ceq [string]$target.Source
            # NVD が CVE を取り下げた: NVD 自身の根拠は数えない。ほかの取得元の根拠は数える（5.3）。
            if ($content['Rejected'] -eq $true) { continue }
            if ([string]$target.Kind -ceq 'Software') {
                # 個別に入れたソフト: NVD と KEV の行のうち、名前に当たるもの。製品の記載が無い NVD の
                # 記録は、説明文に当てる（7.1）。
                $text = ''
                if ($own) { $text = [string]$content['Description'] }
                $rows = Get-CWNamedRows -Rows $content['Rows'] -Description $text -Phrase ([string]$target.Key)
            }
            elseif ($own) { $rows = Get-CWItems $content['Rows'] }
            else { continue }
            $level = $null
            if ($own) {
                foreach ($item in (Get-CWItems $content['Ratings'])) {
                    if ($null -eq $level -or [int]$script:CWRatingRanks[[string]$item['Level']] -gt [int]$script:CWRatingRanks[$level]) { $level = [string]$item['Level'] }
                }
                if ((Test-CWKey $entry 'Cleared') -and $entry['Cleared'] -eq $true) { $cleared = $true }
            }
            $used = $false
            foreach ($row in $rows) {
                # 設定の Except に書いた名前の行は、無いものとして扱う（5.2、7.3）。
                $item = ConvertTo-CWNameWords ([string]$row['Item'])
                if ($item -and $target.ExceptKeys -ccontains $item) { $excluded[$item] = [int]$excluded[$item] + 1; continue }
                $status = [string]$row['Status']
                $shown = [ordered]@{ Source = $source; Name = [string]$row['Name']; Item = $row['Item']; Scope = $row['Scope']; Status = $status }
                if ((Test-CWKey $row 'Level') -and $row['Level']) { $shown['Level'] = [string]$row['Level'] }
                $kept.Add($shown)
                $used = $true
                if ($script:CWKnownRowStatuses -cnotcontains $status) { $unknown.Add([ordered]@{ Source = $source; Product = [string]$target.Name; Row = [string]$row['Name']; Status = $status }) }
                if ($own -and $status -cne 'NotAffected') {
                    # 評価の付いた行ではその評価を、付いていない行では CVE の評価を使う。製品の評価は、
                    # 影響なしでない行の評価のうち、いちばん高いもの（5.1）。
                    $rowLevel = $level
                    if ($shown.Contains('Level')) { $rowLevel = [string]$shown['Level'] }
                    if ($rowLevel -and ($null -eq $rating -or [int]$script:CWRatingRanks[$rowLevel] -gt [int]$script:CWRatingRanks[$rating])) {
                        $rating = $rowLevel
                        $rater = $script:CWRaterNames[$source]
                    }
                }
            }
            if (-not $used) { continue }
            if (-not $evidence.Contains($source)) { $evidence.Add($source) }
            $seen = [string]$entry['RowsChecked']
            if ($seen -and ($null -eq $checked -or [string]::CompareOrdinal($seen, $checked) -gt 0)) { $checked = $seen }
            if ($own) { $scores = Get-CWItems $content['Scores'] }
        }
        $statuses = [Collections.Generic.List[object]]::new()
        foreach ($row in $kept) { $statuses.Add($row['Status']) }
        $value = Get-CWRowRelation $statuses.ToArray()
        # Red Hat が、その製品の行をすべて影響なしにした（7.1 の「影響なしだけの CVE」）。
        if ($value -ceq 'None' -and $cleared) { $value = 'NotAffected' }
        $isRelated = $value -ceq 'Affected' -or $value -ceq 'UnderInvestigation'
        # スコアは、採点元と版ごとに、いちばん高いものを、高い順に。
        $best = [ordered]@{}
        foreach ($score in $scores) {
            $name = [string]$score['Scorer'] + '|' + [string]$score['Version']
            $number = [decimal]$score['Score']
            if (-not $best.Contains($name) -or $number -gt $best[$name]) { $best[$name] = $number }
        }
        $ranked = [Collections.Generic.List[object]]::new()
        $top = $null
        foreach ($name in $best.Keys) {
            $parts = $name.Split('|')
            $ranked.Add([ordered]@{ Order = [string]::Format($script:CWJudgeInvariant, '{0:000.0}|{1}', (100 - $best[$name]), $name); Scorer = $parts[0]; Version = $parts[1]; Score = $best[$name] })
            if ($null -eq $top -or $best[$name] -gt $top) { $top = $best[$name] }
        }
        $scoreList = [Collections.Generic.List[object]]::new()
        foreach ($item in (Get-CWOrdered $ranked.ToArray())) { $scoreList.Add([ordered]@{ Scorer = $item.Scorer; Version = $item.Version; Score = $item.Score }) }
        $rank = 0
        if ($rating) { $rank = [int]$script:CWRatingRanks[$rating] }
        $isCritical = $isRelated -and ($rank -eq 4 -or ($null -ne $top -and $top -ge 9 -and $rank -ne 1 -and $rank -ne 2))
        $isImportant = $isRelated -and -not $isCritical -and ($rank -eq 3 -or ($rank -eq 0 -and $null -ne $top -and $top -ge 7))
        $isHigh = $isRelated -and -not $isCritical -and (($null -ne $top -and $top -ge 7) -or $rank -ge 3)
        $isProblem = $isRelated -and ($isCritical -or [bool]$kevAdded -or ($isImportant -and [string]$target.Level -ceq 'Important'))
        if ($isRelated) {
            $related.Add([string]$target.Name)
            if ($isProblem) { $problem = $true }
            if ($isCritical) { $critical = $true }
            if ($isHigh) { $high = $true }
            if ($null -ne $top -and ($null -eq $maxScore -or $top -gt $maxScore)) { $maxScore = $top }
        }
        # 影響ありの行を先に、影響なしの行を後に並べる（5.8）。
        $sorted = [Collections.Generic.List[object]]::new()
        foreach ($group in @('Affected', 'Other', 'NotAffected')) {
            foreach ($row in $kept) {
                $status = [string]$row['Status']
                $is = 'Other'
                if ($status -ceq 'Affected' -or $status -ceq 'NotAffected') { $is = $status }
                if ($is -ceq $group) { $sorted.Add($row) }
            }
        }
        $products[[string]$target.Name] = [ordered]@{
            Kind = [string]$target.Kind; Value = $value; Problem = $isProblem; Critical = $isCritical; Important = $isImportant; High = $isHigh; Rating = $rating; Rater = $rater
            Scores = $scoreList.ToArray(); MaxScore = $top; Sources = $evidence.ToArray(); Checked = $checked; Rows = $sorted.ToArray(); Excluded = $excluded
        }
    }
    # 説明と公開日は、関係ありの製品の取得元のもの。複数あれば、最初に観測した取得元（5.8）。
    # どれにも無ければ、CISA KEV のもの。
    $firsts = [Collections.Generic.List[object]]::new()
    $position = 0
    foreach ($source in $script:CWSourceOrder) {
        $position++
        if (-not (Test-CWKey $Sources $source)) { continue }
        $group = 2
        foreach ($name in $related) { if ($source -cne 'CISAKEV' -and $products[$name].Sources -ccontains $source) { $group = 0 } }
        if ($group -eq 2 -and $source -ceq 'CISAKEV' -and $kevAdded) { $group = 1 }
        if ($group -eq 2) { continue }
        $firsts.Add([ordered]@{ Order = ([string]$group + '|' + [string]$Sources[$source]['FirstSeen'] + '|' + $position.ToString('00', $script:CWJudgeInvariant)); Source = $source })
    }
    $description = $null
    $published = $null
    foreach ($item in (Get-CWOrdered $firsts.ToArray())) {
        $content = $Sources[$item.Source]['Content']
        if ($content['Rejected'] -eq $true) { continue }
        if ($null -eq $description -and $content['Description']) { $description = [string]$content['Description'] }
        if ($null -eq $published -and $content['Published']) { $published = [string]$content['Published'] }
    }
    $links = [ordered]@{}
    foreach ($source in $script:CWSourceOrder) {
        if (-not (Test-CWKey $Sources $source)) { continue }
        if ($source -ceq 'CISAKEV' -and -not $kevAdded) { continue }
        $links[$source] = $Sources[$source]['Content']['Url']
    }
    return [ordered]@{
        Problem = $problem; High = ((-not $problem) -and $high); Critical = $critical
        KevAdded = $kevAdded; KevName = $kevName; Related = $related.ToArray(); Products = $products; MaxScore = $maxScore
        Published = $published; Description = $description; Links = $links; Unknown = $unknown.ToArray()
    }
}

function Test-CWMayBeKept {
    # 観測が、記録を残す理由になり得るか。7.0 以上のスコア、High 以上の評価（行に付いた評価を含む）、
    # KEV の掲載のどれも無ければ、判定するまでもなく、問題でも高でもない（5.1）。取得元が返す
    # 記録の大半は残さない記録なので、判定の前にここで外す。
    param([Parameter(Mandatory = $true)]$Content)
    if ($Content['KevAdded']) { return $true }
    foreach ($score in $Content['Scores']) { if ([decimal]$score['Score'] -ge 7) { return $true } }
    foreach ($rating in $Content['Ratings']) { if ([int]$script:CWRatingRanks[[string]$rating['Level']] -ge 3) { return $true } }
    foreach ($row in $Content['Rows']) {
        if (-not (Test-CWKey $row 'Level')) { continue }
        if ([int]$script:CWRatingRanks[[string]$row['Level']] -ge 3) { return $true }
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
    # その回の後の記録（7.1）。Inputs は、取得元 -> 判定が使う調査の記録の一覧（古い順）。それぞれ
    # @{ Id = 調査の実行ID; Records = キー -> 観測; Unread = 読めない記録; Cleared = 影響なしだけの
    # CVE（Red Hat） }。残している記録と、残す理由になり得る観測のある記録だけを合わせる。
    #   返された記録: 観測を置き換える。記載の無かった部分は、前のものを保つ。同じ調査の記録を
    #                 もう一度使うとき（LastChecked が同じ）は、何も変えない。
    #   CISA KEV:    読めない記録の無い一覧に載っていなければ、掲載の終わり。観測を除く。
    #   Red Hat:     読めない記録の無い記録の、影響なしだけの一覧にあれば、行をすべて影響なしに
    #                したものとして扱う。観測にも一覧にも無ければ、前の観測を保つ。
    #   ほかの取得元: 返されなかった記録は、前の観測を保つ。
    # 返すもの: @{ Records; Touched = 中身が変わったかもしれない記録のキー }。変えなかった記録は、
    # 渡されたものをそのまま返す。
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Records,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Inputs
    )
    $merged = [ordered]@{}
    foreach ($key in $Records.Keys) { $merged[[string]$key] = $Records[$key] }
    $touched = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    # 1. 残す理由になり得る記録のキー。
    $candidates = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($key in $Records.Keys) { [void]$candidates.Add([string]$key) }
    foreach ($source in $script:CWSourceOrder) {
        if (-not (Test-CWKey $Inputs $source)) { continue }
        foreach ($read in $Inputs[$source]) {
            foreach ($key in $read.Records.Keys) {
                if ($candidates.Contains([string]$key)) { continue }
                if (Test-CWMayBeKept $read.Records[$key]) { [void]$candidates.Add([string]$key) }
            }
        }
    }
    # 中身を変える記録は、写しを作ってから変える。前回の状態は、そのまま残す。
    $own = {
        param([string]$Key)
        if ($touched.Add($Key)) {
            $sources = [ordered]@{}
            $baseline = $null
            if (Test-CWKey $merged $Key) {
                foreach ($source in $merged[$Key]['Sources'].Keys) { $sources[[string]$source] = $merged[$Key]['Sources'][$source] }
                $baseline = $merged[$Key]['Baseline']
            }
            $merged[$Key] = [ordered]@{ Sources = $sources; Baseline = $baseline }
        }
        return $merged[$Key]
    }
    # 2. 観測を合わせる。
    foreach ($source in $script:CWSourceOrder) {
        if (-not (Test-CWKey $Inputs $source)) { continue }
        foreach ($read in $Inputs[$source]) {
            $id = [string]$read.Id
            $returned = $read.Records
            foreach ($key in $candidates) {
                if (-not (Test-CWKey $returned $key)) { continue }
                $previous = $null
                if ((Test-CWKey $merged $key) -and (Test-CWKey $merged[$key]['Sources'] $source)) { $previous = $merged[$key]['Sources'][$source] }
                if ($null -ne $previous -and [string]$previous['LastChecked'] -ceq $id) { continue }
                $content = $returned[$key]
                $firstSeen = $id
                $rowsChecked = $id
                if ($null -eq $content['Rows']) { $rowsChecked = $null }
                if ($null -ne $previous) {
                    $firstSeen = $previous['FirstSeen']
                    if ($null -eq $content['Rows']) { $rowsChecked = $previous['RowsChecked'] }
                    $content = Get-CWCarriedContent -Content $content -Previous $previous['Content']
                }
                $record = & $own $key
                $record['Sources'][$source] = [ordered]@{ Content = $content; FirstSeen = $firstSeen; LastChecked = $id; RowsChecked = $rowsChecked }
            }
            # 読めない記録があった調査では、記録に無いことからは、何も決めない（7.1）。
            if (@($read.Unread).Count -gt 0) { continue }
            if ($source -ceq 'CISAKEV') {
                foreach ($key in @($merged.Keys)) {
                    if ((Test-CWKey $merged[$key]['Sources'] $source) -and -not (Test-CWKey $returned $key)) { (& $own $key)['Sources'].Remove($source) }
                }
            }
            if ($source -ceq 'RedHat') {
                foreach ($key in @($read.Cleared)) {
                    $key = [string]$key
                    if (-not (Test-CWKey $merged $key) -or -not (Test-CWKey $merged[$key]['Sources'] $source)) { continue }
                    $previous = $merged[$key]['Sources'][$source]
                    if ([string]$previous['LastChecked'] -ceq $id) { continue }
                    $content = [ordered]@{}
                    foreach ($name in $previous['Content'].Keys) { $content[[string]$name] = $previous['Content'][$name] }
                    $content['Rows'] = @()
                    (& $own $key)['Sources'][$source] = [ordered]@{ Content = $content; FirstSeen = $previous['FirstSeen']; LastChecked = $id; RowsChecked = $id; Cleared = $true }
                }
            }
        }
    }
    return [ordered]@{ Records = $merged; Touched = $touched }
}

function Get-CWBaseline {
    # スコアの変化を測る基準の値（5.4）。関係ありの製品ごとに、その製品の取得元のスコアと評価。
    param([Parameter(Mandatory = $true)]$Judgment)
    $baseline = [ordered]@{}
    foreach ($name in $Judgment.Related) {
        $product = $Judgment.Products[$name]
        $scores = [ordered]@{}
        foreach ($item in $product.Scores) { $scores[[string]$item.Scorer + '|' + [string]$item.Version] = $item.Score }
        $baseline[$name] = [ordered]@{ Scores = $scores; Rating = $product.Rating; Rater = $product.Rater }
    }
    return $baseline
}

function Compare-CWScores {
    # 1つの製品の、基準値からの変化のうち、設定が決めた範囲を超えるもの（5.4）。範囲に届かない
    # 変化では基準値を変えないので、小さな変化が積み重なれば届く。
    param([Parameter(Mandatory = $true)]$Baseline, [Parameter(Mandatory = $true)]$Current, [Parameter(Mandatory = $true)]$ScoreChange, [Parameter(Mandatory = $true)][string]$Product)
    $changes = [Collections.Generic.List[object]]::new()
    if (-not $ScoreChange.Notify) { return , $changes.ToArray() }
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
        if ($report) { $changes.Add([ordered]@{ Product = $Product; Scorer = $parts[0]; Version = $parts[1]; Before = $before; After = $after }) }
    }
    # 公開元の評価は、段階の上下で判断する。
    $before = $null; $after = $null
    if ($Baseline['Rating']) { $before = [string]$Baseline['Rating'] }
    if ($Current['Rating']) { $after = [string]$Current['Rating'] }
    $beforeRank = 0; $afterRank = 0
    if ($before) { $beforeRank = [int]$script:CWRatingRanks[$before] }
    if ($after) { $afterRank = [int]$script:CWRatingRanks[$after] }
    if ($beforeRank -ne $afterRank) {
        $report = $afterRank -gt $beforeRank -or -not $upOnly
        if ($null -eq $before) { $report = [bool]$ScoreChange.NotifyNewScorer }
        $rater = $Current['Rater']
        if (-not $rater) { $rater = $Baseline['Rater'] }
        if ($report) { $changes.Add([ordered]@{ Product = $Product; Rater = [string]$rater; Before = $before; After = $after }) }
    }
    return , $changes.ToArray()
}

function Get-CWChangeReasons {
    # 記録が、Before から After にどう変わったかを示す理由（5.3）。製品との関係、影響の確定、
    # KEV への掲載。OwnOnly: 重要だけの記録。その製品だけで見て、通知の条件に当たる製品だけを見る。
    # 前は当たらず、今は当たる製品は、「加わった」とする。
    param([Parameter(Mandatory = $true)]$Before, [Parameter(Mandatory = $true)]$After, [switch]$OwnOnly)
    $reasons = [Collections.Generic.List[object]]::new()
    $added = [Collections.Generic.List[string]]::new()
    $confirmed = [Collections.Generic.List[string]]::new()
    $corrected = [Collections.Generic.List[string]]::new()
    foreach ($name in $After.Products.Keys) {
        if ($OwnOnly -and -not ((Test-CWKey $Before.Products $name) -and $Before.Products[$name].Problem)) {
            if ($After.Products[$name].Problem) { $added.Add($name) }
            continue
        }
        $was = 'None'
        if ((Test-CWKey $Before.Products $name)) { $was = $Before.Products[$name].Value }
        $now = $After.Products[$name].Value
        $wasRelated = $was -ceq 'Affected' -or $was -ceq 'UnderInvestigation'
        $nowRelated = $now -ceq 'Affected' -or $now -ceq 'UnderInvestigation'
        if ($nowRelated -and -not $wasRelated) { $added.Add($name) }
        elseif ($was -ceq 'UnderInvestigation' -and $now -ceq 'Affected') { $confirmed.Add($name) }
        elseif ($wasRelated -and -not $nowRelated) { $corrected.Add($name) }
    }
    if ($added.Count -gt 0) { $reasons.Add([ordered]@{ Name = 'Target'; Products = $added.ToArray() }) }
    if ($confirmed.Count -gt 0) { $reasons.Add([ordered]@{ Name = 'Confirmed'; Products = $confirmed.ToArray() }) }
    if ($After.KevAdded -and -not $Before.KevAdded) { $reasons.Add([ordered]@{ Name = 'Kev'; Added = $After.KevAdded; Listed = $After.KevName }) }
    if ($corrected.Count -gt 0) { $reasons.Add([ordered]@{ Name = 'Corrected'; Products = $corrected.ToArray() }) }
    return , $reasons.ToArray()
}

function Get-CWJudgedValues {
    # 記録が示していたもの。出来事に、前の値として添えて保つ（5.3）。関係ありの製品の、スコアと評価。
    param([Parameter(Mandatory = $true)]$Judgment)
    $scores = [Collections.Generic.List[object]]::new()
    $ratings = [ordered]@{}
    $seen = [Collections.Generic.HashSet[string]]::new()
    foreach ($name in $Judgment.Related) {
        $product = $Judgment.Products[$name]
        foreach ($score in $product.Scores) { if ($seen.Add([string]$score.Scorer + '|' + [string]$score.Version + '|' + [string]$score.Score)) { $scores.Add($score) } }
        if ($product.Rating) { $ratings[[string]$product.Rater] = $product.Rating }
    }
    return [ordered]@{ Scores = $scores.ToArray(); Ratings = $ratings; KevAdded = $Judgment.KevAdded; Critical = $Judgment.Critical }
}

function Get-CWNoticeLevel {
    # 知らせの重さ（5.3）。重大（Critical）は、前か今に、重大か悪用の確認に当たるもの。ほかは、重要
    # （Important）。Before は、前の判定（無ければ $null）。
    param([Parameter(Mandatory = $true)]$Now, [AllowNull()]$Before)
    foreach ($judgment in @($Now, $Before)) { if ($null -ne $judgment -and $judgment.Problem -and ($judgment.Critical -or $judgment.KevAdded)) { return 'Critical' } }
    return 'Important'
}

function Get-CWNoticeOrder {
    # KEV、重大、重要の順に、それぞれスコアの高い順、最後にキーの順に並べる（5.5、5.8）。
    param([Parameter(Mandatory = $true)]$Judgment, [Parameter(Mandatory = $true)][string]$Key, [Parameter(Mandatory = $true)][string]$Level)
    $group = 2
    if ($Level -ceq 'Critical') { $group = 1 }
    if ($Judgment.KevAdded) { $group = 0 }
    $score = [decimal]0
    if ($null -ne $Judgment.MaxScore) { $score = [decimal]$Judgment.MaxScore }
    return [string]::Format($script:CWJudgeInvariant, '{0}|{1:000.0}|{2}', $group, (100 - $score), $Key)
}

function Get-CWRowNames {
    # 影響なしでない行の名前（パッケージ名など。無ければ製品名）を、行の順に、1回ずつ。
    param([AllowNull()]$Rows)
    $names = [Collections.Generic.List[string]]::new()
    foreach ($row in (Get-CWItems $Rows)) {
        if ([string]$row['Status'] -ceq 'NotAffected') { continue }
        $shown = [string]$row['Item']
        if (-not $shown) { $shown = [string]$row['Name'] }
        if (-not $names.Contains($shown)) { $names.Add($shown) }
    }
    return , $names.ToArray()
}

function New-CWStartItem {
    # 監視の開始に載せる1件（5.5）: その時点の値。根拠の行のすべては、同じ判定の記録の Changed か、前の
    # 判定の記録にあるので、重ねて書かない。重要まで数えると、数千件になるため。
    param([Parameter(Mandatory = $true)][string]$Key, [Parameter(Mandatory = $true)]$Now, [AllowNull()]$ReviewWas)
    $products = [ordered]@{}
    foreach ($name in $Now.Related) {
        $product = $Now.Products[$name]
        $products[$name] = [ordered]@{ Value = $product.Value; Problem = $product.Problem; Rating = $product.Rating; Rater = $product.Rater; MaxScore = $product.MaxScore; Names = (Get-CWRowNames $product.Rows) }
    }
    $level = Get-CWNoticeLevel -Now $Now
    return [ordered]@{
        Key = $Key; Level = $level; Products = $products; MaxScore = $Now.MaxScore; KevAdded = $Now.KevAdded; ReviewWas = $ReviewWas
        Order = (Get-CWNoticeOrder -Judgment $Now -Key $Key -Level $level)
    }
}

function Get-CWTopNames {
    # 名前ごとの件数を、多い順に並べたもの（同じ件数なら、名前の順）。先頭の Limit 個と、残りの数。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Counts, [int]$Limit = $script:CWStartNames)
    $items = [Collections.Generic.List[object]]::new()
    foreach ($name in $Counts.Keys) { $items.Add([ordered]@{ Order = [string]::Format($script:CWJudgeInvariant, '{0:0000000}|{1}', (9999999 - [int]$Counts[$name]), $name); Name = [string]$name; Count = [int]$Counts[$name] }) }
    $names = [Collections.Generic.List[object]]::new()
    foreach ($item in (Get-CWOrdered $items.ToArray())) { if ($names.Count -lt $Limit) { $names.Add([ordered]@{ Name = $item.Name; Count = $item.Count }) } }
    return [ordered]@{ Names = $names.ToArray(); More = ($items.Count - $names.Count) }
}

function Get-CWStartBreakdown {
    # 監視を始めた製品の内訳（5.5）。基本の製品は、その製品で通知の条件に当たった件数を、行の名前
    # （パッケージ名など）ごとに。個別に入れたソフトは、その回に使った NVD と KEV の記録で、名前に
    # 当たった CVE の数（Matched）と、当たった製品名。設定の Except に書く名前を、ここから選べる。
    # WidenedOnly: 通知の範囲だけを広げた。NVD から取り直していないので、ソフトも、基本の製品と同じに
    # 数える（Matched は $null）。
    param([Parameter(Mandatory = $true)]$Target, [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Items, [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Inputs, [switch]$WidenedOnly)
    $counts = [ordered]@{}
    $own = [Collections.Generic.List[object]]::new()
    foreach ($item in $Items) { if ((Test-CWKey $item.Products ([string]$Target.Name)) -and $item.Products[[string]$Target.Name].Problem) { $own.Add($item) } }
    $matched = $null
    if ([string]$Target.Kind -ceq 'Software' -and -not $WidenedOnly) {
        $matched = 0
        $counted = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($source in @('NVD', 'CISAKEV')) {
            if (-not (Test-CWKey $Inputs $source)) { continue }
            foreach ($read in $Inputs[$source]) {
                foreach ($key in $read.Records.Keys) {
                    $content = $read.Records[$key]
                    if ($content['Rejected'] -eq $true) { continue }
                    $text = ''
                    if ($source -ceq 'NVD') { $text = [string]$content['Description'] }
                    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                    foreach ($row in (Get-CWNamedRows -Rows $content['Rows'] -Description $text -Phrase ([string]$Target.Key))) {
                        $item = ConvertTo-CWNameWords ([string]$row['Item'])
                        if ($item -and $Target.ExceptKeys -ccontains $item) { continue }
                        $shown = [string]$row['Item']
                        if (-not $shown) { $shown = [string]$row['Name'] }
                        [void]$names.Add($shown)
                    }
                    # 同じ CVE が、NVD と KEV の両方にあっても、1件と数える。
                    if ($names.Count -eq 0 -or -not $counted.Add([string]$key)) { continue }
                    foreach ($name in $names) { $counts[$name] = [int]$counts[$name] + 1 }
                }
            }
        }
        $matched = $counted.Count
    }
    else { foreach ($item in $own) { foreach ($name in $item.Products[[string]$Target.Name].Names) { $counts[$name] = [int]$counts[$name] + 1 } } }
    $top = Get-CWTopNames $counts
    return [ordered]@{ Product = [string]$Target.Name; Matched = $matched; Problems = $own.Count; Names = $top.Names; More = $top.More }
}

function Invoke-CWJudge {
    # 1回の判定: 判定が使う調査の記録の観測を、前回の状態に合わせ、残す記録を判定し、新しい状態、
    # 出来事（5.3）、監視の開始（5.5）を返す。
    # Previous:  前回の状態（New-CWJudgeState の形）。
    # Inputs:    取得元 -> 使う調査の記録の一覧（Merge-CWObservations の形）。
    # Completed: 取得元 -> 最後まで取れた最後の調査の実行ID（今）。使っている取得元だけ。
    # Since:     個別に入れたソフト（そろえた名前）-> NVD で確かめた範囲の始め（今）。
    # Reviews:   キー -> 有効な確認状態（Unreviewed、InProgress、Done）。
    # 返すもの: State = 新しい状態。Touched = 中身が変わったかもしれない記録のキー。Events、Start、
    # Warnings = 判定の知らない状態名。Excluded = 製品 -> 除いた名前 -> 除いた行の数（判定した記録の
    # 中で）。Dropped = 設定の変更で、通知の対象でなくなった記録の数。
    param(
        [Parameter(Mandatory = $true)]$Previous,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Inputs,
        [Parameter(Mandatory = $true)]$Settings,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Completed,
        [AllowEmptyCollection()][Collections.IDictionary]$Since = @{},
        [Parameter(Mandatory = $true)][string]$RunId,
        [Collections.IDictionary]$Reviews = @{}
    )
    $scopeNew = Get-CWScope $Settings
    $first = $Previous.Completed.Count -eq 0
    $oldTargets = @{}
    if ($null -ne $Previous.Settings) { foreach ($target in $Previous.Settings.Targets) { $oldTargets[[string]$target.Key] = $target } }
    # 前から監視している範囲と、広がった範囲（5.5）。
    $continuing = [Collections.Generic.List[object]]::new()
    $startedProducts = [Collections.Generic.List[string]]::new()
    $removedExcepts = [Collections.Generic.List[object]]::new()
    $widenedProducts = [Collections.Generic.List[string]]::new()
    $scopeChanged = $false
    foreach ($target in $scopeNew.Targets) {
        $isOld = $oldTargets.ContainsKey([string]$target.Key)
        $nowCover = Get-CWTargetCover -Target $target -Completed $Completed -Since $Since
        $see = [Collections.Generic.List[string]]::new()
        $excepts = [Collections.Generic.List[string]]::new()
        foreach ($name in $target.ExceptKeys) { $excepts.Add([string]$name) }
        $level = [string]$target.Level
        if ($isOld) {
            $old = $oldTargets[[string]$target.Key]
            # 広げた通知の範囲（重要）は、前から監視している範囲には入れない。
            if ($level -ceq 'Important' -and [string]$old.Level -ceq 'Critical') { $level = 'Critical'; $widenedProducts.Add([string]$target.Name) }
            $oldCover = Get-CWTargetCover -Target $target -Completed $Previous.Completed -Since $Previous.Since
            foreach ($source in $nowCover) { if ($oldCover -ccontains $source) { $see.Add($source) } }
            # 設定の Except から外した名前の行は、前は除いていた。前から監視している範囲には入れない。
            $gone = [Collections.Generic.List[string]]::new()
            $oldNames = @($old.Except)
            $oldKeys = @($old.ExceptKeys)
            for ($i = 0; $i -lt $oldKeys.Count; $i++) {
                if ($target.ExceptKeys -ccontains [string]$oldKeys[$i]) { continue }
                $excepts.Add([string]$oldKeys[$i])
                $gone.Add([string]$oldNames[$i])
            }
            if ($gone.Count -gt 0) { $removedExcepts.Add([ordered]@{ Product = [string]$target.Name; Names = $gone.ToArray() }) }
        }
        # 監視を始める製品: その製品の取得元を、初めて確かめられた。または、加えた製品で、CISA KEV を
        # 確かめられている。
        $ownNow = $nowCover -ccontains [string]$target.Source
        $ownBefore = $see -ccontains [string]$target.Source
        if (($ownNow -and -not $ownBefore) -or (-not $isOld -and $nowCover -ccontains 'CISAKEV')) { $startedProducts.Add([string]$target.Name) }
        if ($see.Count -ne @($target.See).Count -or $excepts.Count -ne @($target.ExceptKeys).Count -or $level -cne [string]$target.Level) { $scopeChanged = $true }
        $continuing.Add([ordered]@{ Name = $target.Name; Key = $target.Key; Kind = $target.Kind; Source = $target.Source; Level = $level; ExceptKeys = $excepts.ToArray(); See = $see.ToArray() })
    }
    $kevContinues = (Test-CWKey $Completed 'CISAKEV') -and (Test-CWKey $Previous.Completed 'CISAKEV')
    if (-not $kevContinues) { $scopeChanged = $true }
    $scopeOld = [ordered]@{ Targets = $continuing.ToArray(); Kev = $kevContinues }
    $startedSources = [Collections.Generic.List[string]]::new()
    foreach ($source in $script:CWSourceOrder) { if ((Test-CWKey $Completed $source) -and -not (Test-CWKey $Previous.Completed $source)) { $startedSources.Add($source) } }
    # 範囲が広がった回だけ、監視の開始を知らせる。どの取得元も最後まで取れていない間は、まだ何も
    # 監視していない（5.5）。
    $starts = $startedProducts.Count -gt 0 -or $removedExcepts.Count -gt 0 -or $widenedProducts.Count -gt 0 -or ($startedSources -ccontains 'CISAKEV' -and $scopeNew.Targets.Count -gt 0)
    # 設定から外した製品、加えた Except、狭めた通知の範囲で、通知の対象でなくなった記録を数える（5.5）。
    $scopeWas = $null
    if ($null -ne $Previous.Settings -and (Get-CWSettingsText $Previous.Settings) -cne (Get-CWSettingsText $Settings)) { $scopeWas = Get-CWScope $Previous.Settings }

    $merge = Merge-CWObservations -Records $Previous.Records -Inputs $Inputs
    $current = $merge.Records
    $nothing = Get-CWRecordJudgment -Sources ([ordered]@{}) -Scope $scopeOld
    $records = [ordered]@{}
    $touched = [Collections.Generic.List[string]]::new()
    $events = [Collections.Generic.List[object]]::new()
    $startItems = [Collections.Generic.List[object]]::new()
    $warnings = [Collections.Generic.List[object]]::new()
    $excluded = [ordered]@{}
    $dropped = 0
    foreach ($key in (Get-CWSortedKeys $current)) {
        $record = $current[$key]
        $known = (Test-CWKey $Previous.Records $key)
        $changed = $merge.Touched.Contains($key)
        $now = Get-CWRecordJudgment -Sources $record['Sources'] -Scope $scopeNew
        # 残す記録: 問題の記録、高い記録、前から残している記録。前から残している記録は、条件から
        # 外れた後も追い続ける（7.1）。
        # 設定の Except で除いた行は、残さない記録の分も数える。その製品の行が、除いた行だけの記録は、
        # 関係ありにならず、残らないため。
        foreach ($name in $now.Products.Keys) {
            foreach ($item in $now.Products[$name].Excluded.Keys) {
                if (-not $excluded.Contains($name)) { $excluded[$name] = [ordered]@{} }
                $excluded[$name][$item] = [int]$excluded[$name][$item] + [int]$now.Products[$name].Excluded[$item]
            }
        }
        if (-not ($known -or $now.Problem -or $now.High)) { continue }
        foreach ($item in $now.Unknown) { $warnings.Add([ordered]@{ Key = $key; Source = $item.Source; Product = $item.Product; Row = $item.Row; Status = $item.Status }) }
        $kind = $null
        $reasons = [Collections.Generic.List[object]]::new()
        $nowOld = $now
        $before = $nothing
        if ($changed -or $scopeChanged) {
            # 比べるのは、前から監視している範囲で見た、前回と今回（5.3）。
            if ($scopeChanged) { $nowOld = Get-CWRecordJudgment -Sources $record['Sources'] -Scope $scopeOld }
            if ($known) { $before = Get-CWRecordJudgment -Sources $Previous.Records[$key]['Sources'] -Scope $scopeOld }
            if ($nowOld.Problem -and -not $before.Problem -and $now.Problem) {
                $kind = 'Became'
                if (-not $known) {
                    # 公開日が、その取得元の前回の取得より後なら、新規。そうでなければ、既公開・今回初検知。
                    $name = 'FirstSeen'
                    foreach ($source in $record['Sources'].Keys) {
                        $when = $record['Sources'][$source]['Content']['Published']
                        $last = $Previous.Completed[[string]$source]
                        if (-not $when -or -not $last) { continue }
                        # オフセットの無い時刻は UTC とする。NVD がそう書くため。
                        $published = [DateTimeOffset]::Parse([string]$when, $script:CWJudgeInvariant, [Globalization.DateTimeStyles]::AssumeUniversal)
                        if ($published -gt (ConvertFrom-CWTimeId ([string]$last))) { $name = 'New' }
                    }
                    $reasons.Add([ordered]@{ Name = $name; Published = $now.Published })
                    if ($nowOld.KevAdded) { $reasons.Add([ordered]@{ Name = 'Kev'; Added = $nowOld.KevAdded; Listed = $nowOld.KevName }) }
                }
                else {
                    if ($nowOld.Critical -and -not $before.Critical) { $reasons.Add([ordered]@{ Name = 'Critical'; Before = (Get-CWJudgedValues $before) }) }
                    foreach ($reason in (Get-CWChangeReasons -Before $before -After $nowOld)) { if ($reason.Name -cne 'Corrected') { $reasons.Add($reason) } }
                    if ($reasons.Count -eq 0) { $reasons.Add([ordered]@{ Name = 'Matched'; Before = (Get-CWJudgedValues $before) }) }
                }
            }
            elseif ($nowOld.Problem -and $before.Problem -and $now.Problem) {
                # 重要（か、悪用の確認だけ）から、重大に上がった。スコアの変化の設定にかかわらず知らせる（5.3）。
                $raised = $nowOld.Critical -and -not $before.Critical
                if ($raised) { $reasons.Add([ordered]@{ Name = 'Critical'; Before = (Get-CWJudgedValues $before) }) }
                # 重要だけの記録では、その製品で通知の条件に当たる製品の変化だけを見る。ALAS の勧告1件が、
                # RHEL 8 で重要な CVE の数だけ、「対象に該当」の出来事を作らないため（5.3）。
                $light = (Get-CWNoticeLevel -Now $nowOld -Before $before) -ceq 'Important'
                foreach ($reason in (Get-CWChangeReasons -Before $before -After $nowOld -OwnOnly:$light)) { $reasons.Add($reason) }
                # スコアの変化は、前も今も関係ありの製品について、基準値と比べる（5.4）。基準値の無い
                # 製品は、前回の値を基準にする。
                $baseline = $record['Baseline']
                $was = Get-CWBaseline $before
                $is = Get-CWBaseline $nowOld
                $scoreChanges = [Collections.Generic.List[object]]::new()
                $seen = [Collections.Generic.HashSet[string]]::new()
                foreach ($name in $is.Keys) {
                    if (-not $was.Contains($name)) { continue }
                    if ($light -and -not $before.Products[$name].Problem -and -not $nowOld.Products[$name].Problem) { continue }
                    $from = $was[$name]
                    if ((Test-CWKey $baseline $name)) { $from = $baseline[$name] }
                    foreach ($change in (Compare-CWScores -Baseline $from -Current $is[$name] -ScoreChange $Settings.ScoreChange -Product $name)) {
                        # 同じ採点を、複数の製品が使うことがある（NVD のスコアと、複数のソフト）。1回だけ載せる。
                        $text = [string]$change['Scorer'] + '|' + [string]$change['Version'] + '|' + [string]$change['Rater'] + '|' + [string]$change['Before'] + '|' + [string]$change['After']
                        if ($seen.Add($text)) { $scoreChanges.Add($change) }
                    }
                }
                # 重大に上がったことの説明と、同じ内容になる。重ねて載せない。
                if ($scoreChanges.Count -gt 0 -and -not $raised) { $reasons.Add([ordered]@{ Name = 'Score'; Changes = $scoreChanges.ToArray() }) }
                if ($reasons.Count -gt 0) { $kind = 'Changed' }
            }
            elseif ($before.Problem -and -not $nowOld.Problem -and -not $now.Problem) {
                $kind = 'Ended'
                $reasons.Add([ordered]@{ Name = 'Ended'; Before = (Get-CWJudgedValues $before) })
                foreach ($reason in (Get-CWChangeReasons -Before $before -After $nowOld)) { if ($reason.Name -ceq 'Corrected') { $reasons.Add($reason) } }
            }
        }
        if ($null -ne $scopeWas -and $known -and $null -eq $kind -and -not $now.Problem) {
            if ((Get-CWRecordJudgment -Sources $Previous.Records[$key]['Sources'] -Scope $scopeWas).Problem) { $dropped++ }
        }

        $reviewWas = $null
        if ((Test-CWKey $Reviews $key) -and @('InProgress', 'Done') -ccontains [string]$Reviews[$key]) { $reviewWas = [string]$Reviews[$key] }
        $baselineNow = $record['Baseline']
        $rebased = $false
        if ($null -ne $kind) {
            $ordered = [Collections.Generic.List[object]]::new()
            foreach ($name in $script:CWReasonOrder) { foreach ($reason in $reasons) { if ($reason.Name -ceq $name) { $ordered.Add($reason) } } }
            $resets = $kind -ceq 'Became'
            foreach ($reason in $ordered) { if ($script:CWReviewResetReasons -ccontains $reason.Name) { $resets = $true } }
            $reviewReset = $null
            if ($resets) { $reviewReset = $reviewWas }
            $level = Get-CWNoticeLevel -Now $now -Before $before
            $events.Add([ordered]@{
                    Id = $RunId + '_' + $key; Key = $key; RunId = $RunId; Kind = $kind; Level = $level; Reasons = $ordered.ToArray()
                    Now = $now; ReviewWas = $reviewReset; Order = (Get-CWNoticeOrder -Judgment $now -Key $key -Level $level)
                })
            $rebased = $true
        }
        elseif ($now.Problem) {
            # 監視の開始: 範囲が広がったことで、初めて当たった記録（初回は、すべての問題）。広がった
            # 範囲で初めて確かめた内容（関係ありの製品、KEV の掲載）も、ここに入る（5.5）。
            $grew = -not $nowOld.Problem -or ($now.KevAdded -and -not $nowOld.KevAdded)
            foreach ($name in $now.Related) { if ($nowOld.Related -cnotcontains $name) { $grew = $true } }
            if ($starts -and $grew) {
                $startItems.Add((New-CWStartItem -Key $key -Now $now -ReviewWas $reviewWas))
                $rebased = $true
            }
            elseif ($null -eq $baselineNow) { $rebased = $true }
        }
        if ($rebased) { $baselineNow = Get-CWBaseline $now }
        if ($changed -or -not $known -or $rebased) {
            $records[$key] = [ordered]@{ Sources = $record['Sources']; Baseline = $baselineNow }
            $touched.Add($key)
        }
        else { $records[$key] = $record }
    }

    $start = $null
    if ($starts) {
        $sorted = Get-CWOrdered $startItems.ToArray()
        $kevCount = 0
        $importantCount = 0
        foreach ($item in $sorted) { if ($item.KevAdded) { $kevCount++ } elseif ($item.Level -ceq 'Important') { $importantCount++ } }
        $breakdown = [Collections.Generic.List[object]]::new()
        foreach ($target in $scopeNew.Targets) {
            $named = $startedProducts -ccontains [string]$target.Name
            foreach ($entry in $removedExcepts) { if ($entry.Product -ceq [string]$target.Name) { $named = $true } }
            $widened = $widenedProducts -ccontains [string]$target.Name
            if ($named -or $widened) { $breakdown.Add((Get-CWStartBreakdown -Target $target -Items $sorted -Inputs $Inputs -WidenedOnly:(-not $named))) }
        }
        $start = [ordered]@{
            Id = $RunId + '_start'; RunId = $RunId; First = $first
            Sources = $startedSources.ToArray(); Products = $startedProducts.ToArray(); Excepts = $removedExcepts.ToArray(); Widened = $widenedProducts.ToArray()
            Count = $sorted.Count; KevCount = $kevCount; ImportantCount = $importantCount; Items = $sorted; Breakdown = $breakdown.ToArray()
        }
    }
    # 変数の名前は、引数（Completed、Since）と重ねない。PowerShell は、名前の大文字と小文字を区別しない。
    $coveredSources = [ordered]@{}
    foreach ($source in $script:CWSourceOrder) { if (Test-CWKey $Completed $source) { $coveredSources[$source] = $Completed[$source] } }
    $coveredNames = [ordered]@{}
    foreach ($name in (Get-CWSortedKeys $Since)) { $coveredNames[$name] = $Since[$name] }
    $sortedEvents = Get-CWOrdered $events.ToArray()
    return [ordered]@{
        State = [ordered]@{ Records = $records; Completed = $coveredSources; Since = $coveredNames; Settings = $Settings }
        Touched = $touched.ToArray(); Events = $sortedEvents; Start = $start; Warnings = $warnings.ToArray(); Excluded = $excluded; Dropped = $dropped
    }
}
