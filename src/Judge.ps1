# 判定（docs/design.md 5.1〜5.5）: 取得元の記載から、監視製品ごとの関係と重大を決め、その回に
# どの出来事が確定するかを決める。ファイルも時計も読まない。収集が、前回の状態と、判定が使う
# 調査の記録の観測を渡し、ここが返したものを保存する。
#
# 観測は、1つの取得元が1つの記録（CVE か、CVE の無い勧告）について記載したこと（src/Observations.ps1）。
# 応答に記載が無かった Scores、Ratings、Rows は $null で、その取得元の前の記載を保つ（5.2）。
# 状態は @{ Records; Completed; Software; Settings; Lists }:
# Records    キー -> @{ Sources = 取得元 -> @{ Content; FirstSeen; LastChecked; RowsChecked; Cleared };
#            Baseline = 製品 -> @{ Scores; Rating; Rater };
#            Fixed = 製品 -> 見たことのある修正版（「パッケージの名前|勧告の ID か版」）。記載が消えても残す（5.3） }
#            LastChecked は、その観測を読んだ調査の実行ID。RowsChecked は、行の記載があった最後の
#            調査の実行ID（どの回も記載していなければ $null）。Cleared は、Red Hat が、その製品の
#            行をすべて影響なしにしたとき $true。
# Completed  取得元 -> その取得元を最後まで取れた、最後の調査の実行ID
# Software   NVD で確かめている、個別に入れたソフト（そろえた名前）-> @{ Since = 最近のものの始め; Makers = 開発元 }（7.1）
# Settings   前の判定が使った設定（無ければ $null）
# Lists      前の判定が使ったサーバーの一覧（7.4）。製品 -> @{ Servers; Names; Packages; Uses }。無ければ $null
# 監視の範囲: 製品ごとに、見てよい取得元（See）と、通知の範囲（Level。7.3）を持つ。前から監視して
# いる範囲（前の判定でも今も確かめている取得元、どちらの設定と一覧でも除いていない行、どちらの設定でも
# 知らせる重さと、すぐに知らせるスコアの下限）での変化だけを、出来事にする。
# 範囲が広がったことで初めて当たった記録は、監視の開始にまとめる（5.3、5.5）。
# src/Store.ps1（ID）、src/Names.ps1、src/MySqlVersion.ps1、src/Settings.ps1（取得元の順、設定の比べ方）、src/InstalledList.ps1（一覧の名前の合わせ方）が要る。

$script:CWKnownRowStatuses = @('Affected', 'NotAffected', 'UnderInvestigation')
$script:CWRatingRanks = @{ Low = 1; Moderate = 2; Medium = 2; High = 3; Important = 3; Critical = 4 }
# 評価を付ける取得元の、評価元としての名前。
$script:CWRaterNames = @{ RedHat = 'Red Hat'; AmazonLinux2023 = 'Amazon Linux' }
# 理由。docs/design.md 5.3 の表の順に並べる。
$script:CWReasonOrder = @('New', 'FirstSeen', 'Critical', 'Target', 'Confirmed', 'Fix', 'Kev', 'Score', 'Ended', 'Corrected', 'Matched')
# この理由のときは、確認状態が未確認に戻る（docs/design.md 6章）。
$script:CWReviewResetReasons = @('Critical', 'Target', 'Confirmed', 'Kev', 'Score')
# 監視の開始の知らせに、製品ごとに載せる、行の名前の数（5.5）。
$script:CWStartNames = 10
# 行の範囲（Scope）に書かれた、勧告の ID。
$script:CWAdvisoryPattern = '^(RH[A-Z]A-|ALAS)'
# 重要の下の端（CVSS の High。5.1）。
$script:CWImportantScore = [decimal]7.0
# 公開から何日目までを「新規」とするか（5.3）。
$script:CWNewDays = 10
$script:CWJudgeInvariant = [Globalization.CultureInfo]::InvariantCulture

function New-CWJudgeState {
    return [ordered]@{ Records = [ordered]@{}; Completed = [ordered]@{}; Software = [ordered]@{}; Settings = $null; Lists = $null }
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

function New-CWVersionEntries {
    # 版の文の一覧を、判定の範囲で使う形にする。@{ Text = 版; Also = 入れ替える前の版（前からの範囲だけで使う。ほかは空） }。
    param([AllowEmptyCollection()][string[]]$Texts = @())
    return , [object[]]@(foreach ($text in $Texts) { [ordered]@{ Text = $text; Also = [string[]]@() } })
}

function Get-CWTargetConnectors($Target) {
    # 設定に書いた、MySQL の接続部品の一覧。@{ Name; Key; Versions }。
    return , [object[]]@(foreach ($part in $Target.Connectors) { [ordered]@{ Name = [string]$part.Name; Key = [string]$part.Key; Versions = (New-CWVersionEntries $part.Versions) } })
}

function Get-CWContinuedVersions {
    # 設定の版を変えた回の、前から監視している範囲に入れる版（5.5）。Now = 今の設定の版。Was = 前の設定の版。
    # 前からある版は、そのまま入れる。入れ替えた版は、外した版のどれかと同じ状態のものだけを、前から監視していたものとする。
    # 前の版を残したまま加えた版は、入れない。
    param([Parameter(Mandatory = $true)][string[]]$Now, [AllowEmptyCollection()][string[]]$Was = @())
    $gone = [string[]]@($Was | Where-Object { $Now -cnotcontains $_ })
    return , [object[]]@(foreach ($text in $Now) {
            if ($Was -ccontains $text) { [ordered]@{ Text = $text; Also = [string[]]@() } }
            elseif ($gone.Length -gt 0) { [ordered]@{ Text = $text; Also = $gone } }
        })
}

function Get-CWCountedScores {
    # 重さを決めるのに使うスコア（5.1）。新しい方式（CVSS 3.x と 4.0）があれば、それだけ。無ければ、CVSS 2.0。
    param([AllowNull()]$Scores)
    $all = Get-CWItems $Scores
    $new = [Collections.Generic.List[object]]::new()
    foreach ($score in $all) { if (-not ([string]$score['Version']).StartsWith('2', [StringComparison]::Ordinal)) { $new.Add($score) } }
    if ($new.Count -gt 0) { return , $new.ToArray() }
    return , $all
}

function Get-CWNvdScore {
    # 記録に加える、NVD のスコア（5.1、7.1）。NvdScores は、CVE -> 「9.8 3.1 NVD」の文。Content は、ALAS の勧告の観測。
    # 勧告では、載っている CVE の値のうち、いちばん高いもの。どの CVE の値かを、Cve に持つ。無ければ $null。
    # From は、NVD から来た値の印。スコアの変化の知らせには使わない（5.4）。
    param([Parameter(Mandatory = $true)]$NvdScores, [Parameter(Mandatory = $true)][string]$Key, [AllowNull()]$Content)
    $keys = @($Key)
    $advisory = $Key.StartsWith('ALAS', [StringComparison]::Ordinal)
    if ($advisory) { $keys = @(); if ($null -ne $Content) { $keys = Get-CWItems $Content['Cves'] } }
    $all = [Collections.Generic.List[object]]::new()
    foreach ($cve in $keys) {
        $text = $null
        if (-not $NvdScores.TryGetValue([string]$cve, [ref]$text) -or -not $text) { continue }
        $parts = $text.Split([char[]]@(' '), 3)
        $entry = [ordered]@{ Scorer = $parts[2]; Version = $parts[1]; Score = [decimal]::Parse($parts[0], $script:CWJudgeInvariant); From = 'NVD' }
        if ($advisory) { $entry['Cve'] = [string]$cve }
        $all.Add($entry)
    }
    $best = $null
    foreach ($entry in (Get-CWCountedScores $all.ToArray())) { if ($null -eq $best -or $entry['Score'] -gt $best['Score']) { $best = $entry } }
    return $best
}

function Get-CWVerdict {
    # 1つの製品で、重大か重要か、問題かを決める（5.1）。決め方を変えるときは、ここだけを変える。
    # Rank = 評価の段（CWRatingRanks。無ければ 0）。Top = いちばん高いスコア（無ければ $null）。Kev = 悪用を確認済みか。
    # Level = 設定の通知の範囲。Urgent = 設定の、すぐに知らせるスコアの下限。
    #   重大: 評価が Critical か、スコアが下限以上。悪用を確認済みのものと合わせて、すぐに知らせる
    #   重要: 評価が Important か High、または、スコアが 7.0 以上。定期報告に載せる
    param([Parameter(Mandatory = $true)][int]$Rank, [AllowNull()]$Top, [Parameter(Mandatory = $true)][bool]$Kev, [Parameter(Mandatory = $true)][string]$Level, [Parameter(Mandatory = $true)][decimal]$Urgent)
    $critical = $Rank -eq 4 -or ($null -ne $Top -and $Top -ge $Urgent)
    $important = -not $critical -and ($Rank -eq 3 -or ($null -ne $Top -and $Top -ge $script:CWImportantScore))
    return [ordered]@{ Critical = $critical; Important = $important; Problem = ($critical -or $Kev -or ($important -and $Level -ceq 'Important')) }
}

function Get-CWScope {
    # 設定の監視製品を、判定の範囲にする。製品ごとに、見てよい取得元（See）を持つ。基本の製品は
    # その製品の取得元（Amazon Linux 2023 は、ALAS と VEX の2つ）と NVD のスコア、個別に入れたソフトは NVD。どの製品も、CISA KEV を見る（5.1）。
    # 返すもの: @{ Targets = @{ Name; Key; Phrases; Kind; Source; Level; ExceptKeys; Installed; Updates; Kernels; See; Versions; Connectors; Since; Makers } の一覧; Kev = KEV を見るか; Urgent = すぐに知らせるスコアの下限 }。
    # Phrases は、個別に入れたソフトの、当てる名前のすべて（Get-CWNamePhrases の結果）。Versions は、設定に書いた版（MySQL と、個別に入れたソフトだけ。書いていなければ空）、Connectors は、設定に書いた MySQL の接続部品。
    # Since と Makers は、個別に入れたソフトの、最近のものの始めと、開発元（7.1）。NVD で確かめていなければ、空。引数の Software は、Invoke-CWJudge と同じ。
    # Lists は、サーバーの一覧（7.4。製品 -> @{ Servers; Names; Packages; Uses; Kernel }）。Installed は、入っている名前の表の一覧。Updates は、
    # 更新済みの判定に使う表の一覧。Kernels は、kernel の部品の表の一覧。どれか1つの表で「入っていない」名前の行と、更新済みの行と、動くことの
    # 無い kernel の部品だけの行は、無いものとする。空なら絞らない。
    param([AllowNull()]$Settings, [AllowNull()]$Lists, [AllowNull()]$Software)
    $targets = [Collections.Generic.List[object]]::new()
    $urgent = $script:CWDefaultUrgentScore
    if ($null -ne $Settings) {
        $urgent = [decimal]$Settings.UrgentScore
        foreach ($target in $Settings.Targets) {
            $own = 'NVD'
            if ([string]$target.Kind -ceq 'Product') { $own = [string]$target.Source }
            $see = [string[]]@($own, 'CISAKEV')
            if ([string]$target.Kind -ceq 'Product') { $see = [string[]]@($own, 'NVDScore', 'CISAKEV') }
            if ($own -ceq 'AmazonLinux2023') { $see = [string[]]@($own, 'AmazonLinuxVEX', 'NVDScore', 'CISAKEV') }
            $installed = @()
            $updates = @()
            $kernels = @()
            $recent = ''
            $makers = [string[]]@()
            if ([string]$target.Kind -ceq 'Software' -and (Test-CWKey $Software ([string]$target.Key))) { $recent = [string]$Software[[string]$target.Key]['Since']; $makers = [string[]](Get-CWItems $Software[[string]$target.Key]['Makers']) }
            if (Test-CWKey $Lists ([string]$target.Name)) { $updates = @(New-CWUpdateTable $Lists[[string]$target.Name]); $installed = @(New-CWListIndex $Lists[[string]$target.Name]); $kernels = @(New-CWKernelIndex $Lists[[string]$target.Name]['Kernel']) }
            $targets.Add([ordered]@{ Name = [string]$target.Name; Key = [string]$target.Key; Phrases = (Get-CWNamePhrases ([string]$target.Key)); Kind = [string]$target.Kind; Source = $own; Level = [string]$target.Level; ExceptKeys = [string[]]@($target.ExceptKeys); Installed = $installed; Updates = $updates; Kernels = $kernels; See = $see; Versions = (New-CWVersionEntries $target.Versions); Connectors = (Get-CWTargetConnectors $target); Since = $recent; Makers = $makers })
        }
    }
    return [ordered]@{ Targets = $targets.ToArray(); Kev = $true; Urgent = $urgent }
}

function Get-CWTargetCover {
    # 製品が、今、確かめられている取得元（5.5）。基本の製品は、その取得元を最後まで取れていれば。
    # 個別に入れたソフトは、NVD がその名前で確かめていれば（Software にある）。CISA KEV は、最後まで
    # 取れていれば。
    param([Parameter(Mandatory = $true)]$Target, [AllowNull()]$Completed, [AllowNull()]$Software)
    $cover = [Collections.Generic.List[string]]::new()
    if ([string]$Target.Kind -ceq 'Product') { if (Test-CWKey $Completed ([string]$Target.Source)) { $cover.Add([string]$Target.Source) }; if ([string]$Target.Source -ceq 'AmazonLinux2023' -and (Test-CWKey $Completed 'AmazonLinuxVEX')) { $cover.Add('AmazonLinuxVEX') }; if (Test-CWKey $Completed 'NVDScore') { $cover.Add('NVDScore') } }
    elseif (Test-CWKey $Software ([string]$Target.Key)) { $cover.Add('NVD') }
    if (Test-CWKey $Completed 'CISAKEV') { $cover.Add('CISAKEV') }
    return , $cover.ToArray()
}

function Get-CWAdvisoryOrder([string]$Advisory) {
    # 勧告の新しさを比べる文（RHSA-2026:1234 と ALAS2023-2026-123 の、年と番号）。大きいほど新しい。
    $match = [regex]::Match($Advisory, '([0-9]{4})[:-]([0-9]+)$')
    if (-not $match.Success) { return '' }
    return $match.Groups[1].Value + $match.Groups[2].Value.PadLeft(8, '0')
}

function Get-CWFixParts {
    # 修正版のある行の範囲（Scope）から、修正版の名前（Text）と、勧告の ID（Advisory）を取り出す。無ければ $null。
    param([Parameter(Mandatory = $true)]$Row)
    $found = @{ Text = $null; Advisory = $null }
    foreach ($part in ([string]$Row['Scope']).Split([char]'、')) {
        if (-not $part -or $part.StartsWith('impact: ', [StringComparison]::Ordinal)) { continue }
        if ($part -cmatch $script:CWAdvisoryPattern) { if ($null -eq $found.Advisory) { $found.Advisory = $part } }
        elseif ($null -eq $found.Text) { $found.Text = $part }
    }
    return $found
}

function Get-CWRowLabel($Row) {
    # 行を、知らせに書く名前: 名前と版（Label。MySQL の接続部品、版を書いたソフト、影響するかを確かめられない MySQL）、除くときの名前（Item）、
    # 公開元の書いた名前の順に、あるもの。
    foreach ($name in @('Label', 'Item')) { if ((Test-CWKey $Row $name) -and $Row[$name]) { return [string]$Row[$name] } }
    return [string]$Row['Name']
}

function Get-CWProductFix {
    # 関係ありの製品の、修正版の有無（5.1）。Rows は、その製品の行。Versions は、MySQL のときの、更新先になる RDS の版
    # （新しい順。無ければ空）。個別に入れたソフトの行には、修正版の有無が無いので、不明か、確かめられない。
    # 返すもの: @{ Fix = Fixed、Restart（どの修正版も入っていて、再起動だけが要る。7.4）、Pending、NoPlan、Unknown、
    # Unsure（使っている版に影響するかを、公開元の記載から決められない。7.1）;
    # Fixes = 修正版ごとに @{ Item; Mark = 見分ける値（勧告の ID。無ければ修正版の名前）; Text = 修正版の名前;
    # Advisory = 勧告か $null; Restart = 再起動が要るサーバーの台数（更新が要るなら 0） }。同じパッケージの中は、新しい順;
    # Unfixed = 修正版の無いパッケージごとに @{ Item; Fix = Pending、NoPlan、Unknown、Unsure } }。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Rows, [AllowEmptyCollection()][string[]]$Versions = @())
    $fixes = [ordered]@{}
    $rest = [ordered]@{}
    $weights = @{ NoPlan = 1; Unsure = 2; Unknown = 3; Pending = 4 }
    foreach ($row in $Rows) {
        if ([string]$row['Status'] -ceq 'NotAffected') { continue }
        $item = Get-CWRowLabel $row
        $fix = 'Unknown'
        if (Test-CWKey $row 'Fix') { $fix = [string]$row['Fix'] }
        elseif (Test-CWKey $row 'Unsure') { $fix = 'Unsure' }
        elseif ($item -ceq 'MySQL Server' -and $Versions.Length -gt 0) {
            if (-not $fixes.Contains($item)) { $fixes[$item] = [Collections.Generic.List[object]]::new(); foreach ($version in $Versions) { $fixes[$item].Add([ordered]@{ Item = $item; Mark = $version; Text = 'RDS の ' + $version; Advisory = $null; Restart = 0 }) } }
            continue
        }
        if ($fix -cne 'Fixed') {
            # 同じパッケージに、違う行があれば、修正待ち、不明、確かめられない、予定なしの順に優先する。
            if (-not $rest.Contains($item) -or $weights[$fix] -gt $weights[$rest[$item]]) { $rest[$item] = $fix }
            continue
        }
        $parts = Get-CWFixParts $row
        $text = $parts.Text
        $advisory = $parts.Advisory
        if ($null -eq $text) { $text = $item }
        $restart = 0
        if (Test-CWKey $row 'Restart') { $restart = [int]$row['Restart'] }
        $mark = $text
        if ($null -ne $advisory) { $mark = $advisory }
        if (-not $fixes.Contains($item)) { $fixes[$item] = [Collections.Generic.List[object]]::new() }
        # 同じ勧告は1つだけ。新しい勧告を先に置く。
        $place = $fixes[$item].Count
        $order = Get-CWAdvisoryOrder $mark
        for ($i = $fixes[$item].Count - 1; $i -ge 0; $i--) {
            if ([string]$fixes[$item][$i].Mark -ceq $mark) { $place = -1; break }
            if ([string]::CompareOrdinal((Get-CWAdvisoryOrder ([string]$fixes[$item][$i].Mark)), $order) -lt 0) { $place = $i }
        }
        if ($place -ge 0) { $fixes[$item].Insert($place, [ordered]@{ Item = $item; Mark = $mark; Text = $text; Advisory = $advisory; Restart = $restart }) }
    }
    $unfixed = [Collections.Generic.List[object]]::new()
    $values = [Collections.Generic.List[string]]::new()
    foreach ($item in $rest.Keys) {
        if ($fixes.Contains($item)) { continue }
        $unfixed.Add([ordered]@{ Item = $item; Fix = $rest[$item] })
        $values.Add([string]$rest[$item])
    }
    $value = 'NoPlan'
    if ($fixes.Count -gt 0) {
        $value = 'Restart'
        foreach ($item in $fixes.Keys) { foreach ($entry in $fixes[$item]) { if ($entry.Restart -eq 0) { $value = 'Fixed' } } }
    }
    else { foreach ($word in @('Pending', 'Unsure', 'Unknown')) { if ($values.Contains($word)) { $value = $word } } }
    $list = [Collections.Generic.List[object]]::new()
    foreach ($item in $fixes.Keys) { foreach ($entry in $fixes[$item]) { $list.Add($entry) } }
    return [ordered]@{ Fix = $value; Fixes = $list.ToArray(); Unfixed = $unfixed.ToArray() }
}

function Get-CWNewFixes {
    # 関係ありの製品で、初めて見る修正版（5.3）。同じパッケージの、2つ目からの修正版も含む。Fixed は、記録が
    # 持つ、製品 -> 見たことのある修正版（「パッケージの名前|見分ける値」）。
    # 返すもの: @{ Product; Item; Mark; Text; Advisory } の一覧。
    param([Parameter(Mandatory = $true)]$Judgment, [AllowNull()]$Fixed)
    $found = [Collections.Generic.List[object]]::new()
    foreach ($name in $Judgment.Related) {
        $seen = @()
        if (Test-CWKey $Fixed $name) { $seen = Get-CWItems $Fixed[$name] }
        foreach ($fix in $Judgment.Products[$name].Fixes) { if ($seen -cnotcontains ([string]$fix.Item + '|' + [string]$fix.Mark)) { $found.Add([ordered]@{ Product = $name; Item = $fix.Item; Mark = $fix.Mark; Text = $fix.Text; Advisory = $fix.Advisory }) } }
    }
    return , $found.ToArray()
}

function Get-CWStanding {
    # 定期報告に書く、今の件数（5.7）。State は、判定の後の状態。Software、Rds、Lists は、Invoke-CWJudge と同じ。
    # 返すもの: @{ Pending、NoPlan = 重大か悪用の確認で、更新では直せない製品のある記録のキー（修正待ちと、直す予定なし。
    # 両方の製品があれば、修正待ち）; ImportantCount = 今も条件に当たる重要な記録の数; Current = 今も条件に当たる記録のキー -> 今の判定;
    # Others = ほかの開発元の製品だけで当たる記録のキー -> ソフトの名前 -> 製品の名前（7.1） }。
    param([Parameter(Mandatory = $true)]$State, [Parameter(Mandatory = $true)]$Settings, [AllowNull()]$Software, [AllowNull()]$Rds, [AllowNull()]$Lists)
    $scope = Get-CWScope $Settings $Lists $Software
    $keys = @{ Pending = [Collections.Generic.List[string]]::new(); NoPlan = [Collections.Generic.List[string]]::new() }
    $important = 0
    $current = [ordered]@{}
    $others = [ordered]@{}
    foreach ($key in (Get-CWSortedKeys $State.Records)) {
        $now = Get-CWRecordJudgment -Sources $State.Records[$key]['Sources'] -Scope $scope -Key $key -Rds $Rds
        if (-not $now.Problem) { if ($now.Others.Count -gt 0) { $others[$key] = $now.Others }; continue }
        $current[$key] = $now
        if ((Get-CWNoticeLevel -Now $now) -ceq 'Important') { $important++; continue }
        $states = [Collections.Generic.List[string]]::new()
        foreach ($name in $now.Related) { if ($now.Products[$name].Critical -or $now.KevAdded) { $states.Add([string]$now.Products[$name].Fix) } }
        foreach ($word in @('Pending', 'NoPlan')) { if ($states.Contains($word)) { $keys[$word].Add($key); break } }
    }
    return [ordered]@{ Pending = $keys['Pending'].ToArray(); NoPlan = $keys['NoPlan'].ToArray(); ImportantCount = $important; Current = $current; Others = $others }
}

function Test-CWNewlyPublished {
    # 公開されて間もないか（5.3 の「新規」）。Published は、知らせに書く公開日。Last は、それを書いた取得元の、前回の取得の
    # 実行ID（無ければ空）。公開日が日付だけの取得元と、公開の何日か後に一覧へ載る取得元があるので、時刻ではなく、
    # 知らせに書くのと同じ、Zone の日付で比べる。
    param([Parameter(Mandatory = $true)][string]$Published, [string]$Last, [Parameter(Mandatory = $true)][string]$RunId, [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone)
    $from = [TimeZoneInfo]::ConvertTime((ConvertFrom-CWTimeId $RunId), $Zone).Date.AddDays(-$script:CWNewDays)
    if ($Last) {
        $seen = [TimeZoneInfo]::ConvertTime((ConvertFrom-CWTimeId $Last), $Zone).Date
        if ($seen -lt $from) { $from = $seen }
    }
    # オフセットの無い時刻は UTC とする。NVD がそう書くため。
    $time = [DateTimeOffset]::Parse($Published, $script:CWJudgeInvariant, [Globalization.DateTimeStyles]::AssumeUniversal)
    return ([TimeZoneInfo]::ConvertTime($time, $Zone).Date -ge $from)
}

function Get-CWRecordJudgment {
    # 1つの記録の 5.1 と 5.2。取得元ごとの最新の観測（Sources）を、範囲（Scope。Get-CWScope の形）で
    # 判定する。関係、評価、スコアは、製品ごとに、その製品の取得元の値だけで決める。
    #   関係あり: その製品の行（設定の Except で除いた行と、サーバーの一覧に無い行と、すべてのサーバーで更新済みの行は、
    #             無いものとする）に、影響ありか調査中がある。更新済みで除いた行の数を、Updated に（MySQL の、設定の版で
    #             直っているものも、1つと数える）、使っていないコンテナーか Flatpak の行を除いたかを、Unused に、どのサーバーでも
    #             動くことの無い kernel の部品だけなので、kernel の行を除いたかを、Idle に持つ
    #   重大、重要: 関係ありの製品で、Get-CWVerdict が決める
    #   問題:     関係ありの製品があり、そのどれかで重大か、CISA KEV に載っているか、範囲（Level）が
    #             Important の製品で重要。製品ごとの Problem は、その製品だけで見たもの
    #   高:       問題ではないが、関係ありの製品で、重要。または、ほかの開発元の製品だけで当たり、通知の範囲の外だが、重要（下の Others）。記録に残す
    # MySQL と、版を書いたソフトの行は、設定の版（Target の Versions と Connectors）に関係するものだけを見る（7.1）。影響するかを
    # 確かめられない行は、調査中と同じに、関係ありとする。版を書いていないソフトは、最近のものだけを見る。
    # Key と Rds は、MySQL の版の比べと、修正版の有無に使う（Rds は Invoke-CWJudge と同じ）。
    # 名前の一部だけが同じ、ほかの開発元の製品の行だけで当たったソフトは、関係なしとする。通知の条件に当たるはずのものなら、製品の名前を、
    # Others（ソフトの名前 -> 製品の名前の一覧）に持つ。定期報告に、まとめて載せるため（7.1 の「ほかの開発元の製品」）。
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Sources, [Parameter(Mandatory = $true)]$Scope,
        [string]$Key = '', [AllowNull()]$Rds
    )
    $unknown = [Collections.Generic.List[object]]::new()
    $products = [ordered]@{}
    $related = [Collections.Generic.List[string]]::new()
    $others = [ordered]@{}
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
    # kernel の CVE の、直したファイルの名前（7.1）。悪用を確認済みのものは、部品では除かないので、見ない（7.4）。
    $files = ''
    if (-not $kevAdded -and (Test-CWKey $Sources 'NVDScore')) { $files = [string]$Sources['NVDScore']['Content']['Files'] }
    # 個別に入れたソフトは、多くの CVE に当たらない。NVD と KEV の行の文（words）に名前の文字が無ければ、行をたどらずに外す。
    # 当たる行の無いソフトの結果（unmatched）は、どれも同じなので、1つを使い回す。
    $words = $null
    $unmatched = $null
    foreach ($target in $Scope.Targets) {
        $software = $null
        $otherRows = [object[]]@()
        if ([string]$target.Kind -ceq 'Software') {
            # 個別に入れたソフト: NVD と KEV の行のうち、名前に当たり、版に残っているか、最近のもの（7.1）。取得元ごと。
            if ($null -eq $words) { $words = Get-CWSourceWords $Sources }
            $software = [ordered]@{}
            foreach ($phrase in $target.Phrases) { if ($words.Contains($phrase)) { $picked = Select-CWSoftwareRows -Sources $Sources -Target $target -Kev ([bool]$kevAdded); $software = $picked.Rows; $otherRows = $picked.Other; break } }
            if ($software.Count -eq 0 -and $null -ne $unmatched) { $products[[string]$target.Name] = $unmatched; continue }
        }
        $kept = [Collections.Generic.List[object]]::new()
        $excluded = [ordered]@{}
        $evidence = [Collections.Generic.List[string]]::new()
        $scores = @()
        $rating = $null
        $rater = $null
        $cleared = $false
        $checked = $null
        $mitigation = $null
        $updated = 0
        # 修正版のある行の名前 -> その名前の修正版が、どれも更新済みか。VEX の行より先に読む、ALAS の行で決まる。
        $settled = @{}
        $unused = $false
        $idle = $false
        # どのサーバーでも動くことの無い kernel の部品だけのものか（7.4）。
        $still = $false
        if ($files) { foreach ($index in $target.Kernels) { if (Test-CWKernelIdle -Index $index -Files $files) { $still = $true } } }
        $mysql = [string]$target.Source -ceq 'OracleMySQL'
        $rdsFixed = @()
        if ($mysql -and $null -ne $Rds -and $Key -and (Test-CWKey $Rds['Records'] $Key)) { $rdsFixed = Get-CWItems $Rds['Records'][$Key]['Versions'] }
        foreach ($source in $target.See) {
            if (-not (Test-CWKey $Sources $source)) { continue }
            $entry = $Sources[$source]
            $content = $entry['Content']
            $own = @('NVDScore', 'CISAKEV') -cnotcontains $source
            # NVD が CVE を取り下げた: NVD 自身の根拠は数えない。ほかの取得元の根拠は数える（5.3）。
            if ($content['Rejected'] -eq $true) { continue }
            if ($null -ne $software) { $rows = Get-CWItems $software[$source] }
            elseif ($own) {
                $rows = Get-CWItems $content['Rows']
                if ($mysql) {
                    $picked = Select-CWMySqlRows -Rows $rows -Versions $target.Versions -Connectors $target.Connectors -Fixed $rdsFixed -Series (Get-CWItems $content['Series']) -Read ($null -ne $Rds -and $null -ne $Rds['Records'])
                    $rows = $picked.Rows
                    if ($picked.Done) { $updated++ }
                }
            }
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
                # サーバーの一覧に「入っていない」名前の行も、無いものとして扱う（7.4）。
                if ($item -and $target.Installed.Count -gt 0) {
                    $name = [string]$row['Item']
                    $absent = $false
                    foreach ($index in $target.Installed) { $kind = Get-CWInstalledKind -Index $index -Item $name; if ($kind.Kind -ceq 'Absent') { $absent = $true; if ($kind.Unused -and $status -cne 'NotAffected') { $unused = $true } } }
                    if ($absent) { continue }
                }
                # すべてのサーバーで更新済みの行も、無いものとして扱う（7.4）。1台でも確かめられなければ、残す。
                $restart = 0
                if ($target.Updates.Count -gt 0 -and $row['Item'] -and (Test-CWKey $row 'Fix') -and [string]$row['Fix'] -ceq 'Fixed') {
                    $text = (Get-CWFixParts $row).Text
                    if ($null -ne $text) {
                        $done = $false
                        foreach ($table in $target.Updates) {
                            $state = Get-CWUpdateState -Table $table -Item ([string]$row['Item']) -Text $text
                            if ($state -eq 0) { $done = $true } elseif ($state -gt $restart) { $restart = $state }
                        }
                        $name = [string]$row['Item']
                        $settled[$name] = $done -and (-not $settled.ContainsKey($name) -or $settled[$name])
                        if ($done) { $updated++; continue }
                    }
                    else { $settled[[string]$row['Item']] = $false }
                }
                # AWS の未修正の一覧から消えた行（Gone）は、同じパッケージの修正版が、どれも更新済みなら、同じに扱う（7.4）。
                if ((Test-CWKey $row 'Gone') -and $row['Item'] -and $settled[[string]$row['Item']]) { $updated++; continue }
                # どのサーバーでも動くことの無い kernel の部品だけのものなら、kernel の行も、無いものとして扱う（7.4）。
                if ($still -and $row['Item'] -and $script:CWKernelItem.IsMatch([string]$row['Item'])) { if ($status -cne 'NotAffected') { $idle = $true }; continue }
                $shown = [ordered]@{ Source = $source; Name = [string]$row['Name']; Item = $row['Item']; Scope = $row['Scope']; Status = $status }
                if ((Test-CWKey $row 'Level') -and $row['Level']) { $shown['Level'] = [string]$row['Level'] }
                if (Test-CWKey $row 'Fix') { $shown['Fix'] = [string]$row['Fix'] }
                if ($restart -gt 0) { $shown['Restart'] = $restart }
                foreach ($name in @('Label', 'Unsure')) { if (Test-CWKey $row $name) { $shown[$name] = $row[$name] } }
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
            if ($own) {
                $values = Get-CWItems $content['Scores']
                # NVD のスコアを加える。Amazon Linux 2023 では、勧告の記録だけに加える（5.1）。
                if ($target.See -ccontains 'NVDScore' -and (Test-CWKey $Sources 'NVDScore') -and ($source -cne 'AmazonLinux2023' -or $Key.StartsWith('ALAS', [StringComparison]::Ordinal))) { $values += Get-CWItems $Sources['NVDScore']['Content']['Scores'] }
                # 修正版のまだ無いパッケージ（VEX）と、直ったパッケージ（ALAS）が混ざる CVE では、両方の記載を合わせる。
                $scores = Get-CWCountedScores ($values + $scores)
                if (Test-CWKey $content 'Mitigation') { $mitigation = [string]$content['Mitigation'] }
            }
        }
        $statuses = [Collections.Generic.List[object]]::new()
        foreach ($row in $kept) { if ($row.Contains('Unsure')) { $statuses.Add('UnderInvestigation') } else { $statuses.Add($row['Status']) } }
        $value = Get-CWRowRelation $statuses.ToArray()
        # Red Hat が、その製品の行をすべて影響なしにした（7.1 の「影響なしだけの CVE」）。
        if ($value -ceq 'None' -and $cleared) { $value = 'NotAffected' }
        $isRelated = $value -ceq 'Affected' -or $value -ceq 'UnderInvestigation'
        # スコアは、採点元と版ごとに、いちばん高いものを、高い順に。
        $best = [ordered]@{}
        foreach ($score in $scores) {
            $name = [string]$score['Scorer'] + '|' + [string]$score['Version'] + '|' + [string]$score['From'] + '|' + [string]$score['Cve']
            $number = [decimal]$score['Score']
            if (-not $best.Contains($name) -or $number -gt $best[$name]) { $best[$name] = $number }
        }
        $ranked = [Collections.Generic.List[object]]::new()
        $top = $null
        foreach ($name in $best.Keys) {
            $parts = $name.Split('|')
            $ranked.Add([ordered]@{ Order = [string]::Format($script:CWJudgeInvariant, '{0:000.0}|{1}', (100 - $best[$name]), $name); Scorer = $parts[0]; Version = $parts[1]; Score = $best[$name]; From = $parts[2]; Cve = $parts[3] })
            if ($null -eq $top -or $best[$name] -gt $top) { $top = $best[$name] }
        }
        $scoreList = [Collections.Generic.List[object]]::new()
        foreach ($item in (Get-CWOrdered $ranked.ToArray())) {
            $shown = [ordered]@{ Scorer = $item.Scorer; Version = $item.Version; Score = $item.Score }
            if ($item.From) { $shown['From'] = $item.From }
            if ($item.Cve) { $shown['Cve'] = $item.Cve }
            $scoreList.Add($shown)
        }
        $rank = 0
        if ($rating) { $rank = [int]$script:CWRatingRanks[$rating] }
        $fix = [ordered]@{ Fix = $null; Fixes = @(); Unfixed = @() }
        $verdict = [ordered]@{ Critical = $false; Important = $false; Problem = $false }
        if ($otherRows.Length -gt 0 -and $isRelated) {
            $hidden = Get-CWVerdict -Rank $rank -Top $top -Kev $false -Level ([string]$target.Level) -Urgent $Scope.Urgent
            if ($hidden.Problem) { $others[[string]$target.Name] = Get-CWOtherNames -Rows $otherRows -Phrases $target.Phrases -Except $target.ExceptKeys }
            # 通知の範囲の外の重要なものも、高い記録として残す。NVD の記録は1回しか使わないので、捨てると、範囲を広げた回に見えない（7.1）。
            elseif ($hidden.Important) { $high = $true }
            $value = 'None'; $isRelated = $false; $top = $null; $checked = $null
            $kept.Clear(); $evidence.Clear(); $scoreList.Clear()
        }
        if ($isRelated) {
            $versions = [string[]]@()
            if ($mysql) { $versions = Get-CWMySqlFixVersions -Fixed $rdsFixed -Versions ([string[]]@($target.Versions | ForEach-Object { $_.Text; $_.Also })) }
            $fix = Get-CWProductFix -Rows $kept.ToArray() -Versions $versions
            $verdict = Get-CWVerdict -Rank $rank -Top $top -Kev ([bool]$kevAdded) -Level ([string]$target.Level) -Urgent $Scope.Urgent
            $related.Add([string]$target.Name)
            if ($verdict.Problem) { $problem = $true }
            if ($verdict.Critical) { $critical = $true }
            if ($verdict.Important) { $high = $true }
            if ($null -ne $top -and ($null -eq $maxScore -or $top -gt $maxScore)) { $maxScore = $top }
        }
        # 影響ありの行を先に、影響なしの行を後に並べる（5.8）。
        $sorted = [Collections.Generic.List[object]]::new()
        foreach ($group in @('Affected', 'Other', 'NotAffected')) {
            foreach ($row in $kept) {
                $status = [string]$row['Status']
                $is = 'Other'
                if (($status -ceq 'Affected' -and -not $row.Contains('Unsure')) -or $status -ceq 'NotAffected') { $is = $status }
                if ($is -ceq $group) { $sorted.Add($row) }
            }
        }
        $products[[string]$target.Name] = [ordered]@{
            Kind = [string]$target.Kind; Value = $value; Problem = $verdict.Problem; Critical = $verdict.Critical; Important = $verdict.Important; Rating = $rating; Rater = $rater
            Scores = $scoreList.ToArray(); MaxScore = $top; Sources = $evidence.ToArray(); Checked = $checked; Rows = $sorted.ToArray(); Excluded = $excluded; Updated = $updated; Unused = $unused; Idle = $idle
            Fix = $fix.Fix; Fixes = $fix.Fixes; Unfixed = $fix.Unfixed
        }
        # 回避策は、修正版の無い製品にだけ添える（5.8）。
        if ($mitigation -and @('Pending', 'NoPlan') -ccontains $fix.Fix) { $products[[string]$target.Name]['Mitigation'] = $mitigation }
        if ($null -ne $software -and $software.Count -eq 0) { $unmatched = $products[[string]$target.Name] }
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
        if ($source -ceq 'NVDScore') { $links['NVD'] = $null; continue }
        $links[$source] = $Sources[$source]['Content']['Url']
    }
    return [ordered]@{
        Problem = $problem; High = ((-not $problem) -and $high); Critical = $critical
        KevAdded = $kevAdded; KevName = $kevName; Related = $related.ToArray(); Products = $products; MaxScore = $maxScore; Others = $others
        Published = $published; Description = $description; Links = $links; Unknown = $unknown.ToArray()
    }
}

function Test-CWMayBeKept {
    # 観測が、記録を残す理由になり得るか。Score 以上のスコア（CVSS 2.0 も数える。広く残すため）、High 以上の評価（行に付いた評価を含む）、
    # KEV の掲載のどれも無ければ、判定するまでもなく、問題でも高でもない（5.1）。取得元が返す
    # 記録の大半は残さない記録なので、判定の前にここで外す。
    param([Parameter(Mandatory = $true)]$Content, [decimal]$Score = $script:CWImportantScore)
    if ($Content['KevAdded']) { return $true }
    foreach ($entry in $Content['Scores']) { if ([decimal]$entry['Score'] -ge $Score) { return $true } }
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
    # CVE（Red Hat） }。Score は、残す理由になるスコアの下の端。残している記録と、残す理由になり得る観測のある記録だけを合わせる。
    #   返された記録: 観測を置き換える。記載の無かった部分は、前のものを保つ。同じ調査の記録を
    #                 もう一度使うとき（LastChecked が同じ）は、何も変えない。
    #   CISA KEV:    読めない記録の無い一覧に載っていなければ、掲載の終わり。観測を除く。
    #   Red Hat:     読めない記録の無い記録の、影響なしだけの一覧にあれば、行をすべて影響なしに
    #                したものとして扱う。観測にも一覧にも無ければ、前の観測を保つ。
    #   ほかの取得元: 返されなかった記録は、前の観測を保つ。
    #   NVD のスコア: 記録ごとに、今の値にする（NvdScores。Get-CWNvdScore）。$null なら、前の値を保つ。直したファイルの名前（NvdFiles。CVE ->
    #                 空白で区切った文）も、同じ。
    # 返すもの: @{ Records; Touched = 中身が変わったかもしれない記録のキー }。変えなかった記録は、
    # 渡されたものをそのまま返す。
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Records,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Inputs, [decimal]$Score = $script:CWImportantScore, [AllowNull()]$NvdScores, [AllowNull()]$NvdFiles, [string]$NvdId = ''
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
                if (Test-CWMayBeKept $read.Records[$key] $Score) { [void]$candidates.Add([string]$key); continue }
                if ($null -eq $NvdScores -or @('RedHat', 'OracleMySQL', 'AmazonLinux2023', 'AmazonLinuxVEX') -cnotcontains $source) { continue }
                if ($source -ceq 'AmazonLinux2023' -and -not ([string]$key).StartsWith('ALAS', [StringComparison]::Ordinal)) { continue }
                $value = Get-CWNvdScore -NvdScores $NvdScores -Key ([string]$key) -Content $read.Records[$key]
                if ($null -ne $value -and $value['Score'] -ge $Score) { [void]$candidates.Add([string]$key) }
            }
        }
    }
    # 中身を変える記録は、写しを作ってから変える。前回の状態は、そのまま残す。
    $own = {
        param([string]$Key)
        if ($touched.Add($Key)) {
            $sources = [ordered]@{}
            $baseline = $null
            $fixed = $null
            if (Test-CWKey $merged $Key) {
                foreach ($source in $merged[$Key]['Sources'].Keys) { $sources[[string]$source] = $merged[$Key]['Sources'][$source] }
                $baseline = $merged[$Key]['Baseline']
                $fixed = $merged[$Key]['Fixed']
            }
            $merged[$Key] = [ordered]@{ Sources = $sources; Baseline = $baseline; Fixed = $fixed }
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
    # 3. NVD のスコア。値が変わった記録だけを変える。
    if ($null -ne $NvdScores) {
        $text = { param($Value) if ($null -eq $Value) { return '' }; return ([string]::Format($script:CWJudgeInvariant, '{0:0.0}|{1}|{2}|{3}', [decimal]$Value['Score'], $Value['Version'], $Value['Scorer'], $Value['Cve'])) }
        foreach ($key in @($merged.Keys)) {
            $sources = $merged[$key]['Sources']
            $content = $null
            if (Test-CWKey $sources 'AmazonLinux2023') { $content = $sources['AmazonLinux2023']['Content'] }
            $value = Get-CWNvdScore -NvdScores $NvdScores -Key $key -Content $content
            $files = $null
            if ($null -ne $NvdFiles) { [void]$NvdFiles.TryGetValue($key, [ref]$files) }
            $was = $null
            $wasFiles = ''
            $firstSeen = $NvdId
            if (Test-CWKey $sources 'NVDScore') {
                foreach ($entry in (Get-CWItems $sources['NVDScore']['Content']['Scores'])) { $was = $entry }
                $wasFiles = [string]$sources['NVDScore']['Content']['Files']
                $firstSeen = $sources['NVDScore']['FirstSeen']
            }
            if ($wasFiles -ceq [string]$files -and (& $text $was) -ceq (& $text $value)) { continue }
            $record = & $own $key
            if ($null -eq $value -and -not $files) { $record['Sources'].Remove('NVDScore'); continue }
            $content = [ordered]@{ Scores = @() }
            if ($null -ne $value) { $content['Scores'] = @($value) }
            if ($files) { $content['Files'] = [string]$files }
            $record['Sources']['NVDScore'] = [ordered]@{ Content = $content; FirstSeen = $firstSeen; LastChecked = $NvdId; RowsChecked = $null }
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
        # NVD から来た値の変化は、知らせない（5.4）。
        foreach ($item in $product.Scores) { if ($item['From']) { continue }; $scores[[string]$item.Scorer + '|' + [string]$item.Version] = $item.Score }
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
    # 前は当たらず、今は当たる製品は、「加わった」とする。更新済みと分かって外れた製品は、公開元の訂正ではないので、数えない。
    # 影響するかを確かめられなかった MySQL を、AWS が直した回は、「修正版が出た」だけで知らせる。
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
        elseif ($was -ceq 'UnderInvestigation' -and $now -ceq 'Affected') { if ([string]$Before.Products[$name].Fix -cne 'Unsure' -or $After.Products[$name].Fixes.Count -eq 0) { $confirmed.Add($name) } }
        elseif ($wasRelated -and -not $nowRelated -and [int]$After.Products[$name].Updated -eq 0 -and -not $After.Products[$name].Idle) { $corrected.Add($name) }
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
    # （Important）。重大はすぐに、重要は次の定期報告で知らせる。Before は、前の判定（無ければ $null）。
    param([Parameter(Mandatory = $true)]$Now, [AllowNull()]$Before)
    foreach ($judgment in @($Now, $Before)) { if ($null -ne $judgment -and $judgment.Problem -and ($judgment.Critical -or $judgment.KevAdded)) { return 'Critical' } }
    return 'Important'
}

function Get-CWNoticeOrder {
    # KEV、公開元の評価が Critical の重大、ほかの重大、重要の順に、それぞれスコアの高い順、最後にキーの順に並べる（5.5、5.8）。
    param([Parameter(Mandatory = $true)]$Judgment, [Parameter(Mandatory = $true)][string]$Key, [Parameter(Mandatory = $true)][string]$Level)
    $group = 3
    if ($Level -ceq 'Critical') {
        $group = 2
        foreach ($name in $Judgment.Related) { if ([string]$Judgment.Products[$name].Rating -ceq 'Critical') { $group = 1 } }
    }
    if ($Judgment.KevAdded) { $group = 0 }
    $score = [decimal]0
    if ($null -ne $Judgment.MaxScore) { $score = [decimal]$Judgment.MaxScore }
    return [string]::Format($script:CWJudgeInvariant, '{0}|{1:000.0}|{2}', $group, (100 - $score), $Key)
}

function Get-CWRowNames {
    # 影響なしでない行の名前（パッケージ名など。Get-CWRowLabel）を、行の順に、1回ずつ。大文字と小文字だけが違う名前は、
    # 同じ名前とする。NVD の1つの CVE に、`tomcat` と `Tomcat` の両方の書き方で載ることがあるため（5.5）。
    param([AllowNull()]$Rows)
    $names = [Collections.Generic.List[string]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($row in (Get-CWItems $Rows)) {
        if ([string]$row['Status'] -ceq 'NotAffected') { continue }
        $shown = Get-CWRowLabel $row
        if ($seen.Add($shown)) { $names.Add($shown) }
    }
    return , $names.ToArray()
}

function New-CWStartItem {
    # 監視の開始と定期報告に、1行で載せる1件（5.5、5.7）: その時点の値。根拠の行のすべては、同じ判定の記録の Changed か、前の
    # 判定の記録にあるので、重ねて書かない。重要まで数えると、数千件になるため。
    param([Parameter(Mandatory = $true)][string]$Key, [Parameter(Mandatory = $true)]$Now, [AllowNull()]$ReviewWas)
    $products = [ordered]@{}
    foreach ($name in $Now.Related) {
        $product = $Now.Products[$name]
        $products[$name] = [ordered]@{ Value = $product.Value; Problem = $product.Problem; Rating = $product.Rating; Rater = $product.Rater; MaxScore = $product.MaxScore; Fix = $product.Fix; Names = (Get-CWRowNames $product.Rows); Fixes = $product.Fixes; Unfixed = $product.Unfixed }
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
    # 当たった CVE の数（Matched）と、当たった製品名。設定の Except に書く名前を、ここから選べる。版を書いたソフトでは、
    # そのうち、どれかの版に影響するかしないかを決められた数（Compared。書いていなければ $null）も。
    # WidenedOnly: 通知の範囲だけを広げた。NVD から取り直していないので、ソフトも、基本の製品と同じに
    # 数える（Matched は $null）。
    param([Parameter(Mandatory = $true)]$Target, [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Items, [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Inputs, [switch]$WidenedOnly)
    $counts = [ordered]@{}
    $own = [Collections.Generic.List[object]]::new()
    foreach ($item in $Items) { if ((Test-CWKey $item.Products ([string]$Target.Name)) -and $item.Products[[string]$Target.Name].Problem) { $own.Add($item) } }
    $matched = $null
    $compared = $null
    if ([string]$Target.Kind -ceq 'Software' -and -not $WidenedOnly) {
        if ($Target.Versions.Length -gt 0) { $compared = 0 }
        $counted = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $newest = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($source in @('NVD', 'CISAKEV')) {
            if (-not (Test-CWKey $Inputs $source)) { continue }
            # 同じ CVE が、2つ以上の記録にあれば、いちばん新しいものを数える。
            for ($i = $Inputs[$source].Length - 1; $i -ge 0; $i--) {
                $read = $Inputs[$source][$i]
                foreach ($key in $read.Records.Keys) {
                    if ($newest.Contains($source + ' ' + [string]$key)) { continue }
                    [void]$newest.Add($source + ' ' + [string]$key)
                    $content = $read.Records[$key]
                    if ($content['Rejected'] -eq $true) { continue }
                    $text = ''
                    if ($source -ceq 'NVD') { $text = [string]$content['Description'] }
                    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                    $rows = [Collections.Generic.List[object]]::new()
                    foreach ($row in (Get-CWNamedRows -Rows $content['Rows'] -Description $text -Phrases $Target.Phrases)) {
                        $item = ConvertTo-CWNameWords ([string]$row['Item'])
                        if ($item -and $Target.ExceptKeys -ccontains $item) { continue }
                        $shown = [string]$row['Item']
                        if (-not $shown) { $shown = [string]$row['Name'] }
                        [void]$names.Add($shown)
                        $rows.Add($row)
                    }
                    if ($null -ne $compared -and $source -ceq 'NVD' -and $rows.Count -gt 0) {
                        foreach ($version in $Target.Versions) { if ((Get-CWSoftwareState -Rows $rows.ToArray() -Phrases $Target.Phrases -Text ([string]$version.Text)).State -cne 'Unsure') { $compared++; break } }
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
    return [ordered]@{ Product = [string]$Target.Name; Matched = $matched; Compared = $compared; Problems = $own.Count; Names = $top.Names; More = $top.More }
}

function Invoke-CWJudge {
    # 1回の判定: 判定が使う調査の記録の観測を、前回の状態に合わせ、残す記録を判定し、新しい状態、
    # 出来事（5.3）、監視の開始（5.5）を返す。
    # Previous:  前回の状態（New-CWJudgeState の形）。
    # Inputs:    取得元 -> 使う調査の記録の一覧（Merge-CWObservations の形）。
    # Completed: 取得元 -> 最後まで取れた最後の調査の実行ID（今）。使っている取得元だけ。
    # Software:  個別に入れたソフト（そろえた名前）-> @{ Since = 最近のものの始め; Makers = 開発元 }（7.1）。NVD で確かめているソフトだけ。
    # Reviews:   キー -> 有効な確認状態（Unreviewed、InProgress、Done）。
    # Rds:       RDS の修正版（7.1）。@{ Records = CVE -> @{ Versions }（読めていなければ $null）; Old = 前の判定が使ったもの
    #            （無ければ $null） }。前の判定が使っていないページを、初めて読めた回は、範囲が広がったものとして扱う。
    # Lists:     サーバーの一覧（7.4）。製品 -> @{ Servers; Names; Packages; Uses; Kernel }。無い製品は、絞らない。
    # NvdScores: CVE -> NVD のスコアの文（Read-CWNvdScoreTable の Scores）。$null なら、前の値を保つ。NvdFiles は、CVE -> 直したファイルの名前（同じ Files）。
    # Zone:      知らせに日付を書くときの時間帯。「新規」を、知らせに書く公開日で決めるのに使う（5.3）。
    # 返すもの: State = 新しい状態。Touched = 中身が変わったかもしれない記録のキー。Events、Start、
    # Warnings = 判定の知らない状態名。Excluded = 製品 -> 除いた名前 -> 除いた行の数（判定した記録の
    # 中で）。Dropped = 設定か一覧の変更で、通知の対象でなくなった記録の数。Updated = すべてのサーバーで更新済みなので、
    # 知らせていない記録のキー（更新済みでなければ、通知の条件に当たるもの）。
    # Restart = 更新は入っているが、その後に再起動していないサーバーがあるパッケージ（通知の条件に当たるもの）。
    # Unused = コンテナーか Flatpak の分で、どのサーバーでも使っていないので、知らせていない記録のキー。
    # Idle = kernel の部品が、どのサーバーでも動くことが無いので、知らせていない記録のキー。
    # Others = 個別に入れたソフトの名前の一部だけが同じ、ほかの開発元の製品だけで当たるので、1件ずつは知らせない記録のキー（7.1）。
    param(
        [Parameter(Mandatory = $true)]$Previous,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Inputs,
        [Parameter(Mandatory = $true)]$Settings,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Completed,
        [AllowEmptyCollection()][Collections.IDictionary]$Software = @{},
        [Parameter(Mandatory = $true)][string]$RunId,
        [Collections.IDictionary]$Reviews = @{},
        [AllowNull()]$Rds,
        [AllowNull()]$Lists,
        [AllowNull()]$NvdScores,
        [AllowNull()]$NvdFiles,
        [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone
    )
    $scopeNew = Get-CWScope $Settings $Lists $Software
    $first = $Previous.Completed.Count -eq 0
    $oldTargets = @{}
    if ($null -ne $Previous.Settings) { foreach ($target in $Previous.Settings.Targets) { $oldTargets[[string]$target.Key] = $target } }
    # 前から監視している範囲と、広がった範囲（5.5）。
    $continuing = [Collections.Generic.List[object]]::new()
    $startedProducts = [Collections.Generic.List[string]]::new()
    $removedExcepts = [Collections.Generic.List[object]]::new()
    $widenedProducts = [Collections.Generic.List[string]]::new()
    $changedVersions = [Collections.Generic.List[object]]::new()
    # 版を書いたか、書くのをやめたソフト。行の名前の付け方が変わるので、名前の数では、加わったかを決められない。
    $renamedProducts = [Collections.Generic.List[string]]::new()
    $grownLists = [Collections.Generic.List[object]]::new()
    $changedUpdates = [Collections.Generic.List[string]]::new()
    $scopeChanged = $false
    # すぐに知らせるスコアの下限。前からの範囲では、前の下限と今の下限の、高いほうで見る（5.5）。
    $urgentOld = $scopeNew.Urgent
    $lowered = $null
    if ($null -ne $Previous.Settings -and [decimal]$Previous.Settings.UrgentScore -gt $scopeNew.Urgent) {
        $urgentOld = [decimal]$Previous.Settings.UrgentScore
        $lowered = [ordered]@{ From = $urgentOld; To = $scopeNew.Urgent }
        $scopeChanged = $true
    }
    foreach ($target in $scopeNew.Targets) {
        $isOld = $oldTargets.ContainsKey([string]$target.Key)
        $nowCover = Get-CWTargetCover -Target $target -Completed $Completed -Software $Software
        $see = [Collections.Generic.List[string]]::new()
        $excepts = [Collections.Generic.List[string]]::new()
        foreach ($name in $target.ExceptKeys) { $excepts.Add([string]$name) }
        $level = [string]$target.Level
        $versions = $target.Versions
        $connectors = $target.Connectors
        $installed = @($target.Installed)
        $updates = @($target.Updates)
        $kernels = @($target.Kernels)
        if ($isOld) {
            $old = $oldTargets[[string]$target.Key]
            # 版を変えたか、加えたか、書くのをやめた。または、MySQL の接続部品を加えた。前からの範囲は、前の版と新しい版で、
            # 状態が同じもの（5.5、7.1）。外しただけの版は、範囲を広げない。
            $texts = [string[]]@($versions | ForEach-Object { $_.Text })
            $was = [string[]]$old.Versions
            if (@($texts | Where-Object { $was -cnotcontains $_ }).Count -gt 0 -or ($texts.Length -eq 0 -and $was.Length -gt 0)) {
                $changedVersions.Add([ordered]@{ Product = [string]$target.Name; From = ($was -join '、'); To = ($texts -join '、') })
                $scopeChanged = $true
                # 版を書いたソフトは、前は、版を見ずに、最近のものだけを監視していた。書くのをやめたソフトは、前の版で監視していた。
                if ($was.Length -eq 0 -or $texts.Length -eq 0) { $renamedProducts.Add([string]$target.Name); $versions = New-CWVersionEntries $was }
                else { $versions = Get-CWContinuedVersions -Now $texts -Was $was }
            }
            $connectors = [object[]]@(foreach ($part in $target.Connectors) {
                    $texts = [string[]]@($part.Versions | ForEach-Object { $_.Text })
                    $was = [string[]]@(foreach ($other in $old.Connectors) { if ([string]$other.Key -ceq $part.Key) { $other.Versions } })
                    if (@($texts | Where-Object { $was -cnotcontains $_ }).Count -eq 0) { $part; continue }
                    $changedVersions.Add([ordered]@{ Product = [string]$target.Name; Part = $part.Name; From = ($was -join '、'); To = ($texts -join '、') })
                    $scopeChanged = $true
                    $continued = Get-CWContinuedVersions -Now $texts -Was $was
                    if ($continued.Length -gt 0) { [ordered]@{ Name = $part.Name; Key = $part.Key; Versions = $continued } }
                })
            # 広げた通知の範囲（重要）は、前から監視している範囲には入れない。
            if ($level -ceq 'Important' -and [string]$old.Level -ceq 'Critical') { $level = 'Critical'; $widenedProducts.Add([string]$target.Name) }
            $oldCover = Get-CWTargetCover -Target $target -Completed $Previous.Completed -Software $Previous.Software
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
            # サーバーの一覧に加わった名前の行と、一覧で絞るのをやめて戻った行は、前は除いていた。
            if (Test-CWKey $Previous.Lists ([string]$target.Name)) {
                $wasInstalled = New-CWListIndex $Previous.Lists[[string]$target.Name]
                # 一覧で絞るのをやめたか。installed には、この後で、前の一覧を加えるので、先に見ておく。
                $stopped = $installed.Count -eq 0
                # どのサーバーでも使っていなかったコンテナーか Flatpak を、使い始めたか、確かめられなくなった。
                $opened = [string[]]@()
                if (-not $stopped) { $opened = [string[]]@($wasInstalled.Without | Where-Object { $installed[0].Without -cnotcontains $_ }) }
                $added = [Collections.Generic.List[string]]::new()
                if (-not $stopped) { foreach ($name in (Get-CWItems $Lists[[string]$target.Name]['Names'])) { if (-not $wasInstalled.Words.Contains((ConvertTo-CWNameWords ([string]$name)))) { $added.Add([string]$name) } } }
                if ($stopped -or $added.Count -gt 0 -or $opened.Length -gt 0) {
                    $grownLists.Add([ordered]@{ Product = [string]$target.Name; Stopped = $stopped; Names = $added.ToArray(); Kinds = $opened })
                    $installed += $wasInstalled
                }
                # 前の一覧で更新済みだった行と、動くことの無い kernel の部品だけだった行も、前は除いていた。一覧の版か、kernel の部品が変わったか、
                # 一覧で絞るのをやめたときに、加える。
                $was = $Previous.Lists[[string]$target.Name]
                if ($stopped -or (ConvertTo-CWJson $was['Packages']) -cne (ConvertTo-CWJson $Lists[[string]$target.Name]['Packages'])) { $updates += New-CWUpdateTable $was }
                if ($stopped -or (Get-CWKernelText $was['Kernel']) -cne (Get-CWKernelText $Lists[[string]$target.Name]['Kernel'])) { $kernels += @(New-CWKernelIndex $was['Kernel']) }
                if ($installed.Count -eq $target.Installed.Count -and ($updates.Count -ne $target.Updates.Count -or $kernels.Count -ne $target.Kernels.Count)) { $changedUpdates.Add([string]$target.Name) }
            }
        }
        # 監視を始める製品: その製品の取得元を、初めて確かめられた。または、加えた製品で、CISA KEV を
        # 確かめられている。
        $ownNow = $nowCover -ccontains [string]$target.Source
        $ownBefore = $see -ccontains [string]$target.Source
        if (($ownNow -and -not $ownBefore) -or (-not $isOld -and $nowCover -ccontains 'CISAKEV')) { $startedProducts.Add([string]$target.Name) }
        if ($see.Count -ne @($target.See).Count -or $excepts.Count -ne @($target.ExceptKeys).Count -or $level -cne [string]$target.Level -or $installed.Count -ne $target.Installed.Count -or $updates.Count -ne $target.Updates.Count -or $kernels.Count -ne $target.Kernels.Count) { $scopeChanged = $true }
        $continuing.Add([ordered]@{ Name = $target.Name; Key = $target.Key; Phrases = $target.Phrases; Kind = $target.Kind; Source = $target.Source; Level = $level; ExceptKeys = $excepts.ToArray(); Installed = $installed; Updates = $updates; Kernels = $kernels; See = $see.ToArray(); Versions = $versions; Connectors = $connectors; Since = $target.Since; Makers = $target.Makers })
    }
    $kevContinues = (Test-CWKey $Completed 'CISAKEV') -and (Test-CWKey $Previous.Completed 'CISAKEV')
    if (-not $kevContinues) { $scopeChanged = $true }
    # RDS で直った版は、MySQL との関係も決める。前の判定は、前の判定が使ったもので見る。ページが変わったことによる変化も、
    # 出来事にするため（5.3）。前から監視している MySQL で、初めて読めた回は、範囲が広がったものとして、監視の開始にまとめる（7.1）。
    $rdsBefore = $Rds
    $rdsScope = $Rds
    $rdsMoved = $false
    $rdsFirst = $false
    if ($null -ne $Rds -and $null -ne $Rds['Records'] -and -not [object]::ReferenceEquals($Rds['Records'], $Rds['Old'])) {
        $rdsMoved = $true
        $rdsBefore = [ordered]@{ Records = $Rds['Old'] }
        if ($null -eq $Rds['Old']) {
            $rdsScope = $rdsBefore
            foreach ($target in $continuing) { if ([string]$target.Source -ceq 'OracleMySQL' -and $target.See.Length -gt 0) { $rdsFirst = $true; $scopeChanged = $true } }
        }
    }
    $scopeOld = [ordered]@{ Targets = $continuing.ToArray(); Kev = $kevContinues; Urgent = $urgentOld }
    $startedSources = [Collections.Generic.List[string]]::new()
    foreach ($source in $script:CWSourceOrder) { if ((Test-CWKey $Completed $source) -and -not (Test-CWKey $Previous.Completed $source)) { $startedSources.Add($source) } }
    # 範囲が広がった回だけ、監視の開始を知らせる。どの取得元も最後まで取れていない間は、まだ何も
    # 監視していない（5.5）。
    $starts = $startedProducts.Count -gt 0 -or $removedExcepts.Count -gt 0 -or $widenedProducts.Count -gt 0 -or $changedVersions.Count -gt 0 -or $grownLists.Count -gt 0 -or $null -ne $lowered -or ($startedSources -ccontains 'CISAKEV' -and $scopeNew.Targets.Count -gt 0) -or $startedSources -ccontains 'NVDScore' -or $startedSources -ccontains 'AmazonLinuxVEX'
    # 一覧の版が変わった回と、RDS で直った版を初めて読めた回は、新しく当たったものがあるときだけ、監視の開始として知らせる（5.5）。
    $onlyUpdates = -not $starts -and ($changedUpdates.Count -gt 0 -or $rdsFirst)
    if ($onlyUpdates) { $starts = $true }
    # 更新済みで除いたものを数えるための、除かない範囲。kernel の部品でも、除かない。
    $scopeWhole = [ordered]@{ Targets = [object[]]@(foreach ($target in $scopeNew.Targets) { $copy = [ordered]@{}; foreach ($name in $target.Keys) { $copy[$name] = $target[$name] }; $copy['Updates'] = @(); $copy['Kernels'] = @(); $copy }); Kev = $scopeNew.Kev; Urgent = $scopeNew.Urgent }
    # コンテナーか Flatpak を使っていないので除いたものを数えるための、その分を除かない範囲。
    $scopeOpen = [ordered]@{ Targets = [object[]]@(foreach ($target in $scopeNew.Targets) { $copy = [ordered]@{}; foreach ($name in $target.Keys) { $copy[$name] = $target[$name] }; if ($target.Installed.Count -gt 0) { $copy['Installed'] = @(New-CWInstalledIndex -Names ([string[]](Get-CWItems $Lists[[string]$target.Name]['Names']))) }; $copy }); Kev = $scopeNew.Kev; Urgent = $scopeNew.Urgent }
    # kernel の部品で除いたものを数えるための、その分を除かない範囲。
    $scopeParts = [ordered]@{ Targets = [object[]]@(foreach ($target in $scopeNew.Targets) { if ($target.Kernels.Count -eq 0) { continue }; $copy = [ordered]@{}; foreach ($name in $target.Keys) { $copy[$name] = $target[$name] }; $copy['Kernels'] = @(); $copy }); Kev = $scopeNew.Kev; Urgent = $scopeNew.Urgent }
    $unusedKeys = [Collections.Generic.List[string]]::new()
    $idleKeys = [Collections.Generic.List[string]]::new()
    $updatedKeys = [Collections.Generic.List[string]]::new()
    $otherKeys = [Collections.Generic.List[string]]::new()
    # そのうち、この回に範囲が広がって、新しく載るもの（監視の開始の知らせに、件数を書く。5.5）。
    $startedOthers = 0
    $restartNames = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
    # 設定から外した製品、加えた Except、狭めた通知の範囲、サーバーの一覧で、通知の対象でなくなった記録を数える（5.5）。
    $scopeWas = $null
    if ($null -ne $Previous.Settings -and (Get-CWSettingsText $Previous.Settings) -cne (Get-CWSettingsText $Settings)) { $scopeWas = Get-CWScope $Previous.Settings $Previous.Lists $Previous.Software }
    if ($null -ne $Previous.Settings -and (Get-CWListText $Previous.Lists) -cne (Get-CWListText $Lists)) { $scopeWas = Get-CWScope $Previous.Settings $Previous.Lists $Previous.Software }

    $merge = Merge-CWObservations -Records $Previous.Records -Inputs $Inputs -Score ([Math]::Min($script:CWImportantScore, $scopeNew.Urgent)) -NvdScores $NvdScores -NvdFiles $NvdFiles -NvdId ([string]$Completed['NVDScore'])
    $current = $merge.Records
    $nothing = Get-CWRecordJudgment -Sources ([ordered]@{}) -Scope $scopeOld
    $records = [ordered]@{}
    $touched = [Collections.Generic.List[string]]::new()
    $events = [Collections.Generic.List[object]]::new()
    $startItems = [Collections.Generic.List[object]]::new()
    $warnings = [Collections.Generic.List[object]]::new()
    $excluded = [ordered]@{}
    $dropped = 0
    # この回に知らせる ALAS の勧告 -> 出来事。勧告のキーは、CVE より先に並ぶ。
    $advisories = @{}
    foreach ($key in (Get-CWSortedKeys $current)) {
        $record = $current[$key]
        $known = (Test-CWKey $Previous.Records $key)
        $changed = $merge.Touched.Contains($key)
        $now = Get-CWRecordJudgment -Sources $record['Sources'] -Scope $scopeNew -Key $key -Rds $Rds
        # 残す記録: 問題の記録、高い記録、前から残している記録。前から残している記録は、条件から
        # 外れた後も追い続ける（7.1）。KEV に載っていて、NVD の記載もある記録も残す。NVD の調査の記録は、
        # 1回しか使わないので、捨てると、次の判定には KEV の記載だけが残る（7.1 の「CISA KEV」）。ほかの開発元の製品だけで当たる記録も、
        # 同じ理由で残す。後から KEV に載るか、そのソフトそのものの行が加わったときに、知らせるため。
        # 設定の Except で除いた行は、残さない記録の分も数える。その製品の行が、除いた行だけの記録は、
        # 関係ありにならず、残らないため。
        foreach ($name in $now.Products.Keys) {
            foreach ($item in $now.Products[$name].Excluded.Keys) {
                if (-not $excluded.Contains($name)) { $excluded[$name] = [ordered]@{} }
                $excluded[$name][$item] = [int]$excluded[$name][$item] + [int]$now.Products[$name].Excluded[$item]
            }
        }
        if (-not $now.Problem -and $now.Others.Count -gt 0) { $otherKeys.Add($key) }
        if ($now.Problem) { foreach ($name in $now.Related) { foreach ($row in $now.Products[$name].Rows) { if (Test-CWKey $row 'Restart') { [void]$restartNames.Add([string]$row['Item'] + '（' + $name + '）') } } } }
        else {
            $some = $false
            $open = $false
            $idle = $false
            foreach ($name in $now.Products.Keys) { if ($now.Products[$name].Updated -gt 0) { $some = $true }; if ($now.Products[$name].Unused) { $open = $true }; if ($now.Products[$name].Idle) { $idle = $true } }
            if ($open -and (Get-CWRecordJudgment -Sources $record['Sources'] -Scope $scopeOpen -Key $key -Rds $Rds).Problem) { $unusedKeys.Add($key) }
            if ($idle -and (Get-CWRecordJudgment -Sources $record['Sources'] -Scope $scopeParts -Key $key -Rds $Rds).Problem) { $idleKeys.Add($key) }
            elseif ($some -and (Get-CWRecordJudgment -Sources $record['Sources'] -Scope $scopeWhole -Key $key -Rds $Rds).Problem) { $updatedKeys.Add($key) }
        }
        if (-not ($known -or $now.Problem -or $now.High -or $now.Others.Count -gt 0 -or ($now.KevAdded -and (Test-CWKey $record['Sources'] 'NVD')))) { continue }
        foreach ($item in $now.Unknown) { $warnings.Add([ordered]@{ Key = $key; Source = $item.Source; Product = $item.Product; Row = $item.Row; Status = $item.Status }) }
        $kind = $null
        $reasons = [Collections.Generic.List[object]]::new()
        $nowOld = $now
        $before = $nothing
        $freshNow = Get-CWNewFixes -Judgment $now -Fixed $record['Fixed']
        if ($changed -or $scopeChanged -or $freshNow.Length -gt 0 -or ($rdsMoved -and (Test-CWKey $record['Sources'] 'OracleMySQL'))) {
            # 比べるのは、前から監視している範囲で見た、前回と今回（5.3）。
            if ($scopeChanged) { $nowOld = Get-CWRecordJudgment -Sources $record['Sources'] -Scope $scopeOld -Key $key -Rds $rdsScope }
            if (-not $now.Problem -and $now.Others.Count -gt 0 -and $nowOld.Others.Count -eq 0) { $startedOthers++ }
            if ($known) {
                $sourcesWas = $Previous.Records[$key]['Sources']
                # NVD のスコアを初めて取れた回は、直したファイルの名前も、初めて分かる。動くことの無い部品と分かったものは、範囲の変化で、
                # 出来事ではない。前の判定も、その名前で見る（5.5、7.4）。
                if ($startedSources -ccontains 'NVDScore' -and (Test-CWKey $record['Sources'] 'NVDScore')) {
                    $sourcesWas = [ordered]@{}
                    foreach ($name in $record['Sources'].Keys) { if ($name -ceq 'NVDScore') { $sourcesWas[$name] = $record['Sources'][$name] } elseif (Test-CWKey $Previous.Records[$key]['Sources'] $name) { $sourcesWas[$name] = $Previous.Records[$key]['Sources'][$name] } }
                }
                $before = Get-CWRecordJudgment -Sources $sourcesWas -Scope $scopeOld -Key $key -Rds $rdsBefore
            }
            # 新しく出た修正版。範囲が広がって見えた分は、数えない（5.3、7.1）。
            $fresh = $freshNow
            if ($scopeChanged) { $fresh = Get-CWNewFixes -Judgment $nowOld -Fixed $record['Fixed'] }
            # 重要だけの記録では、その製品だけで見て、通知の条件に当たる製品の変化だけを見る。ALAS の勧告1件が、
            # RHEL 8 で重要な CVE の数だけ、「対象に該当」の出来事を作らないため（5.3）。
            $light = (Get-CWNoticeLevel -Now $nowOld -Before $before) -ceq 'Important'
            $newFixes = [Collections.Generic.List[object]]::new()
            $covered = [ordered]@{}
            if ($before.Problem) {
                foreach ($fix in $fresh) {
                    $product = $nowOld.Products[$fix.Product]
                    if ($light -and -not $product.Problem) { continue }
                    # この回に知らせる勧告で直ったものは、勧告の知らせにまとめる。悪用を確認済みの CVE は、まとめない。
                    # すぐに知らせる CVE は、すぐに知らせる勧告にだけまとめる（定期報告まで遅れるため）。
                    $advisory = $null
                    if (-not $nowOld.KevAdded -and $fix.Advisory -and $advisories.ContainsKey([string]$fix.Advisory)) {
                        if ($light -or [string]$advisories[[string]$fix.Advisory]['Level'] -ceq 'Critical') { $advisory = [string]$fix.Advisory }
                    }
                    if ($null -ne $advisory) { $covered[$advisory] = $true } else { $newFixes.Add($fix) }
                }
            }
            foreach ($advisory in $covered.Keys) {
                $event = $advisories[$advisory]
                if (-not $event.Contains('Told')) { $event['Told'] = [Collections.Generic.List[string]]::new() }
                $event['Told'].Add($key)
            }
            if ($nowOld.Problem -and $now.Problem -and -not $before.Problem) {
                $kind = 'Became'
                if (-not $known) {
                    # 公開されて間もなければ、新規。そうでなければ、既公開・今回初検知。知らせに書く公開日だけで決める。
                    $name = 'FirstSeen'
                    foreach ($source in $record['Sources'].Keys) {
                        $when = [string]$record['Sources'][$source]['Content']['Published']
                        if (-not $when -or $when -cne [string]$now.Published) { continue }
                        if (Test-CWNewlyPublished -Published $when -Last ([string]$Previous.Completed[[string]$source]) -RunId $RunId -Zone $Zone) { $name = 'New' }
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
            elseif ($before.Problem -and $nowOld.Problem -and $now.Problem) {
                # 重要（か、悪用の確認だけ）から、重大に上がった。スコアの変化の設定にかかわらず知らせる（5.3）。
                $raised = $nowOld.Critical -and -not $before.Critical
                if ($raised) { $reasons.Add([ordered]@{ Name = 'Critical'; Before = (Get-CWJudgedValues $before) }) }
                foreach ($reason in (Get-CWChangeReasons -Before $before -After $nowOld -OwnOnly:$light)) { $reasons.Add($reason) }
                if ($newFixes.Count -gt 0) { $reasons.Add([ordered]@{ Name = 'Fix'; Items = $newFixes.ToArray() }) }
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
            if ((Get-CWRecordJudgment -Sources $Previous.Records[$key]['Sources'] -Scope $scopeWas -Key $key -Rds $Rds).Problem) { $dropped++ }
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
            if ($key.StartsWith('ALAS', [StringComparison]::Ordinal) -and $kind -cne 'Ended') { $advisories[$key] = $events[$events.Count - 1] }
        }
        elseif ($now.Problem) {
            # 監視の開始: 範囲が広がったことで、初めて問題か、すぐに知らせるものに当たった記録（初回は、そのすべて）。広がった
            # 範囲で初めて確かめた内容（関係ありの製品、KEV の掲載）も、ここに入る（5.5）。
            $grew = -not $nowOld.Problem -or (Get-CWNoticeLevel -Now $now) -cne (Get-CWNoticeLevel -Now $nowOld) -or ($now.KevAdded -and -not $nowOld.KevAdded)
            foreach ($name in $now.Related) {
                if ($nowOld.Related -cnotcontains $name) { $grew = $true; continue }
                if ($renamedProducts -ccontains $name) { continue }
                # 前に知らせた CVE でも、加わったか、更新済みでなくなったパッケージの名前は、まだ知らせていない。
                if ((Get-CWRowNames $now.Products[$name].Rows).Length -gt (Get-CWRowNames $nowOld.Products[$name].Rows).Length) { $grew = $true }
            }
            if ($starts -and $grew) {
                $startItems.Add((New-CWStartItem -Key $key -Now $now -ReviewWas $reviewWas))
                $rebased = $true
            }
        }
        if ($now.Problem -and $null -eq $baselineNow) { $rebased = $true }
        # 見た修正版を覚える。記載が一度消えて、戻っても、もう一度知らせないため（5.3）。
        $fixedNow = $record['Fixed']
        if ($freshNow.Length -gt 0) {
            $fixedNow = [ordered]@{}
            if ($null -ne $record['Fixed']) { foreach ($name in $record['Fixed'].Keys) { $fixedNow[[string]$name] = Get-CWItems $record['Fixed'][$name] } }
            foreach ($fix in $freshNow) { $fixedNow[$fix.Product] = [object[]](Get-CWItems $fixedNow[$fix.Product]) + ([string]$fix.Item + '|' + [string]$fix.Mark) }
        }
        if ($rebased) { $baselineNow = Get-CWBaseline $now }
        if ($changed -or -not $known -or $rebased -or $freshNow.Length -gt 0) {
            $records[$key] = [ordered]@{ Sources = $record['Sources']; Baseline = $baselineNow; Fixed = $fixedNow }
            $touched.Add($key)
        }
        else { $records[$key] = $record }
    }

    $start = $null
    if ($starts -and -not ($onlyUpdates -and $startItems.Count -eq 0)) {
        $sorted = Get-CWOrdered $startItems.ToArray()
        $kevCount = 0
        $importantCount = 0
        foreach ($item in $sorted) { if ($item.KevAdded) { $kevCount++ } elseif ($item.Level -ceq 'Important') { $importantCount++ } }
        $breakdown = [Collections.Generic.List[object]]::new()
        foreach ($target in $scopeNew.Targets) {
            $named = $startedProducts -ccontains [string]$target.Name
            foreach ($entry in $removedExcepts) { if ($entry.Product -ceq [string]$target.Name) { $named = $true } }
            foreach ($entry in $changedVersions) { if ($entry.Product -ceq [string]$target.Name) { $named = $true } }
            $widened = $widenedProducts -ccontains [string]$target.Name
            foreach ($entry in $grownLists) { if ($entry.Product -ceq [string]$target.Name) { $widened = $true } }
            if ($changedUpdates -ccontains [string]$target.Name) { $widened = $true }
            if ($named -or $widened -or $null -ne $lowered) { $breakdown.Add((Get-CWStartBreakdown -Target $target -Items $sorted -Inputs $Inputs -WidenedOnly:(-not $named))) }
        }
        $start = [ordered]@{
            Id = $RunId + '_start'; RunId = $RunId; First = $first
            Sources = $startedSources.ToArray(); Products = $startedProducts.ToArray(); Excepts = $removedExcepts.ToArray(); Widened = $widenedProducts.ToArray(); Versions = $changedVersions.ToArray(); Lowered = $lowered
            Count = $sorted.Count; KevCount = $kevCount; ImportantCount = $importantCount; Items = $sorted; Breakdown = $breakdown.ToArray()
        }
        if ($grownLists.Count -gt 0) { $start['Lists'] = $grownLists.ToArray() }
        if ($changedUpdates.Count -gt 0) { $start['Updates'] = $changedUpdates.ToArray() }
        if ($rdsFirst) { $start['Rds'] = $true }
        if ($startedOthers -gt 0) { $start['Others'] = $startedOthers }
    }
    # 変数の名前は、引数（Completed、Software）と重ねない。PowerShell は、名前の大文字と小文字を区別しない。
    $coveredSources = [ordered]@{}
    foreach ($source in $script:CWSourceOrder) { if (Test-CWKey $Completed $source) { $coveredSources[$source] = $Completed[$source] } }
    $coveredNames = [ordered]@{}
    foreach ($name in (Get-CWSortedKeys $Software)) { $coveredNames[$name] = $Software[$name] }
    foreach ($event in $advisories.Values) { if ($event.Contains('Told')) { $event['Told'] = $event['Told'].ToArray() } }
    $sortedEvents = Get-CWOrdered $events.ToArray()
    return [ordered]@{
        State = [ordered]@{ Records = $records; Completed = $coveredSources; Software = $coveredNames; Settings = $Settings; Lists = $Lists }
        Touched = $touched.ToArray(); Events = $sortedEvents; Start = $start; Warnings = $warnings.ToArray(); Excluded = $excluded; Dropped = $dropped; Updated = $updatedKeys.ToArray(); Restart = [string[]]@($restartNames); Unused = $unusedKeys.ToArray(); Idle = $idleKeys.ToArray(); Others = $otherKeys.ToArray()
    }
}
