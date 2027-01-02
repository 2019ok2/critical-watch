# 通知の文面（docs/design.md 5.8）: 判定の回の出来事、監視の開始、運用の問題、定期報告から
# 作る Teams のカードと Windows 通知の文。文を作るだけで、保存と送信は収集の仕事（5.7）。
#
# Teams: 文はすべて RichTextBlock の TextRun にする。Teams は Markdown として解釈せず、その
# まま表示するので、取得元から来た文や "_" を含む ID が、リンクや強調にならない。リンク
# だけは、決まった形の URL から作り、Markdown の TextBlock にする。
# メッセージは @{ Id; Kind; Text = 送る JSON; Bytes = その UTF-8 での大きさ }。
# 一部にしか無い項目は $x['Name'] で読む。Set-StrictMode の下では、[ordered] の辞書に
# 無いキーを $x.Name で読むと例外になるため。
# src/Store.ps1（JSON、ID）、src/MySqlVersion.ps1、src/Judge.ps1（一覧、理由の順、判定の形）が要る。

$script:CWTeamsLimitBytes = 25600
$script:CWDescriptionLength = 120
$script:CWDetailLength = 200
$script:CWToastDetailLength = 60
# メッセージに製品ごとに載せる行の数と、1件1行に載せる行の名前の数（5.8）。
$script:CWShownRows = 5
# 勧告の知らせと定期報告に載せる CVE の数、パッケージの名前と、修正版の名前の長さ、回避策の長さ（5.7、5.8）。
$script:CWShownKeys = 10
$script:CWFixLength = 100
# パッケージごとの行の、1行に載せる CVE の数（5.8）。約1,700バイトになる。
$script:CWLineKeys = 100
$script:CWMitigationLength = 200
$script:CWFixLabels = @{ Fixed = '更新できる'; Restart = '更新は入っている。再起動が要る'; Pending = '修正待ち'; NoPlan = '予定なし'; Unknown = '修正版の有無は不明'; Unsure = '影響するかは確かめられない' }
# Red Hat が、回避策は無いと書くときの、決まり文句の始まり（2026-12-31 のファイルで、数の多いもの。5.8）。
$script:CWNoMitigation = [regex]::new('^(Mitigation for this issue is either not available|Mitigation is either unavailable|No mitigation is (currently )?available|Currently,? no mitigation is available|Red Hat is not aware of a (practical temporary workaround|mitigation for this flaw other than updating)|Red Hat has investigated whether a possible mitigation exists for this issue, and has not been able)', [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
$script:CWRowStatusLabels = @{ Affected = '影響あり'; NotAffected = '影響なし'; UnderInvestigation = '調査中' }
$script:CWShownInvariant = [Globalization.CultureInfo]::InvariantCulture
$script:CWSourceLabels = @{ NVD = 'NVD'; NVDScore = 'NVD のスコア'; RedHat = 'Red Hat'; AmazonLinux2023 = 'ALAS'; AmazonLinuxVEX = 'AWS の未修正の一覧'; OracleMySQL = 'Oracle'; RdsMySQL = 'RDS の修正版'; CISAKEV = 'CISA KEV'; RedHatStreams = 'RHEL 8 の部品の期限' }
# 定期報告に書く、サポートの終わる RHEL 8 の部品の行（5.7、7.1 の「RHEL 8 の部品の期限」）。
$script:CWStreamLines = @{
    Ended = 'サポートが終わった RHEL 8 の部品: {0}。Red Hat は、もう直さず、影響するかも書かないので、脆弱性があっても、この通知には届かない。サポート中の系列に替える。替えるまでは、設定の Software に、名前と版を書く'
    Soon = 'サポートがもうすぐ終わる RHEL 8 の部品: {0}。終わると、Red Hat は直さなくなり、脆弱性があっても、この通知には届かなくなる。終わる前に、サポート中の系列に替える'
}
# 定期報告に並べる、ほかの開発元の製品の名前の、1行の数と、1つの長さ（5.8）。1行は、全角でも約7,500バイトで、1通に収まる。
$script:CWOtherLineNames = 40
$script:CWOtherLength = 60
# リンクの並び（5.8）: 監視製品の取得元を先に、CISA KEV を最後に。
$script:CWLinkOrder = @('RedHat', 'AmazonLinux2023', 'AmazonLinuxVEX', 'OracleMySQL', 'NVD', 'CISAKEV')
# 理由の名前（5.3 の表）。
$script:CWReasonLabels = @{
    New = '新規'; FirstSeen = '既公開・今回初検知'; Critical = 'クリティカル化'; Target = '対象に該当'; Confirmed = '影響の確定'; Fix = '修正版が出た'
    Kev = 'KEV 追加'; Score = 'スコアの変化'; Ended = '条件から外れた'; Corrected = '製品との関係の訂正'; Matched = '通知の条件に当たった'
}
$script:CWProblemLabels = @{
    SourceFailed = '取得元の失敗'; SourceWarning = '取得元の警告'; SourceUnread = '読めない記録'; UnreadableFile = '読めないファイル'
    SettingsProblem = '設定の問題'; ListProblem = 'サーバーの一覧の問題'; SecretUnreadable = '秘密を復号できない'; CollectionStopped = '収集の中断'
    TeamsFailed = 'Teams への送信の失敗'; CollectionNotStarted = '収集の止まり'
}
# 収集タスクが見つけ、Teams にも知らせる問題。ほかの問題は Windows 通知だけ（5.8）。
$script:CWTeamsProblemTypes = @('SourceFailed', 'SourceWarning', 'SourceUnread', 'UnreadableFile', 'SettingsProblem', 'ListProblem', 'SecretUnreadable', 'CollectionStopped')
$script:CWSourceProblemTypes = @('SourceFailed', 'SourceWarning', 'SourceUnread')
# 対象が、サーバーの一覧で絞る製品の問題。
$script:CWListProblemTypes = @('ListProblem')
$script:CWWeekdayLabels = @('日', '月', '火', '水', '木', '金', '土')

function ConvertTo-CWShownTime {
    # 実行ID、操作ID か ISO の文字列（オフセットが無ければ UTC）を、Zone の時刻にする。
    param([Parameter(Mandatory = $true)]$Time, [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone)
    $text = [string]$Time
    if ($text -cmatch $script:CWRunIdPattern -or $text -cmatch $script:CWOperationIdPattern) { $utc = ConvertFrom-CWTimeId $text }
    else { $utc = [DateTimeOffset]::Parse($text, $script:CWShownInvariant, [Globalization.DateTimeStyles]::AssumeUniversal) }
    return [TimeZoneInfo]::ConvertTime($utc, $Zone)
}

function Format-CWShownTime {
    param([Parameter(Mandatory = $true)]$Time, [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone, [string]$Format = 'yyyy-MM-dd HH:mm')
    return (ConvertTo-CWShownTime -Time $Time -Zone $Zone).ToString($Format, $script:CWShownInvariant)
}

function Format-CWShownDate {
    # 日付。取得元が日付だけを書いたもの（yyyy-MM-dd）は、時差で日がずれないように、そのまま出す。
    param([Parameter(Mandatory = $true)]$Time, [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone)
    if ([string]$Time -cmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}$') { return [string]$Time }
    return Format-CWShownTime -Time $Time -Zone $Zone -Format 'yyyy-MM-dd'
}

function Format-CWShownSpan {
    # 「2026-12-10 10:05〜10:31」。日が違えば、終わりにも日付を書く。
    param([Parameter(Mandatory = $true)]$From, [Parameter(Mandatory = $true)]$To, [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone)
    $start = ConvertTo-CWShownTime -Time $From -Zone $Zone
    $end = ConvertTo-CWShownTime -Time $To -Zone $Zone
    $format = 'yyyy-MM-dd HH:mm'
    if ($start.Date -eq $end.Date) { $format = 'HH:mm' }
    return $start.ToString('yyyy-MM-dd HH:mm', $script:CWShownInvariant) + '〜' + $end.ToString($format, $script:CWShownInvariant)
}

function Get-CWSourceLabel([string]$Source) {
    if ($script:CWSourceLabels.ContainsKey($Source)) { return $script:CWSourceLabels[$Source] }
    return $Source
}

function Get-CWSourceLabels {
    param([AllowNull()]$Sources)
    $labels = [Collections.Generic.List[string]]::new()
    foreach ($source in (Get-CWItems $Sources)) { $labels.Add((Get-CWSourceLabel ([string]$source))) }
    return ($labels.ToArray() -join '、')
}

function Get-CWShortText {
    # 1行にした文。Length 文字を超えたら切って「…」を付ける。
    param([AllowNull()][string]$Text, [Parameter(Mandatory = $true)][int]$Length)
    $flat = ([regex]::Replace([string]$Text, '\s+', ' ')).Trim()
    if ($flat.Length -le $Length) { return $flat }
    return $flat.Substring(0, $Length) + '…'
}

function Format-CWScoreValue($Score) { return ([decimal]$Score).ToString('0.0', $script:CWShownInvariant) }

function Format-CWScorer($Scorer, $Version) {
    # スコアの後に書く「Red Hat、v3.1」。CVSS 4.0 は、NVD のページの値と違うことがあるので、基本値だと書く（7.1）。
    $text = [string]$Scorer + '、v' + [string]$Version
    if ([string]$Version -ceq '4.0') { $text += ' の基本値' }
    return $text
}

function Format-CWValueList {
    # 評価とスコアを「Red Hat の評価 Critical・CVSS 9.8（Red Hat、v3.1）」の形にする。
    # Ratings: 評価元 -> 評価。Scores: @{ Scorer; Version; Score } の一覧。
    param([AllowNull()]$Ratings, [AllowNull()]$Scores)
    $parts = [Collections.Generic.List[string]]::new()
    if ($null -ne $Ratings) { foreach ($rater in $Ratings.Keys) { $parts.Add([string]$rater + ' の評価 ' + [string]$Ratings[$rater]) } }
    foreach ($score in (Get-CWItems $Scores)) {
        $cve = ''
        if ($score['Cve']) { $cve = '、' + [string]$score['Cve'] }
        $parts.Add('CVSS ' + (Format-CWScoreValue $score['Score']) + '（' + (Format-CWScorer $score['Scorer'] $score['Version']) + $cve + '）')
    }
    if ($parts.Count -eq 0) { return '評価もスコアも無い' }
    return ($parts.ToArray() -join '・')
}

function Get-CWBestScores {
    # 採点元と版ごとの、いちばん高いスコア。'採点元|版' -> スコア。
    param([AllowNull()]$Scores)
    $best = [ordered]@{}
    foreach ($score in (Get-CWItems $Scores)) {
        $name = [string]$score['Scorer'] + '|' + [string]$score['Version']
        $number = [decimal]$score['Score']
        if (-not $best.Contains($name) -or $number -gt $best[$name]) { $best[$name] = $number }
    }
    return $best
}

function Format-CWValueChange {
    # 前の値と今の値の違い（5.3 の「示すもの」）。同じ採点元と版のスコアは
    # 「CVSS 7.5 → 9.1（Red Hat、v3.1）」と縮める。違いが無ければ、今の値を書く。
    # Before と After は、Get-CWJudgedValues の形。
    param([AllowNull()]$Before, [Parameter(Mandatory = $true)]$After)
    $parts = [Collections.Generic.List[string]]::new()
    $wasScores = $null; $wasRatings = $null
    if ($null -ne $Before) { $wasScores = $Before['Scores']; $wasRatings = $Before['Ratings'] }
    $was = Get-CWBestScores $wasScores
    $is = Get-CWBestScores $After['Scores']
    foreach ($name in $is.Keys) {
        $split = $name.Split('|')
        $tail = '（' + (Format-CWScorer $split[0] $split[1]) + '）'
        if (-not $was.Contains($name)) { $parts.Add('CVSS なし → ' + (Format-CWScoreValue $is[$name]) + $tail) }
        elseif ($was[$name] -ne $is[$name]) { $parts.Add('CVSS ' + (Format-CWScoreValue $was[$name]) + ' → ' + (Format-CWScoreValue $is[$name]) + $tail) }
    }
    foreach ($name in $was.Keys) {
        if ($is.Contains($name)) { continue }
        $split = $name.Split('|')
        $parts.Add('CVSS ' + (Format-CWScoreValue $was[$name]) + ' → なし（' + (Format-CWScorer $split[0] $split[1]) + '）')
    }
    $isRatings = $After['Ratings']
    if ($null -ne $isRatings) {
        foreach ($rater in $isRatings.Keys) {
            $old = 'なし'
            if (Test-CWKey $wasRatings ([string]$rater)) { $old = [string]$wasRatings[$rater] }
            if ($old -cne [string]$isRatings[$rater]) { $parts.Add([string]$rater + ' の評価 ' + $old + ' → ' + [string]$isRatings[$rater]) }
        }
    }
    if ($null -ne $wasRatings) {
        foreach ($rater in $wasRatings.Keys) { if (-not (Test-CWKey $isRatings ([string]$rater))) { $parts.Add([string]$rater + ' の評価 ' + [string]$wasRatings[$rater] + ' → なし') } }
    }
    if ($parts.Count -eq 0) { return Format-CWValueList -Ratings $isRatings -Scores $After['Scores'] }
    return ($parts.ToArray() -join '、')
}

function Format-CWRowText {
    # 根拠にした行（5.8）: 「Red Hat の記載: Red Hat Enterprise Linux 8（openssl）は影響あり」。
    # 関係ありの根拠の行には、設定の Except に書ける名前を、そのまま写せる形で添える。
    # 修正版のある行の範囲は、影響のある版ではなく、直した版と勧告なので、「は影響あり」の後に、分けて書く。
    param([Parameter(Mandatory = $true)]$Row)
    $name = [string]$Row['Name']
    $item = [string]$Row['Item']
    $scope = [string]$Row['Scope']
    $fixed = ''
    if ([string]$Row['Fix'] -ceq 'Fixed' -and $item -and $scope) {
        $parts = Get-CWFixParts $Row
        if ($parts.Text -or $parts.Advisory) {
            $fixed = '。直した版: ' + ((@($parts.Text, $parts.Advisory) | Where-Object { $_ }) -join '、')
            $scope = (@($item) + @($scope.Split([char]'、') | Where-Object { $_.StartsWith('impact: ', [StringComparison]::Ordinal) })) -join '、'
        }
    }
    $text = (Get-CWSourceLabel ([string]$Row['Source'])) + ' の記載: '
    if ($name -ceq $script:CWDescriptionRowName) { return $text + $name }
    $shown = $name
    if ($scope) { $shown += '（' + $scope + '）' }
    $text += Get-CWShortText -Text $shown -Length $script:CWDetailLength
    # 範囲の無い行は、製品名と「は」の間を空ける（MySQL Server は影響あり）。
    if (-not $scope) { $text += ' ' }
    $status = [string]$Row['Status']
    if ($script:CWKnownRowStatuses -ccontains $status) { $text += 'は' + $script:CWRowStatusLabels[$status] }
    else { $text += 'は「' + $status + '」' }
    if ($fixed) { return $text + (Get-CWShortText -Text $fixed -Length $script:CWDetailLength) }
    if ($item -and $status -cne 'NotAffected' -and $item -cne $name -and $item -cne $scope) { $text += '。除くときの名前: ' + $item }
    return $text
}

function Format-CWProductLines {
    # 関係ありの製品の行（5.8）。1行目は、製品の名前、関係、その製品の取得元の評価とスコア。
    # 続く行は、根拠にした行。Failed は、その回に取得できなかった取得元。根拠を得た取得元を
    # 取得できなかったときは、どちらも事実なので、確かめた日と、取得できなかったことの両方を書く。
    param(
        [Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)]$Product,
        [AllowEmptyCollection()][string[]]$Failed = @(), [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone, [switch]$NoRows
    )
    $lines = [Collections.Generic.List[string]]::new()
    $relation = '影響あり'
    if ([string]$Product['Fix'] -ceq 'Unsure') { $relation = $script:CWFixLabels['Unsure'] }
    elseif ([string]$Product['Value'] -ceq 'UnderInvestigation') { $relation = '調査中' }
    $missed = $false
    foreach ($source in (Get-CWItems $Product['Sources'])) { if ($Failed -ccontains [string]$source) { $missed = $true } }
    if ($missed -and $Product['Checked']) { $relation += '（' + (Format-CWShownTime -Time $Product['Checked'] -Zone $Zone -Format 'MM/dd') + ' に確認）' }
    $ratings = [ordered]@{}
    if ($Product['Rating']) { $ratings[[string]$Product['Rater']] = [string]$Product['Rating'] }
    $first = $Name + ': ' + $relation + '。' + (Format-CWValueList -Ratings $ratings -Scores $Product['Scores'])
    if ($missed) { $first += '。今回は取得できず' }
    $lines.Add($first)
    # MySQL の接続部品は、同じ行を、使っている版の数だけ持つ。同じ文は、1回だけ書く。
    $written = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $rows = [object[]]@(foreach ($row in (Get-CWItems $Product['Rows'])) { if ($written.Add((Format-CWRowText $row))) { $row } })
    if ($NoRows) {
        if ($rows.Count -gt 0) { $lines.Add('  根拠の ' + $rows.Count + '行は、大きさの上限に収まらないので載せない。収集の PC の判定の記録にある') }
        return , $lines.ToArray()
    }
    $shown = [Math]::Min($rows.Count, $script:CWShownRows)
    $cleared = $false
    for ($i = 0; $i -lt $shown; $i++) {
        $lines.Add('  ' + (Format-CWRowText $rows[$i]))
        if ([string]$rows[$i]['Status'] -ceq 'NotAffected') { $cleared = $true }
    }
    if ($rows.Count -gt $shown) { $lines.Add('  ほか ' + ($rows.Count - $shown) + '行') }
    # 影響なしと言えるのは、載せた行についてだけ。ほかの版やパッケージは不明のまま。
    if ($cleared) { $lines.Add('  記載の無い版とパッケージは未確認') }
    return , $lines.ToArray()
}

function Format-CWShownKeys {
    # 「CVE-2026-1、CVE-2026-2、ほか 3件」。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Keys)
    $parts = [Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt [Math]::Min($Keys.Length, $script:CWShownKeys); $i++) { $parts.Add([string]$Keys[$i]) }
    if ($Keys.Length -gt $parts.Count) { $parts.Add('ほか ' + ($Keys.Length - $parts.Count) + '件') }
    return ($parts.ToArray() -join '、')
}

function Format-CWShownPackages {
    # パッケージの名前か、修正版の名前を、5つまで。残りは数だけ。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Names)
    $parts = [Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt [Math]::Min($Names.Length, $script:CWShownRows); $i++) { $parts.Add((Get-CWShortText -Text $Names[$i] -Length $script:CWFixLength)) }
    if ($Names.Length -gt $parts.Count) { $parts.Add('ほか ' + ($Names.Length - $parts.Count)) }
    return ($parts.ToArray() -join '、')
}

function Format-CWUnfixed {
    # 直っていないパッケージ（5.8）。「kernel、kernel-rt は修正待ち。ipa は直す予定が無い」。無ければ空。
    # Unsure: 影響するかを確かめられないものだけ。
    param([Parameter(Mandatory = $true)]$Product, [switch]$Unsure)
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($kind in @(@('Pending', ' は修正待ち'), @('Unknown', ' は修正版の有無が不明'), @('Unsure', ' は影響するかを確かめられない'), @('NoPlan', ' は直す予定が無い'))) {
        if ($Unsure -and $kind[0] -cne 'Unsure') { continue }
        $names = [string[]]@((Get-CWItems $Product['Unfixed']) | Where-Object { [string]$_['Fix'] -ceq $kind[0] } | ForEach-Object { [string]$_['Item'] })
        if ($names.Length -gt 0) { $parts.Add((Format-CWShownPackages $names) + $kind[1]) }
    }
    return ($parts.ToArray() -join '。')
}

function Format-CWFixLine {
    # 更新できるか（5.8）。見出しのすぐ次に、関係ありの製品ごとに1行で書く。
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)]$Product)
    $pending = [Collections.Generic.List[string]]::new()
    $noPlan = [Collections.Generic.List[string]]::new()
    foreach ($entry in (Get-CWItems $Product['Unfixed'])) { if ([string]$entry['Fix'] -ceq 'Pending') { $pending.Add([string]$entry['Item']) } elseif ([string]$entry['Fix'] -ceq 'NoPlan') { $noPlan.Add([string]$entry['Item']) } }
    $also = ''
    if ($noPlan.Count -gt 0) { $also = '。' + (Format-CWShownPackages $noPlan.ToArray()) + ' は直す予定が無い' }
    # 更新は入っているが、再起動していないので、古いものが動いているかもしれないもの（7.4）。
    $waiting = [Collections.Generic.List[string]]::new()
    $servers = 0
    foreach ($entry in (Get-CWItems $Product['Fixes'])) { if ([int]$entry['Restart'] -gt 0) { if (-not $waiting.Contains([string]$entry['Item'])) { $waiting.Add([string]$entry['Item']) }; $servers = [Math]::Max($servers, [int]$entry['Restart']) } }
    $restart = (Format-CWShownPackages $waiting.ToArray()) + ' は、更新は入っているが、その後に再起動していないので、古いものが動いているおそれがある（サーバー ' + $servers + '台）'
    switch ([string]$Product['Fix']) {
        'Restart' {
            $unfixed = Format-CWUnfixed $Product
            if ($unfixed) { $unfixed = '。' + $unfixed }
            return $Name + ': 再起動が要る。' + $restart + $unfixed
        }
        'Fixed' {
            # 同じパッケージに修正版が2つ以上あれば、いちばん新しいもの（先にあるもの）だけを書く。
            $texts = [Collections.Generic.List[string]]::new()
            $written = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            foreach ($entry in (Get-CWItems $Product['Fixes'])) {
                if ([int]$entry['Restart'] -gt 0 -or -not $written.Add([string]$entry['Item'])) { continue }
                $text = [string]$entry['Text']
                if ($entry['Advisory']) { $text += '（' + [string]$entry['Advisory'] + '）' }
                $texts.Add($text)
            }
            $shown = Format-CWShownPackages $texts.ToArray()
            $unfixed = Format-CWUnfixed $Product
            if ($waiting.Count -gt 0) { $shown += '。' + $restart }
            if ($unfixed) { return $Name + ': 一部だけ更新できる。' + $shown + '。' + $unfixed }
            return $Name + ': 更新できる。' + $shown
        }
        'Pending' { return $Name + ': 修正版がまだ無い（' + (Format-CWShownPackages $pending.ToArray()) + '）。更新では直せない' + $also }
        'NoPlan' { return $Name + ': 直す予定が無い（' + (Format-CWShownPackages $noPlan.ToArray()) + '）。更新では直せない。停止、削除、別の版への入れ替えを検討する' }
        'Unsure' { return $Name + ': ' + $script:CWFixLabels['Unsure'] + '（' + (Format-CWShownPackages ([string[]]@((Get-CWItems $Product['Unfixed']) | ForEach-Object { [string]$_['Item'] }))) + '）' }
    }
    $unsure = Format-CWUnfixed $Product -Unsure
    if ($unsure) { $unsure = '。' + $unsure }
    return $Name + ': 修正版の有無は不明。公開元のページで確かめる' + $unsure
}

function Format-CWMitigationLine {
    # Red Hat の回避策か注意点（5.8）。修正版の無い製品にだけある。記載が無ければ $null。
    param([Parameter(Mandatory = $true)]$Product)
    if (-not $Product['Mitigation']) { return $null }
    $text = Get-CWShortText -Text ([string]$Product['Mitigation']) -Length $script:CWMitigationLength
    if ($script:CWNoMitigation.IsMatch($text)) { return '公開元が示す回避策は無い' }
    return 'Red Hat の回避策か注意点: ' + $text
}

function Format-CWReasonLine {
    # 見出しの下に、何が変わったかを書く行（5.3 の「示すもの」）。無ければ $null。
    param([Parameter(Mandatory = $true)]$Reason, [Parameter(Mandatory = $true)]$Now, [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone)
    $name = [string]$Reason['Name']
    $label = $script:CWReasonLabels[$name]
    $products = Get-CWItems $Reason['Products']
    $parts = [Collections.Generic.List[string]]::new()
    switch ($name) {
        { $_ -ceq 'New' -or $_ -ceq 'FirstSeen' } {
            if (-not $Reason['Published']) { return $null }
            return $label + ': 公開日 ' + (Format-CWShownDate -Time $Reason['Published'] -Zone $Zone)
        }
        { $_ -ceq 'Critical' -or $_ -ceq 'Matched' } { return $label + ': ' + (Format-CWValueChange -Before $Reason['Before'] -After (Get-CWJudgedValues $Now)) }
        'Target' {
            foreach ($product in $products) {
                $entry = $Now['Products'][$product]
                if ([string]$entry['Fix'] -ceq 'Unsure') { $parts.Add($product + ' に影響するかは確かめられない') }
                elseif ([string]$entry['Value'] -ceq 'UnderInvestigation') { $parts.Add((Get-CWSourceLabels $entry['Sources']) + ' が ' + $product + ' への影響を調査中') }
                else { $parts.Add('対象製品に ' + $product + ' が加わった') }
            }
        }
        'Fix' {
            $items = Get-CWItems $Reason['Items']
            for ($i = 0; $i -lt [Math]::Min($items.Length, $script:CWShownRows); $i++) {
                $text = Get-CWShortText -Text ([string]$items[$i]['Text']) -Length $script:CWFixLength
                if ($items[$i]['Advisory']) { $text += '、' + [string]$items[$i]['Advisory'] }
                $parts.Add($text)
            }
            if ($items.Length -gt $parts.Count) { $parts.Add('ほか ' + ($items.Length - $parts.Count)) }
        }
        'Confirmed' { foreach ($product in $products) { $parts.Add($product + ' への影響を ' + (Get-CWSourceLabels $Now['Products'][$product]['Sources']) + ' が確認') } }
        'Score' {
            foreach ($change in (Get-CWItems $Reason['Changes'])) {
                $before = 'なし'; $after = 'なし'
                if ($null -ne $change['Rater']) {
                    if ($change['Before']) { $before = [string]$change['Before'] }
                    if ($change['After']) { $after = [string]$change['After'] }
                    $parts.Add([string]$change['Rater'] + ' の評価 ' + $before + ' → ' + $after)
                }
                else {
                    if ($null -ne $change['Before']) { $before = Format-CWScoreValue $change['Before'] }
                    if ($null -ne $change['After']) { $after = Format-CWScoreValue $change['After'] }
                    $parts.Add('CVSS ' + $before + ' → ' + $after + '（' + (Format-CWScorer $change['Scorer'] $change['Version']) + '）')
                }
            }
            return $label + ': ' + ($parts.ToArray() -join '、')
        }
        'Ended' {
            $before = $Reason['Before']
            if ($before['KevAdded'] -and -not $Now['KevAdded']) { $parts.Add('CISA KEV の掲載が終わった') }
            $done = $false
            $idle = $false
            foreach ($product in $Now['Products'].Keys) { if ([int]$Now['Products'][$product]['Updated'] -gt 0) { $done = $true }; if ($Now['Products'][$product]['Idle']) { $idle = $true } }
            if ((Get-CWItems $Now['Related']).Count -eq 0 -and $idle) { $parts.Add('kernel の部品が、どのサーバーでも動くことが無いと分かった') }
            elseif ((Get-CWItems $Now['Related']).Count -eq 0 -and $done) { $parts.Add('直した版が、もう入っている（更新済み）') }
            elseif ((Get-CWItems $Now['Related']).Count -eq 0) { $parts.Add('関係ありの監視製品が無くなった') }
            elseif ($before['Critical'] -and -not $Now['Critical']) { $parts.Add('重大の条件から外れた（' + (Format-CWValueChange -Before $before -After (Get-CWJudgedValues $Now)) + '）') }
            elseif (-not $before['Critical'] -and -not $before['KevAdded']) { $parts.Add('重要の条件から外れた（' + (Format-CWValueChange -Before $before -After (Get-CWJudgedValues $Now)) + '）') }
            if ($parts.Count -eq 0) { $parts.Add('通知の条件に当たらなくなった') }
        }
        'Corrected' {
            foreach ($product in $products) {
                if ([string]$Now['Products'][$product]['Value'] -ceq 'NotAffected') { $parts.Add($product + ' への影響を訂正（影響なしと明示）') }
                else { $parts.Add($product + ' との関係を示す記載が無くなった') }
            }
            $related = Get-CWItems $Now['Related']
            if ($related.Count -gt 0) { $parts.Add(($related -join '、') + ' は継続') }
        }
        default { return $null }
    }
    if ($parts.Count -eq 0) { return $null }
    return $label + ': ' + ($parts.ToArray() -join '。')
}

function Get-CWRdsLine {
    # MySQL のサーバー本体に、更新先になる RDS の版が無いとき、その理由の1行（5.8）。添えないときは $null。Rds は、
    # @{ Records = CVE -> @{ Versions }（一度も読めていなければ $null）; Failed = 今回は取得できなかったか;
    # Version = 設定の版 }。ページに載っていないことを、直っていないとは書かない（7.1）。
    param([Parameter(Mandatory = $true)]$Product, [AllowNull()]$Rds)
    if ($null -eq $Rds) { return $null }
    $server = $false
    foreach ($entry in (Get-CWItems $Product['Unfixed'])) { if ([string]$entry['Item'] -ceq 'MySQL Server') { $server = $true } }
    if (-not $server) { return $null }
    if ($null -eq $Rds['Records']) { return 'RDS で直った版: AWS のページを読めていないので、分からない' }
    $tail = ''
    if ($Rds['Failed']) { $tail = '。今回は取得できず。前に読めた内容' }
    $series = (ConvertTo-CWMySqlVersion ([string]$Rds['Version'])).Numbers[0..1] -join '.'
    return 'RDS で直った版（' + $series + ' 系）: AWS の一覧に、まだ無い。ふつうのマイナーバージョン（8.4.13 など）で直ったものは、一覧に載らない' + $tail
}

function Get-CWUnsureLines {
    # 影響するかを確かめられないものの、その理由（5.8、7.1）。MySQL では1つごとに1行。版を書いたソフトでは、理由がどれも同じなので、1行だけ。
    param([Parameter(Mandatory = $true)]$Product)
    $lines = [Collections.Generic.List[string]]::new()
    foreach ($entry in (Get-CWItems $Product['Unfixed'])) {
        if ([string]$entry['Fix'] -cne 'Unsure') { continue }
        if ([string]$Product['Kind'] -ceq 'Software') { $lines.Add('NVD の記載だけでは、設定の版に影響するかを決められない（この版の系列が書いてないか「不明」と書いてあるか、別の製品についての記載か、版の範囲を比べられない）'); break }
        $item = [string]$entry['Item']
        if ($item -cmatch '^MySQL Server ([0-9.]+) 系$') { $lines.Add('Oracle は、サポートの終わった ' + $Matches[1] + ' 系に影響するかを、勧告に書いていない。AWS が ' + $Matches[1] + ' 系で直せば、もう一度知らせる') }
        else { $lines.Add('Oracle は、' + $item + ' より新しい版だけを、勧告に書いている。' + $item.Split(' ')[-1] + ' に影響しないとは限らない') }
    }
    return , $lines.ToArray()
}

function Get-CWLinkText {
    # 記録を持つ取得元ごとの、その記録へのリンク。決まった形の URL で作る（5.8）。
    param([Parameter(Mandatory = $true)][string]$Key, [AllowNull()]$Links)
    $isCve = $Key -cmatch '^CVE-[0-9]{4}-[0-9]{4,}$'
    $parts = [Collections.Generic.List[string]]::new()
    if ($null -eq $Links) { return '' }
    foreach ($source in $script:CWLinkOrder) {
        if (-not (Test-CWKey $Links $source)) { continue }
        $url = $null
        $given = [string]$Links[$source]
        switch ($source) {
            'NVD' { if ($isCve) { $url = 'https://nvd.nist.gov/vuln/detail/' + $Key } }
            'CISAKEV' { if ($isCve) { $url = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=' + $Key } }
            'RedHat' { if ($isCve) { $url = 'https://access.redhat.com/security/cve/' + $Key.ToLowerInvariant() } }
            'AmazonLinux2023' { if ($given -cmatch '^https://alas\.aws\.amazon\.com/[A-Za-z0-9/._-]+$') { $url = $given } }
            'AmazonLinuxVEX' { if ($isCve) { $url = 'https://explore.alas.aws.amazon.com/' + $Key + '.html' } }
            'OracleMySQL' { if ($given -cmatch '^https://www\.oracle\.com/[A-Za-z0-9/._-]+$') { $url = $given } }
        }
        if ($url) { $parts.Add('[' + (Get-CWSourceLabel $source) + '](' + $url + ')') }
    }
    return ($parts.ToArray() -join ' ')
}

function New-CWCardLine {
    # そのまま表示する1行: TextRun を1つ持つ RichTextBlock。Markdown を解釈しない。
    param([AllowEmptyString()][string]$Text, [switch]$Bold, [switch]$Subtle, [string]$Color, [string]$Size, [switch]$Separator)
    $run = [ordered]@{ type = 'TextRun'; text = $Text }
    if ($Bold) { $run.weight = 'Bolder' }
    if ($Subtle) { $run.isSubtle = $true }
    if ($Color) { $run.color = $Color }
    if ($Size) { $run.size = $Size }
    $block = [ordered]@{ type = 'RichTextBlock'; inlines = @($run) }
    if ($Separator) { $block.separator = $true; $block.spacing = 'Medium' }
    return $block
}

function New-CWCardLinks([string]$Markdown) { return [ordered]@{ type = 'TextBlock'; text = $Markdown; wrap = $true } }

function New-CWTeamsMessage {
    # Id と Kind のメッセージ。Body を Adaptive Card に入れる。
    param([Parameter(Mandatory = $true)][string]$Id, [Parameter(Mandatory = $true)][string]$Kind, [Parameter(Mandatory = $true)][object[]]$Body)
    $card = [ordered]@{
        '$schema' = 'http://adaptivecards.io/schemas/adaptive-card.json'
        type = 'AdaptiveCard'; version = '1.4'; body = $Body; msteams = [ordered]@{ width = 'Full' }
    }
    $message = [ordered]@{ type = 'message'; attachments = @([ordered]@{ contentType = 'application/vnd.microsoft.card.adaptive'; contentUrl = $null; content = $card }) }
    $text = ConvertTo-CWJson $message
    return [ordered]@{ Id = $Id; Kind = $Kind; Text = $text; Bytes = [Text.Encoding]::UTF8.GetByteCount($text) }
}

function New-CWFooter {
    param([Parameter(Mandatory = $true)][string]$RunId, [Parameter(Mandatory = $true)][string]$Id, [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone)
    return New-CWCardLine -Text ((Format-CWShownTime -Time $RunId -Zone $Zone) + ' の収集 ・ ' + $Id) -Subtle -Separator
}

function New-CWEventMessage {
    # すぐに知らせる出来事（5.8）。1つの CVE に1通。Failed は、その回に取得できなかった取得元。Collection は、収集の
    # 実行ID（フッターの時刻）。上限を超えるメッセージは、説明文を、次に根拠の行を載せない。
    param(
        [Parameter(Mandatory = $true)]$Event, [AllowEmptyCollection()][string[]]$Failed = @(), [AllowNull()]$Rds,
        [string]$Collection, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local
    )
    $now = $Event.Now
    if (-not $Collection) { $Collection = [string]$Event.RunId }
    $labels = [Collections.Generic.List[string]]::new()
    foreach ($reason in (Get-CWItems $Event.Reasons)) { $labels.Add($script:CWReasonLabels[[string]$reason['Name']]) }
    foreach ($detail in @('All', 'NoDescription', 'NoRows')) {
        $body = [Collections.Generic.List[object]]::new()
        $color = 'Attention'
        if ([string]$Event.Kind -ceq 'Ended') { $color = $null }
        $body.Add((New-CWCardLine -Text (($labels.ToArray() -join '・') + '  ' + $Event.Key) -Bold -Size 'Large' -Color $color))
        foreach ($name in (Get-CWItems $now['Related'])) { $body.Add((New-CWCardLine -Text (Format-CWFixLine -Name $name -Product $now['Products'][$name]) -Bold)) }
        foreach ($reason in (Get-CWItems $Event.Reasons)) {
            $line = Format-CWReasonLine -Reason $reason -Now $now -Zone $Zone
            if ($line) { $body.Add((New-CWCardLine -Text $line)) }
        }
        $told = Get-CWItems $Event['Told']
        if ($told.Length -gt 0) { $body.Add((New-CWCardLine -Text ('前に知らせた CVE: ' + (Format-CWShownKeys $told)))) }
        foreach ($name in (Get-CWItems $now['Related'])) {
            foreach ($line in (Format-CWProductLines -Name $name -Product $now['Products'][$name] -Failed $Failed -Zone $Zone -NoRows:($detail -ceq 'NoRows'))) { $body.Add((New-CWCardLine -Text $line)) }
            $line = Format-CWMitigationLine $now['Products'][$name]
            if ($line) { $body.Add((New-CWCardLine -Text $line)) }
            $line = Get-CWRdsLine -Product $now['Products'][$name] -Rds $Rds
            if ($line) { $body.Add((New-CWCardLine -Text $line)) }
            foreach ($line in (Get-CWUnsureLines $now['Products'][$name])) { $body.Add((New-CWCardLine -Text $line)) }
        }
        if ($now['KevAdded']) {
            $line = 'CISA KEV 掲載 ' + (Format-CWShownDate -Time $now['KevAdded'] -Zone $Zone)
            if ($now['KevName']) { $line += '（KEV の記載: ' + (Get-CWShortText -Text $now['KevName'] -Length $script:CWDetailLength) + '）' }
            $body.Add((New-CWCardLine -Text $line))
        }
        if ($detail -ceq 'All' -and $now['Description']) { $body.Add((New-CWCardLine -Text (Get-CWShortText -Text $now['Description'] -Length $script:CWDescriptionLength) -Subtle)) }
        switch ([string]$Event['ReviewWas']) {
            'Done' { $body.Add((New-CWCardLine -Text '確認済みから未確認に戻した。前のメモは画面で見られる')) }
            'InProgress' { $body.Add((New-CWCardLine -Text '確認中から未確認に戻した。前のメモは画面で見られる')) }
        }
        $links = Get-CWLinkText -Key $Event.Key -Links $now['Links']
        if ($links) { $body.Add((New-CWCardLinks $links)) }
        $body.Add((New-CWFooter -RunId $Collection -Id $Event.Id -Zone $Zone))
        $message = New-CWTeamsMessage -Id $Event.Id -Kind 'Event' -Body $body.ToArray()
        if ($message.Bytes -le $script:CWTeamsLimitBytes) { return $message }
    }
    throw ($Event.Id + ' のメッセージは、説明文と根拠の行を除いても ' + $script:CWTeamsLimitBytes + ' バイトを超えます。')
}

function Format-CWUrgentCounts {
    # すぐに知らせるものの件数。「20件（KEV 12件、重大 8件）」。KEV に載っているものは、評価にかかわらず KEV に数える。
    param([Parameter(Mandatory = $true)][int]$Count, [Parameter(Mandatory = $true)][int]$Kev)
    return ([string]$Count + '件（KEV ' + $Kev + '件、重大 ' + ($Count - $Kev) + '件）')
}

function Format-CWStartCounts {
    # 「40件（KEV 12件、重大 8件、重要 20件）」。
    param([Parameter(Mandatory = $true)]$Start)
    $count = [int]$Start['Count']
    $kev = [int]$Start['KevCount']
    $important = [int]$Start['ImportantCount']
    return ([string]$count + '件（KEV ' + $kev + '件、重大 ' + ($count - $kev - $important) + '件、重要 ' + $important + '件）')
}

function Format-CWRowNames {
    # 1件1行に載せる行の名前。5つまで。残りは数だけ。
    param([AllowNull()]$Names)
    $list = Get-CWItems $Names
    $parts = [Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt [Math]::Min($list.Length, $script:CWShownRows); $i++) { $parts.Add((Get-CWShortText -Text ([string]$list[$i]) -Length $script:CWToastDetailLength)) }
    if ($list.Length -gt $parts.Count) { $parts.Add('ほか ' + ($list.Length - $parts.Count)) }
    return ($parts.ToArray() -join '、')
}

function New-CWSplitMessages {
    # 1通に収まらない知らせを、何通かに分ける（5.8）。First = 1通目だけに書く行。Head と Lines = 続けて書く行（1行は、
    # 上限よりずっと短い）。Lines の前に、区切りの線を入れる。Name と Tail は、見出しの前と後。2通目からの見出しには、Tail を書かない。
    # 2通目からの ID は、Id の後に -2、-3 と続ける。
    param(
        [Parameter(Mandatory = $true)][string]$Id, [Parameter(Mandatory = $true)][string]$Kind, [Parameter(Mandatory = $true)][string]$Name, [AllowEmptyString()][string]$Tail = '', [string]$Color = '',
        [AllowEmptyCollection()][string[]]$First = @(), [AllowEmptyCollection()][string[]]$Head = @(), [AllowEmptyCollection()][string[]]$Lines = @(), [Parameter(Mandatory = $true)][string]$RunId, [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone
    )
    $build = {
        param([string]$Part, [int]$Number, [AllowEmptyCollection()][string[]]$Shown, [int]$From)
        $body = [Collections.Generic.List[object]]::new()
        $text = $Name + $Part
        if ($Number -eq 1 -and $Tail) { $text += '  ' + $Tail }
        $body.Add((New-CWCardLine -Text $text -Bold -Size 'Large' -Color $Color))
        if ($Number -eq 1) { foreach ($line in $First) { $body.Add((New-CWCardLine -Text $line)) } }
        for ($i = 0; $i -lt $Shown.Length; $i++) { $body.Add((New-CWCardLine -Text $Shown[$i] -Separator:(($From + $i) -eq $Head.Length -or ($i -eq 0 -and $Number -gt 1)))) }
        $own = $Id
        if ($Number -gt 1) { $own += '-' + $Number }
        $body.Add((New-CWFooter -RunId $RunId -Id $own -Zone $Zone))
        return New-CWTeamsMessage -Id $own -Kind $Kind -Body $body.ToArray()
    }
    # 行ごとの大きさを足して、分ける。見出しの数字と区切りの分は、多めに見ておく。
    $parts = [Collections.Generic.List[object]]::new()
    $current = [Collections.Generic.List[string]]::new()
    $used = (& $build '（000/000通目）' 1 @() 0).Bytes + 100
    $rest = (& $build '（000/000通目）' 2 @() 0).Bytes + 100
    foreach ($line in ($Head + $Lines)) {
        $size = [Text.Encoding]::UTF8.GetByteCount((ConvertTo-CWJson (New-CWCardLine -Text $line))) + 1
        if ($used + $size -gt $script:CWTeamsLimitBytes) {
            $parts.Add($current.ToArray())
            $current.Clear()
            $used = $rest
        }
        $current.Add($line)
        $used += $size
    }
    $parts.Add($current.ToArray())
    $messages = [Collections.Generic.List[object]]::new()
    $from = 0
    for ($i = 1; $i -le $parts.Count; $i++) {
        $part = ''
        if ($parts.Count -gt 1) { $part = '（' + $i + '/' + $parts.Count + '通目）' }
        $message = & $build $part $i $parts[$i - 1] $from
        $from += $parts[$i - 1].Length
        if ($message.Bytes -gt $script:CWTeamsLimitBytes) { throw ($message.Id + ' のメッセージが、' + $script:CWTeamsLimitBytes + ' バイトに収まりません。') }
        $messages.Add($message)
    }
    return , $messages.ToArray()
}

function Get-CWItemPackages {
    # 監視の開始の1件を、監視製品とパッケージの組に分ける（5.8）。すぐに知らせるものは、関係ありの製品のすべて。
    # 重要なものは、その製品だけで見て、条件に当たる製品だけ。
    # 返すもの: @{ Product; Package; Fix; Entry = Item の、その製品の値 } の一覧。
    param([Parameter(Mandatory = $true)]$Item)
    $list = [Collections.Generic.List[object]]::new()
    foreach ($name in $Item['Products'].Keys) {
        $product = $Item['Products'][$name]
        if ([string]$Item['Level'] -cne 'Critical' -and -not $product['Problem']) { continue }
        $states = @{}
        foreach ($entry in (Get-CWItems $product['Unfixed'])) { $states[[string]$entry['Item']] = [string]$entry['Fix'] }
        $waiting = @{}
        foreach ($entry in (Get-CWItems $product['Fixes'])) { $waiting[[string]$entry['Item']] = [int]$entry['Restart'] -gt 0 -and $waiting[[string]$entry['Item']] -ne $false }
        foreach ($package in (Get-CWItems $product['Names'])) {
            $fix = 'Fixed'
            if ($waiting[[string]$package] -eq $true) { $fix = 'Restart' }
            if ($states.ContainsKey([string]$package)) { $fix = $states[[string]$package] }
            $list.Add([ordered]@{ Product = [string]$name; Package = [string]$package; Fix = $fix; Entry = $product })
        }
    }
    return , $list.ToArray()
}

function Get-CWPackageGroups {
    # 監視の開始の件（Items。スコアの高い順）を、パッケージごとにまとめる。並びは、悪用を確認済みのもの、公開元の評価が Critical のもの、いちばん
    # 高いスコア、件数の順。同じパッケージの中は、更新できる、再起動が要る、不明、確かめられない、修正待ち、予定なしの順。
    # 返すもの: @{ Order; Product; Package; Fix; Top = いちばん高いスコア（無ければ $null）; Rater = 評価を Critical とした公開元（無ければ空）; Rated = その件数;
    # Kev、Keys = CVE の一覧 } の一覧。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Items)
    $packages = [ordered]@{}
    $groups = [ordered]@{}
    foreach ($item in $Items) {
        foreach ($part in (Get-CWItemPackages $item)) {
            $name = $part.Package + '|' + $part.Product
            if (-not $packages.Contains($name)) { $packages[$name] = @{ Kev = 0; Rated = 0; Top = [decimal]0; Count = 0 } }
            $own = $packages[$name]
            $own.Count++
            if ($item['KevAdded']) { $own.Kev = 1 }
            $score = $part.Entry['MaxScore']
            if ($null -ne $score -and [decimal]$score -gt $own.Top) { $own.Top = [decimal]$score }
            $rated = [string]$part.Entry['Rating'] -ceq 'Critical'
            if ($rated) { $own.Rated = 1 }
            $id = $name + '|' + $part.Fix
            if (-not $groups.Contains($id)) { $groups[$id] = [ordered]@{ Order = $name; Product = $part.Product; Package = $part.Package; Fix = $part.Fix; Top = $null; Rater = ''; Rated = 0; Kev = [Collections.Generic.List[string]]::new(); Keys = [Collections.Generic.List[string]]::new() } }
            $group = $groups[$id]
            if ($null -ne $score -and ($null -eq $group.Top -or [decimal]$score -gt $group.Top)) { $group.Top = [decimal]$score }
            if ($rated) { $group.Rater = [string]$part.Entry['Rater']; $group.Rated++ }
            if ($item['KevAdded']) { $group.Kev.Add([string]$item['Key']) } else { $group.Keys.Add([string]$item['Key']) }
        }
    }
    $places = @{ Fixed = 0; Restart = 1; Unknown = 2; Unsure = 3; Pending = 4; NoPlan = 5 }
    foreach ($group in $groups.Values) {
        $own = $packages[$group.Order]
        $group.Order = [string]::Format($script:CWShownInvariant, '{0}|{1}|{2:000.0}|{3:0000000}|{4}|{5}', (1 - $own.Kev), (1 - [Math]::Max($own.Rated, $own.Kev)), (100 - $own.Top), (9999999 - $own.Count), $group.Order, $places[$group.Fix])
    }
    return , (Get-CWOrdered ([object[]]@($groups.Values)))
}

function Get-CWPackageLines {
    # パッケージごとの行（5.8）。CVE が多ければ、「（続き）」の行に続ける。CVE は省かない。CVE がすべて同じ
    # パッケージは、1行にまとめて、名前を並べる。1つの勧告が、多くのパッケージを直すことがあるため。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Groups)
    $lines = [Collections.Generic.List[string]]::new()
    $names = @{}
    $texts = [Collections.Generic.List[string]]::new()
    foreach ($group in $Groups) {
        $text = $group.Product + '|' + $group.Fix + '|' + ($group.Kev.ToArray() -join ' ') + '|' + ($group.Keys.ToArray() -join ' ')
        $texts.Add($text)
        if (-not $names.ContainsKey($text)) { $names[$text] = [Collections.Generic.List[string]]::new() }
        $names[$text].Add((Get-CWShortText -Text $group.Package -Length $script:CWFixLength))
    }
    for ($i = 0; $i -lt $Groups.Length; $i++) {
        $group = $Groups[$i]
        if ($null -eq $names[$texts[$i]]) { continue }
        $name = ($names[$texts[$i]].ToArray() -join '、') + '（' + $group.Product + '）  ' + $script:CWFixLabels[$group.Fix]
        $head = $name + '・' + ($group.Kev.Count + $group.Keys.Count) + '件'
        if ($null -ne $group.Top) { $head += '・最高 ' + (Format-CWScoreValue $group.Top) }
        if ($group.Rated -gt 0) { $head += '・' + $group.Rater + ' の評価 Critical ' + $group.Rated + '件' }
        $count = 0
        foreach ($part in @(@('悪用確認済み: ', $group.Kev), @('', $group.Keys))) {
            if ($part[1].Count -eq 0) { continue }
            if ($count -eq 0 -and $part[0]) { $head += '。' + $part[0] } elseif ($count -eq 0) { $head += ': ' } elseif ($count % $script:CWLineKeys -ne 0) { $head += '。ほか: ' }
            $first = $true
            foreach ($key in $part[1]) {
                if ($count -gt 0 -and $count % $script:CWLineKeys -eq 0) { $lines.Add($head); $head = $name + '（続き）: ' + $part[0]; $first = $true }
                if (-not $first) { $head += '、' }
                $head += $key
                $first = $false
                $count++
            }
        }
        $lines.Add($head)
        $names[$texts[$i]] = $null
    }
    return , $lines.ToArray()
}

function ConvertTo-CWStartCsv {
    # 監視の開始で数えたもののすべて（5.8）。1行は、CVE（か勧告）と、監視製品と、パッケージの組。
    param([Parameter(Mandatory = $true)]$Start)
    $text = [Text.StringBuilder]::new()
    $write = {
        param([object[]]$Values)
        for ($i = 0; $i -lt $Values.Length; $i++) {
            $value = [string]$Values[$i]
            # 取得元から来た文が、表計算ソフトで式として動かないようにする。
            if ($value -cmatch '^[=+\-@\t\r]') { $value = "'" + $value }
            if ($i -gt 0) { [void]$text.Append(',') }
            [void]$text.Append('"').Append($value.Replace('"', '""')).Append('"')
        }
        [void]$text.Append("`r`n")
    }
    & $write @('区分', 'CVE か勧告', '監視製品', 'パッケージ', '更新できるか', '修正版', '勧告', 'いちばん高いスコア', '公開元の評価', '悪用の確認')
    foreach ($item in (Get-CWItems $Start['Items'])) {
        $kind = '定期報告に載せる'
        if ([string]$item['Level'] -ceq 'Critical') { $kind = 'すぐに知らせる' }
        $kev = ''
        if ($item['KevAdded']) { $kev = '確認済み（KEV ' + [string]$item['KevAdded'] + '）' }
        foreach ($part in (Get-CWItemPackages $item)) {
            $versions = [Collections.Generic.List[string]]::new()
            $advisories = [Collections.Generic.List[string]]::new()
            foreach ($fix in (Get-CWItems $part.Entry['Fixes'])) {
                if ([string]$fix['Item'] -cne $part.Package) { continue }
                if ([string]$fix['Text'] -cne $part.Package) { $versions.Add([string]$fix['Text']) }
                if ($fix['Advisory']) { $advisories.Add([string]$fix['Advisory']) }
            }
            $score = ''
            if ($null -ne $part.Entry['MaxScore']) { $score = Format-CWScoreValue $part.Entry['MaxScore'] }
            & $write @($kind, $item['Key'], $part.Product, $part.Package, $script:CWFixLabels[$part.Fix], ($versions.ToArray() -join ' '), ($advisories.ToArray() -join ' '), $score, $part.Entry['Rating'], $kev)
        }
    }
    return $text.ToString()
}

function Get-CWStartItemLine {
    # 定期報告と Windows 通知の1件（5.8）: CVE、関係ありの製品と行の名前、いちばん高いスコア、悪用の確認、更新できるか。
    # Label は、CVE の後に書く、出来事の理由。
    param([Parameter(Mandatory = $true)]$Item, [string]$Label)
    $names = [Collections.Generic.List[string]]::new()
    $rating = $null
    foreach ($name in $Item['Products'].Keys) {
        $product = $Item['Products'][$name]
        $rows = Format-CWRowNames $product['Names']
        $shown = $name
        if ($rows) { $shown += '（' + $rows + '）' }
        if ([string]$product['Value'] -ceq 'UnderInvestigation' -and [string]$product['Fix'] -cne 'Unsure') { $shown += 'を調査中' }
        $names.Add($shown)
        if ($product['Rating'] -and ($null -eq $rating -or [int]$script:CWRatingRanks[[string]$product['Rating']] -gt [int]$script:CWRatingRanks[[string]$rating['Level']])) {
            $rating = [ordered]@{ Rater = [string]$product['Rater']; Level = [string]$product['Rating'] }
        }
    }
    $parts = [Collections.Generic.List[string]]::new()
    $parts.Add(($names.ToArray() -join '、'))
    if ($null -ne $Item['MaxScore']) { $parts.Add('CVSS ' + (Format-CWScoreValue $Item['MaxScore'])) }
    # 評価が Critical なら、スコアがあっても書く。低いスコアだけでは、すぐに知らせる理由が分からないため。
    if ($null -ne $rating -and ($null -eq $Item['MaxScore'] -or $rating.Level -ceq 'Critical')) { $parts.Add($rating.Rater + ' の評価 ' + $rating.Level) }
    if ($Item['KevAdded']) { $parts.Add('KEV') }
    # 更新できるか。製品で違うときは、製品ごとに書く。
    $fixes = [Collections.Generic.List[string]]::new()
    $each = [Collections.Generic.List[string]]::new()
    foreach ($name in $Item['Products'].Keys) {
        $fix = $script:CWFixLabels[[string]$Item['Products'][$name]['Fix']]
        $unfixed = Format-CWUnfixed $Item['Products'][$name]
        if ($unfixed -and [string]$Item['Products'][$name]['Fix'] -ceq 'Fixed') { $fix = '一部だけ更新できる（' + $unfixed + '）' }
        elseif ($unfixed -and [string]$Item['Products'][$name]['Fix'] -ceq 'Restart') { $fix += '（' + $unfixed + '）' }
        elseif ([string]$Item['Products'][$name]['Fix'] -ceq 'Unknown') { $unsure = Format-CWUnfixed $Item['Products'][$name] -Unsure; if ($unsure) { $fix += '（' + $unsure + '）' } }
        if (-not $fixes.Contains($fix)) { $fixes.Add($fix) }
        $each.Add($name + ' は' + $fix)
    }
    if ($fixes.Count -eq 1) { $parts.Add($fixes[0]) } else { $parts.Add(($each.ToArray() -join '、')) }
    $head = [string]$Item['Key'] + '  '
    if ($Label) { $head += $Label + '  ' }
    return $head + ($parts.ToArray() -join '・')
}

function Format-CWCountedNames {
    # 「kernel 120、webkit2gtk3 40、ほか 200種類」。
    param([AllowNull()]$Names, [int]$More)
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($entry in (Get-CWItems $Names)) { $parts.Add((Get-CWShortText -Text ([string]$entry['Name']) -Length $script:CWToastDetailLength) + ' ' + [int]$entry['Count']) }
    if ($More -gt 0) { $parts.Add('ほか ' + $More + '種類') }
    return ($parts.ToArray() -join '、')
}

function Format-CWLimitedNames {
    # 名前を10個まで並べ、残りは数だけを書く。
    param([AllowEmptyCollection()][object[]]$Names = @())
    $shown = [Collections.Generic.List[string]]::new()
    foreach ($name in $Names) { if ($shown.Count -lt $script:CWStartNames) { $shown.Add([string]$name) } }
    $text = $shown.ToArray() -join '、'
    if ($Names.Count -gt $shown.Count) { $text += ' ほか' + ($Names.Count - $shown.Count) + '個' }
    return $text
}

function Format-CWListLine {
    # サーバーの一覧で絞る製品の1行（5.5、5.7）。Lists は、設定に Servers を書いた製品ごとの
    # @{ Product; Servers = 台数; Taken = いちばん古い一覧の時刻（使える一覧が無ければ $null）; Unknown = kernel の部品を調べられなかった
    # サーバーと理由; Strange = 部品の表に無い kernel の部品が動くサーバーと、部品の名前 }（7.4 の「kernel の部品」）。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Lists, [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone)
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($entry in $Lists) {
        $name = [string]$entry['Product']
        if (-not $entry['Taken']) { $parts.Add($name + ' は、使える一覧が無いので、すべてのパッケージが対象'); continue }
        $parts.Add($name + ' は ' + (ConvertTo-CWShownTime -Time $entry['Taken'] -Zone $Zone).ToString('yyyy-MM-dd', $script:CWShownInvariant) + ' の時点（' + [int]$entry['Servers'] + '台）。入っているパッケージだけが対象')
        $unknown = Get-CWItems $entry['Unknown']
        $strange = Get-CWItems $entry['Strange']
        if ($unknown.Length -gt 0) { $parts.Add($name + ' の kernel は、部品を調べられていないので、すべてが対象（' + (Format-CWLimitedNames $unknown) + '）') }
        elseif ($strange.Length -gt 0) { $parts.Add($name + ' の kernel で、部品の表に無い部品が動く（' + (Format-CWLimitedNames $strange) + '）。サーバーに無い部品も、対象に含めている。表を作り直す（docs\server-list.md の「kernel の部品」）') }
    }
    return ('サーバーの一覧: ' + ($parts.ToArray() -join '。'))
}

function Get-CWStartScopeLines {
    # 監視の開始の、確かめた範囲と確かめていない範囲（5.5）。Coverage: 使う取得元ごとに1つ。
    # @{ Source; Read = 最後まで取れたことがあるか; FailedSince = 取得できない間が始まった判定の回（今回取れていれば $null）; Unread = 続いている読めない記録の数;
    #    Since = NVD のとき、@{ Name; Since; Versioned = 設定に版を書いたか } の一覧; Pending = NVD がまだ確かめていない名前 }。
    # Counts: @{ Products; Software }（監視製品の数）。
    param([AllowEmptyCollection()][object[]]$Coverage = @(), [AllowNull()]$Counts, [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone)
    $checked = [Collections.Generic.List[string]]::new()
    $unchecked = [Collections.Generic.List[string]]::new()
    $whole = [Collections.Generic.List[string]]::new()
    foreach ($entry in $Coverage) {
        $label = Get-CWSourceLabel ([string]$entry['Source'])
        $since = Get-CWItems $entry['Since']
        $pending = Get-CWItems $entry['Pending']
        # 前に取れた内容で判定した取得元。それより後の変更は入っていないので、「全件」とは書かない。
        $stale = ''
        if ($entry['Read'] -and $entry['FailedSince']) { $stale = ' は ' + (Format-CWShownTime -Time $entry['FailedSince'] -Zone $Zone) + ' から取得できず（前に取れた内容を使った）' }
        if ([string]$entry['Source'] -ceq 'NVD') {
            # 版を書いたソフトは、すべての年を確かめている。最近のものに限るのは、版で決められないものだけ（7.1）。
            $all = [string[]]@(foreach ($item in $since) { if ($item['Versioned']) { [string]$item['Name'] } })
            if ($all.Length -gt 0) { $checked.Add($label + ' はすべての年（' + ($all -join '、') + '）') }
            # 名前ごとに、最近のものの始めが違うことがある。同じ日のものをまとめる。
            foreach ($versioned in @($false, $true)) {
                $byDate = [ordered]@{}
                foreach ($item in $since) {
                    if ([bool]$item['Versioned'] -ne $versioned) { continue }
                    $date = Format-CWShownDate -Time $item['Since'] -Zone $Zone
                    if (-not $byDate.Contains($date)) { $byDate[$date] = [Collections.Generic.List[string]]::new() }
                    $byDate[$date].Add([string]$item['Name'])
                }
                foreach ($date in $byDate.Keys) {
                    $names = '（' + ($byDate[$date].ToArray() -join '、') + '）'
                    if ($versioned) { $unchecked.Add($label + ' の ' + $date + ' より前の変更のうち、版で決められないもの' + $names); continue }
                    $checked.Add($label + ' は ' + $date + ' 以降の変更だけ' + $names)
                    $unchecked.Add($label + ' の ' + $date + ' より前の変更' + $names)
                }
            }
            if ($pending.Count -gt 0) { $unchecked.Add($label + ' は、' + ($pending -join '、') + ' をまだ確かめていない') }
            if ($stale) { $unchecked.Add($label + $stale) }
        }
        elseif (-not $entry['Read']) { $unchecked.Add($label + ' は取得できず') }
        elseif ($entry['FailedSince']) { $unchecked.Add($label + $stale) }
        # AWS のページは、直った CVE のすべてを載せてはいないので、「全件」とは書かない（7.1）。
        elseif ([string]$entry['Source'] -ceq 'RdsMySQL') { $checked.Add($label + ' は AWS のページにある分') }
        else { $whole.Add($label) }
        if ($entry['Unread'] -and [int]$entry['Unread'] -gt 0) { $unchecked.Add($label + ' の読めない記録 ' + [int]$entry['Unread'] + '件') }
    }
    if ($whole.Count -gt 0) { $checked.Insert(0, ($whole.ToArray() -join '、') + ' は全件') }
    $checkedText = 'なし'
    if ($checked.Count -gt 0) { $checkedText = $checked.ToArray() -join '。' }
    if ($null -ne $Counts) { $checkedText += '。監視製品は、基本の製品 ' + [int]$Counts['Products'] + '、個別に入れたソフト ' + [int]$Counts['Software'] }
    $uncheckedText = 'なし'
    if ($unchecked.Count -gt 0) { $uncheckedText = $unchecked.ToArray() -join '。' }
    return , @(('確かめた範囲: ' + $checkedText), ('確かめていない範囲: ' + $uncheckedText))
}

function Get-CWStartBreakdownLine {
    # 監視を始めた製品の内訳の1行（5.5）。設定の Except に書く名前を、ここから選べる。
    # Covered: NVD が確かめている名前（Coverage の Since にある名前）。
    param([Parameter(Mandatory = $true)]$Entry, [AllowEmptyCollection()][string[]]$Covered = @())
    $name = [string]$Entry['Product']
    $names = Format-CWCountedNames -Names $Entry['Names'] -More ([int]$Entry['More'])
    if ($null -ne $Entry['Matched']) {
        $byNvd = $Covered -ccontains $name
        if ([int]$Entry['Matched'] -eq 0) {
            if ($byNvd) { return $name + ': NVD と KEV に、この名前に当たるものは無かった。名前の書き方が違うかもしれない' }
            return $name + ': KEV に、この名前に当たるものは無かった。NVD は、まだ確かめていない'
        }
        $where = 'KEV'
        if ($byNvd) { $where = 'NVD と KEV' }
        $shown = $name + ': ' + $where + ' で当たった CVE ' + (Format-CWCount $Entry['Matched']) + '件'
        $told = '通知の条件に当たったもの ' + (Format-CWCount $Entry['Problems']) + '件'
        $tail = '。当たった製品名: ' + $names
        if ($null -eq $Entry['Compared']) {
            # 版を書いていないソフトは、NVD のすべての年に名前を当て、最近のものだけを知らせる（7.1）。
            if ($byNvd) { $told += '（版を書いていないので、直近2か月に変更されたものと、KEV に載っているものだけ）' }
            return $shown + '。' + $told + $tail
        }
        if ([int]$Entry['Compared'] -eq 0) { return $shown + '。版と比べられたものは無かった。名前を、公開元が書く製品名に合わせる。' + $told + $tail }
        return $shown + 'のうち、版と比べられたもの ' + (Format-CWCount $Entry['Compared']) + '件。' + $told + $tail
    }
    if ([int]$Entry['Problems'] -eq 0) { return $name + ': 通知の条件に当たるものは無かった' }
    return $name + ': 通知の条件に当たった ' + [int]$Entry['Problems'] + '件。行の名前: ' + $names
}

function Get-CWStartScopeText {
    # 見出しに書く、広がった範囲（5.5）。
    param([Parameter(Mandatory = $true)]$Start)
    if ($Start['First']) { return '初めての収集で ' }
    $scopes = [Collections.Generic.List[string]]::new()
    $products = Get-CWItems $Start['Products']
    if ($products.Count -gt 0) { $scopes.Add(($products -join '、') + ' の監視を始めた') }
    elseif ((Get-CWItems $Start['Sources']).Count -gt 0) { $scopes.Add((Get-CWSourceLabels $Start['Sources']) + ' の監視を始めた') }
    $widened = Get-CWItems $Start['Widened']
    if ($widened.Count -gt 0) { $scopes.Add(($widened -join '、') + ' の通知の範囲を、重要までに広げた') }
    foreach ($entry in (Get-CWItems $Start['Excepts'])) { $scopes.Add([string]$entry['Product'] + ' の Except から ' + ((Get-CWItems $entry['Names']) -join '、') + ' を外した') }
    foreach ($entry in (Get-CWItems $Start['Versions'])) {
        $part = [string]$entry['Part']
        if ($part -and -not $entry['From']) { $scopes.Add([string]$entry['Product'] + ' の接続部品に、' + $part + ' ' + [string]$entry['To'] + ' を加えた'); continue }
        # 個別に入れたソフトの版は、書かないこともできる。
        if (-not $entry['From']) { $scopes.Add([string]$entry['Product'] + ' に、版 ' + [string]$entry['To'] + ' を書いた'); continue }
        if (-not $entry['To']) { $scopes.Add([string]$entry['Product'] + ' の版（' + [string]$entry['From'] + '）を書くのをやめた'); continue }
        if ($part) { $part = ' ' + $part + ' の' } else { $part = '' }
        $scopes.Add([string]$entry['Product'] + ' の' + $part + '版を、' + [string]$entry['From'] + ' から ' + [string]$entry['To'] + ' に変えた')
    }
    if ($null -ne $Start['Lowered']) { $scopes.Add('すぐに知らせるスコアの下限を、' + (Format-CWScoreValue $Start['Lowered']['From']) + ' から ' + (Format-CWScoreValue $Start['Lowered']['To']) + ' に下げた') }
    foreach ($entry in (Get-CWItems $Start['Lists'])) {
        if ($entry['Stopped']) { $scopes.Add([string]$entry['Product'] + ' を、サーバーの一覧で絞るのをやめた'); continue }
        if ((Get-CWItems $entry['Names']).Length -gt 0) { $scopes.Add([string]$entry['Product'] + ' のサーバーの一覧に、' + (Format-CWLimitedNames (Get-CWItems $entry['Names'])) + ' が加わった') }
        $kinds = [string[]]@(foreach ($kind in (Get-CWItems $entry['Kinds'])) { [string]$script:CWListOutside[[string]$kind] })
        if ($kinds.Length -gt 0) { $scopes.Add([string]$entry['Product'] + ' のサーバーに、' + ($kinds -join 'と') + 'があるか、無いと確かめられなくなった') }
    }
    foreach ($name in (Get-CWItems $Start['Updates'])) { $scopes.Add($name + ' のサーバーの一覧が変わった（更新済みか、動くことの無い kernel の部品だけだと、確かめられなくなったものを知らせる）') }
    if ($Start['Rds']) { $scopes.Add('RDS で直った版を、初めて読めた（Oracle が勧告に書かない系列で、関係ありと分かったものと、影響するかを確かめられないものを知らせる）') }
    if ($scopes.Count -eq 0) { return '' }
    return ($scopes.ToArray() -join '。') + '。'
}

function New-CWStartMessages {
    # 監視の開始（5.5、5.8）。すぐに知らせるもの（KEV と重大）のすべての名前を、パッケージごとにまとめて、何通かに
    # 分けて載せる。1通目に、件数、先に対応するパッケージ、確かめた範囲を書き、監視を始めた製品の内訳を続ける。
    # Coverage と Counts は Get-CWStartScopeLines の形。Lists は Format-CWListLine の形（Servers を書いた製品が無ければ空）。ListPath は、全件の一覧（CSV）の、記録のフォルダーからの場所。
    param(
        [Parameter(Mandatory = $true)]$Start, [AllowEmptyCollection()][object[]]$Coverage = @(), [AllowNull()]$Counts, [Parameter(Mandatory = $true)][string]$ListPath, [AllowEmptyCollection()][object[]]$Lists = @(),
        [string]$Collection, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local
    )
    if (-not $Collection) { $Collection = [string]$Start.RunId }
    $items = [Collections.Generic.List[object]]::new()
    $states = @{ Fixed = 0; Restart = 0; Pending = 0; NoPlan = 0; Unknown = 0; Unsure = 0 }
    foreach ($item in (Get-CWItems $Start.Items)) {
        if ([string]$item['Level'] -cne 'Critical') { continue }
        $items.Add($item)
        # 製品で違えば、更新できる、再起動が要る、不明、確かめられない、修正待ち、予定なしの順に、1つに数える。
        $own = [Collections.Generic.List[string]]::new()
        foreach ($name in $item['Products'].Keys) { $own.Add([string]$item['Products'][$name]['Fix']) }
        foreach ($state in @('Fixed', 'Restart', 'Unknown', 'Unsure', 'Pending', 'NoPlan')) { if ($own.Contains($state)) { $states[$state]++; break } }
    }
    $groups = Get-CWPackageGroups $items.ToArray()
    $first = [Collections.Generic.List[string]]::new()
    $restart = ''
    if ($states['Restart'] -gt 0) { $restart = '更新は入っていて再起動が要る ' + $states['Restart'] + '件、' }
    $unsure = ''
    if ($states['Unsure'] -gt 0) { $unsure = '、影響するかは確かめられない ' + $states['Unsure'] + '件' }
    $first.Add('すぐに知らせるもの ' + $items.Count + '件: 更新できる ' + $states['Fixed'] + '件、' + $restart + 'まだ直せない ' + ($states['Pending'] + $states['NoPlan']) + '件（修正待ち ' + $states['Pending'] + '件、直す予定なし ' + $states['NoPlan'] + '件）、修正版の有無は不明 ' + $states['Unknown'] + '件' + $unsure)
    $top = [Collections.Generic.List[string]]::new()
    $named = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    # 影響するかを確かめられないものは、ほかのものより後に選ぶ。今すぐ動けるものが、外れないようにするため（5.5）。
    $choices = @(foreach ($group in $groups) { if ([string]$group.Fix -cne 'Unsure') { $group } }) + @(foreach ($group in $groups) { if ([string]$group.Fix -ceq 'Unsure') { $group } })
    foreach ($group in $choices) {
        if ($top.Count -ge $script:CWShownRows -or -not $named.Add($group.Package + '|' + $group.Product)) { continue }
        $text = (Get-CWShortText -Text $group.Package -Length $script:CWToastDetailLength) + '（' + $group.Product
        if ($group.Kev.Count -gt 0) { $text += '。悪用確認済み ' + $group.Kev.Count + '件' }
        if ($null -ne $group.Top) { $text += '。最高 ' + (Format-CWScoreValue $group.Top) }
        if ($group.Rated -gt 0) { $text += '。' + $group.Rater + ' の評価 Critical ' + $group.Rated + '件' }
        $top.Add($text + '。' + $script:CWFixLabels[$group.Fix] + '）')
    }
    if ($top.Count -gt 0) { $first.Add('先に対応するパッケージ: ' + ($top.ToArray() -join '、')) }
    if ([int]$Start['Count'] -gt 0) { $first.Add('同じ内容の一覧（CSV）: 収集の PC の記録のフォルダーの ' + $ListPath) }
    if ([int]$Start['ImportantCount'] -gt 0) { $first.Add('重要 ' + [int]$Start['ImportantCount'] + '件は、次の定期報告に、名前を載せる') }
    if ([int]$Start['Others'] -gt 0) { $first.Add('個別に入れたソフトの名前の一部だけが同じ、ほかの開発元の製品 ' + [int]$Start['Others'] + '件は、1件ずつは知らせない。次の定期報告に、製品名を載せる') }
    foreach ($line in (Get-CWStartScopeLines -Coverage $Coverage -Counts $Counts -Zone $Zone)) { $first.Add($line) }
    $covered = [Collections.Generic.List[string]]::new()
    foreach ($entry in $Coverage) { foreach ($item in (Get-CWItems $entry['Since'])) { $covered.Add([string]$item['Name']) } }
    if ($Lists.Count -gt 0) { $first.Add((Format-CWListLine -Lists $Lists -Zone $Zone)) }
    $breakdown = [string[]]@(foreach ($entry in (Get-CWItems $Start['Breakdown'])) { Get-CWStartBreakdownLine -Entry $entry -Covered $covered.ToArray() })
    return , (New-CWSplitMessages -Id $Start.Id -Kind 'Start' -Name '監視の開始' -Tail ((Get-CWStartScopeText $Start) + (Format-CWStartCounts $Start)) -Color 'Attention' -First $first.ToArray() -Head $breakdown -Lines (Get-CWPackageLines $groups) -RunId $Collection -Zone $Zone)
}

function Get-CWProblemSubject {
    param([Parameter(Mandatory = $true)]$Problem)
    if ($script:CWSourceProblemTypes -ccontains [string]$Problem['Type']) { return (Get-CWSourceLabel ([string]$Problem['Subject'])) }
    return [string]$Problem['Subject']
}

function New-CWProblemMessage {
    # 運用の問題の発生か復旧（5.6）。Teams に知らせるものだけ（5.8）。
    # Problem: @{ Id; RunId; State = Raised か Resolved; Type; Subject; Since; Until; Detail }。
    # 設定の問題とサーバーの一覧の問題には、Continues（前に通った設定、前に使えた一覧で続けているか）が付く。Collection は、収集の実行ID（フッターの時刻）。
    param([Parameter(Mandatory = $true)]$Problem, [string]$Collection, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local)
    $type = [string]$Problem['Type']
    if ($script:CWTeamsProblemTypes -cnotcontains $type) { throw ('Teams には ' + $type + ' を知らせません（docs/design.md 5.8）。') }
    if (-not $Collection) { $Collection = [string]$Problem['RunId'] }
    $subject = Get-CWProblemSubject $Problem
    $since = Format-CWShownTime -Time $Problem['Since'] -Zone $Zone
    $body = [Collections.Generic.List[object]]::new()
    if ([string]$Problem['State'] -ceq 'Raised') {
        $body.Add((New-CWCardLine -Text ('発生  ' + $script:CWProblemLabels[$type] + ': ' + $subject) -Bold -Size 'Large' -Color 'Warning'))
        $line = $since + ' から。'
        # 読めない記録は、ID を切らない。載せる数と理由の長さは、収集が決めている（5.8）。
        if ($Problem['Detail'] -and $type -ceq 'SourceUnread') { $line += [string]$Problem['Detail'] }
        elseif ($Problem['Detail']) { $line += (Get-CWShortText -Text $Problem['Detail'] -Length $script:CWDetailLength) }
        $body.Add((New-CWCardLine -Text $line))
        switch ($type) {
            { $_ -ceq 'SourceUnread' -and [string]$Problem['Subject'] -ceq 'RdsMySQL' } { $body.Add((New-CWCardLine -Text '読めた版は、MySQL の修正版の有無に使った。重大か重要かは、Oracle の勧告で決めている。AWS のページで確かめる')); break }
            { $_ -ceq 'SourceFailed' -and [string]$Problem['Subject'] -ceq 'RdsMySQL' } {
                $body.Add((New-CWCardLine -Text 'この間、RDS で直った版は、新しくならない。MySQL の判定は、Oracle の勧告で続けている。Oracle が勧告に書かない系列（8.0 など）は、この間、確かめられない'))
                $body.Add((New-CWCardLine -Text '次の収集で、もう一度取る'))
                break
            }
            { $_ -ceq 'SourceUnread' -and [string]$Problem['Subject'] -ceq 'RedHatStreams' } { $body.Add((New-CWCardLine -Text '読めた部品は、サポートの終わりの知らせに使った。脆弱性の判定には使わない。Red Hat のページで確かめる')); break }
            { $_ -ceq 'SourceFailed' -and [string]$Problem['Subject'] -ceq 'RedHatStreams' } {
                $body.Add((New-CWCardLine -Text 'この間、RHEL 8 の部品のサポートの終わりは、前に読めた期限で知らせる。まだ1度も読めていなければ、知らせない。脆弱性の判定は、そのまま続けている'))
                $body.Add((New-CWCardLine -Text '次の収集で、もう一度取る'))
                break
            }
            { $_ -ceq 'SourceFailed' -and [string]$Problem['Subject'] -ceq 'NVDScore' } {
                $body.Add((New-CWCardLine -Text 'この間、NVD のスコアは、前に取れた値を使う。まだ1度も取れていなければ、公開元の評価とスコアだけで決める'))
                $body.Add((New-CWCardLine -Text '次の収集で、もう一度取る'))
                break
            }
            'SourceUnread' { $body.Add((New-CWCardLine -Text ('読めた記録は判定に使った。読めない記録が重大かどうかは分からない。' + $subject + ' の原典で確かめる'))) }
            'SourceFailed' {
                $body.Add((New-CWCardLine -Text ('この間、' + $subject + ' の範囲は確かめていない。0件という意味ではない')))
                $body.Add((New-CWCardLine -Text '次の収集で、もう一度取る'))
            }
            'SettingsProblem' {
                if ($Problem['Continues']) { $body.Add((New-CWCardLine -Text '前に通った設定で、収集を続けている。設定ファイルを直すと、次の収集から効く')) }
                else { $body.Add((New-CWCardLine -Text '通った設定がまだ無いので、取得元を調べていない。設定ファイルを直すと、次の収集から調べる')) }
            }
            'ListProblem' {
                if ($Problem['Continues']) { $body.Add((New-CWCardLine -Text '前に使えた一覧で、絞り込みを続けている。その後に入れたパッケージの脆弱性は届かない。一覧を置き直すと、次の収集から効く')) }
                else { $body.Add((New-CWCardLine -Text '使える一覧がまだ無いので、すべてのパッケージを対象にしている。一覧を置くと、次の収集から、入っているパッケージだけにする')) }
            }
        }
    }
    else {
        $body.Add((New-CWCardLine -Text ('復旧  ' + $script:CWProblemLabels[$type] + ': ' + $subject) -Bold -Size 'Large' -Color 'Good'))
        $until = Format-CWShownTime -Time $Problem['Until'] -Zone $Zone
        $span = Format-CWShownSpan -From $Problem['Since'] -To $Problem['Until'] -Zone $Zone
        switch ($type) {
            'SourceFailed' { $line = $until + ' に取得できた。止まっていた期間は ' + $span }
            'SourceUnread' { $line = $until + ' に、すべての記録を読めた。続いていた期間は ' + $span }
            'SourceWarning' { $line = $until + ' に、警告が無くなった。続いていた期間は ' + $span }
            'SettingsProblem' { $line = $until + ' に、設定ファイルが通った。続いていた期間は ' + $span }
            'ListProblem' { $line = $until + ' に、すべてのサーバーの一覧が使えた。続いていた期間は ' + $span }
            default { $line = $until + ' に直った。続いていた期間は ' + $span }
        }
        $body.Add((New-CWCardLine -Text $line))
    }
    $body.Add((New-CWFooter -RunId $Collection -Id $Problem['Id'] -Zone $Zone))
    return New-CWTeamsMessage -Id $Problem['Id'] -Kind 'Problem' -Body $body.ToArray()
}

function Get-CWReportEntry {
    # 定期報告に載せる、重要なものの1件（5.7）。Event = 重要の出来事。Now = 行に書く値（今の判定）。返すもの: @{ Order; Line }。
    param([Parameter(Mandatory = $true)]$Event, [Parameter(Mandatory = $true)]$Now)
    $labels = [Collections.Generic.List[string]]::new()
    $fixes = [Collections.Generic.List[string]]::new()
    $ended = $null
    foreach ($reason in (Get-CWItems $Event['Reasons'])) {
        $labels.Add($script:CWReasonLabels[[string]$reason['Name']])
        if ([string]$reason['Name'] -ceq 'Ended') { $ended = Format-CWReasonLine -Reason $reason -Now $Now -Zone ([TimeZoneInfo]::Utc) }
        if ([string]$reason['Name'] -cne 'Fix') { continue }
        foreach ($fix in (Get-CWItems $reason['Items'])) {
            if ($fix['Advisory']) { $text = [string]$fix['Advisory'] } else { $text = [string]$fix['Text'] }
            if (-not $fixes.Contains($text)) { $fixes.Add($text) }
        }
    }
    $label = $labels.ToArray() -join '・'
    $order = [string]$Event['Order']
    if ($null -ne $ended) { $line = [string]$Event['Key'] + '  ' + $ended }
    else {
        $item = New-CWStartItem -Key ([string]$Event['Key']) -Now $Now
        $order = $item.Order
        $line = Get-CWStartItemLine -Item $item -Label $label
    }
    if ($fixes.Count -gt 0) { $line += '。出た修正版: ' + (Format-CWShownPackages $fixes.ToArray()) }
    $told = Get-CWItems $Event['Told']
    if ($told.Length -gt 0) { $line += '。前に知らせた CVE: ' + (Format-CWShownKeys $told) }
    return [ordered]@{ Order = $order; Line = $line }
}

function New-CWReportMessages {
    # 定期報告（5.7、5.8）。Report:
    # Id; RunId（報告を作った収集）; Previous（前の報告を作った判定。最初の報告では、最初の判定）;
    # FinishedAt; Runs（前の報告から後の、収集の回数）;
    # Sources: @{ Source; LastSuccess; FailedSince（最後の取得が成功なら $null）; FileTime（Red Hat のファイルの時点）; Unread = 読めない記録の数 };
    # EventReasons: 前の報告から後の、すぐに知らせた出来事の、最初の理由;
    # Important: 前の報告から後に増えた重要なもの（@{ Order; Line = 1行の文 }。監視の開始で数えたものは、Line が $null で、Item を持つ。並べ終えたもの）;
    # StandingImportant: 今も条件に当たる重要なものの数; UrgentScore: すぐに知らせるスコアの下限;
    # Counts: @{ Products; Software }（監視製品の数）; Narrow: 通知の範囲を「重大だけ」にしている製品;
    # Pending、NoPlan: 知らせた重大と KEV のうち、更新では直せないもののキー（修正待ちと、直す予定なし）;
    # Lists: サーバーの一覧で絞る製品（Format-CWListLine の形。無ければ、この項目も無い）; Updated、Unused、Idle: 更新済み、使っていないコンテナーか Flatpak、動くことの無い kernel の部品なので知らせていないものの数（Lists と一緒にある）; Restart: 再起動が要るパッケージ（同じ）;
    # Streams: 前の報告から後に、サポートがもうすぐ終わる（Soon）か、終わった（Ended）ことになった RHEL 8 の部品（@{ Name; End; Phase }。同じ）;
    # Others: 前の報告から後に増えた、ほかの開発元の製品（7.1）。@{ Number = 件数; Groups = @{ Name = ソフトの名前; Number; Products = 製品名 } の一覧 };
    # Problems: 続いている @{ Type; Subject; Since }; OldestUnsent: @{ Id; RunId } か $null;
    # Sendable: Teams の送り先（Webhook の URL）を使えるか。使えなければ、未送信を数えられない。
    param([Parameter(Mandatory = $true)]$Report, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local)
    $today = ConvertTo-CWShownTime -Time $Report.RunId -Zone $Zone
    $body = [Collections.Generic.List[string]]::new()
    $headline = $today.ToString('yyyy-MM-dd', $script:CWShownInvariant) + '（' + $script:CWWeekdayLabels[[int]$today.DayOfWeek] + '）'
    $sources = Get-CWItems $Report.Sources
    $failed = [Collections.Generic.List[object]]::new()
    $unreadable = [Collections.Generic.List[object]]::new()
    foreach ($entry in $sources) { if ($entry['FailedSince']) { $failed.Add($entry) }; if ([int]$entry['Unread'] -gt 0) { $unreadable.Add($entry) } }
    $reasons = Get-CWItems $Report.EventReasons
    $important = Get-CWItems $Report.Important
    if ($failed.Count -eq 0) {
        $summary = '使っている' + $sources.Count + 'つの取得元をすべて確かめた'
        if ($unreadable.Count -gt 0) { $summary = '使っている' + $sources.Count + 'つの取得元を確かめた' }
    }
    else {
        $names = [Collections.Generic.List[string]]::new()
        foreach ($entry in $failed) { $names.Add((Get-CWSourceLabel ([string]$entry['Source']))) }
        $summary = ($sources.Count - $failed.Count).ToString() + 'つの取得元を確かめた。' + ($names.ToArray() -join '、') + ' は取得できず'
    }
    if ($unreadable.Count -gt 0) {
        $names = [Collections.Generic.List[string]]::new()
        foreach ($entry in $unreadable) { $names.Add((Get-CWSourceLabel ([string]$entry['Source']))) }
        $summary += '。' + ($names.ToArray() -join '、') + ' に、読めない記録がある'
    }
    $body.Add($summary)
    $body.Add(('期間: ' + (Format-CWShownTime -Time $Report.Previous -Zone $Zone) + ' から。収集 ' + $Report.Runs + '回。確認を終えた時刻 ' + (Format-CWShownTime -Time $Report.FinishedAt -Zone $Zone)))
    $counts = [Collections.Generic.List[string]]::new()
    foreach ($name in $script:CWReasonOrder) {
        $count = 0
        foreach ($reason in $reasons) { if ([string]$reason -ceq $name) { $count++ } }
        if ($count -gt 0) { $counts.Add($script:CWReasonLabels[$name] + ' ' + $count) }
    }
    $eventsText = 'すぐに知らせたもの: ' + $reasons.Count + '件'
    if ($counts.Count -gt 0) { $eventsText += '（' + ($counts.ToArray() -join '、') + '）' }
    $body.Add($eventsText)
    $line = '新しく増えた重要なもの: ' + $important.Length + '件'
    if ($important.Length -gt 0) { $line += '（下に名前）' }
    $body.Add(($line + '。今も当たる重要なものは、合わせて ' + [int]$Report.StandingImportant + '件'))
    $shownTime = {
        param($Time)
        $local = ConvertTo-CWShownTime -Time $Time -Zone $Zone
        $format = 'MM-dd HH:mm'
        if ($local.Date -eq $today.Date) { $format = 'HH:mm' }
        return $local.ToString($format, $script:CWShownInvariant)
    }
    $times = [Collections.Generic.List[string]]::new()
    foreach ($entry in $sources) {
        $when = 'なし'
        if ($entry['LastSuccess']) { $when = & $shownTime $entry['LastSuccess'] }
        if ($entry['FileTime']) { $when += '（ファイルは ' + (& $shownTime $entry['FileTime']) + ' の時点）' }
        $times.Add((Get-CWSourceLabel ([string]$entry['Source'])) + ' ' + $when)
    }
    $body.Add(('最後に成功した時刻: ' + ($times.ToArray() -join '、')))
    $range = 'すべて重要まで'
    $narrow = Get-CWItems $Report.Narrow
    if ($narrow.Count -gt 0) {
        $range = '重大だけ（' + ($narrow -join '、') + '）'
        if ($narrow.Count -lt [int]$Report.Counts['Products'] + [int]$Report.Counts['Software']) { $range += '、ほかは重要まで' }
    }
    $body.Add(('監視製品: 基本の製品 ' + [int]$Report.Counts['Products'] + '、個別に入れたソフト ' + [int]$Report.Counts['Software'] + '。通知の範囲: ' + $range + '。すぐに知らせるスコアの下限: ' + (Format-CWScoreValue $Report.UrgentScore)))
    $unchecked = 'なし'
    if ($failed.Count -gt 0 -or $unreadable.Count -gt 0) {
        $parts = [Collections.Generic.List[string]]::new()
        foreach ($entry in $failed) { $parts.Add((Get-CWSourceLabel ([string]$entry['Source'])) + ' は ' + (Format-CWShownTime -Time $entry['FailedSince'] -Zone $Zone) + ' から取得できず') }
        foreach ($entry in $unreadable) { $parts.Add((Get-CWSourceLabel ([string]$entry['Source'])) + ' の読めない記録 ' + [int]$entry['Unread'] + '件') }
        $unchecked = $parts.ToArray() -join '、'
    }
    $body.Add(('確かめていない範囲: ' + $unchecked))
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($part in @(@('修正待ち ', $Report.Pending), @('直す予定なし ', $Report.NoPlan))) {
        $keys = Get-CWItems $part[1]
        $text = $part[0] + $keys.Length + '件'
        if ($keys.Length -gt 0) { $text += '（' + (Format-CWShownKeys $keys) + '）' }
        $parts.Add($text)
    }
    $body.Add('更新では直せないもの（知らせ済み）: ' + ($parts.ToArray() -join '、'))
    $lists = Get-CWItems $Report['Lists']
    if ($lists.Count -gt 0) {
        $body.Add((Format-CWListLine -Lists $lists -Zone $Zone))
        $body.Add('更新済みなので知らせていないもの: ' + [int]$Report['Updated'] + '件（どのサーバーでも、修正版が入っていて、その後に再起動している）')
        if ([int]$Report['Unused'] -gt 0) { $body.Add('コンテナーか Flatpak の分で、どのサーバーでも使っていないので知らせていないもの: ' + [int]$Report['Unused'] + '件') }
        if ([int]$Report['Idle'] -gt 0) { $body.Add('kernel の部品が、どのサーバーでも動くことが無いので知らせていないもの: ' + [int]$Report['Idle'] + '件（機器をつなぐか、新しい機能を使い始めたら、サーバーの一覧を取り直す）') }
        $restart = Get-CWItems $Report['Restart']
        if ($restart.Length -gt 0) { $body.Add('再起動が要るもの: ' + (Format-CWShownPackages $restart) + '。更新は入っているが、その後に再起動していないので、古いものが動いているおそれがある。再起動してから、サーバーの一覧を取り直す') }
        foreach ($phase in @('Ended', 'Soon')) {
            $names = [string[]]@(foreach ($entry in (Get-CWItems $Report['Streams'])) { if ([string]$entry['Phase'] -ceq $phase) { $month = ([string]$entry['End']).Split('-'); [string]$entry['Name'] + '（' + $month[0] + '年' + [int]$month[1] + '月まで）' } })
            if ($names.Length -gt 0) { $body.Add($script:CWStreamLines[$phase] -f ($names -join '、')) }
        }
    }
    $others = Get-CWItems $Report['Others']['Groups']
    if ($others.Length -gt 0) { $body.Add('ほかの開発元の製品（名前の一部だけが同じ）: ' + $Report['Others']['Number'] + '件（' + (@(foreach ($group in $others) { [string]$group['Name'] + ' ' + $group['Number'] + '件' }) -join '、') + '）。1件ずつは知らせない。下に製品名') }
    $open = 'なし'
    $problems = Get-CWItems $Report.Problems
    if ($problems.Count -gt 0) {
        $parts = [Collections.Generic.List[string]]::new()
        foreach ($problem in $problems) { $parts.Add($script:CWProblemLabels[[string]$problem['Type']] + ': ' + (Get-CWProblemSubject $problem) + '（' + (Format-CWShownTime -Time $problem['Since'] -Zone $Zone) + ' から）') }
        $open = $parts.ToArray() -join '、'
    }
    $body.Add(('続いている問題: ' + $open))
    $unsent = 'なし'
    if (-not $Report.Sendable) { $unsent = '分からない。Teams の送り先（Webhook の URL）を使えないので、この回は送っていない' }
    if ($null -ne $Report.OldestUnsent) { $unsent = [string]$Report.OldestUnsent.Id + '（' + (Format-CWShownTime -Time $Report.OldestUnsent.RunId -Zone $Zone) + ' の収集）' }
    $body.Add(('いちばん古い未送信: ' + $unsent))
    # 出来事は1件1行で、監視の開始で数えたものは、パッケージごとにまとめる。
    $lines = [Collections.Generic.List[string]]::new()
    $begun = [Collections.Generic.List[object]]::new()
    foreach ($entry in $important) { if ($null -ne $entry['Line']) { $lines.Add([string]$entry['Line']) } else { $begun.Add($entry['Item']) } }
    if ($begun.Count -gt 0) {
        $lines.Add('監視の開始で数えた重要なもの ' + $begun.Count + '件（パッケージごと）')
        foreach ($line in (Get-CWPackageLines (Get-CWPackageGroups $begun.ToArray()))) { $lines.Add($line) }
    }
    # ほかの開発元の製品は、製品名だけを、1行に40個までで並べる。1通に収まらなければ、行の間で分けられるように。
    if ($others.Length -gt 0) {
        $lines.Add('ほかの開発元の製品 ' + $Report['Others']['Number'] + '件。使っているものがあれば、設定の Software に、その名前と版を書く')
        foreach ($group in $others) {
            $names = [string[]]@(foreach ($name in $group['Products']) { Get-CWShortText -Text $name -Length $script:CWOtherLength })
            $head = [string]$group['Name'] + ' ' + $group['Number'] + '件: '
            for ($at = 0; $at -lt $names.Length; $at += $script:CWOtherLineNames) { $lines.Add($head + ($names[$at..([Math]::Min($at + $script:CWOtherLineNames, $names.Length) - 1)] -join '、')); $head = [string]$group['Name'] + ' の続き: ' }
        }
    }
    return , (New-CWSplitMessages -Id $Report.Id -Kind 'Report' -Name '定期報告' -Tail $headline -First $body.ToArray() -Lines $lines.ToArray() -RunId $Report.RunId -Zone $Zone)
}

function Format-CWShortLevel {
    # Windows 通知に書く、短い値。いちばん高いスコア。無ければ、いちばん高い評価。
    # Values は、Get-CWJudgedValues の形。
    param([AllowNull()]$Values)
    if ($null -eq $Values) { return '' }
    $best = $null
    foreach ($score in (Get-CWItems $Values['Scores'])) { if ($null -eq $best -or [decimal]$score['Score'] -gt $best) { $best = [decimal]$score['Score'] } }
    if ($null -ne $best) { return (Format-CWScoreValue $best) }
    $level = $null
    if ($null -ne $Values['Ratings']) {
        foreach ($rater in $Values['Ratings'].Keys) {
            $value = [string]$Values['Ratings'][$rater]
            if ($null -eq $level -or [int]$script:CWRatingRanks[$value] -gt [int]$script:CWRatingRanks[$level]) { $level = $value }
        }
    }
    if ($level) { return $level }
    return ''
}

function Get-CWToastEventLine {
    param([Parameter(Mandatory = $true)]$Event)
    $labels = [Collections.Generic.List[string]]::new()
    $level = Format-CWShortLevel (Get-CWJudgedValues $Event.Now)
    foreach ($reason in (Get-CWItems $Event.Reasons)) {
        $labels.Add($script:CWReasonLabels[[string]$reason['Name']])
        if (@('Critical', 'Matched', 'Ended') -ccontains [string]$reason['Name']) {
            $before = Format-CWShortLevel $reason['Before']
            if ($before -and $before -cne $level) { $level = ($before + ' → ' + $level).Trim() }
        }
    }
    return ($Event.Key + ' ' + ($labels.ToArray() -join '・') + ' ' + $level).Trim()
}

function New-CWRunToast {
    # 1回の判定についての Windows 通知（5.8）: タイトルに件数、続けて Teams と同じ順で先頭の2件。
    # 監視の開始があれば、先頭に1行を置く。Events は、すぐに知らせる出来事だけ。知らせることが無ければ $null。
    param([AllowEmptyCollection()][object[]]$Events = @(), $Start)
    $entries = [Collections.Generic.List[string]]::new()
    if ($Events.Count -gt 0) {
        if ($null -ne $Start) { $entries.Add('監視の開始 ' + (Format-CWStartCounts $Start)) }
        $kev = 0
        foreach ($event in $Events) {
            $entries.Add((Get-CWToastEventLine $event))
            if ($event.Now['KevAdded']) { $kev++ }
        }
        $title = 'Critical Watch: 脆弱性 ' + (Format-CWUrgentCounts -Count $Events.Count -Kev $kev)
    }
    elseif ($null -ne $Start) {
        $title = 'Critical Watch: 監視の開始 ' + (Format-CWStartCounts $Start)
        foreach ($item in (Get-CWItems $Start.Items)) { if ([string]$item['Level'] -ceq 'Critical') { $entries.Add((Get-CWStartItemLine $item)) } }
    }
    else { return $null }
    $lines = [Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt [Math]::Min(2, $entries.Count); $i++) { $lines.Add($entries[$i]) }
    if ($entries.Count -gt 2) { $lines[1] = $lines[1] + ' ほか' + ($entries.Count - 2) + '件' }
    return [ordered]@{ Title = $title; Lines = $lines.ToArray() }
}

function New-CWProblemToast {
    # 運用の問題の発生か復旧についての Windows 通知（5.8）。
    param([Parameter(Mandatory = $true)]$Problem, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local)
    $type = [string]$Problem['Type']
    $state = '発生'
    if ([string]$Problem['State'] -cne 'Raised') { $state = '復旧' }
    $title = 'Critical Watch: ' + $state + ' ' + $script:CWProblemLabels[$type]
    if ($type -ceq 'CollectionNotStarted') {
        # 何が起きているかは、監視が決めた文（5.6）。
        $first = [string]$Problem['Detail']
        if ($state -ceq '復旧') { $first = '予定の後の収集が、最後まで進んだ' }
    }
    elseif ($type -ceq 'TeamsFailed') {
        $first = Get-CWShortText -Text $Problem['Detail'] -Length $script:CWToastDetailLength
        if ($state -ceq '復旧') { $first = '残っているメッセージは無い' }
    }
    else {
        $first = Get-CWProblemSubject $Problem
        if ($Problem['Detail'] -and $state -ceq '発生') { $first += ': ' + (Get-CWShortText -Text $Problem['Detail'] -Length $script:CWToastDetailLength) }
    }
    # 監視タスクが見つける問題の時刻は、起きた時刻ではなく、見つけた時刻。
    if ($state -ceq '発生' -and @('CollectionNotStarted', 'TeamsFailed') -ccontains $type) { $second = (Format-CWShownTime -Time $Problem['Since'] -Zone $Zone) + ' に確認' }
    elseif ($state -ceq '発生') { $second = (Format-CWShownTime -Time $Problem['Since'] -Zone $Zone) + ' から' }
    else { $second = (Format-CWShownTime -Time $Problem['Until'] -Zone $Zone) + ' に直った' }
    return [ordered]@{ Title = $title; Lines = @($first, $second) }
}
