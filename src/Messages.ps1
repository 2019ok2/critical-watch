# 通知の文面（docs/design.md 5.8）: 判定の回の出来事、監視の開始、運用の問題、定期報告から
# 作る Teams のカードと Windows 通知の文。文を作るだけで、保存と送信は収集の仕事（5.7）。
#
# Teams: 文はすべて RichTextBlock の TextRun にする。Teams は Markdown として解釈せず、その
# まま表示するので、取得元から来た文や "_" を含む ID が、リンクや強調にならない。リンク
# だけは、決まった形の URL から作り、Markdown の TextBlock にする。
# メッセージは @{ Id; Kind; Text = 送る JSON; Bytes = その UTF-8 での大きさ }。
# 一部にしか無い項目は $x['Name'] で読む。Set-StrictMode の下では、[ordered] の辞書に
# 無いキーを $x.Name で読むと例外になるため。
# src/Store.ps1（JSON、ID）と src/Judge.ps1（一覧、理由の順、判定の形）が要る。

$script:CWTeamsLimitBytes = 25600
$script:CWDescriptionLength = 120
$script:CWDetailLength = 200
$script:CWToastDetailLength = 60
# メッセージに製品ごとに載せる行の数と、重要のまとめに載せる行の名前の数（5.8）。
$script:CWShownRows = 5
$script:CWRowStatusLabels = @{ Affected = '影響あり'; NotAffected = '影響なし'; UnderInvestigation = '調査中' }
$script:CWShownInvariant = [Globalization.CultureInfo]::InvariantCulture
$script:CWSourceLabels = @{ NVD = 'NVD'; RedHat = 'Red Hat'; AmazonLinux2023 = 'ALAS'; OracleMySQL = 'Oracle'; RdsMySQL = 'RDS の修正版'; CISAKEV = 'CISA KEV' }
# リンクの並び（5.8）: 監視製品の取得元を先に、CISA KEV を最後に。
$script:CWLinkOrder = @('RedHat', 'AmazonLinux2023', 'OracleMySQL', 'NVD', 'CISAKEV')
# 理由の名前（5.3 の表）。
$script:CWReasonLabels = @{
    New = '新規'; FirstSeen = '既公開・今回初検知'; Critical = 'クリティカル化'; Target = '対象に該当'; Confirmed = '影響の確定'
    Kev = 'KEV 追加'; Score = 'スコアの変化'; Ended = '条件から外れた'; Corrected = '製品との関係の訂正'; Matched = '通知の条件に当たった'
}
$script:CWProblemLabels = @{
    SourceFailed = '取得元の失敗'; SourceWarning = '取得元の警告'; SourceUnread = '読めない記録'; UnreadableFile = '読めないファイル'
    SettingsProblem = '設定の問題'; SecretUnreadable = '秘密を復号できない'; CollectionStopped = '収集の中断'
    TeamsFailed = 'Teams への送信の失敗'; CollectionNotStarted = '収集の止まり'
}
# 収集タスクが見つけ、Teams にも知らせる問題。ほかの問題は Windows 通知だけ（5.8）。
$script:CWTeamsProblemTypes = @('SourceFailed', 'SourceWarning', 'SourceUnread', 'UnreadableFile', 'SettingsProblem', 'SecretUnreadable', 'CollectionStopped')
$script:CWSourceProblemTypes = @('SourceFailed', 'SourceWarning', 'SourceUnread')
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

function Format-CWValueList {
    # 評価とスコアを「Red Hat の評価 Critical・CVSS 9.8（Red Hat、v3.1）」の形にする。
    # Ratings: 評価元 -> 評価。Scores: @{ Scorer; Version; Score } の一覧。
    param([AllowNull()]$Ratings, [AllowNull()]$Scores)
    $parts = [Collections.Generic.List[string]]::new()
    if ($null -ne $Ratings) { foreach ($rater in $Ratings.Keys) { $parts.Add([string]$rater + ' の評価 ' + [string]$Ratings[$rater]) } }
    foreach ($score in (Get-CWItems $Scores)) { $parts.Add('CVSS ' + (Format-CWScoreValue $score['Score']) + '（' + [string]$score['Scorer'] + '、v' + [string]$score['Version'] + '）') }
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
        $tail = '（' + $split[0] + '、v' + $split[1] + '）'
        if (-not $was.Contains($name)) { $parts.Add('CVSS なし → ' + (Format-CWScoreValue $is[$name]) + $tail) }
        elseif ($was[$name] -ne $is[$name]) { $parts.Add('CVSS ' + (Format-CWScoreValue $was[$name]) + ' → ' + (Format-CWScoreValue $is[$name]) + $tail) }
    }
    foreach ($name in $was.Keys) {
        if ($is.Contains($name)) { continue }
        $split = $name.Split('|')
        $parts.Add('CVSS ' + (Format-CWScoreValue $was[$name]) + ' → なし（' + $split[0] + '、v' + $split[1] + '）')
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
    param([Parameter(Mandatory = $true)]$Row)
    $name = [string]$Row['Name']
    $text = (Get-CWSourceLabel ([string]$Row['Source'])) + ' の記載: '
    if ($name -ceq $script:CWDescriptionRowName) { return $text + $name }
    $shown = $name
    if ($Row['Scope']) { $shown += '（' + [string]$Row['Scope'] + '）' }
    $text += Get-CWShortText -Text $shown -Length $script:CWDetailLength
    # 範囲の無い行は、製品名と「は」の間を空ける（MySQL Server は影響あり）。
    if (-not $Row['Scope']) { $text += ' ' }
    $status = [string]$Row['Status']
    if ($script:CWKnownRowStatuses -ccontains $status) { $text += 'は' + $script:CWRowStatusLabels[$status] }
    else { $text += 'は「' + $status + '」' }
    $item = [string]$Row['Item']
    if ($item -and $status -cne 'NotAffected' -and $item -cne $name -and $item -cne [string]$Row['Scope']) { $text += '。除くときの名前: ' + $item }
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
    if ([string]$Product['Value'] -ceq 'UnderInvestigation') { $relation = '調査中' }
    $missed = $false
    foreach ($source in (Get-CWItems $Product['Sources'])) { if ($Failed -ccontains [string]$source) { $missed = $true } }
    if ($missed -and $Product['Checked']) { $relation += '（' + (Format-CWShownTime -Time $Product['Checked'] -Zone $Zone -Format 'MM/dd') + ' に確認）' }
    $ratings = [ordered]@{}
    if ($Product['Rating']) { $ratings[[string]$Product['Rater']] = [string]$Product['Rating'] }
    $first = $Name + ': ' + $relation + '。' + (Format-CWValueList -Ratings $ratings -Scores $Product['Scores'])
    if ($missed) { $first += '。今回は取得できず' }
    $lines.Add($first)
    $rows = Get-CWItems $Product['Rows']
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
                if ([string]$entry['Value'] -ceq 'UnderInvestigation') { $parts.Add((Get-CWSourceLabels $entry['Sources']) + ' が ' + $product + ' への影響を調査中') }
                else { $parts.Add('対象製品に ' + $product + ' が加わった') }
            }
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
                    $parts.Add('CVSS ' + $before + ' → ' + $after + '（' + [string]$change['Scorer'] + '、v' + [string]$change['Version'] + '）')
                }
            }
            return $label + ': ' + ($parts.ToArray() -join '、')
        }
        'Ended' {
            $before = $Reason['Before']
            if ($before['KevAdded'] -and -not $Now['KevAdded']) { $parts.Add('CISA KEV の掲載が終わった') }
            if ((Get-CWItems $Now['Related']).Count -eq 0) { $parts.Add('関係ありの監視製品が無くなった') }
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
    # MySQL の知らせに添える、RDS で直った版の1行（5.8）。添えないときは $null。Rds は、
    # @{ Records = CVE -> @{ Versions }（一度も読めていなければ $null）; Failed = 今回は取得できなかったか }。
    # RDS を使わないときは、Rds が $null。ページに載っていないことを、直っていないとは書かない（7.1）。
    param([Parameter(Mandatory = $true)][string]$Key, [Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)]$Product, [AllowNull()]$Rds)
    if ($null -eq $Rds -or $Name -cne 'MySQL' -or [string]$Product['Kind'] -cne 'Product') { return $null }
    $tail = ''
    if ($Rds['Failed']) { $tail = '。今回は取得できず。前に読めた内容' }
    if ($null -ne $Rds['Records'] -and (Test-CWKey $Rds['Records'] $Key)) { return 'RDS で直った版（AWS の記載）: ' + ((Get-CWItems $Rds['Records'][$Key]['Versions']) -join '、') + $tail }
    # RDS で動くのは MySQL Server だけ。MySQL Workbench などの CVE には、書かない。
    $server = $false
    foreach ($row in (Get-CWItems $Product['Rows'])) { if ([string]$row['Item'] -ceq 'MySQL Server') { $server = $true } }
    if (-not $server) { return $null }
    if ($null -eq $Rds['Records']) { return 'RDS で直った版: AWS のページを読めていないので、分からない' }
    return 'RDS で直った版: AWS の一覧に、まだ無い。ふつうのマイナーバージョン（8.4.13 など）で直ったものは、一覧に載らない' + $tail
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
    # 重大の出来事（5.8）。1つの CVE に1通。Failed は、その回に取得できなかった取得元。Collection は、収集の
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
        foreach ($reason in (Get-CWItems $Event.Reasons)) {
            $line = Format-CWReasonLine -Reason $reason -Now $now -Zone $Zone
            if ($line) { $body.Add((New-CWCardLine -Text $line)) }
        }
        foreach ($name in (Get-CWItems $now['Related'])) {
            foreach ($line in (Format-CWProductLines -Name $name -Product $now['Products'][$name] -Failed $Failed -Zone $Zone -NoRows:($detail -ceq 'NoRows'))) { $body.Add((New-CWCardLine -Text $line)) }
            $line = Get-CWRdsLine -Key $Event.Key -Name $name -Product $now['Products'][$name] -Rds $Rds
            if ($line) { $body.Add((New-CWCardLine -Text $line)) }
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

function Get-CWImportantBlocks {
    # 重要のまとめの1件（5.8）: CVE と理由、理由ごとの1行、関係ありの製品の1行、リンク。
    param([Parameter(Mandatory = $true)]$Event, [AllowEmptyCollection()][string[]]$Failed = @(), [AllowNull()]$Rds, [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone)
    $now = $Event.Now
    $labels = [Collections.Generic.List[string]]::new()
    $lines = [Collections.Generic.List[string]]::new()
    foreach ($reason in (Get-CWItems $Event.Reasons)) {
        $labels.Add($script:CWReasonLabels[[string]$reason['Name']])
        $line = Format-CWReasonLine -Reason $reason -Now $now -Zone $Zone
        if ($line) { $lines.Add((Get-CWShortText -Text $line -Length $script:CWDetailLength)) }
    }
    foreach ($name in (Get-CWItems $now['Related'])) {
        $product = $now['Products'][$name]
        $names = Get-CWRowNames $product['Rows']
        $shown = [Collections.Generic.List[string]]::new()
        for ($i = 0; $i -lt [Math]::Min($names.Length, $script:CWShownRows); $i++) { $shown.Add((Get-CWShortText -Text $names[$i] -Length $script:CWToastDetailLength)) }
        if ($names.Length -gt $shown.Count) { $shown.Add('ほか ' + ($names.Length - $shown.Count)) }
        $label = $name
        if ($shown.Count -gt 0) { $label += '（' + ($shown.ToArray() -join '、') + '）' }
        $lines.Add([string](Format-CWProductLines -Name $label -Product $product -Failed $Failed -Zone $Zone -NoRows)[0])
        $line = Get-CWRdsLine -Key $Event.Key -Name $name -Product $product -Rds $Rds
        if ($line) { $lines.Add($line) }
    }
    $blocks = [Collections.Generic.List[object]]::new()
    $blocks.Add((New-CWCardLine -Text ($Event.Key + '  ' + ($labels.ToArray() -join '・')) -Bold -Separator))
    foreach ($line in $lines) { $blocks.Add((New-CWCardLine -Text $line)) }
    $links = Get-CWLinkText -Key $Event.Key -Links $now['Links']
    if ($links) { $blocks.Add((New-CWCardLinks $links)) }
    return , $blocks.ToArray()
}

function New-CWImportantMessages {
    # 重要の出来事のまとめ（5.8）。1通に収まるだけ載せ、残りは次の1通に続ける。どの件も省かない。
    # RunId は判定の実行ID（メッセージの ID に使う）。返すもの: メッセージの一覧。無ければ、空。
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Events, [Parameter(Mandatory = $true)][string]$RunId,
        [AllowEmptyCollection()][string[]]$Failed = @(), [AllowNull()]$Rds, [string]$Collection, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local
    )
    if (-not $Collection) { $Collection = $RunId }
    $build = {
        param([object[]]$Blocks, [int]$Number, [int]$Total)
        $headline = '重要  ' + $Events.Length + '件'
        if ($Total -gt 1) { $headline += '（' + $Number + '/' + $Total + '）' }
        $id = $RunId + '_important_' + $Number
        $body = @(New-CWCardLine -Text $headline -Bold -Size 'Large' -Color 'Accent') + $Blocks + @(New-CWFooter -RunId $Collection -Id $id -Zone $Zone)
        return New-CWTeamsMessage -Id $id -Kind 'Important' -Body $body
    }
    # 1件ごとの大きさを足して分ける。区切りの「,」の分と、見出しの番号の桁の分を、余分に見る。
    $empty = (& $build @() 9999 9999).Bytes
    $groups = [Collections.Generic.List[object]]::new()
    $group = $null
    $size = 0
    foreach ($event in $Events) {
        $blocks = Get-CWImportantBlocks -Event $event -Failed $Failed -Rds $Rds -Zone $Zone
        $bytes = $blocks.Length
        foreach ($block in $blocks) { $bytes += [Text.Encoding]::UTF8.GetByteCount((ConvertTo-CWJson $block)) }
        if ($null -eq $group -or $size + $bytes -gt $script:CWTeamsLimitBytes) { $group = [Collections.Generic.List[object]]::new(); $groups.Add($group); $size = $empty }
        foreach ($block in $blocks) { $group.Add($block) }
        $size += $bytes
    }
    $messages = [Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $groups.Count; $i++) {
        $message = & $build $groups[$i].ToArray() ($i + 1) $groups.Count
        if ($message.Bytes -gt $script:CWTeamsLimitBytes) { throw ($message.Id + ' のメッセージが、' + $script:CWTeamsLimitBytes + ' バイトを超えました（' + $message.Bytes + ' バイト）。') }
        $messages.Add($message)
    }
    return , $messages.ToArray()
}

function Format-CWLevelCounts {
    # 「40件（KEV 12件、重大 8件、重要 20件）」。KEV に載っているものは、評価にかかわらず KEV に数える。
    param([Parameter(Mandatory = $true)][int]$Count, [Parameter(Mandatory = $true)][int]$Kev, [Parameter(Mandatory = $true)][int]$Important)
    return ([string]$Count + '件（KEV ' + $Kev + '件、重大 ' + ($Count - $Kev - $Important) + '件、重要 ' + $Important + '件）')
}

function Format-CWStartCounts {
    param([Parameter(Mandatory = $true)]$Start)
    return Format-CWLevelCounts -Count ([int]$Start['Count']) -Kev ([int]$Start['KevCount']) -Important ([int]$Start['ImportantCount'])
}

function Get-CWStartItemLine {
    # 監視の開始の1件（5.8）: CVE、関係ありの製品、その製品でのいちばん高いスコア、悪用の確認、RDS で直った版。
    param([Parameter(Mandatory = $true)]$Item, [AllowNull()]$Rds)
    $names = [Collections.Generic.List[string]]::new()
    $rating = $null
    foreach ($name in $Item['Products'].Keys) {
        $product = $Item['Products'][$name]
        if ([string]$product['Value'] -ceq 'UnderInvestigation') { $names.Add($name + '（調査中）') } else { $names.Add($name) }
        if ($product['Rating'] -and ($null -eq $rating -or [int]$script:CWRatingRanks[[string]$product['Rating']] -gt [int]$script:CWRatingRanks[[string]$rating['Level']])) {
            $rating = [ordered]@{ Rater = [string]$product['Rater']; Level = [string]$product['Rating'] }
        }
    }
    $parts = [Collections.Generic.List[string]]::new()
    $parts.Add(($names.ToArray() -join '、'))
    if ($null -ne $Item['MaxScore']) { $parts.Add('CVSS ' + (Format-CWScoreValue $Item['MaxScore'])) }
    elseif ($null -ne $rating) { $parts.Add($rating.Rater + ' の評価 ' + $rating.Level) }
    if ($Item['KevAdded']) { $parts.Add('KEV') }
    if ($null -ne $Rds -and $null -ne $Rds['Records'] -and (Test-CWKey $Item['Products'] 'MySQL') -and (Test-CWKey $Rds['Records'] ([string]$Item.Key))) {
        $parts.Add('RDS で直った版 ' + ((Get-CWItems $Rds['Records'][[string]$Item.Key]['Versions']) -join '、'))
    }
    return $Item.Key + '  ' + ($parts.ToArray() -join '・')
}

function Format-CWCountedNames {
    # 「kernel 120、webkit2gtk3 40、ほか 200種類」。
    param([AllowNull()]$Names, [int]$More)
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($entry in (Get-CWItems $Names)) { $parts.Add((Get-CWShortText -Text ([string]$entry['Name']) -Length $script:CWToastDetailLength) + ' ' + [int]$entry['Count']) }
    if ($More -gt 0) { $parts.Add('ほか ' + $More + '種類') }
    return ($parts.ToArray() -join '、')
}

function Get-CWStartScopeLines {
    # 監視の開始の、確かめた範囲と確かめていない範囲（5.5）。Coverage: 使う取得元ごとに1つ。
    # @{ Source; Read = 最後まで取れたか; Unread = 読めない記録の数;
    #    Since = NVD のとき、@{ Name; Since } の一覧; Pending = NVD がまだ確かめていない名前 }。
    # Counts: @{ Products; Software }（監視製品の数）。
    param([AllowEmptyCollection()][object[]]$Coverage = @(), [AllowNull()]$Counts, [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone)
    $checked = [Collections.Generic.List[string]]::new()
    $unchecked = [Collections.Generic.List[string]]::new()
    $whole = [Collections.Generic.List[string]]::new()
    foreach ($entry in $Coverage) {
        $label = Get-CWSourceLabel ([string]$entry['Source'])
        $since = Get-CWItems $entry['Since']
        $pending = Get-CWItems $entry['Pending']
        if ([string]$entry['Source'] -ceq 'NVD') {
            # 名前ごとに、確かめた範囲の始めが違うことがある。同じ日のものをまとめる。
            $byDate = [ordered]@{}
            foreach ($item in $since) {
                $date = Format-CWShownDate -Time $item['Since'] -Zone $Zone
                if (-not $byDate.Contains($date)) { $byDate[$date] = [Collections.Generic.List[string]]::new() }
                $byDate[$date].Add([string]$item['Name'])
            }
            foreach ($date in $byDate.Keys) {
                $names = $byDate[$date].ToArray() -join '、'
                $checked.Add($label + ' は ' + $date + ' 以降の変更だけ（' + $names + '）')
                $unchecked.Add($label + ' の ' + $date + ' より前の変更（' + $names + '）')
            }
            if ($pending.Count -gt 0) { $unchecked.Add($label + ' は、' + ($pending -join '、') + ' をまだ確かめていない') }
        }
        elseif (-not $entry['Read']) { $unchecked.Add($label + ' は取得できず') }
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
            if ($byNvd) { return $name + ': 過去120日に変更された CVE と、KEV に、この名前に当たるものは無かった。名前の書き方が違うかもしれない' }
            return $name + ': KEV に、この名前に当たるものは無かった。NVD は、まだ確かめていない'
        }
        $where = 'KEV'
        if ($byNvd) { $where = 'NVD と KEV' }
        return $name + ': ' + $where + ' で当たった CVE ' + [int]$Entry['Matched'] + '件（通知の条件に当たったのは ' + [int]$Entry['Problems'] + '件）。当たった製品名: ' + $names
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
    if ($scopes.Count -eq 0) { return '' }
    return ($scopes.ToArray() -join '。') + '。'
}

function New-CWStartMessage {
    # 監視の開始（5.5、5.8）: 何を数え、何を確かめ、何を確かめていないか。監視を始めた製品の内訳。
    # そして、1通に収まるだけの記録を、1件1行で載せる。Coverage と Counts は Get-CWStartScopeLines の形。
    param(
        [Parameter(Mandatory = $true)]$Start, [AllowEmptyCollection()][object[]]$Coverage = @(), [AllowNull()]$Counts, [AllowNull()]$Rds,
        [string]$Collection, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local
    )
    if (-not $Collection) { $Collection = [string]$Start.RunId }
    $headline = '監視の開始  ' + (Get-CWStartScopeText $Start) + (Format-CWStartCounts $Start)
    $scopeLines = Get-CWStartScopeLines -Coverage $Coverage -Counts $Counts -Zone $Zone
    $covered = [Collections.Generic.List[string]]::new()
    foreach ($entry in $Coverage) { foreach ($item in (Get-CWItems $entry['Since'])) { $covered.Add([string]$item['Name']) } }
    $items = Get-CWItems $Start.Items
    $build = {
        param([int]$Shown)
        $body = [Collections.Generic.List[object]]::new()
        $body.Add((New-CWCardLine -Text $headline -Bold -Size 'Large' -Color 'Attention'))
        foreach ($line in $scopeLines) { $body.Add((New-CWCardLine -Text $line)) }
        foreach ($entry in (Get-CWItems $Start['Breakdown'])) { $body.Add((New-CWCardLine -Text (Get-CWStartBreakdownLine -Entry $entry -Covered $covered.ToArray()))) }
        for ($i = 0; $i -lt $Shown; $i++) {
            $line = New-CWCardLine -Text (Get-CWStartItemLine -Item $items[$i] -Rds $Rds)
            if ($i -eq 0) { $line.separator = $true; $line.spacing = 'Medium' }
            $body.Add($line)
        }
        if ($Shown -lt $items.Count) { $body.Add((New-CWCardLine -Text ('本文に ' + $Shown + '件。全 ' + $items.Count + '件は、収集の PC の判定の記録 judgements\' + $Start.RunId + '.json にある') -Separator)) }
        $body.Add((New-CWFooter -RunId $Collection -Id $Start.Id -Zone $Zone))
        return New-CWTeamsMessage -Id $Start.Id -Kind 'Start' -Body $body.ToArray()
    }
    # 1通に収まる最も多い件数を、半分ずつ絞って見つける。
    # 1行は 60 バイトより大きいので、上限までに入る件数より多くは、試さない。
    $low = 0; $high = [Math]::Min($items.Count, [int]($script:CWTeamsLimitBytes / 60)); $fit = $null
    while ($low -le $high) {
        $middle = [int][Math]::Floor(($low + $high) / 2)
        $message = & $build $middle
        if ($message.Bytes -le $script:CWTeamsLimitBytes) { $fit = $message; $low = $middle + 1 }
        else { $high = $middle - 1 }
    }
    if ($null -eq $fit) { throw ('監視の開始 ' + $Start.Id + ' は、記録を除いても ' + $script:CWTeamsLimitBytes + ' バイトに収まりません。') }
    return $fit
}

function Get-CWProblemSubject {
    param([Parameter(Mandatory = $true)]$Problem)
    if ($script:CWSourceProblemTypes -ccontains [string]$Problem['Type']) { return (Get-CWSourceLabel ([string]$Problem['Subject'])) }
    return [string]$Problem['Subject']
}

function New-CWProblemMessage {
    # 運用の問題の発生か復旧（5.6）。Teams に知らせるものだけ（5.8）。
    # Problem: @{ Id; RunId; State = Raised か Resolved; Type; Subject; Since; Until; Detail }。
    # 設定の問題には、Continues（前に通った設定で続けているか）が付く。Collection は、収集の実行ID（フッターの時刻）。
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
            { $_ -ceq 'SourceUnread' -and [string]$Problem['Subject'] -ceq 'RdsMySQL' } { $body.Add((New-CWCardLine -Text '読めた版は、知らせに添える。MySQL の判定には使っていない。AWS のページで確かめる')); break }
            { $_ -ceq 'SourceFailed' -and [string]$Problem['Subject'] -ceq 'RdsMySQL' } {
                $body.Add((New-CWCardLine -Text 'この間、RDS で直った版は、新しくならない。MySQL の判定は、Oracle の勧告で続けている'))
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
            default { $line = $until + ' に直った。続いていた期間は ' + $span }
        }
        $body.Add((New-CWCardLine -Text $line))
    }
    $body.Add((New-CWFooter -RunId $Collection -Id $Problem['Id'] -Zone $Zone))
    return New-CWTeamsMessage -Id $Problem['Id'] -Kind 'Problem' -Body $body.ToArray()
}

function New-CWReportMessage {
    # 定期報告（5.7、5.8）。Report:
    # Id; RunId（報告を作った収集）; Previous（前の報告を作った判定。最初の報告では、最初の判定）;
    # FinishedAt; Runs（前の報告から後の、収集の回数）;
    # Sources: @{ Source; LastSuccess; FailedSince（最後の取得が成功なら $null）; FileTime（Red Hat のファイルの時点）};
    # EventReasons: 前の報告から後の各出来事の、最初の理由; ImportantCount: そのうち、重要の出来事の数;
    # Counts: @{ Products; Software }（監視製品の数）; Narrow: 通知の範囲を「重大だけ」にしている製品;
    # Problems: 続いている @{ Type; Subject; Since }; OldestUnsent: @{ Id; RunId } か $null。
    param([Parameter(Mandatory = $true)]$Report, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local)
    $today = ConvertTo-CWShownTime -Time $Report.RunId -Zone $Zone
    $body = [Collections.Generic.List[object]]::new()
    $headline = '定期報告  ' + $today.ToString('yyyy-MM-dd', $script:CWShownInvariant) + '（' + $script:CWWeekdayLabels[[int]$today.DayOfWeek] + '）'
    $body.Add((New-CWCardLine -Text $headline -Bold -Size 'Large'))
    $sources = Get-CWItems $Report.Sources
    $failed = [Collections.Generic.List[object]]::new()
    foreach ($entry in $sources) { if ($entry['FailedSince']) { $failed.Add($entry) } }
    $reasons = Get-CWItems $Report.EventReasons
    $updates = [string]$reasons.Count + '件'
    if ($reasons.Count -gt 0) { $updates += '（重大 ' + ($reasons.Count - [int]$Report.ImportantCount) + '件、重要 ' + [int]$Report.ImportantCount + '件）' }
    if ($failed.Count -eq 0) { $summary = '使っている' + $sources.Count + 'つの取得元をすべて確かめた。通知の対象の更新は' + $updates }
    else {
        $names = [Collections.Generic.List[string]]::new()
        foreach ($entry in $failed) { $names.Add((Get-CWSourceLabel ([string]$entry['Source']))) }
        $summary = ($sources.Count - $failed.Count).ToString() + 'つの取得元を確かめた。確かめた範囲で更新は' + $updates + '。' + ($names.ToArray() -join '、') + ' は取得できず'
    }
    $body.Add((New-CWCardLine -Text $summary))
    $body.Add((New-CWCardLine -Text ('期間: ' + (Format-CWShownTime -Time $Report.Previous -Zone $Zone) + ' から。収集 ' + $Report.Runs + '回。確認を終えた時刻 ' + (Format-CWShownTime -Time $Report.FinishedAt -Zone $Zone))))
    $counts = [Collections.Generic.List[string]]::new()
    foreach ($name in $script:CWReasonOrder) {
        $count = 0
        foreach ($reason in $reasons) { if ([string]$reason -ceq $name) { $count++ } }
        if ($count -gt 0) { $counts.Add($script:CWReasonLabels[$name] + ' ' + $count) }
    }
    $eventsText = '出来事: ' + $reasons.Count + '件'
    if ($counts.Count -gt 0) { $eventsText += '（' + ($counts.ToArray() -join '、') + '）' }
    $body.Add((New-CWCardLine -Text $eventsText))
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
    $body.Add((New-CWCardLine -Text ('最後に成功した時刻: ' + ($times.ToArray() -join '、'))))
    $range = 'すべて重要まで'
    $narrow = Get-CWItems $Report.Narrow
    if ($narrow.Count -gt 0) {
        $range = '重大だけ（' + ($narrow -join '、') + '）'
        if ($narrow.Count -lt [int]$Report.Counts['Products'] + [int]$Report.Counts['Software']) { $range += '、ほかは重要まで' }
    }
    $body.Add((New-CWCardLine -Text ('監視製品: 基本の製品 ' + [int]$Report.Counts['Products'] + '、個別に入れたソフト ' + [int]$Report.Counts['Software'] + '。通知の範囲: ' + $range)))
    $unchecked = 'なし'
    if ($failed.Count -gt 0) {
        $parts = [Collections.Generic.List[string]]::new()
        foreach ($entry in $failed) { $parts.Add((Get-CWSourceLabel ([string]$entry['Source'])) + ' は ' + (Format-CWShownTime -Time $entry['FailedSince'] -Zone $Zone) + ' から取得できず') }
        $unchecked = $parts.ToArray() -join '、'
    }
    $body.Add((New-CWCardLine -Text ('確かめていない範囲: ' + $unchecked)))
    $open = 'なし'
    $problems = Get-CWItems $Report.Problems
    if ($problems.Count -gt 0) {
        $parts = [Collections.Generic.List[string]]::new()
        foreach ($problem in $problems) { $parts.Add($script:CWProblemLabels[[string]$problem['Type']] + ': ' + (Get-CWProblemSubject $problem) + '（' + (Format-CWShownTime -Time $problem['Since'] -Zone $Zone) + ' から）') }
        $open = $parts.ToArray() -join '、'
    }
    $body.Add((New-CWCardLine -Text ('続いている問題: ' + $open)))
    $unsent = 'なし'
    if ($null -ne $Report.OldestUnsent) { $unsent = [string]$Report.OldestUnsent.Id + '（' + (Format-CWShownTime -Time $Report.OldestUnsent.RunId -Zone $Zone) + ' の収集）' }
    $body.Add((New-CWCardLine -Text ('いちばん古い未送信: ' + $unsent)))
    $body.Add((New-CWFooter -RunId $Report.RunId -Id $Report.Id -Zone $Zone))
    return New-CWTeamsMessage -Id $Report.Id -Kind 'Report' -Body $body.ToArray()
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
    # 監視の開始があれば、先頭に1行を置く。その回に知らせることが無ければ $null。
    param([AllowEmptyCollection()][object[]]$Events = @(), $Start)
    $entries = [Collections.Generic.List[string]]::new()
    if ($Events.Count -gt 0) {
        if ($null -ne $Start) { $entries.Add('監視の開始 ' + (Format-CWStartCounts $Start)) }
        $kev = 0
        $important = 0
        foreach ($event in $Events) {
            $entries.Add((Get-CWToastEventLine $event))
            if ($event.Now['KevAdded']) { $kev++ } elseif ([string]$event.Level -ceq 'Important') { $important++ }
        }
        $title = 'Critical Watch: 脆弱性 ' + (Format-CWLevelCounts -Count $Events.Count -Kev $kev -Important $important)
    }
    elseif ($null -ne $Start) {
        $title = 'Critical Watch: 監視の開始 ' + (Format-CWStartCounts $Start)
        foreach ($item in (Get-CWItems $Start.Items)) { $entries.Add((Get-CWStartItemLine $item)) }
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
