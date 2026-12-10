# 通知の文面（docs/design.md 5.8）: 収集の回の出来事、監視の開始、運用の問題、定期報告から
# 作る Teams のカードと Windows 通知の文。文を作るだけで、保存と送信は収集の仕事（5.7）。
#
# Teams: 文はすべて RichTextBlock の TextRun にする。Teams は Markdown として解釈せず、その
# まま表示するので、取得元から来た文や "_" を含む ID が、リンクや強調にならない。リンク
# だけは、決まった形の URL から作り、Markdown の TextBlock にする。
# メッセージは @{ Id; Kind; Text = 送る JSON; Bytes = その UTF-8 での大きさ }。
# 一部の理由にしか無い項目は $x['Name'] で読む。Set-StrictMode の下では、[ordered] の辞書に
# 無いキーを $x.Name で読むと例外になるため。
# src/Store.ps1（JSON、ID）と src/Judge.ps1（一覧、深刻度の順位）が要る。

$script:CWTeamsLimitBytes = 25600
$script:CWDescriptionLength = 120
$script:CWDetailLength = 200
$script:CWToastDetailLength = 60
# メッセージに製品ごとに載せる行の数。画面にはすべて載る（5.8）。
$script:CWShownRows = 5
$script:CWRowStatusLabels = @{ Affected = '影響あり'; NotAffected = '影響なし'; UnderInvestigation = '調査中' }
$script:CWShownInvariant = [Globalization.CultureInfo]::InvariantCulture
$script:CWSourceLabels = @{ NVD = 'NVD'; RedHat = 'Red Hat'; AmazonLinux2023 = 'ALAS'; OracleMySQL = 'Oracle'; CISAKEV = 'CISA KEV' }
$script:CWLinkOrder = @('NVD', 'CISAKEV', 'RedHat', 'AmazonLinux2023', 'OracleMySQL')
$script:CWReasonLabels = @{
    New = '新規'; FirstSeen = '既公開・今回初検知'; Critical = 'クリティカル化'; Target = '対象に該当'; Confirmed = '影響の確定'
    Kev = 'KEV 追加'; NotAffectedStated = '影響なしと明示'; Score = 'スコアの変化'; Ended = '重大の条件から外れた'
    Corrected = '関係の訂正'; Matched = '通知の条件に当たった'
}
$script:CWProblemLabels = @{
    SourceFailed = '取得元の失敗'; SourceWarning = '取得元の警告'; UnreadableFile = '読めないファイル'; SecretUnreadable = '秘密を復号できない'
    CollectionStopped = '収集の中断'; TeamsFailed = 'Teams への送信の失敗'; CollectionNotStarted = '収集の止まり'; TeamsUnsent = 'Teams に送れていないメッセージ'
}
# 収集タスクが見つけ、Teams にも知らせる問題。ほかの問題は Windows 通知だけ（5.8）。
$script:CWTeamsProblemTypes = @('SourceFailed', 'SourceWarning', 'UnreadableFile', 'SecretUnreadable', 'CollectionStopped')
$script:CWSourceProblemTypes = @('SourceFailed', 'SourceWarning')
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

function Get-CWSourceLabel([string]$Source) {
    if ($script:CWSourceLabels.ContainsKey($Source)) { return $script:CWSourceLabels[$Source] }
    return $Source
}

function Get-CWSourceLabels {
    param([AllowNull()]$Sources)
    $labels = New-Object 'Collections.Generic.List[string]'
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

function Format-CWBasisItem {
    param([Parameter(Mandatory = $true)]$Item)
    switch ([string]$Item.Kind) {
        'Score' { return 'CVSS ' + (Format-CWScoreValue $Item.Score) + '（' + $Item.Scorer + '、v' + $Item.Version + '）' }
        'Rating' { return $Item.Rater + ' の評価 ' + $Item.Level }
        default { return 'CISA KEV 掲載 ' + $Item.Added }
    }
}

function Get-CWBestScore {
    param([AllowNull()]$Values)
    $best = $null
    foreach ($score in (Get-CWItems $Values.Scores)) { if ($null -eq $best -or [decimal]$score.Score -gt [decimal]$best.Score) { $best = $score } }
    return $best
}

function Get-CWBestRating {
    param([AllowNull()]$Values)
    $best = $null
    if ($null -eq $Values.Ratings) { return $null }
    foreach ($rater in $Values.Ratings.Keys) {
        $level = [string]$Values.Ratings[$rater]
        if ($null -eq $best -or [int]$script:CWRatingRanks[$level] -gt [int]$script:CWRatingRanks[$best.Level]) { $best = [ordered]@{ Rater = [string]$rater; Level = $level } }
    }
    return $best
}

function Get-CWLevelItem {
    # 最も高いスコアか、最も高い深刻度を、根拠の項目にしたもの。記録が前に示していたものか、
    # 今示しているもの。どちらも無ければ $null。
    param([AllowNull()]$Values)
    $score = Get-CWBestScore $Values
    if ($null -ne $score) { return [ordered]@{ Kind = 'Score'; Scorer = $score.Scorer; Version = $score.Version; Score = $score.Score } }
    $rating = Get-CWBestRating $Values
    if ($null -ne $rating) { return [ordered]@{ Kind = 'Rating'; Rater = $rating.Rater; Level = $rating.Level } }
    return $null
}

function Format-CWLevel {
    param([AllowNull()]$Values)
    $item = Get-CWLevelItem $Values
    if ($null -eq $item) { return 'スコアなし' }
    return Format-CWBasisItem $item
}

function Format-CWLevelChange {
    # 同じ採点者と版のスコアが1つだけ変わったときは "CVSS 7.5 → 9.1（NVD、v3.1）"。
    # それ以外は、前後の両方をすべて書く。
    param([AllowEmptyCollection()][object[]]$Before = @(), [AllowNull()]$After)
    if ($Before.Count -eq 1 -and $null -ne $After -and [string]$Before[0].Kind -ceq 'Score' -and [string]$After.Kind -ceq 'Score' -and
        [string]$Before[0].Scorer -ceq [string]$After.Scorer -and [string]$Before[0].Version -ceq [string]$After.Version) {
        return 'CVSS ' + (Format-CWScoreValue $Before[0].Score) + ' → ' + (Format-CWScoreValue $After.Score) + '（' + $After.Scorer + '、v' + $After.Version + '）'
    }
    $from = 'スコアなし'
    if ($Before.Count -gt 0) {
        $parts = New-Object 'Collections.Generic.List[string]'
        foreach ($item in $Before) { $parts.Add((Format-CWBasisItem $item)) }
        $from = $parts.ToArray() -join '・'
    }
    $to = 'スコアなし'
    if ($null -ne $After) { $to = Format-CWBasisItem $After }
    return $from + ' → ' + $to
}

function Format-CWShortLevel {
    # 同じことを、Windows 通知のために短く書く。
    param([AllowNull()]$Values)
    $score = Get-CWBestScore $Values
    if ($null -ne $score) { return (Format-CWScoreValue $score.Score) }
    $rating = Get-CWBestRating $Values
    if ($null -ne $rating) { return $rating.Level }
    return ''
}

function Test-CWUsesRedHat {
    # Red Hat がその製品について記載する立場か。照会に失敗したら、関係は不明のままにするため。
    param([Parameter(Mandatory = $true)]$Product, [Parameter(Mandatory = $true)]$Settings)
    if (@($Settings.Sources) -cnotcontains 'RedHat') { return $false }
    return (@($Product.Sources).Count -eq 0 -or @($Product.Sources) -ccontains 'RedHat')
}

function Format-CWRelationRows {
    # 関係の根拠にした行を、取得元が書いたとおりに、取得元ごとにまとめる（5.8）:
    # "Red Hat の記載: Red Hat Enterprise Linux 9（openssl）は影響なし、…、ほか n行"。
    param([AllowEmptyCollection()][object[]]$Rows = @())
    $bySource = [ordered]@{}
    $shown = [Math]::Min($Rows.Count, $script:CWShownRows)
    for ($i = 0; $i -lt $shown; $i++) {
        $row = $Rows[$i]
        $source = [string]$row['Source']
        if (-not $bySource.Contains($source)) { $bySource[$source] = New-Object 'Collections.Generic.List[string]' }
        $text = [string]$row['Name']
        if ($row['Scope']) { $text += '（' + [string]$row['Scope'] + '）' }
        $status = [string]$row['Status']
        if ($script:CWKnownRowStatuses -ccontains $status) { $text += 'は' + $script:CWRowStatusLabels[$status] }
        else { $text += 'は「' + $status + '」' }
        $bySource[$source].Add($text)
    }
    $groups = New-Object 'Collections.Generic.List[string]'
    foreach ($source in $bySource.Keys) { $groups.Add((Get-CWSourceLabel $source) + ' の記載: ' + ($bySource[$source].ToArray() -join '、')) }
    $text = $groups.ToArray() -join '。'
    if ($Rows.Count -gt $shown) { $text += '、ほか ' + ($Rows.Count - $shown) + '行' }
    return $text
}

function Format-CWRelation {
    # 製品の1行（5.2、5.8）。根拠があり、照会にも失敗したときは、どちらも事実なので両方を書く。
    # 関係と根拠を読んだ日、その後に失敗。
    param(
        [Parameter(Mandatory = $true)]$Product, [Parameter(Mandatory = $true)]$Now, [Parameter(Mandatory = $true)]$Settings,
        [AllowNull()][string]$Query, [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone
    )
    $relation = $Now.Relations[$Product.Name]
    $value = [string]$relation.Value
    $unknown = (Test-CWUsesRedHat -Product $Product -Settings $Settings) -and @('Failed', 'NotTried') -ccontains $Query
    if ($value -ceq 'None') {
        if ($unknown) { return $Product.Name + ': 照会できず' }
        $others = Get-CWItems $relation['Others']
        if ($others.Count -eq 0) { return $Product.Name + ': 公開資料で確認できず' }
        $listed = [string]$others[0]
        if ($others.Count -gt 1) { $listed += ' ほか' + ($others.Count - 1) + '件' }
        return $Product.Name + ': 監視製品との関係を示す記載なし（記載: ' + $listed + '）'
    }
    $notes = New-Object 'Collections.Generic.List[string]'
    $text = '関係あり'
    switch ($value) {
        'Affected' { $notes.Add('影響を確認') }
        'UnderInvestigation' { $notes.Add('調査中') }
        default { $text = '影響なしと明示' }
    }
    $failed = $unknown -and $Query -ceq 'Failed'
    if ($failed -and $relation['Checked']) { $notes.Add((Format-CWShownTime -Time $relation['Checked'] -Zone $Zone -Format 'MM/dd') + ' に確認') }
    if ($notes.Count -gt 0) { $text += '（' + ($notes.ToArray() -join '、') + '）' }
    $text += '。' + (Format-CWRelationRows (Get-CWItems $relation['Rows']))
    # 影響なしと言えるのは、載せた行についてだけ。ほかの版やパッケージは不明のまま。
    if ($value -ceq 'NotAffected') { $text += '。記載の無い版とパッケージは未確認' }
    if ($failed) { $text += '。今回の照会は失敗' }
    return $Product.Name + ': ' + $text
}

function Format-CWReasonLine {
    # 見出しの下に、何が変わったかを書く行（5.3 の「示すもの」）。無ければ $null。
    param([Parameter(Mandatory = $true)]$Reason, [Parameter(Mandatory = $true)]$Now, [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone)
    $label = $script:CWReasonLabels[[string]$Reason.Name]
    $products = (Get-CWItems $Reason['Products'])
    $parts = New-Object 'Collections.Generic.List[string]'
    switch ([string]$Reason.Name) {
        { $_ -ceq 'New' -or $_ -ceq 'FirstSeen' } {
            if (-not $Reason['Published']) { return $null }
            return $label + ': 公開日 ' + (Format-CWShownTime -Time $Reason['Published'] -Zone $Zone -Format 'yyyy-MM-dd')
        }
        { $_ -ceq 'Critical' -or $_ -ceq 'Matched' } {
            $before = @()
            $was = Get-CWLevelItem $Reason['Before']
            if ($null -ne $was) { $before = @($was) }
            $after = $null
            $basis = (Get-CWItems $Now.Basis)
            if ($basis.Count -gt 0) { $after = $basis[0] }
            return $label + ': ' + (Format-CWLevelChange -Before $before -After $after)
        }
        'Target' {
            foreach ($name in $products) {
                $relation = $Now.Relations[$name]
                if ([string]$relation.Value -ceq 'UnderInvestigation') { $parts.Add((Get-CWSourceLabels $relation.Sources) + ' が ' + $name + ' への影響を調査中') }
                else { $parts.Add('対象製品に ' + $name + ' が加わった') }
            }
        }
        'Confirmed' { foreach ($name in $products) { $parts.Add($name + ' への影響を ' + (Get-CWSourceLabels $Now.Relations[$name].Sources) + ' が確認') } }
        'NotAffectedStated' { foreach ($name in $products) { $parts.Add((Get-CWSourceLabels $Now.Relations[$name].Sources) + ' が ' + $name + ' への影響なしと明示') } }
        'Corrected' {
            foreach ($name in $products) {
                $relation = $Now.Relations[$name]
                if ($null -ne $relation -and [string]$relation.Value -ceq 'NotAffected') { $parts.Add($name + ' は影響なしと明示（' + (Get-CWSourceLabels $relation.Sources) + '）') }
                else { $parts.Add($name + ' との関係を示す記録が無くなった') }
            }
        }
        'Score' {
            foreach ($change in (Get-CWItems $Reason['Changes'])) {
                $before = 'なし'; $after = 'なし'
                if ($null -ne $change['Rater']) {
                    if ($change['Before']) { $before = [string]$change['Before'] }
                    if ($change['After']) { $after = [string]$change['After'] }
                    $parts.Add($change['Rater'] + ' の評価 ' + $before + ' → ' + $after)
                }
                else {
                    if ($null -ne $change['Before']) { $before = Format-CWScoreValue $change['Before'] }
                    if ($null -ne $change['After']) { $after = Format-CWScoreValue $change['After'] }
                    $parts.Add('CVSS ' + $before + ' → ' + $after + '（' + $change['Scorer'] + '、v' + $change['Version'] + '）')
                }
            }
            return $label + ': ' + ($parts.ToArray() -join '、')
        }
        'Ended' { return $label + ': ' + (Format-CWLevelChange -Before (Get-CWItems $Reason['Before']['Basis']) -After (Get-CWLevelItem $Now)) }
        default { return $null }
    }
    if ($parts.Count -eq 0) { return $null }
    return $label + ': ' + ($parts.ToArray() -join '。')
}

function Get-CWLinkText {
    # 記録を持つ取得元ごとの、その記録へのリンク。決まった形の URL で作る（5.8）。
    param([Parameter(Mandatory = $true)][string]$Key, [AllowNull()]$Links)
    $isCve = $Key -cmatch '^CVE-[0-9]{4}-[0-9]{4,}$'
    $parts = New-Object 'Collections.Generic.List[string]'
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
    # Id と Kind のメッセージ。今の版と同じく、Body を Adaptive Card に入れる。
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
    # 1つの CVE の出来事（5.8）。Queries: キー -> その回の Red Hat の照会の結果（Found、NotFound、
    # Failed、NotTried）。上限を超えるメッセージは、説明文を載せない。
    param(
        [Parameter(Mandatory = $true)]$Event, [Parameter(Mandatory = $true)]$Settings,
        [Collections.IDictionary]$Queries = @{}, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local
    )
    $now = $Event.Now
    $labels = New-Object 'Collections.Generic.List[string]'
    foreach ($reason in (Get-CWItems $Event.Reasons)) { $labels.Add($script:CWReasonLabels[[string]$reason.Name]) }
    $query = $null
    if (Test-CWKey $Queries $Event.Key) { $query = [string]$Queries[$Event.Key] }
    foreach ($withDescription in @($true, $false)) {
        $body = New-Object 'Collections.Generic.List[object]'
        $color = 'Attention'
        if ([string]$Event.Kind -ceq 'Ended') { $color = $null }
        $body.Add((New-CWCardLine -Text (($labels.ToArray() -join '・') + '  ' + $Event.Key) -Bold -Size 'Large' -Color $color))
        foreach ($reason in (Get-CWItems $Event.Reasons)) {
            $line = Format-CWReasonLine -Reason $reason -Now $now -Zone $Zone
            if ($line) { $body.Add((New-CWCardLine -Text $line)) }
        }
        $basis = New-Object 'Collections.Generic.List[string]'
        foreach ($item in (Get-CWItems $now.Basis)) { $basis.Add((Format-CWBasisItem $item)) }
        if ($basis.Count -gt 0) { $body.Add((New-CWCardLine -Text ($basis.ToArray() -join '・'))) }
        else { $body.Add((New-CWCardLine -Text ('今の値: ' + (Format-CWLevel $now)))) }
        if ($withDescription -and $now.Description) { $body.Add((New-CWCardLine -Text (Get-CWShortText -Text $now.Description -Length $script:CWDescriptionLength) -Subtle)) }
        foreach ($product in $Settings.Targets) { $body.Add((New-CWCardLine -Text (Format-CWRelation -Product $product -Now $now -Settings $Settings -Query $query -Zone $Zone))) }
        switch ([string]$Event.ReviewWas) {
            'Done' { $body.Add((New-CWCardLine -Text '確認済みから未確認に戻した。前のメモは画面で見られる')) }
            'InProgress' { $body.Add((New-CWCardLine -Text '確認中から未確認に戻した。前のメモは画面で見られる')) }
        }
        $links = Get-CWLinkText -Key $Event.Key -Links $now.Links
        if ($links) { $body.Add((New-CWCardLinks $links)) }
        $body.Add((New-CWFooter -RunId $Event.RunId -Id $Event.Id -Zone $Zone))
        $message = New-CWTeamsMessage -Id $Event.Id -Kind 'Event' -Body $body.ToArray()
        if ($message.Bytes -le $script:CWTeamsLimitBytes) { return $message }
    }
    throw ($Event.Id + ' のメッセージは、説明文を除いても ' + $script:CWTeamsLimitBytes + ' バイトを超えます。')
}

function Get-CWStartItemLine {
    param([Parameter(Mandatory = $true)]$Item)
    $parts = New-Object 'Collections.Generic.List[string]'
    $score = Get-CWBestScore $Item.Now
    $rating = Get-CWBestRating $Item.Now
    if ($null -ne $score) { $parts.Add('CVSS ' + (Format-CWScoreValue $score.Score)) }
    elseif ($null -ne $rating) { $parts.Add($rating.Rater + ' の評価 ' + $rating.Level) }
    if ($Item.Now.KevAdded) { $parts.Add('KEV') }
    foreach ($name in $Item.Now.Relations.Keys) {
        $value = [string]$Item.Now.Relations[$name].Value
        if ($value -ceq 'Affected') { $parts.Add($name + ' 関係あり') }
        elseif ($value -ceq 'UnderInvestigation') { $parts.Add($name + ' 調査中') }
    }
    return $Item.Key + '  ' + ($parts.ToArray() -join '・')
}

function New-CWStartMessage {
    # 監視の開始（5.5）: 何を数え、何を確かめ、何を確かめていないか。そして、1通に収まるだけの
    # 記録を1件1行で載せる。Coverage: 使う取得元ごとに1つ。@{ Source; Read = 最後まで読んだか;
    # Since = 変更分を読む取得元なら、読んだ最初の変更の時刻。それ以外は $null }。
    param(
        [Parameter(Mandatory = $true)]$Start, [AllowEmptyCollection()][object[]]$Coverage = @(),
        [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local
    )
    if ($Start.First) { $scope = '初めての収集で' }
    else {
        $scopes = New-Object 'Collections.Generic.List[string]'
        if ((Get-CWItems $Start.Sources).Count -gt 0) { $scopes.Add((Get-CWSourceLabels $Start.Sources) + ' を使い始めた') }
        if ((Get-CWItems $Start.Products).Count -gt 0) { $scopes.Add(((Get-CWItems $Start.Products) -join '、') + ' を加えた') }
        $scope = ($scopes.ToArray() -join '。') + '。'
    }
    $headline = '監視の開始  ' + $scope + '重大 ' + $Start.Count + '件（うち KEV ' + $Start.KevCount + '件）'
    $checked = New-Object 'Collections.Generic.List[string]'
    $unchecked = New-Object 'Collections.Generic.List[string]'
    foreach ($entry in $Coverage) {
        $label = Get-CWSourceLabel ([string]$entry.Source)
        if (-not $entry['Read']) { $unchecked.Add($label + ' は取得できず'); continue }
        if ($entry['Since']) {
            $since = Format-CWShownTime -Time $entry['Since'] -Zone $Zone -Format 'yyyy-MM-dd'
            $checked.Add($label + ' は ' + $since + ' 以降の変更')
            $unchecked.Add($label + ' の ' + $since + ' より前の変更')
        }
        else { $checked.Add($label + ' は全件') }
    }
    $items = (Get-CWItems $Start.Items)
    $build = {
        param([int]$Shown)
        $body = New-Object 'Collections.Generic.List[object]'
        $body.Add((New-CWCardLine -Text $headline -Bold -Size 'Large' -Color 'Attention'))
        if ($Coverage.Count -gt 0) {
            $checkedText = 'なし'
            if ($checked.Count -gt 0) { $checkedText = $checked.ToArray() -join '。' }
            $uncheckedText = 'なし'
            if ($unchecked.Count -gt 0) { $uncheckedText = $unchecked.ToArray() -join '。' }
            $body.Add((New-CWCardLine -Text ('確かめた範囲: ' + $checkedText)))
            $body.Add((New-CWCardLine -Text ('確かめていない範囲: ' + $uncheckedText)))
        }
        for ($i = 0; $i -lt $Shown; $i++) {
            $line = New-CWCardLine -Text (Get-CWStartItemLine $items[$i])
            if ($i -eq 0) { $line.separator = $true; $line.spacing = 'Medium' }
            $body.Add($line)
        }
        if ($Shown -lt $items.Count) { $body.Add((New-CWCardLine -Text ('本文に ' + $Shown + '件。全 ' + $items.Count + '件は収集の PC の画面で見られる') -Separator)) }
        $body.Add((New-CWFooter -RunId $Start.RunId -Id $Start.Id -Zone $Zone))
        return New-CWTeamsMessage -Id $Start.Id -Kind 'Start' -Body $body.ToArray()
    }
    # 1通に収まる最も多い件数を、半分ずつ絞って見つける。
    $low = 0; $high = $items.Count; $fit = $null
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
    if ($script:CWSourceProblemTypes -ccontains [string]$Problem.Type) { return (Get-CWSourceLabel ([string]$Problem.Subject)) }
    return [string]$Problem.Subject
}

function New-CWProblemMessage {
    # 運用の問題の発生か復旧（5.6）。Teams に知らせるものだけ（5.8）。
    # Problem: @{ Id; RunId; State = Raised か Resolved; Type; Subject; Since; Until; Detail }。
    param([Parameter(Mandatory = $true)]$Problem, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local)
    $type = [string]$Problem.Type
    if ($script:CWTeamsProblemTypes -cnotcontains $type) { throw ('Teams には ' + $type + ' を知らせません（docs/design.md 5.8）。') }
    $subject = Get-CWProblemSubject $Problem
    $since = Format-CWShownTime -Time $Problem.Since -Zone $Zone
    $body = New-Object 'Collections.Generic.List[object]'
    if ([string]$Problem.State -ceq 'Raised') {
        $body.Add((New-CWCardLine -Text ('発生  ' + $script:CWProblemLabels[$type] + ': ' + $subject) -Bold -Size 'Large' -Color 'Warning'))
        $line = $since + ' から。'
        if ($Problem.Detail) { $line += (Get-CWShortText -Text $Problem.Detail -Length $script:CWDetailLength) }
        $body.Add((New-CWCardLine -Text $line))
        if ($type -ceq 'SourceFailed') { $body.Add((New-CWCardLine -Text ('この間、' + $subject + ' の範囲は確かめていない。0件という意味ではない'))) }
    }
    else {
        $body.Add((New-CWCardLine -Text ('復旧  ' + $script:CWProblemLabels[$type] + ': ' + $subject) -Bold -Size 'Large' -Color 'Good'))
        $until = Format-CWShownTime -Time $Problem.Until -Zone $Zone
        $done = ' に直った。'
        if ($type -ceq 'SourceFailed') { $done = ' に取得できた。' }
        $body.Add((New-CWCardLine -Text ($until + $done + '止まっていた期間は ' + $since + '〜' + (Format-CWShownTime -Time $Problem.Until -Zone $Zone -Format 'HH:mm'))))
    }
    $body.Add((New-CWFooter -RunId $Problem.RunId -Id $Problem.Id -Zone $Zone))
    return New-CWTeamsMessage -Id $Problem.Id -Kind 'Problem' -Body $body.ToArray()
}

function New-CWReportMessage {
    # 定期報告（5.7）。Report:
    # Id; RunId（報告を作った回）; Scheduled; PreviousScheduled（最初の報告の前は $null）;
    # FinishedAt; Late（予定の回より後の回が作った）; Runs;
    # Sources: @{ Source; LastSuccess; FailedSince（最後の取得が成功なら $null）};
    # EventReasons: 前の報告から後の各出来事の、最初の理由;
    # 件数の Unreviewed; NoEvidence; QueryFailed; Waiting; 日数の LongestWaitDays;
    # Problems: 続いている @{ Type; Subject; Since }; OldestUnsent: @{ Id; RunId } か $null。
    param([Parameter(Mandatory = $true)]$Report, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local)
    $scheduled = ConvertTo-CWShownTime -Time $Report.Scheduled -Zone $Zone
    $body = New-Object 'Collections.Generic.List[object]'
    $headline = '定期報告  ' + $scheduled.ToString('yyyy-MM-dd', $script:CWShownInvariant) + '（' + $script:CWWeekdayLabels[[int]$scheduled.DayOfWeek] + '）' + $scheduled.ToString('HH:mm', $script:CWShownInvariant) + ' の予定'
    $body.Add((New-CWCardLine -Text $headline -Bold -Size 'Large'))
    if ($Report.Late) {
        $body.Add((New-CWCardLine -Text ($scheduled.ToString('HH:mm', $script:CWShownInvariant) + ' の予定の収集が無く、' + (Format-CWShownTime -Time $Report.RunId -Zone $Zone -Format 'HH:mm') + ' の収集で作った')))
    }
    $sources = (Get-CWItems $Report.Sources)
    $failed = New-Object 'Collections.Generic.List[object]'
    foreach ($entry in $sources) { if ($entry.FailedSince) { $failed.Add($entry) } }
    $reasons = (Get-CWItems $Report.EventReasons)
    if ($failed.Count -eq 0) { $summary = '使っている' + $sources.Count + 'つの取得元をすべて確かめた。通知の対象の更新は' + $reasons.Count + '件' }
    else {
        $names = New-Object 'Collections.Generic.List[string]'
        foreach ($entry in $failed) { $names.Add((Get-CWSourceLabel ([string]$entry.Source))) }
        $summary = ($sources.Count - $failed.Count).ToString() + 'つの取得元を確かめた。確かめた範囲で更新は' + $reasons.Count + '件。' + ($names.ToArray() -join '、') + ' は取得できず'
    }
    $body.Add((New-CWCardLine -Text $summary))
    $from = '監視の開始から'
    if ($Report.PreviousScheduled) { $from = (Format-CWShownTime -Time $Report.PreviousScheduled -Zone $Zone) + ' の報告から' }
    $body.Add((New-CWCardLine -Text ('期間: ' + $from + '。収集 ' + $Report.Runs + '回。確認を終えた時刻 ' + (Format-CWShownTime -Time $Report.FinishedAt -Zone $Zone))))
    $counts = New-Object 'Collections.Generic.List[string]'
    foreach ($name in $script:CWReasonOrder) {
        $count = @($reasons | Where-Object { $_ -ceq $name }).Count
        if ($count -gt 0) { $counts.Add($script:CWReasonLabels[$name] + ' ' + $count) }
    }
    $eventsText = '出来事: ' + $reasons.Count + '件'
    if ($counts.Count -gt 0) { $eventsText += '（' + ($counts.ToArray() -join '、') + '）' }
    $body.Add((New-CWCardLine -Text ($eventsText + '。未確認 ' + $Report.Unreviewed + '件')))
    $times = New-Object 'Collections.Generic.List[string]'
    foreach ($entry in $sources) {
        $when = 'なし'
        if ($entry.LastSuccess) {
            $local = ConvertTo-CWShownTime -Time $entry.LastSuccess -Zone $Zone
            $format = 'MM-dd HH:mm'
            if ($local.Date -eq $scheduled.Date) { $format = 'HH:mm' }
            $when = $local.ToString($format, $script:CWShownInvariant)
        }
        $times.Add((Get-CWSourceLabel ([string]$entry.Source)) + ' ' + $when)
    }
    $body.Add((New-CWCardLine -Text ('最後に成功した時刻: ' + ($times.ToArray() -join '、'))))
    $unchecked = 'なし'
    if ($failed.Count -gt 0) {
        $parts = New-Object 'Collections.Generic.List[string]'
        foreach ($entry in $failed) { $parts.Add((Get-CWSourceLabel ([string]$entry.Source)) + ' は ' + (Format-CWShownTime -Time $entry.FailedSince -Zone $Zone) + ' から取得できず') }
        $unchecked = $parts.ToArray() -join '、'
    }
    $body.Add((New-CWCardLine -Text ('確かめていない範囲: ' + $unchecked)))
    $relation = '製品との関係: 公開資料で確認できず ' + $Report.NoEvidence + '件、照会できず ' + $Report.QueryFailed + '件。照会待ち ' + $Report.Waiting + '件'
    if ([int]$Report.Waiting -gt 0) { $relation += '（最長 ' + $Report.LongestWaitDays + '日）' }
    $body.Add((New-CWCardLine -Text $relation))
    $open = 'なし'
    $problems = (Get-CWItems $Report.Problems)
    if ($problems.Count -gt 0) {
        $parts = New-Object 'Collections.Generic.List[string]'
        foreach ($problem in $problems) { $parts.Add($script:CWProblemLabels[[string]$problem.Type] + ': ' + (Get-CWProblemSubject $problem) + '（' + (Format-CWShownTime -Time $problem.Since -Zone $Zone) + ' から）') }
        $open = $parts.ToArray() -join '、'
    }
    $body.Add((New-CWCardLine -Text ('続いている問題: ' + $open)))
    $unsent = 'なし'
    if ($null -ne $Report.OldestUnsent) { $unsent = [string]$Report.OldestUnsent.Id + '（' + (Format-CWShownTime -Time $Report.OldestUnsent.RunId -Zone $Zone) + ' の収集）' }
    $body.Add((New-CWCardLine -Text ('いちばん古い未送信: ' + $unsent)))
    $body.Add((New-CWFooter -RunId $Report.RunId -Id $Report.Id -Zone $Zone))
    return New-CWTeamsMessage -Id $Report.Id -Kind 'Report' -Body $body.ToArray()
}

function Get-CWToastEventLine {
    param([Parameter(Mandatory = $true)]$Event)
    $labels = New-Object 'Collections.Generic.List[string]'
    $level = Format-CWShortLevel $Event.Now
    foreach ($reason in (Get-CWItems $Event.Reasons)) {
        $labels.Add($script:CWReasonLabels[[string]$reason.Name])
        if (@('Critical', 'Matched', 'Ended') -ccontains [string]$reason.Name) {
            $before = Format-CWShortLevel $reason['Before']
            if ($before) { $level = $before + ' → ' + $level }
        }
    }
    return ($Event.Key + ' ' + ($labels.ToArray() -join '・') + ' ' + $level).Trim()
}

function New-CWRunToast {
    # 1回の収集の記録についての Windows 通知（5.8）: タイトルに件数、続けて Teams と同じ順で
    # 先頭の2件。その回に記録について知らせることが無ければ $null。
    param([AllowEmptyCollection()][object[]]$Events = @(), $Start)
    $entries = New-Object 'Collections.Generic.List[string]'
    if ($Events.Count -gt 0) {
        if ($null -ne $Start) { $entries.Add('監視の開始 重大 ' + $Start.Count + '件（うち KEV ' + $Start.KevCount + '件）') }
        $kev = 0
        foreach ($event in $Events) {
            $entries.Add((Get-CWToastEventLine $event))
            if ($event.Now.KevAdded) { $kev++ }
        }
        $title = 'Critical Watch: 脆弱性 ' + $Events.Count + '件（うち KEV ' + $kev + '件）'
    }
    elseif ($null -ne $Start) {
        $title = 'Critical Watch: 監視の開始 重大 ' + $Start.Count + '件（うち KEV ' + $Start.KevCount + '件）'
        foreach ($item in (Get-CWItems $Start.Items)) { $entries.Add((Get-CWStartItemLine $item)) }
    }
    else { return $null }
    $lines = New-Object 'Collections.Generic.List[string]'
    for ($i = 0; $i -lt [Math]::Min(2, $entries.Count); $i++) { $lines.Add($entries[$i]) }
    if ($entries.Count -gt 2) { $lines[1] = $lines[1] + ' ほか' + ($entries.Count - 2) + '件' }
    return [ordered]@{ Title = $title; Lines = $lines.ToArray() }
}

function New-CWProblemToast {
    # 運用の問題の発生か復旧についての Windows 通知（5.8）。
    param([Parameter(Mandatory = $true)]$Problem, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local)
    $type = [string]$Problem.Type
    $state = '発生'
    if ([string]$Problem.State -cne 'Raised') { $state = '復旧' }
    $title = 'Critical Watch: ' + $state + ' ' + $script:CWProblemLabels[$type]
    if ($type -ceq 'CollectionNotStarted') {
        $first = (Format-CWShownTime -Time $Problem.Subject -Zone $Zone -Format 'HH:mm') + ' の予定の収集が始まっていない'
        if ($state -ceq '復旧') { $first = (Format-CWShownTime -Time $Problem.Subject -Zone $Zone -Format 'HH:mm') + ' の予定の後に収集が始まった' }
    }
    else {
        $first = Get-CWProblemSubject $Problem
        if ($Problem.Detail -and $state -ceq '発生') { $first += ': ' + (Get-CWShortText -Text $Problem.Detail -Length $script:CWToastDetailLength) }
    }
    # 始まらなかった収集には、それ自身の開始の時刻が無い。時刻は、監視タスクが見つけた時刻にする。
    if ($state -ceq '発生' -and $type -ceq 'CollectionNotStarted') { $second = (Format-CWShownTime -Time $Problem.Since -Zone $Zone) + ' に確認' }
    elseif ($state -ceq '発生') { $second = (Format-CWShownTime -Time $Problem.Since -Zone $Zone) + ' から' }
    else { $second = (Format-CWShownTime -Time $Problem.Until -Zone $Zone) + ' に直った' }
    return [ordered]@{ Title = $title; Lines = @($first, $second) }
}
