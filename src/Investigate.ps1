# 調査の共通の部品（docs/design.md 7.1 の「取得元ごとの調査」「変わっていなければ受け取らない」、
# 7.2 の調査の記録）。取得元ごとの調査（src/investigations/）が使う。
# 1つの調査がすることは、3つだけ。自分の取得元の、いちばん新しい調査の記録を読む。取得元から
# 取得して読む。結果と、読んだ観測のすべてを、調査の記録（sites\<取得元>\<実行ID>.json）として
# 保存して終わる。ほかの取得元の記録も、判定の記録も読まない。
# 調査の結果（記録の Result）:
#   Complete 最後まで読めた          Same    変わっていない（観測は書かない）
#   Partial  一部を読めず            Failed  取得できず          Unused  使わない
# 通信、時計、待ち時間は、Context で受け取る。テストは、実際の取得元からの応答を控え、時計だけを進めて動かす（11章）。
# Context: @{ DataDirectory; Collection = 収集の実行ID; Fetch; Clock; Wait; Zone; Echo; Log; LastId }。
#   Fetch は、要求 @{ Url; LimitSeconds; KeepGzip; Packed; IfModifiedSince; IfNoneMatch } を受け取り、
#   応答 @{ Status; Text か Bytes; LastModified; ETag } を返す（src/Http.ps1 の Invoke-CWHttpGet と同じ）。
#   @{ Urls } を渡すと、すべての文書を同時に取り、@{ Items; Stopped } を返す（同じく Invoke-CWHttpGetMany）。
#   LastId は、この収集の中で最後に作った実行ID。新しい実行ID は、必ずそれより後にする（7.2）。
# src/Store.ps1、src/Judge.ps1（辞書と一覧の読み方）、src/Messages.ps1（時刻の出し方）が要る。

$script:CWSiteResults = @('Complete', 'Same', 'Partial', 'Failed', 'Unused')
# 進行ログに出す、調査の名前（8章）。
$script:CWSiteLabels = @{ NVD = 'NVD'; NVDScore = 'NVD のスコア'; CISAKEV = 'CISA KEV'; AmazonLinux2023 = 'ALAS'; AmazonLinuxVEX = 'Amazon Linux の VEX'; OracleMySQL = 'Oracle の MySQL'; RdsMySQL = 'RDS の修正版'; RedHat = 'Red Hat'; RedHatStreams = 'RHEL 8 の部品の期限' }
$script:CWTimeTextFormat = 'yyyy-MM-ddTHH:mm:ss.fffZ'
$script:CWInvestigateInvariant = [Globalization.CultureInfo]::InvariantCulture

function Format-CWTimeText {
    param([Parameter(Mandatory = $true)][DateTimeOffset]$Time)
    return $Time.UtcDateTime.ToString($script:CWTimeTextFormat, $script:CWInvestigateInvariant)
}

function ConvertFrom-CWTimeText {
    # 記録に書いた時刻（オフセットが無ければ UTC）。
    param([Parameter(Mandatory = $true)][string]$Text)
    return [DateTimeOffset]::Parse($Text, $script:CWInvestigateInvariant, [Globalization.DateTimeStyles]::AssumeUniversal)
}

function Format-CWCount {
    # 件数。3桁ごとに区切る（1,825）。
    param([Parameter(Mandatory = $true)][long]$Count)
    return $Count.ToString('#,0', $script:CWInvestigateInvariant)
}

function Write-CWProgress {
    # 進行ログに1行書く。Echo のときは、同じ行を画面にも出す。
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)][string]$Message)
    Write-CWLogLine -Writer $Context.Log -Message $Message -NowUtc (& $Context.Clock)
    if ($Context.Echo) { Write-Host $Message }
}

function New-CWStepId {
    # この収集の中の、新しい調査か判定の実行ID。最後に作った実行ID より、必ず後になる（7.2）。
    param([Parameter(Mandatory = $true)]$Context)
    $id = New-CWRunId -DataDirectory $Context.DataDirectory -NowUtc (& $Context.Clock) -Latest $Context.LastId
    $Context.LastId = $id
    return $id
}

function Get-CWSiteFolder {
    param([Parameter(Mandatory = $true)][string]$DataDirectory, [Parameter(Mandatory = $true)][string]$Source)
    return Join-Path (Join-Path $DataDirectory 'sites') $Source
}

function Test-CWSiteRecord {
    # 読めた JSON が、その取得元の、その ID の調査の記録か（4.2）。
    param([Parameter(Mandatory = $true)]$Read, [Parameter(Mandatory = $true)][string]$Source, [Parameter(Mandatory = $true)][string]$Id)
    if (-not $Read.Ok) { return $false }
    foreach ($field in @('RunId', 'Source', 'Result')) { if (-not (Test-CWKey $Read.Value $field)) { return $false } }
    if ([string]$Read.Value['RunId'] -cne $Id -or [string]$Read.Value['Source'] -cne $Source) { return $false }
    return ($script:CWSiteResults -ccontains [string]$Read.Value['Result'])
}

function Read-CWSiteRecord {
    # 1つの調査の記録。読めなければ（無い、書きかけ、ほかの記録）$null。
    param([Parameter(Mandatory = $true)][string]$DataDirectory, [Parameter(Mandatory = $true)][string]$Source, [Parameter(Mandatory = $true)][string]$Id)
    $path = Join-Path (Get-CWSiteFolder $DataDirectory $Source) ($Id + '.json')
    if (-not [IO.File]::Exists($path)) { return $null }
    $read = Read-CWJsonFile -Path $path
    if (-not (Test-CWSiteRecord -Read $read -Source $Source -Id $Id)) { return $null }
    return $read.Value
}

function Read-CWLatestSite {
    # その取得元の、読める、いちばん新しい調査の記録。1つも無ければ $null。書きかけの記録は、
    # その調査が無かったものとして飛ばす（7.2。読めないファイルとして知らせるのは、判定）。
    param([Parameter(Mandatory = $true)][string]$DataDirectory, [Parameter(Mandatory = $true)][string]$Source)
    $ids = Get-CWStoredIds -Folder (Get-CWSiteFolder $DataDirectory $Source) -Extension '.json' -Pattern $script:CWRunIdPattern
    for ($i = $ids.Length - 1; $i -ge 0; $i--) {
        $record = Read-CWSiteRecord -DataDirectory $DataDirectory -Source $Source -Id $ids[$i]
        if ($null -ne $record) { return $record }
    }
    return $null
}

function Get-CWSitePlan {
    # 取得元に、前に受け取ったときから変わっていれば送る、と求めるか（7.1 の表）。
    # 返すもの: Conditional = 前の値を要求に付けるか。Compare = 読んだ観測を、前の記録の値
    # （Digest）と比べるか。Target = 「変わっていない」のときに指す、観測のある記録の ID。
    # Received = 本文を受け取って読んだ、いちばん新しい調査の ID。Responses = URL -> 前の応答の値。
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)][string]$Source, [AllowNull()]$Previous)
    $plan = [ordered]@{ Conditional = $false; Compare = $false; Target = $null; Received = $null; Responses = @{} }
    # 初めて取る。前の調査が「取得できず」か「使わない」だった。付ける値も、比べる値も無い。
    if ($null -eq $Previous -or @('Failed', 'Unused') -ccontains [string]$Previous['Result']) { return $plan }
    $plan.Target = [string]$Previous['RunId']
    if ([string]$Previous['Result'] -ceq 'Same') { $plan.Target = [string]$Previous['Same'] }
    $plan.Received = [string]$Previous['Received']
    if (-not $plan.Target -or -not $plan.Received -or -not $Previous['Digest']) { $plan.Target = $null; return $plan }
    $folder = Get-CWSiteFolder $Context.DataDirectory $Source
    # 指す記録が、フォルダーに無い（人が、別の場所に移した）。もう一度受け取って、比べずに書く。
    if (-not [IO.File]::Exists((Join-Path $folder ($plan.Target + '.json')))) { $plan.Target = $null; return $plan }
    foreach ($entry in (Get-CWItems $Previous['Responses'])) { $plan.Responses[[string]$entry['Url']] = $entry }
    $plan.Compare = $true
    # その日（収集の PC の日付）の最初の調査は、取得元の「変わっていない」という答えを信じずに、
    # すべてを受け取る。指す記録が後から壊れていないかも、ここで確かめる。壊れていれば、比べずに書く。
    $today = [TimeZoneInfo]::ConvertTime((& $Context.Clock), $Context.Zone).Date
    $received = [TimeZoneInfo]::ConvertTime((ConvertFrom-CWTimeId $plan.Received), $Context.Zone).Date
    if ($received -lt $today) {
        if ($plan.Target -cne [string]$Previous['RunId'] -and $null -eq (Read-CWSiteRecord -DataDirectory $Context.DataDirectory -Source $Source -Id $plan.Target)) {
            $plan.Compare = $false
            $plan.Target = $null
        }
        return $plan
    }
    $plan.Conditional = $true
    return $plan
}

function Get-CWSiteResponse {
    # 取得元の1つの URL の応答。Plan が、前の値を付けると決めていれば、前に受け取った応答の
    # 更新時刻を付ける。更新時刻が無く、印があれば、印を付ける。どちらも無ければ、何も付けない（7.1）。
    # 返すもの: 応答（Status が 304 なら、変わっていない）。Entry に、調査の記録に書く値を持つ。
    param(
        [Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Plan, [Parameter(Mandatory = $true)][string]$Url,
        [double]$LimitSeconds = -1, [switch]$KeepGzip, [switch]$Packed, [switch]$Unconditional
    )
    $request = @{ Url = $Url; LimitSeconds = $LimitSeconds; KeepGzip = [bool]$KeepGzip; Packed = [bool]$Packed; IfModifiedSince = $null; IfNoneMatch = $null }
    if ($Plan.Conditional -and -not $Unconditional -and $Plan.Responses.ContainsKey($Url)) {
        $before = $Plan.Responses[$Url]
        if ($before['LastModified']) { $request.IfModifiedSince = [string]$before['LastModified'] }
        elseif ($before['ETag']) { $request.IfNoneMatch = [string]$before['ETag'] }
    }
    $response = & $Context.Fetch $request
    $status = [int]$response['Status']
    if ($status -eq 304 -and -not $request.IfModifiedSince -and -not $request.IfNoneMatch) { throw ($Url + ': 値を付けていない要求に、変わっていない（304）と答えた') }
    $result = [ordered]@{ Status = $status; Text = $null; Bytes = $null; Entry = $null }
    if ($status -eq 304) { return $result }
    if (Test-CWKey $response 'Text') { $result.Text = [string]$response['Text'] }
    if (Test-CWKey $response 'Bytes') { $result.Bytes = $response['Bytes'] }
    $entry = [ordered]@{ Url = $Url; LastModified = $null; ETag = $null }
    if ((Test-CWKey $response 'LastModified') -and $response['LastModified']) { $entry.LastModified = [string]$response['LastModified'] }
    if ((Test-CWKey $response 'ETag') -and $response['ETag']) { $entry.ETag = [string]$response['ETag'] }
    $result.Entry = $entry
    return $result
}

function Get-CWSortedRecords {
    # 観測を、キーの順に並べたもの。取得元が、記録の並びだけを変えたときに、同じ内容になる（7.1）。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Records)
    $sorted = [ordered]@{}
    foreach ($key in (Get-CWSortedKeys $Records)) { $sorted[$key] = $Records[$key] }
    return $sorted
}

function Get-CWSiteDigest {
    # 読んだ観測（観測、読めない記録、影響なしだけの CVE の ID）の内容を見分ける値（SHA-256）。
    # 保存するのと同じ形の JSON から作る。Records は、キーの順に並べたものを渡す。行の並びや
    # 書き方が変われば、違う値になる。同じと言い切れないときは、書く側に倒す（7.1）。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Records, [AllowEmptyCollection()][object[]]$Unread = @(), [AllowEmptyCollection()][string[]]$Cleared = @(), [string]$Mark = '')
    $text = (ConvertTo-CWJson ([ordered]@{ Records = $Records; Unread = $Unread; Cleared = $Cleared })) + $Mark
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text)))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Format-CWAgo {
    # 「51分前」「1時間19分前」。
    param([Parameter(Mandatory = $true)][TimeSpan]$Age)
    $minutes = [long][Math]::Floor([Math]::Max(0, $Age.TotalMinutes))
    if ($minutes -lt 60) { return ([string]$minutes + '分前') }
    $hours = [long][Math]::Floor($minutes / 60)
    $rest = $minutes - $hours * 60
    if ($rest -eq 0) { return ([string]$hours + '時間前') }
    return ([string]$hours + '時間' + [string]$rest + '分前')
}

function Format-CWLogTime {
    # 進行ログに出す時刻。その日のうちなら時刻だけ、違う日なら日付も書く。
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Time)
    $shown = ConvertTo-CWShownTime -Time $Time -Zone $Context.Zone
    $format = 'MM-dd HH:mm'
    if ($shown.Date -eq [TimeZoneInfo]::ConvertTime((& $Context.Clock), $Context.Zone).Date) { $format = 'HH:mm' }
    return $shown.ToString($format, $script:CWInvestigateInvariant)
}

function Get-CWUnreadText {
    # 読めない記録を、「ID（理由）」の1つの文にする。ID を読めなかった記録は、理由だけ。Length が
    # 0 より大きければ、理由をその長さで切る。
    param([Parameter(Mandatory = $true)]$Entry, [Parameter(Mandatory = $true)][int]$Length)
    $reason = ([regex]::Replace([string]$Entry['Detail'], '\s+', ' ')).Trim()
    if ($Length -gt 0 -and $reason.Length -gt $Length) { $reason = $reason.Substring(0, $Length) + '…' }
    if ($Entry['Key']) { return ([string]$Entry['Key'] + '（' + $reason + '）') }
    return ('ID を読めない記録（' + $reason + '）')
}

function Save-CWSiteRecord {
    # 調査の記録を、新しいファイルとして保存し、進行ログに結果を出す。保存できなければ、例外を
    # 投げる（収集は、終了コード 1 で終わる。9章）。返すもの: @{ RunId; Source; Result }。
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)][Collections.IDictionary]$Record, [Parameter(Mandatory = $true)][string]$Line)
    $source = [string]$Record['Source']
    $Record['Finished'] = Format-CWTimeText (& $Context.Clock)
    $path = Join-Path (Get-CWSiteFolder $Context.DataDirectory $source) ([string]$Record['RunId'] + '.json')
    Write-CWNewFile -Path $path -Text (ConvertTo-CWJson $Record)
    Write-CWProgress $Context ($script:CWSiteLabels[$source] + ' の調査: ' + $Line)
    foreach ($entry in (Get-CWItems $Record['Unread'])) {
        if (@('Partial', 'Failed') -ccontains [string]$Record['Result']) { Write-CWProgress $Context ($script:CWSiteLabels[$source] + ' の調査: 読めない記録: ' + (Get-CWUnreadText $entry -1)) }
    }
    return [ordered]@{ RunId = [string]$Record['RunId']; Source = $source; Result = [string]$Record['Result'] }
}

function New-CWSiteRecord {
    # 調査の記録の、どの結果にも共通の部分（7.2）。
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)][string]$Source, [Parameter(Mandatory = $true)][string]$Id, [Parameter(Mandatory = $true)][DateTimeOffset]$Started)
    return [ordered]@{ RunId = $Id; Started = (Format-CWTimeText $Started); Finished = $null; Source = $Source; Collection = [string]$Context.Collection; Result = $null }
}

function Invoke-CWListInvestigation {
    # 一覧やファイルのすべてを読む取得元（CISA KEV、ALAS、Amazon Linux の VEX、Oracle の MySQL、RDS の修正版、Red Hat）の、1回の調査。
    # Read は、その取得元の取り方。Context、Plan（Get-CWSitePlan）、Previous（前の記録）を受け取り、
    # 次のどちらかを返す。失敗は、例外で知らせる。
    #   @{ Same = $true; Tail }  取得元が、前に受け取ったときから変わっていないと答えた
    #   @{ Records; Unread; Cleared; Responses; Extra; Summary; What; Tail }  受け取って読んだ
    # 途中まで読めたものを、次の調査のために残すときは、例外の Data['CWKeep'] に、記録に加える項目を入れる（VEX）。
    # Cleared は Red Hat だけ。Extra は、記録に加える項目（Red Hat の Updated と Total、VEX の Read）。Summary は、
    # 進行ログに出す文（無ければ件数）。What は、前と同じだったときに出す、内容の呼び名。Tail は、
    # 変わっていなかったときに添える文（Red Hat のファイルの時点）。
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)][string]$Source, [Parameter(Mandatory = $true)][scriptblock]$Read)
    $started = & $Context.Clock
    $id = New-CWStepId $Context
    $record = New-CWSiteRecord -Context $Context -Source $Source -Id $id -Started $started
    $line = $null
    try {
        $previous = Read-CWLatestSite -DataDirectory $Context.DataDirectory -Source $Source
        $plan = Get-CWSitePlan -Context $Context -Source $Source -Previous $previous
        $result = & $Read $Context $plan $previous
        $tail = ''
        if ($result['Tail']) { $tail = '。' + [string]$result['Tail'] }
        if ($result['Same']) {
            # 前の記録のとおりに書く。次の調査は、この記録だけを読む（7.2）。
            $record['Result'] = 'Same'
            $record['Same'] = $plan.Target
            foreach ($field in @('Digest', 'Received', 'Responses', 'Unread', 'Updated', 'Total')) { if (Test-CWKey $previous $field) { $record[$field] = $previous[$field] } }
            $line = '変わっていない（前に受け取ったのは ' + (Format-CWLogTime $Context $plan.Received) + '）' + $tail
        }
        else {
            $records = Get-CWSortedRecords $result['Records']
            $unread = Get-CWItems $result['Unread']
            $cleared = [string[]](Get-CWItems $result['Cleared'])
            [Array]::Sort($cleared, [StringComparer]::Ordinal)
            # VEX では、観測が同じでも、読んだ文書の時刻が変われば書く。次の調査が、同じ文書をまた取らないように。
            $mark = ''
            if ($Source -ceq 'AmazonLinuxVEX') { $mark = [string]$result['Extra']['Read'] }
            $digest = Get-CWSiteDigest -Records $records -Unread $unread -Cleared $cleared -Mark $mark
            $record['Digest'] = $digest
            $record['Received'] = $id
            $record['Responses'] = Get-CWItems $result['Responses']
            if ($plan.Compare -and [string]$previous['Digest'] -ceq $digest) {
                # 受け取って読んだ観測が、前の記録と同じ。観測は書かない（7.1）。
                $record['Result'] = 'Same'
                $record['Same'] = $plan.Target
                $record['Unread'] = $unread
                $what = '内容'
                if ($result['What']) { $what = [string]$result['What'] }
                $line = '受け取った。' + $what + 'は、前の記録（' + (Format-CWLogTime $Context $plan.Target) + '）と同じ' + $tail
            }
            else {
                $record['Result'] = 'Complete'
                if ($unread.Count -gt 0) { $record['Result'] = 'Partial' }
                $record['Count'] = $records.Count
                $record['Records'] = $records
                $record['Unread'] = $unread
                if ($Source -ceq 'RedHat') { $record['Cleared'] = $cleared }
                $summary = (Format-CWCount $records.Count) + ' 件'
                if ($result['Summary']) { $summary = [string]$result['Summary'] }
                $line = '最後まで読めた。' + $summary
                if ($unread.Count -gt 0) { $line = '一部を読めず。読めない記録 ' + (Format-CWCount $unread.Count) + ' 件。' + $summary }
            }
            if ($null -ne $result['Extra']) { foreach ($name in $result['Extra'].Keys) { $record[[string]$name] = $result['Extra'][$name] } }
        }
    }
    catch {
        # 取得できず。付ける値も、比べる値も書かない。次の調査は、すべてを受け取る（7.1）。
        $failed = New-CWSiteRecord -Context $Context -Source $Source -Id $id -Started $started
        $failed['Result'] = 'Failed'
        $failed['Failure'] = $_.Exception.Message
        $keep = $_.Exception.GetBaseException().Data['CWKeep']
        if ($null -ne $keep) { foreach ($name in $keep.Keys) { $failed[[string]$name] = $keep[$name] } }
        $record = $failed
        $line = '取得できず。' + $_.Exception.Message
    }
    return Save-CWSiteRecord -Context $Context -Record $record -Line $line
}

function Write-CWUnusedSite {
    # どの監視製品も使わない取得元。取得せずに、「使わない」と記録する。前の記録が無いか、
    # すでに「使わない」なら、何も書かない（7.1）。書いたときは、その結果を返す。
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)][string]$Source)
    $previous = Read-CWLatestSite -DataDirectory $Context.DataDirectory -Source $Source
    if ($null -eq $previous -or [string]$previous['Result'] -ceq 'Unused') { return $null }
    $started = & $Context.Clock
    $record = New-CWSiteRecord -Context $Context -Source $Source -Id (New-CWStepId $Context) -Started $started
    $record['Result'] = 'Unused'
    return Save-CWSiteRecord -Context $Context -Record $record -Line '使わない（どの監視製品も、この取得元を使わない）'
}
