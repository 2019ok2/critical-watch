# 収集（docs/design.md 7.1、7.2、8章）: 取得元から取り、Red Hat に照会し、保存した収集の記録から
# 組み立てた過去の一覧と比べて判定し、その回の記録を新しいファイルとして保存する。
# 通信、時計、待ち時間は、呼び出し側が渡せる。テストは、偽の取得元と固定した時計で動かす（R8）。
# src/Store.ps1、Settings.ps1、Judge.ps1、Messages.ps1、Http.ps1、Observations.ps1、Csaf.ps1 と、
# src/sources/ のすべてが要る。

# NVD: 要求の間に空ける秒数（API キーが無いときの制限は、30秒に5回）と、1回の範囲の上限の日数。
$script:CWNvdWaitSeconds = 6.5
$script:CWNvdWindowDays = 120
# Red Hat の一覧: 重大の条件。製品では絞らない（7.1）。
$script:CWRedHatListFilters = @('severity=critical', 'cvss3_score=9.0', 'cvss_score=9.0')
$script:CWRedHatListMaxPages = 100
# Red Hat への照会の全体に使える秒数（7.1）。
$script:CWQueryLimitSeconds = 300
# 収集の記録として認めるのに要る項目（4.2）。
$script:CWRunRecordFields = @('RunId', 'Sources', 'Completed', 'Targets', 'Since', 'Queries', 'Changed', 'Seen', 'SeenRows', 'Problems')
$script:CWTimeTextFormat = 'yyyy-MM-ddTHH:mm:ss.fffZ'

function Format-CWTimeText {
    param([Parameter(Mandatory = $true)][DateTimeOffset]$Time)
    return $Time.UtcDateTime.ToString($script:CWTimeTextFormat, [Globalization.CultureInfo]::InvariantCulture)
}

function Write-CWProgress {
    # 進行ログに1行書く。Echo のときは、同じ行を画面にも出す。
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)][string]$Message)
    Write-CWLogLine -Writer $Context.Log -Message $Message -NowUtc (& $Context.Clock)
    if ($Context.Echo) { Write-Host $Message }
}

function Get-CWFetchedText {
    # 取得元の URL の応答の文。404 は、その取得元の失敗。
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)][string]$Url)
    $response = & $Context.Fetch $Url -1
    if ([int]$response['Status'] -eq 404) { throw ($Url + ': HTTP 404（見つからない）') }
    return [string]$response['Text']
}

function Read-CWNvdSource {
    # Start から End までに変更された CVE。120日を超える範囲は分け、ページを最後まで読む。
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)][DateTimeOffset]$Start, [Parameter(Mandatory = $true)][DateTimeOffset]$End)
    $records = [ordered]@{}
    $from = $Start
    $requested = $false
    while ($from -lt $End) {
        $to = $End
        if (($End - $from).TotalDays -gt $script:CWNvdWindowDays) { $to = $from.AddDays($script:CWNvdWindowDays) }
        $index = 0
        $total = $null
        do {
            if ($requested) { & $Context.Wait $script:CWNvdWaitSeconds }
            $requested = $true
            $page = ConvertFrom-CWNvdPage -Text (Get-CWFetchedText $Context (Get-CWNvdUrl -Start $from -End $to -StartIndex $index))
            if ($page.Start -ne $index) { throw ('NVD が、' + $index + ' 件目からのページとして、' + $page.Start + ' 件目からのページを返しました。') }
            if ($null -ne $total -and $page.Total -ne $total) { throw ('NVD の totalResults が、ページの途中で ' + $total + ' から ' + $page.Total + ' に変わりました。') }
            $total = $page.Total
            if ($page.Records.Count -eq 0 -and $index -lt $total) { throw ('NVD が、' + $total + ' 件のうち ' + $index + ' 件目からのページを、空で返しました。') }
            foreach ($key in $page.Records.Keys) { $records[$key] = $page.Records[$key] }
            $index += $page.Records.Count
        } while ($index -lt $total)
        $from = $to
    }
    return $records
}

function Read-CWRedHatListSource {
    # 重大の条件ごとに、空の配列のページまで読む。同じ CVE は、条件をまたいで1つにする。
    param([Parameter(Mandatory = $true)]$Context)
    $records = [ordered]@{}
    foreach ($filter in $script:CWRedHatListFilters) {
        $ended = $false
        for ($page = 1; $page -le $script:CWRedHatListMaxPages -and -not $ended; $page++) {
            $read = ConvertFrom-CWRedHatListPage -Text (Get-CWFetchedText $Context (Get-CWRedHatListUrl -Filter $filter -Page $page))
            $ended = [bool]$read.End
            foreach ($key in $read.Records.Keys) { $records[$key] = $read.Records[$key] }
        }
        if (-not $ended) { throw ('Red Hat の CVE 一覧（' + $filter + '）が、' + $script:CWRedHatListMaxPages + ' ページを超えても終わりません。') }
    }
    return $records
}

function Read-CWOracleSource {
    # RSS に載っているすべての文書を読み、同じ CVE の記載を合わせる（7.1）。
    param([Parameter(Mandatory = $true)]$Context)
    $documents = [Collections.Generic.List[object]]::new()
    foreach ($url in (ConvertFrom-CWOracleRss -Text (Get-CWFetchedText $Context $script:CWOracleRssUrl))) {
        $documents.Add((ConvertFrom-CWOracleCsaf -Text (Get-CWFetchedText $Context $url) -Url $url))
    }
    return Merge-CWOracleDocuments -Documents $documents.ToArray()
}

function Invoke-CWRedHatQueries {
    # Targets の CVE を、Red Hat に照会する（7.1）。まだ試行していないもの、最後に試行した回が古い
    # ものの順。全体に使える時間が尽きたら、残りは未試行。
    # 返すもの: Results = CVE -> Found、NotFound、Failed、NotTried。Records = CVE -> 観測（照会の
    # 記録か、404 のときの VEX 文書の行）。Queries = CVE -> @{ Tried; Result }（試行しなかった
    # ものは前の値）。Failures = 失敗の文。
    param(
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Targets,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Previous,
        [AllowNull()]$Index,
        [Parameter(Mandatory = $true)][string]$RunId
    )
    $entries = [Collections.Generic.List[object]]::new()
    $queries = [ordered]@{}
    foreach ($cve in $Targets) {
        # 並べる文: まだ試行していないものは 0、試行したものは 1 と最後に試行した回。その後に CVE。
        $order = '0'
        if (Test-CWKey $Previous $cve) { $order = '1' + [string]$Previous[$cve]['Tried']; $queries[$cve] = $Previous[$cve] }
        $entries.Add([ordered]@{ Order = $order + '|' + $cve; Cve = $cve })
    }
    $results = [ordered]@{}
    $records = [ordered]@{}
    $failures = [Collections.Generic.List[string]]::new()
    $started = & $Context.Clock
    foreach ($entry in (Get-CWOrdered $entries.ToArray())) {
        $cve = [string]$entry.Cve
        $results[$cve] = 'NotTried'
        $left = $script:CWQueryLimitSeconds - ((& $Context.Clock) - $started).TotalSeconds
        if ($left -le 0) { continue }
        try {
            $response = & $Context.Fetch (Get-CWRedHatCveUrl -Cve $cve) $left
            $status = [int]$response['Status']
            if ($status -eq 0) { continue }
            if ($status -ne 404) {
                $records[$cve] = ConvertFrom-CWRedHatCve -Text ([string]$response['Text']) -Cve $cve
                $results[$cve] = 'Found'
            }
            else {
                # 記録なし。索引に VEX 文書があれば、残りの時間の中で読む。
                if ($null -ne $Index -and $Index.ContainsKey($cve)) {
                    $left = $script:CWQueryLimitSeconds - ((& $Context.Clock) - $started).TotalSeconds
                    if ($left -le 0) { continue }
                    $url = Get-CWRedHatVexUrl -Path ([string]$Index[$cve])
                    $response = & $Context.Fetch $url $left
                    if ([int]$response['Status'] -eq 0) { continue }
                    if ([int]$response['Status'] -eq 404) { throw ($url + ': HTTP 404（見つからない）') }
                    $records[$cve] = ConvertFrom-CWRedHatVex -Text ([string]$response['Text']) -Cve $cve
                }
                $results[$cve] = 'NotFound'
            }
        }
        catch {
            # 失敗した照会は、その CVE の結果として残し、取得元の失敗として知らせる（5.6）。
            $results[$cve] = 'Failed'
            $failures.Add($cve + ' の照会: ' + $_.Exception.Message)
        }
        $queries[$cve] = [ordered]@{ Tried = $RunId; Result = $results[$cve] }
    }
    return [ordered]@{ Results = $results; Records = $records; Queries = $queries; Failures = $failures.ToArray() }
}

function Read-CWRedHatSource {
    # Red Hat の観測: 一覧と、照会の結果を、CVE ごとに合わせる（7.1）。一覧を最後まで取れなければ
    # 例外を投げ、照会もしない。KevKeys は KEV に載っている CVE、Kept は残している記録のうち
    # Red Hat の観測があるもの。Query が $false なら、照会しない。
    param(
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$KevKeys,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Kept,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Previous,
        [Parameter(Mandatory = $true)][string]$RunId,
        [Parameter(Mandatory = $true)][bool]$Query
    )
    $list = Read-CWRedHatListSource $Context
    $records = [ordered]@{}
    foreach ($key in $list.Keys) { $records[$key] = $list[$key] }
    $queried = [ordered]@{ Results = [ordered]@{}; Records = [ordered]@{}; Queries = [ordered]@{}; Failures = @() }
    $failures = [Collections.Generic.List[string]]::new()
    if (-not $Query) { return [ordered]@{ Records = $records; Queried = $queried; Failures = $failures.ToArray() } }

    $index = $null
    try { $index = ConvertFrom-CWRedHatVexIndex -Text (Get-CWFetchedText $Context $script:CWRedHatVexIndexUrl) }
    catch { $failures.Add('VEX の索引: ' + $_.Exception.Message) }
    $targets = [Collections.Generic.List[string]]::new()
    if ($null -ne $index) { foreach ($cve in $KevKeys) { if ($index.ContainsKey($cve)) { $targets.Add($cve) } } }
    foreach ($cve in $Kept) { if (-not $list.Contains($cve) -and -not $targets.Contains($cve)) { $targets.Add($cve) } }
    $queried = Invoke-CWRedHatQueries -Context $Context -Targets $targets.ToArray() -Previous $Previous -Index $index -RunId $RunId
    foreach ($failure in $queried.Failures) { $failures.Add($failure) }
    foreach ($cve in $queried.Records.Keys) {
        $observation = $queried.Records[$cve]
        # VEX 文書の行だけの観測。評価とスコアは、一覧にあれば一覧のものを使う。
        if ($null -eq $observation['Scores'] -and $null -eq $observation['Ratings'] -and $list.Contains($cve)) {
            $combined = [ordered]@{}
            foreach ($name in $list[$cve].Keys) { $combined[[string]$name] = $list[$cve][$name] }
            $combined['Rows'] = $observation['Rows']
            $observation = $combined
        }
        $records[$cve] = $observation
    }
    return [ordered]@{ Records = $records; Queried = $queried; Failures = $failures.ToArray() }
}

function Test-CWRunRecord {
    # 読めた JSON が、ID のそろった収集の記録か（4.2）。
    param([Parameter(Mandatory = $true)]$Read, [Parameter(Mandatory = $true)][string]$RunId)
    if (-not $Read.Ok) { return $false }
    foreach ($field in $script:CWRunRecordFields) { if (-not (Test-CWKey $Read.Value $field)) { return $false } }
    return ([string]$Read.Value['RunId'] -ceq $RunId)
}

function Read-CWHistory {
    # 過去の一覧（4.4）: 保存した収集の記録を古い順に重ねて組み立てる。
    # State = 判定の状態。Latest = 最新の読めた収集の記録（無ければ $null）。Unreadable = 読めない
    # 収集の記録のファイル。Stopped = 途中で止まった収集のうち、まだ知らせていないもの。
    param([Parameter(Mandatory = $true)][string]$DataDirectory, [Parameter(Mandatory = $true)][string]$RunId)
    $folder = Join-Path $DataDirectory 'runs'
    $records = [ordered]@{}
    $latest = $null
    $unreadable = [Collections.Generic.List[string]]::new()
    $runIds = Get-CWStoredIds -Folder $folder -Extension '.json' -Pattern $script:CWRunIdPattern
    foreach ($id in $runIds) {
        $read = Read-CWJsonFile -Path (Join-Path $folder ($id + '.json'))
        if (-not (Test-CWRunRecord -Read $read -RunId $id)) { $unreadable.Add('runs\' + $id + '.json'); continue }
        $run = $read.Value
        foreach ($key in $run['Changed'].Keys) { $records[[string]$key] = $run['Changed'][$key] }
        foreach ($part in @(@('Seen', 'LastChecked'), @('SeenRows', 'RowsChecked'))) {
            foreach ($source in $run[$part[0]].Keys) {
                foreach ($key in $run[$part[0]][$source]) {
                    if (-not (Test-CWKey $records ([string]$key)) -or -not (Test-CWKey $records[[string]$key]['Sources'] ([string]$source))) {
                        throw ('収集の記録 ' + $id + ' の ' + $part[0] + ' に、記録に無い ' + $source + ' の ' + $key + ' があります。')
                    }
                    $records[[string]$key]['Sources'][[string]$source][$part[1]] = $id
                }
            }
        }
        $latest = $run
    }
    $state = New-CWJudgeState
    $state.Records = $records
    $latestId = ''
    if ($null -ne $latest) {
        $state.Completed = $latest['Completed']
        $state.Targets = Get-CWItems $latest['Targets']
        $latestId = [string]$latest['RunId']
    }
    # 進行ログだけがある回は、途中で止まった収集。最後に確定した収集より後のものを知らせる。
    $stopped = [Collections.Generic.List[string]]::new()
    foreach ($id in (Get-CWStoredIds -Folder (Join-Path $DataDirectory 'logs') -Extension '.log' -Pattern $script:CWRunIdPattern)) {
        if ([string]::CompareOrdinal($id, $latestId) -gt 0 -and [string]::CompareOrdinal($id, $RunId) -lt 0 -and $runIds -cnotcontains $id) { $stopped.Add($id) }
    }
    return [ordered]@{ State = $state; Latest = $latest; Unreadable = $unreadable.ToArray(); Stopped = $stopped.ToArray(); Runs = $runIds.Length }
}

function Get-CWEntryText {
    # 記録の中身を、「最後に確かめた回」を除いて1つの文にする。変わったかどうかを比べるため（7.2）。
    param([Parameter(Mandatory = $true)]$Entry)
    $sources = [ordered]@{}
    foreach ($source in (Get-CWSortedKeys $Entry['Sources'])) {
        $sources[$source] = [ordered]@{ Content = $Entry['Sources'][$source]['Content']; FirstSeen = $Entry['Sources'][$source]['FirstSeen'] }
    }
    return ConvertTo-CWJson ([ordered]@{ Sources = $sources; Baseline = $Entry['Baseline'] })
}

function Get-CWStateChange {
    # その回に変わったこと（7.2）。Before と After は、どちらも保存して読み直した形の記録。
    # Changed = 内容が変わった記録。Seen と SeenRows = Sources の取得元ごとの、その回に返された
    # 記録のキーと、そのうち行の記載があったもの。変わった記録は、Changed がその回の値を持つ。
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Before,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$After,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Sources,
        [Parameter(Mandatory = $true)][string]$RunId
    )
    $changed = [ordered]@{}
    $seen = @{}
    $seenRows = @{}
    foreach ($source in $Sources) { $seen[$source] = [Collections.Generic.List[string]]::new(); $seenRows[$source] = [Collections.Generic.List[string]]::new() }
    foreach ($key in (Get-CWSortedKeys $After)) {
        $entry = $After[$key]
        if (-not (Test-CWKey $Before $key) -or (Get-CWEntryText $Before[$key]) -cne (Get-CWEntryText $entry)) { $changed[$key] = $entry; continue }
        foreach ($source in $Sources) {
            if (-not (Test-CWKey $entry['Sources'] $source)) { continue }
            if ([string]$entry['Sources'][$source]['LastChecked'] -ceq $RunId) { $seen[$source].Add($key) }
            if ([string]$entry['Sources'][$source]['RowsChecked'] -ceq $RunId) { $seenRows[$source].Add($key) }
        }
    }
    $result = [ordered]@{ Changed = $changed; Seen = [ordered]@{}; SeenRows = [ordered]@{} }
    foreach ($source in $Sources) { $result.Seen[$source] = $seen[$source].ToArray(); $result.SeenRows[$source] = $seenRows[$source].ToArray() }
    return $result
}

function Get-CWProblemKey {
    # 同じ問題かどうかを決める文。取得元の警告は、内容が変わったら新しい問題（5.6）。
    param([Parameter(Mandatory = $true)]$Problem)
    $key = [string]$Problem['Type'] + '|' + [string]$Problem['Subject']
    if ([string]$Problem['Type'] -ceq 'SourceWarning') { $key += '|' + [string]$Problem['Detail'] }
    return $key
}

function Get-CWProblemChange {
    # 運用の問題の発生と復旧（5.6）。Previous = 前の回の後に続いていた問題。Current = その回に
    # 起きている問題（Type、Subject、Detail）。Stopped = 途中で止まった収集。Sources = 設定で使う
    # 取得元（使わなくなった取得元の問題は、知らせずに終える）。
    # 返すもの: Active = その回の後に続いている問題。Events = その回の発生と復旧。
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Previous,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Current,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Stopped,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Sources,
        [Parameter(Mandatory = $true)][string]$RunId
    )
    $names = @{ SourceFailed = 'source-failed'; SourceWarning = 'source-warning'; UnreadableFile = 'unreadable-file'; CollectionStopped = 'collection-stopped' }
    $newEvent = {
        param($Problem, [string]$State, $Until)
        $id = $RunId + '_' + $names[[string]$Problem['Type']] + '-' + ([string]$Problem['Subject']).Replace('\', '-') + '_' + $State.ToLowerInvariant()
        return [ordered]@{ Id = $id; RunId = $RunId; State = $State; Type = $Problem['Type']; Subject = $Problem['Subject']; Since = $Problem['Since']; Until = $Until; Detail = $Problem['Detail'] }
    }
    $active = [Collections.Generic.List[object]]::new()
    $events = [Collections.Generic.List[object]]::new()
    $now = @{}
    foreach ($problem in $Current) { $now[(Get-CWProblemKey $problem)] = $problem }
    $was = @{}
    foreach ($problem in $Previous) {
        $key = Get-CWProblemKey $problem
        $was[$key] = $true
        if ($now.ContainsKey($key)) { $active.Add($problem); continue }
        if (@('SourceFailed', 'SourceWarning') -ccontains [string]$problem['Type'] -and $Sources -cnotcontains [string]$problem['Subject']) { continue }
        $events.Add((& $newEvent $problem 'Resolved' $RunId))
    }
    foreach ($problem in $Current) {
        if ($was.ContainsKey((Get-CWProblemKey $problem))) { continue }
        $raised = [ordered]@{ Type = $problem['Type']; Subject = $problem['Subject']; Since = $RunId; Detail = $problem['Detail'] }
        $active.Add($raised)
        $events.Add((& $newEvent $raised 'Raised' $null))
    }
    # 途中で止まった収集は、その収集を始めた時に起き、この回が最後まで進んだことで直った。
    foreach ($id in $Stopped) {
        $problem = [ordered]@{ Type = 'CollectionStopped'; Subject = $id; Since = $id; Detail = '収集の記録が無く、進行ログだけがある' }
        $events.Add((& $newEvent $problem 'Raised' $null))
        $events.Add((& $newEvent $problem 'Resolved' $RunId))
    }
    return [ordered]@{ Active = $active.ToArray(); Events = $events.ToArray() }
}

function Invoke-CWCollection {
    # 1回の収集（8章）。保存した収集の記録の場所と、終了コードを返す。取得を始められないときと、
    # 収集の記録を保存できないときは、進行ログに書いてから例外を投げる。
    # Fetch: URL と、使える秒数（上限が無ければ -1）を受け取り、@{ Status; Text } を返す。
    # Clock: 今の時刻（UTC）を返す。Wait: 秒数を受け取って待つ。
    param(
        [Parameter(Mandatory = $true)][string]$DataDirectory,
        [scriptblock]$Fetch = { param($Url, $LimitSeconds) Invoke-CWHttpGet -Url $Url -LimitSeconds $LimitSeconds },
        [scriptblock]$Clock = { [DateTimeOffset]::UtcNow },
        [scriptblock]$Wait = { param($Seconds) Start-Sleep -Milliseconds ([int]($Seconds * 1000)) },
        [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local,
        [string]$DefaultSettingsPath = $script:CWDefaultSettingsPath,
        [switch]$Echo
    )
    $startedAt = & $Clock
    $runId = New-CWRunId -DataDirectory $DataDirectory -NowUtc $startedAt
    $context = [ordered]@{ Fetch = $Fetch; Clock = $Clock; Wait = $Wait; Echo = [bool]$Echo; Log = (Open-CWLog -Path (Join-Path (Join-Path $DataDirectory 'logs') ($runId + '.log'))) }
    try {
        Write-CWProgress $context ('収集を始める: ' + $runId)
        $stored = Read-CWSettings -DataDirectory $DataDirectory -DefaultPath $DefaultSettingsPath
        $settings = $stored.Settings
        $settingsLabel = '既定の設定'
        if ($stored.Id) { $settingsLabel = [string]$stored.Id }
        Write-CWProgress $context ('設定: ' + $settingsLabel + '。取得元: ' + (@($settings.Sources) -join '、'))

        $history = Read-CWHistory -DataDirectory $DataDirectory -RunId $runId
        $state = $history.State
        $latest = $history.Latest
        Write-CWProgress $context ('過去の一覧: 収集の記録 ' + $history.Runs + ' 個、残している記録 ' + $state.Records.Count + ' 件')
        foreach ($file in $history.Unreadable) { Write-CWProgress $context ('読めない収集の記録: ' + $file) }
        foreach ($id in $history.Stopped) { Write-CWProgress $context ('途中で止まった収集: ' + $id) }

        $use = [string[]]@($settings.Sources)
        $observed = [ordered]@{}
        $sourceResults = [ordered]@{}
        $failures = [ordered]@{}
        $read = {
            # 1つの取得元を読む。失敗は、その取得元の「取得できず」として残し、ほかの取得元を続ける。
            param([string]$Source, [scriptblock]$Script)
            $complete = $false
            $records = [ordered]@{}
            try { $records = & $Script; $complete = $true }
            catch { $failures[$Source] = $_.Exception.Message }
            $observed[$Source] = [ordered]@{ Complete = $complete; Records = $records }
            $sourceResults[$Source] = [ordered]@{ Complete = $complete; Count = $records.Count; Failure = $failures[$Source] }
            if ($complete) { Write-CWProgress $context ($Source + ': ' + $records.Count + ' 件を読んだ') }
            else { Write-CWProgress $context ($Source + ': 取得できず。' + $failures[$Source]) }
        }

        # NVD: 前回の続きの位置から。初めてのとき（使い始めたときを含む）は、設定の日数だけ前から。
        $since = [ordered]@{}
        if ($use -ccontains 'NVD') {
            $start = $startedAt.AddDays(-[int]$settings.InitialLookbackDays)
            $since['NVD'] = Format-CWTimeText $start
            if ($null -ne $latest -and (Test-CWKey $state.Completed 'NVD') -and (Test-CWKey $latest['Sources'] 'NVD')) {
                $start = [DateTimeOffset]::Parse([string]$latest['Sources']['NVD']['Position'], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal)
                $since['NVD'] = $latest['Since']['NVD']
            }
            & $read 'NVD' { Read-CWNvdSource -Context $context -Start $start -End $startedAt }
            $position = $start
            if ($observed['NVD'].Complete -and $startedAt -gt $start) { $position = $startedAt }
            $sourceResults['NVD']['Start'] = Format-CWTimeText $start
            $sourceResults['NVD']['Position'] = Format-CWTimeText $position
        }
        if ($use -ccontains 'CISAKEV') { & $read 'CISAKEV' { ConvertFrom-CWKevCatalog -Text (Get-CWFetchedText $context $script:CWKevUrl) } }
        if ($use -ccontains 'AmazonLinux2023') { & $read 'AmazonLinux2023' { (ConvertFrom-CWAlasList -Text (Get-CWFetchedText $context $script:CWAlasUrl)).Records } }
        if ($use -ccontains 'OracleMySQL') { & $read 'OracleMySQL' { Read-CWOracleSource $context } }

        # Red Hat: 一覧と、今の状態から決めた CVE への照会（7.1）。
        $queries = [ordered]@{}
        $queryResults = [ordered]@{}
        if ($use -ccontains 'RedHat') {
            $kevComplete = (Test-CWKey $observed 'CISAKEV') -and $observed['CISAKEV'].Complete
            $kevKeys = [Collections.Generic.List[string]]::new()
            $kept = [Collections.Generic.List[string]]::new()
            if ($kevComplete) { foreach ($key in $observed['CISAKEV'].Records.Keys) { $kevKeys.Add([string]$key) } }
            foreach ($key in $state.Records.Keys) {
                $sources = $state.Records[$key]['Sources']
                if (Test-CWKey $sources 'RedHat') { $kept.Add([string]$key) }
                # KEV をこの回に取れなかったときは、前に観測した掲載から決める。
                if ($use -ccontains 'CISAKEV' -and -not $kevComplete -and (Test-CWKey $sources 'CISAKEV')) { $kevKeys.Add([string]$key) }
            }
            $previousQueries = [ordered]@{}
            if ($null -ne $latest) { $previousQueries = $latest['Queries'] }
            $query = $false
            foreach ($product in $settings.Targets) { if (Test-CWUsesRedHat -Product $product -Settings $settings) { $query = $true } }
            $redHat = [ordered]@{ Read = $null }
            & $read 'RedHat' {
                $redHat.Read = Read-CWRedHatSource -Context $context -KevKeys $kevKeys.ToArray() -Kept $kept.ToArray() -Previous $previousQueries -RunId $runId -Query $query
                $redHat.Read.Records
            }
            $queries = $previousQueries
            if ($observed['RedHat'].Complete) {
                $queries = $redHat.Read.Queried.Queries
                $queryResults = $redHat.Read.Queried.Results
                $failed = $redHat.Read.Failures
                if ($failed.Length -gt 0) {
                    $failures['RedHat'] = $failed[0]
                    if ($failed.Length -gt 1) { $failures['RedHat'] += ' ほか' + ($failed.Length - 1) + '件' }
                    $sourceResults['RedHat']['Failure'] = $failures['RedHat']
                    foreach ($failure in $failed) { Write-CWProgress $context ('RedHat: ' + $failure) }
                }
                $counts = @{ Found = 0; NotFound = 0; Failed = 0; NotTried = 0 }
                foreach ($cve in $queryResults.Keys) { $counts[[string]$queryResults[$cve]]++ }
                Write-CWProgress $context ('RedHat: 照会 ' + $queryResults.Count + ' 件（記録を取れた ' + $counts.Found + '、記録なし ' + $counts.NotFound + '、失敗 ' + $counts.Failed + '、未試行 ' + $counts.NotTried + '）')
            }
        }

        $judged = Invoke-CWJudge -Previous $state -Observed $observed -Settings $settings -RunId $runId
        Write-CWProgress $context ('判定: 出来事 ' + @($judged.Events).Count + ' 件、残す記録 ' + $judged.State.Records.Count + ' 件')

        # 運用の問題（5.6）。
        $current = [Collections.Generic.List[object]]::new()
        foreach ($source in $failures.Keys) { $current.Add([ordered]@{ Type = 'SourceFailed'; Subject = [string]$source; Detail = [string]$failures[$source] }) }
        $unknown = @{}
        foreach ($warning in $judged.Warnings) {
            $source = [string]$warning.Source
            if (-not $unknown.ContainsKey($source)) { $unknown[$source] = [Collections.Generic.List[string]]::new() }
            if (-not $unknown[$source].Contains([string]$warning.Status)) { $unknown[$source].Add([string]$warning.Status) }
        }
        foreach ($source in $use) {
            if (-not $unknown.ContainsKey($source)) { continue }
            $words = $unknown[$source].ToArray()
            [Array]::Sort($words, [StringComparer]::Ordinal)
            $current.Add([ordered]@{ Type = 'SourceWarning'; Subject = $source; Detail = ('判定の知らない状態名: ' + ($words -join '、')) })
        }
        foreach ($file in $history.Unreadable) { $current.Add([ordered]@{ Type = 'UnreadableFile'; Subject = $file; Detail = '収集の記録として読めない' }) }
        $previousProblems = @()
        if ($null -ne $latest) { $previousProblems = Get-CWItems $latest['Problems'] }
        $problems = Get-CWProblemChange -Previous $previousProblems -Current $current.ToArray() -Stopped $history.Stopped -Sources $use -RunId $runId
        foreach ($event in $problems.Events) { Write-CWProgress $context ('運用の問題: ' + $event.Id) }

        # 届けるメッセージ（5.7）。並びは送る順。
        $messages = [Collections.Generic.List[object]]::new()
        if ($null -ne $judged.Start) {
            $coverage = [Collections.Generic.List[object]]::new()
            foreach ($source in $use) { $coverage.Add([ordered]@{ Source = $source; Read = [bool]$observed[$source].Complete; Since = $since[$source] }) }
            $message = New-CWStartMessage -Start $judged.Start -Coverage $coverage.ToArray() -Zone $Zone
            $messages.Add([ordered]@{ Id = $message.Id; Kind = $message.Kind; Text = $message.Text })
        }
        foreach ($event in $judged.Events) {
            $message = New-CWEventMessage -Event $event -Settings $settings -Queries $queryResults -Zone $Zone
            $messages.Add([ordered]@{ Id = $message.Id; Kind = $message.Kind; Text = $message.Text })
        }
        foreach ($event in $problems.Events) {
            $message = New-CWProblemMessage -Problem $event -Zone $Zone
            $messages.Add([ordered]@{ Id = $message.Id; Kind = $message.Kind; Text = $message.Text })
        }

        # その回に変わったこと。どちらも、保存して読み直した形で比べる（7.2）。
        $after = ConvertFrom-CWJson -Text (ConvertTo-CWJson $judged.State.Records)
        $complete = [Collections.Generic.List[string]]::new()
        foreach ($source in $use) { if ($observed[$source].Complete) { $complete.Add($source) } }
        $change = Get-CWStateChange -Before $state.Records -After $after -Sources $complete.ToArray() -RunId $runId

        $exitCode = 0
        if ($problems.Active.Length -gt 0) { $exitCode = 2 }
        $record = [ordered]@{
            RunId = $runId; Started = (Format-CWTimeText $startedAt); Finished = (Format-CWTimeText (& $Clock)); ExitCode = $exitCode
            SettingsId = $stored.Id; Settings = (ConvertTo-CWSettingsData $settings)
            Sources = $sourceResults; Completed = $judged.State.Completed; Targets = $judged.State.Targets; Since = $since
            Queries = $queries; QueryResults = $queryResults
            Changed = $change.Changed; Seen = $change.Seen; SeenRows = $change.SeenRows
            Events = $judged.Events; Start = $judged.Start; Warnings = $judged.Warnings
            Problems = $problems.Active; ProblemEvents = $problems.Events; Messages = $messages.ToArray()
        }
        $path = Join-Path (Join-Path $DataDirectory 'runs') ($runId + '.json')
        Write-CWNewFile -Path $path -Text (ConvertTo-CWJson $record)
        Write-CWProgress $context ('収集の記録を保存した: ' + $path + '（変わった記録 ' + $change.Changed.Count + ' 件、メッセージ ' + $messages.Count + ' 通）')
        foreach ($message in $messages) { Write-CWProgress $context ('メッセージ: ' + $message.Id) }
        Write-CWProgress $context ('収集を終える。終了コード ' + $exitCode)
        # State は、その回の後の判定の状態。保存した記録から組み立て直したものと同じになる（R3）。
        $stateNow = [ordered]@{ Records = $after; Completed = $judged.State.Completed; Targets = $judged.State.Targets }
        return [pscustomobject]@{ RunId = $runId; Path = $path; ExitCode = $exitCode; Events = @($judged.Events).Count; Messages = $messages.Count; Problems = $problems.Active.Length; State = $stateNow }
    }
    catch {
        Write-CWProgress $context ('収集を終えられなかった: ' + $_.Exception.Message)
        throw
    }
    finally { $context.Log.Dispose() }
}
