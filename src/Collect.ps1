# 収集（docs/design.md 8章）: 調査と判定を、順に始める。
#   設定ファイルを読む（通らなければ、前に通った設定で続ける）
#   -> 設定に Servers を書いた製品の、サーバーの一覧を読む（使えなければ、前に使えた一覧で続ける。7.4）
#   -> 取得元ごとの調査（src/investigations/。それぞれが、調査の記録を保存して終わる）
#   -> 判定（調査の記録と、判定の記録から組み立てた過去の一覧を比べ、判定の記録を保存する）
#   -> 保存したメッセージのうち、まだ送っていないものを、Teams に送る（src/Teams.ps1）
#   -> 収集の記録を保存する
# 何を取るか、どこから取るか、最後まで取れたかは、それぞれの調査が決める。ここは、判定が使う
# 調査の記録を選び（7.1）、判定し直す要があるかを決め（8章）、運用の問題（5.6）と、届ける
# メッセージ（5.7）を作る。Teams に送るのは、判定の記録に保存した後のメッセージだけ。
# 通信、時計、待ち時間は、呼び出し側が渡せる。テストは、実際の取得元からの応答を控え、時計だけを進めて動かす（11章）。
# 要る部品: src/Store.ps1、Names.ps1、Settings.ps1、Judge.ps1、InstalledList.ps1、Messages.ps1、Http.ps1、
# Observations.ps1、Investigate.ps1、Secrets.ps1、Teams.ps1 と、src/sources/、src/investigations/ のすべて。

# 判定の記録として認めるのに要る項目（4.2）。
$script:CWJudgementFields = @('RunId', 'Collection', 'Settings', 'Inputs', 'Completed', 'Software', 'Changed', 'Seen', 'SeenRows', 'Problems')
# 読めない記録の知らせに ID と理由を載せる数と、理由の長さ（5.8）。すべては調査の記録に残す。
$script:CWUnreadShown = 10
$script:CWUnreadReasonLength = 80
# 調査の記録の文の中で、観測のキー（CVE の ID）が始まる所（Read-CWUsedNvd）。
$script:CWCveKeyPattern = [regex]::new('"(CVE-[0-9]{4}-[0-9]{4,})":\{')
# Red Hat のファイルが、調査を始めた時刻より、この時間を超えて古ければ、取得元の警告（7.1）。
$script:CWRedHatStaleHours = 24
$script:CWProblemNames = @{
    SourceFailed = 'source-failed'; SourceWarning = 'source-warning'; SourceUnread = 'source-unread'; UnreadableFile = 'unreadable-file'
    SettingsProblem = 'settings-problem'; ListProblem = 'list-problem'; SecretUnreadable = 'secret-unreadable'; CollectionStopped = 'collection-stopped'
}

function Get-CWOrderedCopy {
    # 辞書の写し。Order を渡せば、その順に（無いキーは除く）。渡さなければ、キーの順に並べる。
    # 判定の記録から読んだ辞書と、その回に作った辞書を、同じ形で比べるために使う。
    param([AllowNull()]$Map, [AllowEmptyCollection()][string[]]$Order)
    $copy = [ordered]@{}
    if ($null -eq $Map) { return $copy }
    if ($null -eq $Order) { $Order = Get-CWSortedKeys $Map }
    foreach ($name in $Order) { if (Test-CWKey $Map $name) { $copy[$name] = $Map[$name] } }
    return $copy
}

function Test-CWJudgementRecord {
    # 読めた JSON が、その ID の判定の記録か（4.2）。
    param([Parameter(Mandatory = $true)]$Read, [Parameter(Mandatory = $true)][string]$Id)
    if (-not $Read.Ok) { return $false }
    foreach ($field in $script:CWJudgementFields) { if (-not (Test-CWKey $Read.Value $field)) { return $false } }
    return ([string]$Read.Value['RunId'] -ceq $Id)
}

function Read-CWLatestJudgement {
    # 読める、いちばん新しい判定の記録。書きかけの記録は、その判定が無かったものとして飛ばす（7.2）。
    # 返すもの: Value = 記録（無ければ $null）。Unreadable = 飛ばした、読めないファイル。
    param([Parameter(Mandatory = $true)][string]$DataDirectory)
    $folder = Join-Path $DataDirectory 'judgements'
    $ids = Get-CWStoredIds -Folder $folder -Extension '.json' -Pattern $script:CWRunIdPattern
    $unreadable = [Collections.Generic.List[string]]::new()
    for ($i = $ids.Length - 1; $i -ge 0; $i--) {
        $read = Read-CWJsonFile -Path (Join-Path $folder ($ids[$i] + '.json'))
        if (Test-CWJudgementRecord -Read $read -Id $ids[$i]) { return [ordered]@{ Value = $read.Value; Unreadable = $unreadable.ToArray() } }
        $unreadable.Add('judgements\' + $ids[$i] + '.json')
    }
    return [ordered]@{ Value = $null; Unreadable = $unreadable.ToArray() }
}

function Read-CWJudgedRecords {
    # 過去の一覧（4.4）: 判定の記録を古い順に重ねて組み立てた、残している記録。
    # 返すもの: Records = キー -> 記録（src/Judge.ps1 の形）。Unreadable = 読めない判定の記録の
    # ファイル。Count = 読めた判定の記録の数。
    param([Parameter(Mandatory = $true)][string]$DataDirectory)
    $folder = Join-Path $DataDirectory 'judgements'
    $records = [ordered]@{}
    $unreadable = [Collections.Generic.List[string]]::new()
    $count = 0
    foreach ($id in (Get-CWStoredIds -Folder $folder -Extension '.json' -Pattern $script:CWRunIdPattern)) {
        $read = Read-CWJsonFile -Path (Join-Path $folder ($id + '.json'))
        if (-not (Test-CWJudgementRecord -Read $read -Id $id)) { $unreadable.Add('judgements\' + $id + '.json'); continue }
        $count++
        $judgement = $read.Value
        foreach ($key in $judgement['Changed'].Keys) { $records[[string]$key] = $judgement['Changed'][$key] }
        # 内容は変わらず、確かめた回だけが進んだ記録。観測を読んだ調査の回に進める（7.2）。
        foreach ($part in @(@('Seen', 'LastChecked'), @('SeenRows', 'RowsChecked'))) {
            foreach ($source in $judgement[$part[0]].Keys) {
                foreach ($investigation in $judgement[$part[0]][$source].Keys) {
                    foreach ($key in $judgement[$part[0]][$source][$investigation]) {
                        if (-not (Test-CWKey $records ([string]$key)) -or -not (Test-CWKey $records[[string]$key]['Sources'] ([string]$source))) {
                            throw ('判定の記録 ' + $id + ' の ' + $part[0] + ' に、記録に無い ' + $source + ' の ' + $key + ' があります。')
                        }
                        $records[[string]$key]['Sources'][[string]$source][$part[1]] = [string]$investigation
                    }
                }
            }
        }
    }
    return [ordered]@{ Records = $records; Unreadable = $unreadable.ToArray(); Count = $count }
}

function Resolve-CWListInput {
    # 一覧のすべてを読む取得元で、判定が使う調査の記録を選ぶ（7.1）。新しい記録から古い記録へ
    # たどり、前の判定が使った記録（PreviousInput）に着いたら、読まずに止まる。
    #   取得できず                   -> 飛ばして、その前の記録を見る
    #   変わっていない               -> その記録が指す記録（Same）を使う
    #   最後まで読めた、一部を読めず -> その記録を使う
    #   使わない                     -> そこで止まる。それより前の記録は使わない（5.5）
    # 返すもの: Newest = 読めた、いちばん新しい記録（前の判定より後に、記録が無ければ $null）。
    # Input = 使う記録の ID。Completed = 最後まで取れた、最後の調査の ID。Record = 使う記録を、
    # たどる間に読んだときの中身。Unreadable = 読めないファイル。Broken = 使うはずの記録を
    # 読めない。このときは、何も決めず、前の判定の Input と Completed を保つ（7.1）。
    param(
        [Parameter(Mandatory = $true)][string]$DataDirectory, [Parameter(Mandatory = $true)][string]$Source,
        [AllowNull()][AllowEmptyString()][string]$PreviousInput, [AllowNull()][AllowEmptyString()][string]$PreviousCompleted
    )
    $folder = Get-CWSiteFolder $DataDirectory $Source
    $ids = Get-CWStoredIds -Folder $folder -Extension '.json' -Pattern $script:CWRunIdPattern
    $result = [ordered]@{ Newest = $null; Input = $null; Completed = $null; Record = $null; Unreadable = @(); Broken = $false }
    $unreadable = [Collections.Generic.List[string]]::new()
    $keep = {
        $result.Broken = $true
        $result.Input = $null
        if ($PreviousInput) { $result.Input = $PreviousInput }
        $result.Completed = $null
        if ($PreviousCompleted) { $result.Completed = $PreviousCompleted }
        $result.Record = $null
    }
    for ($i = $ids.Length - 1; $i -ge 0; $i--) {
        $id = $ids[$i]
        if ($PreviousInput -and $id -ceq $PreviousInput) {
            $result.Input = $id
            if (-not $result.Completed) { $result.Completed = $id }
            break
        }
        # 前の判定が使った記録が、フォルダーに無い。それより古い内容には、さかのぼらない。
        if ($PreviousInput -and [string]::CompareOrdinal($id, $PreviousInput) -lt 0) { & $keep; break }
        $read = Read-CWJsonFile -Path (Join-Path $folder ($id + '.json'))
        if (-not (Test-CWSiteRecord -Read $read -Source $Source -Id $id)) { $unreadable.Add('sites\' + $Source + '\' + $id + '.json'); continue }
        $record = $read.Value
        if ($null -eq $result.Newest) { $result.Newest = $record }
        $kind = [string]$record['Result']
        if ($kind -ceq 'Failed') { continue }
        if ($kind -ceq 'Unused') { break }
        if (-not $result.Completed) { $result.Completed = $id }
        if ($kind -ceq 'Same') {
            $target = [string]$record['Same']
            if ($PreviousInput -and $target -ceq $PreviousInput) { $result.Input = $target; break }
            $pointed = Read-CWSiteRecord -DataDirectory $DataDirectory -Source $Source -Id $target
            if ($null -eq $pointed -or @('Complete', 'Partial') -cnotcontains [string]$pointed['Result']) {
                if ([IO.File]::Exists((Join-Path $folder ($target + '.json')))) { $unreadable.Add('sites\' + $Source + '\' + $target + '.json') }
                & $keep
                break
            }
            $result.Input = $target
            $result.Record = $pointed
            break
        }
        $result.Input = $id
        $result.Record = $record
        break
    }
    $result.Unreadable = $unreadable.ToArray()
    return $result
}

function Test-CWNvdAgain {
    # 保存してある NVD の調査の記録を、初めから読み直す要があるか（5.5）。前の判定が残さなかった記録が、今の設定（Settings）で、
    # 知らせるものになることがあるとき: スコアの下限を 7.0 より低くした、個別に入れたソフトの版を変えたか、加えたか、書くのを
    # やめた、Except から名前を外した。Before は、前の判定の設定（無ければ $null）。
    param([Parameter(Mandatory = $true)]$Settings, [AllowNull()]$Before)
    if ($null -eq $Before) { return $false }
    if ($Settings.UrgentScore -lt $Before.UrgentScore -and $Settings.UrgentScore -lt $script:CWImportantScore) { return $true }
    foreach ($target in $Settings.Software) {
        foreach ($old in $Before.Software) {
            if ([string]$old.Key -cne [string]$target.Key) { continue }
            if (($old.Versions -join '|') -cne ($target.Versions -join '|')) { return $true }
            foreach ($name in $old.ExceptKeys) { if ($target.ExceptKeys -cnotcontains $name) { return $true } }
        }
    }
    return $false
}

function Resolve-CWNvdInputs {
    # NVD で、判定が使う調査の記録を選ぶ（7.1）。前の判定より後の、まだ使っていない記録のすべてを、
    # 古い順に。NVD の記録は変更分だけを持つので、1つも飛ばさない。
    # 返すもの: Newest = 読めた、いちばん新しい記録（前の判定より後に、記録が無ければ $null）。
    # Again: 前の判定で使った記録も、初めから読み直す（5.5）。
    # Input = ここまで見た、いちばん新しい記録の ID（次の判定は、これより後を使う）。
    # Reads = 使う記録（@{ Id; Records; Unread; Cleared }）。Completed = 最後まで取れた、最後の調査の
    # ID。Software = 個別に入れたソフト（そろえた名前）-> @{ Since = 最近のものの始め; Makers = 開発元（まだ決めていなければ、空） }（7.1）。
    # Unreadable = 読めないファイル。
    param(
        [Parameter(Mandatory = $true)][string]$DataDirectory,
        [AllowNull()][AllowEmptyString()][string]$PreviousInput, [AllowNull()][AllowEmptyString()][string]$PreviousCompleted, [AllowNull()]$PreviousSoftware, [switch]$Again
    )
    $folder = Get-CWSiteFolder $DataDirectory 'NVD'
    $result = [ordered]@{ Newest = $null; Input = $null; Reads = @(); Completed = $null; Software = [ordered]@{}; Unreadable = @() }
    if ($PreviousInput) { $result.Input = $PreviousInput }
    if ($PreviousCompleted) { $result.Completed = $PreviousCompleted }
    if ($null -ne $PreviousSoftware) { foreach ($name in $PreviousSoftware.Keys) { $result.Software[[string]$name] = $PreviousSoftware[$name] } }
    $reads = [Collections.Generic.List[object]]::new()
    $unreadable = [Collections.Generic.List[string]]::new()
    foreach ($id in (Get-CWStoredIds -Folder $folder -Extension '.json' -Pattern $script:CWRunIdPattern)) {
        if (-not $Again -and $PreviousInput -and [string]::CompareOrdinal($id, $PreviousInput) -le 0) { continue }
        $result.Input = $id
        $read = Read-CWJsonFile -Path (Join-Path $folder ($id + '.json'))
        if (-not (Test-CWSiteRecord -Read $read -Source 'NVD' -Id $id)) { $unreadable.Add('sites\NVD\' + $id + '.json'); continue }
        $record = $read.Value
        $result.Newest = $record
        $kind = [string]$record['Result']
        # 使うのをやめた。また使い始めたときは、初めてのときと同じに確かめ直す（5.5）。
        if ($kind -ceq 'Unused') { $result.Completed = $null; $result.Software = [ordered]@{}; continue }
        # 取得できなかった回も、変更分のファイルで補えた中身は、使う（7.1 の「API から読めないとき」）。
        if (-not (Test-CWKey $record 'Records')) { continue }
        $reads.Add([ordered]@{ Id = $id; Records = $record['Records']; Unread = (Get-CWItems $record['Unread']); Cleared = @() })
        if ($kind -ceq 'Failed') { continue }
        $result.Completed = $id
        if (Test-CWKey $record 'Targets') {
            # 開発元は、すべての CVE を取った回の記録で、まだ決めていないソフトの分だけを決め、後から動かさない（7.1 の「ほかの開発元の製品」）。
            $checked = [ordered]@{}
            $open = [Collections.Generic.List[string]]::new()
            foreach ($entry in (Get-CWItems $record['Targets'])) {
                $key = ConvertTo-CWNameWords ([string]$entry['Name'])
                $makers = [object[]]@()
                if (Test-CWKey $result.Software $key) { $makers = Get-CWItems $result.Software[$key]['Makers'] }
                if ($makers.Length -eq 0) { $open.Add($key) }
                $checked[$key] = [ordered]@{ Since = [string]$entry['Since']; Makers = $makers }
            }
            if ($kind -ceq 'Complete' -and $record['Whole'] -eq $true -and $open.Count -gt 0) {
                $decided = Get-CWSoftwareMakers -Records $record['Records'] -Keys $open.ToArray()
                foreach ($key in $open) { $checked[$key]['Makers'] = $decided[$key] }
            }
            $result.Software = $checked
        }
    }
    $result.Reads = $reads.ToArray()
    $result.Unreadable = $unreadable.ToArray()
    return $result
}

function Read-CWUsedNvd {
    # 後から KEV に載った CVE の、NVD の記載（7.1 の「CISA KEV」）。前の判定で使い終わった NVD の調査の記録（実行ID が Until までのもの）を、
    # 新しい順に、すべての CVE を取った回（Base）までさかのぼり、Keys の CVE ごとに、いちばん新しい観測を取り出す。
    # 返すもの: 判定が使う調査の記録の一覧（Resolve-CWNvdInputs の Reads と同じ形。古い順）。
    param([Parameter(Mandatory = $true)][string]$DataDirectory, [Parameter(Mandatory = $true)][string]$Until, [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Keys)
    $left = [Collections.Generic.HashSet[string]]::new($Keys, [StringComparer]::Ordinal)
    $newest = Read-CWLatestSite -DataDirectory $DataDirectory -Source 'NVD'
    $base = ''
    if ($null -ne $newest -and (Test-CWKey $newest 'Base')) { $base = [string]$newest['Base'] }
    $folder = Get-CWSiteFolder $DataDirectory 'NVD'
    $ids = Get-CWStoredIds -Folder $folder -Extension '.json' -Pattern $script:CWRunIdPattern
    $reads = [Collections.Generic.List[object]]::new()
    for ($i = $ids.Length - 1; $i -ge 0 -and $left.Count -gt 0; $i--) {
        if ([string]::CompareOrdinal($ids[$i], $Until) -gt 0) { continue }
        if ([string]::CompareOrdinal($ids[$i], $base) -lt 0) { break }
        # 後から KEV に載るものの多くは、どのソフトの記録でもない。文のまま探して、どれかがあるファイルだけを、JSON として読む。
        $here = [Collections.Generic.List[string]]::new()
        foreach ($match in $script:CWCveKeyPattern.Matches((Read-CWText -Path (Join-Path $folder ($ids[$i] + '.json'))))) { if ($left.Contains($match.Groups[1].Value)) { $here.Add($match.Groups[1].Value) } }
        if ($here.Count -eq 0) { continue }
        $record = Read-CWSiteRecord -DataDirectory $DataDirectory -Source 'NVD' -Id $ids[$i]
        if ($null -eq $record -or -not (Test-CWKey $record 'Records')) { continue }
        $records = [ordered]@{}
        foreach ($key in $here) { if (Test-CWKey $record['Records'] $key) { $records[$key] = $record['Records'][$key]; [void]$left.Remove($key) } }
        if ($records.Count -gt 0) { $reads.Insert(0, [ordered]@{ Id = $ids[$i]; Records = $records; Unread = @(); Cleared = @() }) }
    }
    return , $reads.ToArray()
}

function Resolve-CWNvdScoreInput {
    # NVD のスコアで、判定が使う調査の記録を選ぶ（7.1）。前の判定より後の記録を、古い順に見る。
    # 返すもの: Newest、Input、Completed、Unreadable（Resolve-CWNvdInputs と同じ）。Changed = 新しい値があるか。取得できなかった回の、変更分の
    # ファイルで補えた値も、使う（7.1 の「API から読めないとき」）。
    param([Parameter(Mandatory = $true)][string]$DataDirectory, [AllowNull()][AllowEmptyString()][string]$PreviousInput, [AllowNull()][AllowEmptyString()][string]$PreviousCompleted)
    $folder = Get-CWSiteFolder $DataDirectory 'NVDScore'
    $result = [ordered]@{ Newest = $null; Input = $null; Completed = $null; Unreadable = @(); Changed = $false }
    if ($PreviousInput) { $result.Input = $PreviousInput }
    if ($PreviousCompleted) { $result.Completed = $PreviousCompleted }
    $unreadable = [Collections.Generic.List[string]]::new()
    foreach ($id in (Get-CWStoredIds -Folder $folder -Extension '.json' -Pattern $script:CWRunIdPattern)) {
        if ($PreviousInput -and [string]::CompareOrdinal($id, $PreviousInput) -le 0) { continue }
        $record = Read-CWSiteRecord -DataDirectory $DataDirectory -Source 'NVDScore' -Id $id
        if ($null -eq $record) { $unreadable.Add('sites\NVDScore\' + $id + '.json'); continue }
        # 判定は、ここまでの記録を重ねて使う（Read-CWNvdScoreTable）ので、読めた記録だけを指す。
        $result.Input = $id
        $result.Newest = $record
        if ([string]$record['Result'] -ceq 'Unused') { $result.Completed = $null; continue }
        if ([string]$record['Result'] -ceq 'Complete') { $result.Completed = $id }
        if ((Test-CWKey $record 'Table') -and [int]$record['Count'] -gt 0) { $result.Changed = $true }
    }
    $result.Unreadable = $unreadable.ToArray()
    return $result
}

function Read-CWNvdScoreTable {
    # Id の調査までの、CVE ごとの NVD のスコア。初めの回の記録に、その後の記録を順に重ねる（7.1）。Id の調査は、取得できなかったものでもよい。
    # 返すもの: @{ Scores = CVE -> スコアの文（無くなったものは空）; Files = kernel の CVE -> 直したファイルの名前。Id か初めの回の記録を読めなければ、どちらも $null; Unreadable }。
    # 途中の記録が読めないときは、飛ばす。書きかけで止まった調査なら、次の調査が、同じ範囲を取り直しているため。
    param([Parameter(Mandatory = $true)][string]$DataDirectory, [Parameter(Mandatory = $true)][string]$Id)
    $result = [ordered]@{ Scores = $null; Files = $null; Unreadable = [Collections.Generic.List[string]]::new() }
    $folder = Get-CWSiteFolder $DataDirectory 'NVDScore'
    $read = {
        param([string]$One)
        $record = Read-CWSiteRecord -DataDirectory $DataDirectory -Source 'NVDScore' -Id $One
        if ($null -eq $record -and [IO.File]::Exists((Join-Path $folder ($One + '.json')))) { $result.Unreadable.Add('sites\NVDScore\' + $One + '.json') }
        return $record
    }
    $last = & $read $Id
    if ($null -eq $last) { return $result }
    $base = [string]$last['Base']
    $scores = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $files = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($one in (Get-CWStoredIds -Folder $folder -Extension '.json' -Pattern $script:CWRunIdPattern)) {
        if ([string]::CompareOrdinal($one, $base) -lt 0 -or [string]::CompareOrdinal($one, $Id) -gt 0) { continue }
        $record = $last
        if ($one -cne $Id) { $record = & $read $one }
        if ($null -eq $record -or -not (Test-CWKey $record 'Table') -or [string]$record['Base'] -cne $base) { continue }
        if ($one -ceq $base) { $result.Scores = $scores; $result.Files = $files }
        if (-not $record['Table']) { continue }
        foreach ($line in ([string]$record['Table']).Split([char]10)) {
            $space = $line.IndexOf(' ')
            if ($space -lt 0) { $scores[$line] = '' } else { $scores[$line.Substring(0, $space)] = $line.Substring($space + 1) }
            # 変更分の記録には、取り直した CVE が、すべて載る。直したファイルの名前が無くなったものは、下で入らない。
            if ($one -cne $base) { if ($space -lt 0) { [void]$files.Remove($line) } else { [void]$files.Remove($line.Substring(0, $space)) } }
        }
        if ($record['Files']) { foreach ($line in ([string]$record['Files']).Split([char]10)) { $space = $line.IndexOf(' '); $files[$line.Substring(0, $space)] = $line.Substring($space + 1) } }
    }
    return $result
}

function Get-CWEntryText {
    # 記録の中身を、「最後に確かめた回」を除いて1つの文にする。変わったかどうかを比べるため（7.2）。
    param([Parameter(Mandatory = $true)]$Entry)
    $sources = [ordered]@{}
    foreach ($source in (Get-CWSortedKeys $Entry['Sources'])) {
        $item = $Entry['Sources'][$source]
        $sources[$source] = [ordered]@{ Content = $item['Content']; FirstSeen = $item['FirstSeen']; Cleared = [bool]((Test-CWKey $item 'Cleared') -and $item['Cleared']) }
    }
    return ConvertTo-CWJson ([ordered]@{ Sources = $sources; Baseline = $Entry['Baseline']; Fixed = $Entry['Fixed'] })
}

function Get-CWStateChange {
    # その判定で変わったこと（7.2）。Before は、過去の一覧の記録。After は、判定の後の記録。Touched は、
    # 判定が、中身が変わったかもしれないとした記録のキー。どちらも、保存して読み直した形で比べる。
    # Changed = 内容が変わった記録。Seen と SeenRows = 取得元 -> 調査の実行ID -> 内容は変わらず、
    # 確かめた回（行を確かめた回）だけが、その調査の回に進んだ記録のキー。
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Before,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$After,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Touched
    )
    $changed = [ordered]@{}
    $seen = [ordered]@{}
    $seenRows = [ordered]@{}
    foreach ($key in $Touched) {
        $entry = ConvertFrom-CWJson -Text (ConvertTo-CWJson $After[$key])
        if (-not (Test-CWKey $Before $key) -or (Get-CWEntryText $Before[$key]) -cne (Get-CWEntryText $entry)) { $changed[$key] = $entry; continue }
        foreach ($source in @($entry['Sources'].Keys)) {
            $source = [string]$source
            $was = $Before[$key]['Sources'][$source]
            $is = $entry['Sources'][$source]
            foreach ($part in @(@('LastChecked', $seen), @('RowsChecked', $seenRows))) {
                $id = [string]$is[$part[0]]
                if (-not $id -or $id -ceq [string]$was[$part[0]]) { continue }
                if (-not $part[1].Contains($source)) { $part[1][$source] = [ordered]@{} }
                if (-not $part[1][$source].Contains($id)) { $part[1][$source][$id] = [Collections.Generic.List[string]]::new() }
                $part[1][$source][$id].Add($key)
            }
        }
    }
    foreach ($map in @($seen, $seenRows)) { foreach ($source in @($map.Keys)) { foreach ($id in @($map[$source].Keys)) { $map[$source][$id] = $map[$source][$id].ToArray() } } }
    return [ordered]@{ Changed = $changed; Seen = $seen; SeenRows = $seenRows }
}

function Assert-CWNoRunningCollection {
    # 前の収集がまだ動いていれば、例外を投げる（4.1）。動いている収集は、進行ログを、書き込み用に
    # 開いたままにしている。
    param([Parameter(Mandatory = $true)][string]$DataDirectory)
    $folder = Join-Path $DataDirectory 'logs'
    $logs = Get-CWStoredIds -Folder $folder -Extension '.log' -Pattern $script:CWRunIdPattern
    if ($logs.Length -eq 0) { return }
    $id = $logs[$logs.Length - 1]
    if (Test-CWFileInUse -Path (Join-Path $folder ($id + '.log'))) { throw ('前の収集が、まだ動いています（' + $id + '）。この収集は、何もせずに終わります。') }
}

function Get-CWReport {
    # 定期報告の内容（5.7）。Previous = 前の判定の記録の Report。Events = その回の出来事。
    # Start = その回の監視の開始（無ければ $null）。Standing = 今も条件に当たるもの（Get-CWStanding の結果）。
    # Lists = サーバーの一覧で絞る製品（Get-CWListInfo の形）。Updated = 更新済みなので知らせていないものの数。
    # Restart = 更新は入っているが、再起動が要るパッケージ。Unused = コンテナーか Flatpak の分で、使っていないので知らせていないものの数。
    # Idle = kernel の部品が、どのサーバーでも動くことが無いので知らせていないものの数。
    # Streams = サポートがもうすぐ終わるか、終わった RHEL 8 の部品（Get-CWEndingStreams の結果）。Sendable = Teams の送り先を使えるか。
    # Problems = その判定の後に続いている問題。Completed = 取得元 -> 最後まで取れた最後の調査の ID。
    param(
        [Parameter(Mandatory = $true)][string]$DataDirectory, [Parameter(Mandatory = $true)]$Previous, [Parameter(Mandatory = $true)][string]$RunId, [Parameter(Mandatory = $true)][string]$Day,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Events, [AllowNull()]$Start, [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Problems,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Sources, [Parameter(Mandatory = $true)]$Completed,
        [AllowNull()]$FileTime, [Parameter(Mandatory = $true)]$Settings, [AllowNull()]$OldestUnsent, [switch]$Sendable, [Parameter(Mandatory = $true)]$Standing, [AllowEmptyCollection()][object[]]$Lists = @(), [int]$Updated, [AllowEmptyCollection()][string[]]$Restart = @(), [int]$Unused, [int]$Idle, [AllowEmptyCollection()][object[]]$Streams = @(), [Parameter(Mandatory = $true)][DateTimeOffset]$Finished
    )
    $from = [string]$Previous['Judgement']
    $reasons = [Collections.Generic.List[string]]::new()
    # 重要なもの: キー -> いちばん新しい出来事（監視の開始で数えたものは $null）。後ですぐに知らせたものは、除く。
    $important = [ordered]@{}
    $take = {
        param($Items, $Begun)
        foreach ($event in (Get-CWItems $Items)) {
            $key = [string]$event['Key']
            if ([string]$event['Level'] -ceq 'Important') { $important[$key] = $event }
            else { $important.Remove($key); $reasons.Add([string](Get-CWItems $event['Reasons'])[0]['Name']) }
        }
        if ($null -eq $Begun) { return }
        foreach ($item in (Get-CWItems $Begun['Items'])) {
            $key = [string]$item['Key']
            if ([string]$item['Level'] -ceq 'Important') { $important[$key] = $null }
            else { $important.Remove($key) }
        }
    }
    # 前の報告を作った判定の記録。最初の報告では、$null。
    $last = $null
    foreach ($id in (Get-CWStoredIds -Folder (Join-Path $DataDirectory 'judgements') -Extension '.json' -Pattern $script:CWRunIdPattern)) {
        # 最初の報告には、初めての収集の分も載せる（5.7）。
        if (-not $Previous['First'] -and [string]::CompareOrdinal($id, $from) -lt 0) { continue }
        $read = Read-CWJsonFile -Path (Join-Path $DataDirectory ('judgements\' + $id + '.json'))
        if (-not (Test-CWJudgementRecord -Read $read -Id $id)) { continue }
        if (-not $Previous['First'] -and $id -ceq $from) { $last = $read.Value; continue }
        & $take $read.Value['Events'] $read.Value['Start']
    }
    & $take $Events $Start
    # 載せるのは、今の値（5.7）。設定を変えて対象から外れたものは、出来事にならない（5.5）ので、ここで除く。条件から外れた出来事は、そのまま載せる。
    $entries = [Collections.Generic.List[object]]::new()
    foreach ($key in $important.Keys) {
        $latest = $important[$key]
        if ($null -ne $latest -and [string]$latest['Kind'] -ceq 'Ended') { $entries.Add((Get-CWReportEntry -Event $latest -Now $latest['Now'])); continue }
        if (-not $Standing.Current.Contains($key)) { continue }
        if ($null -ne $latest) { $entries.Add((Get-CWReportEntry -Event $latest -Now $Standing.Current[$key])); continue }
        $item = New-CWStartItem -Key $key -Now $Standing.Current[$key]
        $entries.Add([ordered]@{ Order = $item.Order; Line = $null; Item = $item })
    }
    $narrow = [Collections.Generic.List[string]]::new()
    foreach ($target in $Settings.Targets) { if ([string]$target.Level -ceq 'Critical') { $narrow.Add([string]$target.Name) } }
    # この収集の記録は、まだ無いので、1つ加える。
    $runs = 1
    foreach ($id in (Get-CWStoredIds -Folder (Join-Path $DataDirectory 'runs') -Extension '.json' -Pattern $script:CWRunIdPattern)) { if ([string]::CompareOrdinal($id, $from) -gt 0) { $runs++ } }
    $list = [Collections.Generic.List[object]]::new()
    foreach ($name in $Sources) {
        $entry = [ordered]@{ Source = $name; LastSuccess = $null; FailedSince = $null; Continues = $false; FileTime = $null; Unread = 0 }
        if (Test-CWKey $Completed $name) { $entry['LastSuccess'] = [string]$Completed[$name] }
        if ($name -ceq 'RedHat') { $entry['FileTime'] = $FileTime }
        foreach ($problem in $Problems) { if ([string]$problem['Type'] -ceq 'SourceFailed' -and [string]$problem['Subject'] -ceq $name) { $entry['FailedSince'] = [string]$problem['Since']; $entry['Continues'] = (Test-CWKey $problem 'Continues') -and [bool]$problem['Continues'] } }
        foreach ($problem in $Problems) { if ([string]$problem['Type'] -ceq 'SourceUnread' -and [string]$problem['Subject'] -ceq $name) { $entry['Unread'] = (Get-CWItems $problem['Items']).Count } }
        $list.Add($entry)
    }
    $report = [ordered]@{
        Id = 'report_' + $Day; RunId = $RunId; Previous = $from; FinishedAt = (Format-CWTimeText $Finished); Runs = $runs; Sources = $list.ToArray()
        EventReasons = $reasons.ToArray(); Important = (Get-CWOrdered $entries.ToArray()); StandingImportant = $Standing.ImportantCount; Narrow = $narrow.ToArray(); Counts = [ordered]@{ Products = @($Settings.Products).Count; Software = @($Settings.Software).Count }
        Pending = $Standing.Pending; NoPlan = $Standing.NoPlan; UrgentScore = $Settings.UrgentScore; Problems = $Problems; OldestUnsent = $OldestUnsent; Sendable = [bool]$Sendable
    }
    if ($Lists.Count -gt 0) { $report['Lists'] = $Lists; $report['Updated'] = $Updated; $report['Restart'] = $Restart; $report['Unused'] = $Unused; $report['Idle'] = $Idle }
    # RHEL 8 の部品の期限と、ほかの開発元の製品（7.1）は、前の報告のときから増えた分だけを載せる（5.7）。前の報告の記録を読めなければ、今あるもののすべて。
    $mark = { param($Entry) [string]$Entry['Name'] + '|' + [string]$Entry['End'] + '|' + [string]$Entry['Phase'] }
    $told = [string[]]@()
    if (Test-CWKey $last 'Streams') { $told = [string[]]@(foreach ($entry in (Get-CWItems $last['Streams'])) { & $mark $entry }) }
    $report['Streams'] = [object[]]@(foreach ($entry in $Streams) { if ($told -cnotcontains (& $mark $entry)) { $entry } })
    $toldKeys = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    if (Test-CWKey $last 'Others') { $toldKeys.UnionWith([string[]](Get-CWItems $last['Others'])) }
    $keys = [string[]]@(foreach ($key in $Standing.Others.Keys) { if (-not $toldKeys.Contains($key)) { $key } })
    $groups = [Collections.Generic.List[object]]::new()
    foreach ($target in $Settings.Software) {
        $mine = [string[]]@(foreach ($key in $keys) { if ($Standing.Others[$key].Contains([string]$target.Name)) { $key } })
        if ($mine.Length -eq 0) { continue }
        $names = [Collections.Generic.SortedSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($key in $mine) { foreach ($name in $Standing.Others[$key][[string]$target.Name]) { [void]$names.Add($name) } }
        $groups.Add([ordered]@{ Name = [string]$target.Name; Number = $mine.Length; Products = [string[]]@($names) })
    }
    $report['Others'] = [ordered]@{ Number = $keys.Length; Groups = $groups.ToArray() }
    return $report
}

function Get-CWListInfo {
    # サーバーの一覧で絞る製品の、知らせに書く値（src/Messages.ps1 の Format-CWListLine の形）。
    param([Parameter(Mandatory = $true)]$Read)
    $entries = [Collections.Generic.List[object]]::new()
    foreach ($name in $Read.Products) {
        $entry = [ordered]@{ Product = $name; Servers = 0; Taken = $null; Unknown = @(); Strange = @() }
        if ($Read.Lists.Contains($name)) {
            $entry['Servers'] = (Get-CWItems $Read.Lists[$name]['Servers']).Length
            $entry['Taken'] = [string](Get-CWOldestServer $Read.Lists[$name])['Taken']
            foreach ($part in @('Unknown', 'Strange')) { $entry[$part] = Get-CWItems $Read.Lists[$name]['Kernel'][$part] }
        }
        $entries.Add($entry)
    }
    return , $entries.ToArray()
}

function Get-CWStoppedRuns {
    # 進行ログだけがあって、収集の記録が無い回。途中で止まった収集。最後に確定した収集より後の
    # ものだけを返す。それより前のものは、前の収集が知らせ済み（7.2）。
    param([Parameter(Mandatory = $true)][string]$DataDirectory, [Parameter(Mandatory = $true)][string]$RunId)
    $runs = Get-CWStoredIds -Folder (Join-Path $DataDirectory 'runs') -Extension '.json' -Pattern $script:CWRunIdPattern
    $latest = ''
    if ($runs.Length -gt 0) { $latest = $runs[$runs.Length - 1] }
    $stopped = [Collections.Generic.List[string]]::new()
    foreach ($id in (Get-CWStoredIds -Folder (Join-Path $DataDirectory 'logs') -Extension '.log' -Pattern $script:CWRunIdPattern)) {
        if ([string]::CompareOrdinal($id, $latest) -gt 0 -and [string]::CompareOrdinal($id, $RunId) -lt 0) { $stopped.Add($id) }
    }
    return , $stopped.ToArray()
}

function Get-CWUnreadProblem {
    # 読めない記録の問題（5.6、5.8）。ID と理由を10件まで載せる。顔ぶれ（Items）が変わったら、
    # 新しい問題になる。Unread は、1件以上。
    param([Parameter(Mandatory = $true)][string]$Source, [Parameter(Mandatory = $true)][object[]]$Unread)
    $textList = [Collections.Generic.List[string]]::new()
    $markList = [Collections.Generic.List[string]]::new()
    foreach ($entry in $Unread) {
        $textList.Add((Get-CWUnreadText $entry $script:CWUnreadReasonLength))
        if ($entry['Key']) { $markList.Add([string]$entry['Key']) } else { $markList.Add('ID なし: ' + [string]$entry['Detail']) }
    }
    # 並びを決めてから載せる。同じ顔ぶれなら、同じ問題として続く。
    $texts = $textList.ToArray()
    $marks = $markList.ToArray()
    [Array]::Sort($texts, [StringComparer]::Ordinal)
    [Array]::Sort($marks, [StringComparer]::Ordinal)
    $shown = [Collections.Generic.List[string]]::new()
    foreach ($text in $texts) { if ($shown.Count -lt $script:CWUnreadShown) { $shown.Add($text) } }
    $detail = '読めない記録 ' + $texts.Length + '件: ' + ($shown.ToArray() -join '、')
    if ($texts.Length -gt $shown.Count) { $detail += ' ほか' + ($texts.Length - $shown.Count) + '件（すべては調査の記録にある）' }
    return [ordered]@{ Type = 'SourceUnread'; Subject = $Source; Detail = $detail; Items = $marks }
}

function Get-CWRedHatFileWarning {
    # Red Hat のファイルの古さの警告の文（7.1）。警告が要らなければ $null。文には、ファイルの時点を
    # 書く。古さ（何時間前か）は書かない。同じファイルが続く間、同じ警告のままにするため（5.6）。
    param([Parameter(Mandatory = $true)]$Record, [Parameter(Mandatory = $true)][TimeZoneInfo]$Zone)
    if (-not (Test-CWKey $Record 'Updated') -or -not $Record['Updated']) { return 'Red Hat のファイルの時点を読めない。内容は判定に使った' }
    $age = (ConvertFrom-CWTimeText ([string]$Record['Started'])) - (ConvertFrom-CWTimeText ([string]$Record['Updated']))
    if ($age.TotalHours -le $script:CWRedHatStaleHours) { return $null }
    return 'Red Hat のファイルが、' + $script:CWRedHatStaleHours + '時間を超えて作り直されていない（ファイルの時点 ' + (Format-CWShownTime -Time ([string]$Record['Updated']) -Zone $Zone) + '）。内容は判定に使った。それより後の Red Hat の変更は入っていない'
}

function Get-CWProblemKey {
    # 同じ問題かどうかを決める文。取得元の警告、設定の問題、サーバーの一覧の問題は、内容が変わったら新しい問題。
    # 読めない記録は、顔ぶれ（Items）が変わったら新しい問題（5.6）。取得元の失敗は、変更分のファイルで補えるか（Continues。7.1）が変わったら。
    param([Parameter(Mandatory = $true)]$Problem)
    $type = [string]$Problem['Type']
    $key = $type + '|' + [string]$Problem['Subject']
    if (@('SourceWarning', 'SettingsProblem', 'ListProblem') -ccontains $type) { $key += '|' + [string]$Problem['Detail'] }
    if ($type -ceq 'SourceFailed' -and (Test-CWKey $Problem 'Continues') -and $Problem['Continues']) { $key += '|Continues' }
    if ($type -ceq 'SourceUnread') { $key += '|' + ((Get-CWItems $Problem['Items']) -join '|') }
    return $key
}

function Get-CWProblemChange {
    # 運用の問題の発生と復旧（5.6）。Previous = 前の判定の後に続いていた問題。Current = 今起きている
    # 問題（Type、Subject、Detail と、種類ごとの項目）。Stopped = 途中で止まった収集。Sources = 設定が
    # 使う取得元（使わなくなった取得元の問題は、知らせずに終える）。Listed = サーバーの一覧で絞る製品（絞らなくなった
    # 製品の、一覧の問題も、知らせずに終える）。RunId = 判定の実行ID。
    # 返すもの: Active = その判定の後に続いている問題。Events = その判定の発生と復旧。
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Previous,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Current,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Stopped,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Sources,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Listed,
        [Parameter(Mandatory = $true)][string]$RunId
    )
    $newEvent = {
        param($Problem, [string]$State, $Until)
        $what = $script:CWProblemNames[[string]$Problem['Type']]
        if ([string]$Problem['Type'] -cne 'SettingsProblem') { $what += '-' + ([string]$Problem['Subject']).Replace('\', '-') }
        $event = [ordered]@{
            Id = $RunId + '_' + $what + '_' + $State.ToLowerInvariant(); RunId = $RunId; State = $State
            Type = $Problem['Type']; Subject = $Problem['Subject']; Since = $Problem['Since']; Until = $Until; Detail = $Problem['Detail']
        }
        if (Test-CWKey $Problem 'Continues') { $event['Continues'] = $Problem['Continues'] }
        return $event
    }
    $active = [Collections.Generic.List[object]]::new()
    $events = [Collections.Generic.List[object]]::new()
    $now = @{}
    $subjects = @{}
    foreach ($problem in $Current) {
        $now[(Get-CWProblemKey $problem)] = $problem
        $subjects[[string]$problem['Type'] + '|' + [string]$problem['Subject']] = $true
    }
    $was = @{}
    $began = @{}
    foreach ($problem in $Previous) {
        $key = Get-CWProblemKey $problem
        $was[$key] = $true
        if ($now.ContainsKey($key)) { $active.Add($problem); continue }
        # 内容や顔ぶれが変わって、同じ対象の新しい問題に置き換わった。直ってはいないので、復旧は
        # 知らせない。新しい問題は、前の問題が始まった回から続いているものとして知らせる。
        $subject = [string]$problem['Type'] + '|' + [string]$problem['Subject']
        if ($subjects.ContainsKey($subject)) { $began[$subject] = $problem['Since']; continue }
        if ($script:CWSourceProblemTypes -ccontains [string]$problem['Type'] -and $Sources -cnotcontains [string]$problem['Subject']) { continue }
        if ($script:CWListProblemTypes -ccontains [string]$problem['Type'] -and $Listed -cnotcontains [string]$problem['Subject']) { continue }
        $events.Add((& $newEvent $problem 'Resolved' $RunId))
    }
    foreach ($problem in $Current) {
        if ($was.ContainsKey((Get-CWProblemKey $problem))) { continue }
        $raised = [ordered]@{}
        foreach ($name in $problem.Keys) { $raised[[string]$name] = $problem[$name] }
        $raised['Since'] = $RunId
        $subject = [string]$problem['Type'] + '|' + [string]$problem['Subject']
        if ($began.ContainsKey($subject)) { $raised['Since'] = $began[$subject] }
        $active.Add($raised)
        $events.Add((& $newEvent $raised 'Raised' $null))
    }
    # 途中で止まった収集は、その収集を始めた時に起き、この回が判定まで進んだことで直った。
    foreach ($id in $Stopped) {
        $problem = [ordered]@{ Type = 'CollectionStopped'; Subject = $id; Since = $id; Detail = '収集の記録が無く、進行ログだけがある' }
        $events.Add((& $newEvent $problem 'Raised' $null))
        $events.Add((& $newEvent $problem 'Resolved' $RunId))
    }
    return [ordered]@{ Active = $active.ToArray(); Events = $events.ToArray() }
}

function Get-CWProblemSummary {
    # 進行ログに出す、運用の問題の1文（8章）。
    param([Parameter(Mandatory = $true)]$Problems)
    $raised = [Collections.Generic.List[string]]::new()
    $resolved = [Collections.Generic.List[string]]::new()
    foreach ($event in $Problems.Events) {
        $text = $script:CWProblemLabels[[string]$event['Type']] + ': ' + (Get-CWProblemSubject $event)
        if ([string]$event['State'] -ceq 'Raised') { $raised.Add($text) } else { $resolved.Add($text) }
    }
    $parts = [Collections.Generic.List[string]]::new()
    if ($raised.Count -gt 0) { $parts.Add('運用の問題の発生 ' + $raised.Count + ' 件（' + ($raised.ToArray() -join '、') + '）') }
    if ($resolved.Count -gt 0) { $parts.Add('運用の問題の復旧 ' + $resolved.Count + ' 件（' + ($resolved.ToArray() -join '、') + '）') }
    if ($parts.Count -eq 0) {
        if ($Problems.Active.Length -gt 0) { return '続いている運用の問題 ' + $Problems.Active.Length + ' 件' }
        return '運用の問題は無い'
    }
    return ($parts.ToArray() -join '。')
}

function Write-CWSettingsChange {
    # 設定が前の判定と違うときに、進行ログに出す（7.3）: 加わった名前、外れた名前、通知の範囲か版を変えた
    # 製品、Except ごとの除いた行の数、設定の変更で通知の対象でなくなった記録の数。
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Settings, [AllowNull()]$Before, [Parameter(Mandatory = $true)]$Judged)
    $old = @{}
    if ($null -ne $Before) { foreach ($target in $Before.Targets) { $old[[string]$target.Key] = $target } }
    $added = [Collections.Generic.List[string]]::new()
    $new = @{}
    foreach ($target in $Settings.Targets) { $new[[string]$target.Key] = $true; if (-not $old.ContainsKey([string]$target.Key)) { $added.Add([string]$target.Name) } }
    $removed = [Collections.Generic.List[string]]::new()
    if ($null -ne $Before) { foreach ($target in $Before.Targets) { if (-not $new.ContainsKey([string]$target.Key)) { $removed.Add([string]$target.Name) } } }
    if ($null -ne $Before -and $Before.UrgentScore -ne $Settings.UrgentScore) { Write-CWProgress $Context ('設定: すぐに知らせるスコアの下限を、' + (Format-CWScoreValue $Before.UrgentScore) + ' から ' + (Format-CWScoreValue $Settings.UrgentScore) + ' に変えた') }
    if ($added.Count -gt 0) { Write-CWProgress $Context ('設定: 加わった監視製品: ' + ($added.ToArray() -join '、')) }
    if ($removed.Count -gt 0) { Write-CWProgress $Context ('設定: 外れた監視製品: ' + ($removed.ToArray() -join '、')) }
    foreach ($target in $Settings.Targets) {
        if ($old.ContainsKey([string]$target.Key) -and [string]$old[[string]$target.Key].Level -cne [string]$target.Level) {
            Write-CWProgress $Context ('設定: ' + $target.Name + ' の通知の範囲を、' + $script:CWSettingsLevels[[string]$old[[string]$target.Key].Level] + 'から、' + $script:CWSettingsLevels[[string]$target.Level] + 'に変えた')
        }
        if ($old.ContainsKey([string]$target.Key)) {
            $texts = @(foreach ($side in @($old[[string]$target.Key], $target)) { $text = $side.Versions -join '、'; if (-not $text) { $text = 'なし' }; $text })
            if ($texts[0] -cne $texts[1]) { Write-CWProgress $Context ('設定: ' + $target.Name + ' の版を、' + $texts[0] + ' から ' + $texts[1] + ' に変えた') }
            $parts = @(foreach ($side in @($old[[string]$target.Key], $target)) { $text = Format-CWConnectors $side.Connectors; if (-not $text) { $text = 'なし' }; $text })
            if ($parts[0] -cne $parts[1]) { Write-CWProgress $Context ('設定: ' + $target.Name + ' の接続部品を、' + $parts[0] + ' から ' + $parts[1] + ' に変えた') }
        }
        $names = @($target.Except)
        $keys = @($target.ExceptKeys)
        for ($i = 0; $i -lt $keys.Count; $i++) {
            $count = 0
            if ((Test-CWKey $Judged.Excluded ([string]$target.Name)) -and (Test-CWKey $Judged.Excluded[[string]$target.Name] ([string]$keys[$i]))) { $count = [int]$Judged.Excluded[[string]$target.Name][[string]$keys[$i]] }
            if ($count -gt 0) { Write-CWProgress $Context ('設定: ' + $target.Name + ' の Except「' + $names[$i] + '」で除いた行 ' + (Format-CWCount $count) + ' 行（通知の候補の記録の中で）') }
            else { Write-CWProgress $Context ('設定: ' + $target.Name + ' の Except「' + $names[$i] + '」に当たる行は無い（通知の候補の記録の中で。名前の書き間違いか、今は行が無いだけ）') }
        }
    }
    if ([int]$Judged.Dropped -gt 0) { Write-CWProgress $Context ('設定: 設定かサーバーの一覧の変更で、通知の対象でなくなった記録 ' + (Format-CWCount ([int]$Judged.Dropped)) + ' 件。出来事にはしない') }
}

function Invoke-CWCollection {
    # 1回の収集（8章）。収集の記録を保存し、その場所と終了コードを返す。判定に要る記録を読めない
    # ときと、記録を保存できないときは、進行ログに書いてから例外を投げる（終了コード 1。9章）。
    # SettingsPath: 設定ファイルの場所。Source: 渡すと、その取得元の調査と、判定だけを行う。
    # ListDirectory: サーバーの一覧のフォルダー（7.4）。設定に Servers を書いた製品があるときだけ読む。
    # SecretDirectory: 秘密のフォルダー（4.7）。渡したときだけ、Teams に送る。
    # Fetch: 要求（@{ Url; LimitSeconds; KeepGzip; Packed; IfModifiedSince; IfNoneMatch }）を受け取り、
    # 応答を返す（@{ Urls } なら、すべての文書。src/Investigate.ps1）。Clock: 今の時刻（UTC）を返す。Wait: 秒数を受け取って待つ。
    param(
        [Parameter(Mandatory = $true)][string]$DataDirectory,
        [string]$SettingsPath = $script:CWSettingsPath,
        [ValidateSet('', 'NVD', 'NVDScore', 'CISAKEV', 'AmazonLinux2023', 'AmazonLinuxVEX', 'OracleMySQL', 'RdsMySQL', 'RedHat', 'RedHatStreams')][string]$Source = '',
        [string]$ListDirectory = $script:CWListDirectory,
        [string]$SecretDirectory = '',
        [scriptblock]$Fetch = {
            param($Request)
            if ($null -ne $Request['Urls']) { return Invoke-CWHttpGetMany -Urls $Request['Urls'] }
            $arguments = @{ Url = [string]$Request['Url']; LimitSeconds = [double]$Request['LimitSeconds']; KeepGzip = [bool]$Request['KeepGzip']; Packed = [bool]$Request['Packed'] }
            if ($Request['IfModifiedSince']) { $arguments['IfModifiedSince'] = [string]$Request['IfModifiedSince'] }
            if ($Request['IfNoneMatch']) { $arguments['IfNoneMatch'] = [string]$Request['IfNoneMatch'] }
            Invoke-CWHttpGet @arguments
        },
        [scriptblock]$Clock = { [DateTimeOffset]::UtcNow },
        [scriptblock]$Wait = { param($Seconds) Start-Sleep -Milliseconds ([int]($Seconds * 1000)) },
        [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local,
        [switch]$Echo
    )
    Assert-CWNoRunningCollection -DataDirectory $DataDirectory
    $startedAt = & $Clock
    $runId = New-CWRunId -DataDirectory $DataDirectory -NowUtc $startedAt
    $context = [ordered]@{
        DataDirectory = $DataDirectory; Collection = $runId; Fetch = $Fetch; Clock = $Clock; Wait = $Wait; Zone = $Zone
        Echo = [bool]$Echo; Log = (Open-CWLog -Path (Join-Path (Join-Path $DataDirectory 'logs') ($runId + '.log'))); LastId = $runId
    }
    try {
        Write-CWProgress $context ('収集を始める: ' + $runId)
        $stopped = Get-CWStoppedRuns -DataDirectory $DataDirectory -RunId $runId
        foreach ($id in $stopped) { Write-CWProgress $context ('途中で止まった収集: ' + $id) }
        $unreadable = [Collections.Generic.List[string]]::new()
        $latestRead = Read-CWLatestJudgement -DataDirectory $DataDirectory
        $latest = $latestRead.Value
        foreach ($path in $latestRead.Unreadable) { $unreadable.Add($path) }

        # 設定（7.3）。通らなければ、前に通った設定（読める、いちばん新しい判定の記録の Settings）。
        $settingsFile = Read-CWSettingsFile -Path $SettingsPath
        $before = $null
        if ($null -ne $latest -and $null -ne $latest['Settings']) { $before = ConvertTo-CWSettings $latest['Settings'] }
        $settings = $settingsFile.Settings
        $settingsProblem = $null
        if (-not $settingsFile.Ok) {
            $settings = $before
            # 知らせには、理由（場所付き）だけを書く。ファイルの場所は長いことがあり、理由が切れるため。
            $settingsProblem = [ordered]@{ Type = 'SettingsProblem'; Subject = '設定ファイル'; Detail = [string]$settingsFile.Reason; Continues = ($null -ne $before) }
            Write-CWProgress $context ('設定: 設定ファイルが通らない（' + [string]$settingsFile.Path + '）。' + $settingsProblem.Detail)
            if ($null -ne $before) { Write-CWProgress $context '設定: 前に通った設定で、収集を続ける' }
            else { Write-CWProgress $context '設定: 前に通った設定が無い。取得元の調査も、脆弱性の判定も行わない' }
        }
        $use = [string[]]@()
        if ($null -ne $settings) {
            $use = [string[]](Get-CWUsedSources $settings)
            $names = [Collections.Generic.List[string]]::new()
            foreach ($target in $settings.Targets) { $names.Add([string]$target.Name) }
            $labels = [Collections.Generic.List[string]]::new()
            foreach ($name in $use) { $labels.Add($script:CWSiteLabels[$name]) }
            Write-CWProgress $context ('設定: 監視製品 ' + ($names.ToArray() -join '、') + '。取得元 ' + ($labels.ToArray() -join '、'))
        }

        # サーバーの一覧（7.4）。使えない製品は、前に使えた一覧（いちばん新しい判定の記録の Servers）で続ける。
        $wasLists = $null
        if ($null -ne $latest -and (Test-CWKey $latest 'Servers')) { $wasLists = $latest['Servers'] }
        $listRead = [ordered]@{ Lists = [ordered]@{}; Products = [string[]]@(); Problems = @() }
        if ($null -ne $settings) { $listRead = Read-CWServerLists -Settings $settings -Directory $ListDirectory -Previous $wasLists }
        foreach ($name in $listRead.Products) {
            if (-not $listRead.Lists.Contains($name)) { Write-CWProgress $context ('サーバーの一覧: ' + $name + ' は、使える一覧が無いので、すべてのパッケージを対象にする'); continue }
            $list = $listRead.Lists[$name]
            Write-CWProgress $context ('サーバーの一覧: ' + $name + ' は ' + (Get-CWItems $list['Servers']).Length + ' 台分。いちばん古いものは ' + (Format-CWShownTime -Time ([string](Get-CWOldestServer $list)['Taken']) -Zone $Zone) + ' の時点。入っている名前 ' + (Format-CWCount (Get-CWItems $list['Names']).Length) + ' 個')
        }
        foreach ($problem in $listRead.Problems) { Write-CWProgress $context ($script:CWProblemLabels[[string]$problem['Type']] + ': ' + $problem['Subject'] + '。' + $problem['Detail']) }

        # 秘密（4.7）と、いちばん新しい受理記録（5.7）。この収集の間、同じものを使う。
        $webhook = $null
        if ($SecretDirectory) { $webhook = Read-CWSecret -Folder $SecretDirectory -Kind 'TeamsWebhook' }
        $receipt = Read-CWLatestReceipt -DataDirectory $DataDirectory
        foreach ($path in $receipt.Unreadable) { $unreadable.Add($path) }

        # 調査（8章の手順4）。1つの調査が失敗しても、次の調査は、そのまま始まる。
        $steps = [Collections.Generic.List[object]]::new()
        if ($null -ne $settings) {
            foreach ($name in $script:CWInvestigationOrder) {
                if ($Source -and $Source -cne $name) { continue }
                $step = $null
                if ($use -cnotcontains $name) { $step = Write-CWUnusedSite -Context $context -Source $name }
                elseif ($name -ceq 'NVD') { $step = Invoke-CWNvdInvestigation -Context $context -Settings $settings }
                elseif ($name -ceq 'NVDScore') { $step = Invoke-CWNvdScoreInvestigation -Context $context }
                elseif ($name -ceq 'CISAKEV') { $step = Invoke-CWCisaKevInvestigation -Context $context }
                elseif ($name -ceq 'AmazonLinux2023') { $step = Invoke-CWAlasInvestigation -Context $context }
                elseif ($name -ceq 'AmazonLinuxVEX') { $step = Invoke-CWAlasVexInvestigation -Context $context }
                elseif ($name -ceq 'OracleMySQL') { $step = Invoke-CWOracleMySqlInvestigation -Context $context }
                elseif ($name -ceq 'RdsMySQL') { $step = Invoke-CWRdsMySqlInvestigation -Context $context }
                elseif ($name -ceq 'RedHat') { $step = Invoke-CWRedHatInvestigation -Context $context }
                else { $step = Invoke-CWRedHatStreamsInvestigation -Context $context }
                if ($null -ne $step) { $steps.Add([ordered]@{ RunId = $step.RunId; Kind = $step.Source; Result = $step.Result }) }
            }
        }

        # 判定（8章の手順5）。まず、判定が使う調査の記録を選ぶ（7.1）。
        $judgedAt = & $Clock
        $judgementId = New-CWStepId $context
        $previousInputs = @{}; $previousCompleted = @{}; $previousSoftware = @{}; $previousProblems = @()
        if ($null -ne $latest) {
            $previousInputs = $latest['Inputs']; $previousCompleted = $latest['Completed']; $previousSoftware = $latest['Software']
            $previousProblems = Get-CWItems $latest['Problems']
        }
        $inputIds = [ordered]@{}
        $completed = [ordered]@{}
        # NVD で確かめている、個別に入れたソフト（Resolve-CWNvdInputs の Software のうち、設定にあるもの）。
        $software = [ordered]@{}
        $resolved = [ordered]@{}
        # 判定し直す要があるか（8章）。前の判定と、設定も、サーバーの一覧も、使う調査の記録も同じなら、行わない。
        $same = $null -ne $latest -and $null -ne $settings -and $null -ne $before -and (Get-CWSettingsText $before) -ceq (Get-CWSettingsText $settings)
        $again = $null -ne $settings -and (Test-CWNvdAgain -Settings $settings -Before $before)
        $sameLists = (Get-CWListText $wasLists) -ceq (Get-CWListText $listRead.Lists)
        if (-not $sameLists) { $same = $false }
        foreach ($name in $use) {
            $wasInput = $null; $wasCompleted = $null
            if (Test-CWKey $previousInputs $name) { $wasInput = [string]$previousInputs[$name] }
            if (Test-CWKey $previousCompleted $name) { $wasCompleted = [string]$previousCompleted[$name] }
            if ($name -ceq 'NVD') {
                $found = Resolve-CWNvdInputs -DataDirectory $DataDirectory -PreviousInput $wasInput -PreviousCompleted $wasCompleted -PreviousSoftware $previousSoftware -Again:$again
                foreach ($target in $settings.Software) { if (Test-CWKey $found.Software ([string]$target.Key)) { $software[[string]$target.Key] = $found.Software[[string]$target.Key] } }
                # 前の判定より後の NVD の記録に、観測か、読めない記録があれば、判定し直す。
                foreach ($read in $found.Reads) { if ($read.Records.Count -gt 0 -or @($read.Unread).Count -gt 0) { $same = $false } }
            }
            elseif ($name -ceq 'NVDScore') {
                $found = Resolve-CWNvdScoreInput -DataDirectory $DataDirectory -PreviousInput $wasInput -PreviousCompleted $wasCompleted
                if ($found.Changed) { $same = $false }
            }
            else {
                $found = Resolve-CWListInput -DataDirectory $DataDirectory -Source $name -PreviousInput $wasInput -PreviousCompleted $wasCompleted
                if ([string]$found.Input -cne [string]$wasInput) { $same = $false }
            }
            $resolved[$name] = $found
            foreach ($path in $found.Unreadable) { if (-not $unreadable.Contains($path)) { $unreadable.Add($path) } }
            if ($found.Input) { $inputIds[$name] = $found.Input }
            if ($found.Completed) { $completed[$name] = $found.Completed }
        }
        # 確かめている範囲（最後まで取れた取得元と、NVD で確かめているソフト）が変わった回も、判定し直す。
        # 監視の開始を知らせるため（5.5）。
        if ($same) {
            if ((ConvertTo-CWJson (Get-CWOrderedCopy $software)) -cne (ConvertTo-CWJson (Get-CWOrderedCopy $previousSoftware))) { $same = $false }
            if ((@((Get-CWOrderedCopy $completed -Order $script:CWSourceOrder).Keys) -join '|') -cne (@((Get-CWOrderedCopy $previousCompleted -Order $script:CWSourceOrder).Keys) -join '|')) { $same = $false }
        }

        # RDS で直った版（7.1）。判定が、設定の版（Version）と比べて、MySQL の関係と修正版の有無を決めるのに使う。読めた記録が無ければ、
        # Records は $null。Old は、前の判定が使ったもの。出来事は、前の判定が見たものと比べて決める（5.3）。前の判定が使っていないか、
        # 読めなければ $null。Failed は、運用の問題を決めた後に入れる。
        $rds = $null
        if ($resolved.Contains('RdsMySQL')) {
            $found = $resolved['RdsMySQL']
            $rds = [ordered]@{ Records = $null; Old = $null; Failed = $false; Version = $null }
            foreach ($product in $settings.Products) { if ($product.Versions.Length -gt 0) { $rds['Version'] = [string]$product.Versions[0] } }
            $read = $found.Record
            if ($null -eq $read -and $found.Input) { $read = Read-CWSiteRecord -DataDirectory $DataDirectory -Source 'RdsMySQL' -Id $found.Input }
            if ($null -ne $read -and (Test-CWKey $read 'Records')) { $rds['Records'] = $read['Records'] }
            if (Test-CWKey $previousInputs 'RdsMySQL') {
                $wasInput = [string]$previousInputs['RdsMySQL']
                if ($wasInput -ceq [string]$found.Input) { $rds['Old'] = $rds['Records'] }
                else {
                    $was = Read-CWSiteRecord -DataDirectory $DataDirectory -Source 'RdsMySQL' -Id $wasInput
                    if ($null -ne $was -and (Test-CWKey $was 'Records')) { $rds['Old'] = $was['Records'] }
                }
            }
        }

        # サーバーに入っている RHEL 8 の部品のうち、サポートがもうすぐ終わるものと、終わったもの（7.1 の「RHEL 8 の部品の期限」）。定期報告に使う。
        # 読めた期限が無い回は、前の判定のまま。
        $streams = @()
        if ((Test-CWKey $latest 'Streams') -and ($null -eq $settings -or $use -ccontains 'RedHatStreams')) { $streams = Get-CWItems $latest['Streams'] }
        if ($resolved.Contains('RedHatStreams') -and $listRead.Lists.Contains('RHEL 8')) {
            $found = $resolved['RedHatStreams']
            $read = $found.Record
            if ($null -eq $read -and $found.Input) { $read = Read-CWSiteRecord -DataDirectory $DataDirectory -Source 'RedHatStreams' -Id $found.Input }
            if ($null -ne $read -and (Test-CWKey $read 'Records')) { $streams = Get-CWEndingStreams -Streams $read['Records'] -List $listRead.Lists['RHEL 8'] -Day ([TimeZoneInfo]::ConvertTime($startedAt, $Zone).DateTime) }
        }

        $judged = $null
        # 更新済みなので知らせていないもの。判定しない回は、前の判定のまま。
        $updated = @()
        $restart = @()
        $unused = @()
        $idle = @()
        if ($null -ne $latest -and (Test-CWKey $latest 'Updated')) { $updated = Get-CWItems $latest['Updated']; $restart = Get-CWItems $latest['Restart']; $unused = Get-CWItems $latest['Unused']; $idle = Get-CWItems $latest['Idle'] }
        # ほかの開発元の製品だけで当たるので、1件ずつは知らせていないもの（7.1）。同じ。
        $others = @()
        if ($null -ne $latest -and (Test-CWKey $latest 'Others')) { $others = Get-CWItems $latest['Others'] }
        $change = [ordered]@{ Changed = [ordered]@{}; Seen = [ordered]@{}; SeenRows = [ordered]@{} }
        if ($null -ne $settings -and -not $same) {
            # 使う調査の記録の観測を読む。前の判定で使った記録も、もう一度使う（7.1）。
            $inputs = [ordered]@{}
            # NVD のスコア。読めなければ $null で、前の判定で使った値を保つ（7.1）。
            $nvdScores = $null
            $nvdFiles = $null
            foreach ($name in $use) {
                if ($name -ceq 'RdsMySQL' -or $name -ceq 'RedHatStreams') { continue }
                if ($name -ceq 'NVDScore') {
                    if (-not $completed.Contains($name)) { continue }
                    $table = Read-CWNvdScoreTable -DataDirectory $DataDirectory -Id $resolved[$name].Input
                    $nvdScores = $table.Scores
                    $nvdFiles = $table.Files
                    foreach ($path in $table.Unreadable) { if (-not $unreadable.Contains($path)) { $unreadable.Add($path) } }
                    if ($null -ne $nvdScores) { Write-CWProgress $context ('NVD のスコア: ' + (Format-CWCount $nvdScores.Count) + ' 件を使う') }
                    else { $completed.Remove($name); if (Test-CWKey $previousCompleted $name) { $completed[$name] = [string]$previousCompleted[$name] } }
                    continue
                }
                $found = $resolved[$name]
                if ($name -ceq 'NVD') { if ($found.Reads.Length -gt 0) { $inputs[$name] = $found.Reads }; continue }
                if ($found.Broken -or -not $found.Input) { continue }
                $record = $found.Record
                if ($null -eq $record) { $record = Read-CWSiteRecord -DataDirectory $DataDirectory -Source $name -Id $found.Input }
                if ($null -eq $record -or -not (Test-CWKey $record 'Records')) {
                    # 前の判定が使った記録を、読めなくなった。何も決めず、前の判定の状態を保つ（7.1）。
                    $path = 'sites\' + $name + '\' + $found.Input + '.json'
                    if ([IO.File]::Exists((Join-Path $DataDirectory $path)) -and -not $unreadable.Contains($path)) { $unreadable.Add($path) }
                    $found.Broken = $true
                    $completed.Remove($name)
                    if (Test-CWKey $previousCompleted $name) { $completed[$name] = [string]$previousCompleted[$name] }
                    continue
                }
                $inputs[$name] = @([ordered]@{ Id = $found.Input; Records = $record['Records']; Unread = (Get-CWItems $record['Unread']); Cleared = (Get-CWItems $record['Cleared']) })
            }
            $history = Read-CWJudgedRecords -DataDirectory $DataDirectory
            foreach ($path in $history.Unreadable) { if (-not $unreadable.Contains($path)) { $unreadable.Add($path) } }
            $state = New-CWJudgeState
            $state.Records = $history.Records
            $state.Settings = $before
            $state.Lists = $wasLists
            $state.Completed = Get-CWOrderedCopy $previousCompleted -Order $script:CWSourceOrder
            $state.Software = Get-CWOrderedCopy $previousSoftware
            Write-CWProgress $context ('過去の一覧: 判定の記録 ' + (Format-CWCount $history.Count) + ' 個、残している記録 ' + (Format-CWCount $state.Records.Count) + ' 件')
            # 後から KEV に載った CVE の、NVD の記載を加える（7.1 の「CISA KEV」）。NVD の記録を初めから読み直す回には、要らない。
            if ($inputs.Contains('CISAKEV') -and $resolved.Contains('NVD') -and (Test-CWKey $previousInputs 'NVD') -and -not $again -and [string]$inputs['CISAKEV'][0].Id -cne [string]$previousInputs['CISAKEV']) {
                $was = $null
                if (Test-CWKey $previousInputs 'CISAKEV') { $was = Read-CWSiteRecord -DataDirectory $DataDirectory -Source 'CISAKEV' -Id ([string]$previousInputs['CISAKEV']) }
                $added = [Collections.Generic.List[string]]::new()
                foreach ($key in $inputs['CISAKEV'][0].Records.Keys) {
                    if ($null -ne $was -and (Test-CWKey $was['Records'] $key)) { continue }
                    if ((Test-CWKey $state.Records $key) -and (Test-CWKey $state.Records[$key]['Sources'] 'NVD')) { continue }
                    $added.Add([string]$key)
                }
                $used = Read-CWUsedNvd -DataDirectory $DataDirectory -Until ([string]$previousInputs['NVD']) -Keys $added.ToArray()
                if ($used.Length -gt 0) { $inputs['NVD'] = [object[]]@(foreach ($read in $used) { $read }; if ($inputs.Contains('NVD')) { foreach ($read in $inputs['NVD']) { $read } }) }
            }
            $judged = Invoke-CWJudge -Previous $state -Inputs $inputs -Settings $settings -Completed $completed -Software $software -RunId $judgementId -Rds $rds -Lists $listRead.Lists -NvdScores $nvdScores -NvdFiles $nvdFiles -Zone $Zone
            $updated = $judged.Updated
            $restart = $judged.Restart
            $unused = $judged.Unused
            $idle = $judged.Idle
            $others = $judged.Others
            $change = Get-CWStateChange -Before $state.Records -After $judged.State.Records -Touched ([string[]]@($judged.Touched))
        }

        # 運用の問題（5.6）。取得元の問題は、その取得元の、いちばん新しい調査の記録から決める。前の
        # 判定より後に記録が無い取得元（1つの取得元だけを起動した回）は、前の問題のままにする。
        $current = [Collections.Generic.List[object]]::new()
        $failed = [Collections.Generic.List[string]]::new()
        $wasParts = @{}
        foreach ($problem in $previousProblems) { if ([string]$problem['Type'] -ceq 'SourceWarning' -and (Test-CWKey $problem 'Parts')) { $wasParts[[string]$problem['Subject']] = $problem['Parts'] } }
        $statusWords = @{}
        if ($null -ne $judged) {
            foreach ($warning in $judged.Warnings) {
                $name = [string]$warning.Source
                if (-not $statusWords.ContainsKey($name)) { $statusWords[$name] = [Collections.Generic.List[string]]::new() }
                if (-not $statusWords[$name].Contains([string]$warning.Status)) { $statusWords[$name].Add([string]$warning.Status) }
            }
        }
        foreach ($name in $use) {
            $newest = $resolved[$name].Newest
            $parts = [ordered]@{ Status = $null; File = $null }
            if ($wasParts.ContainsKey($name)) { foreach ($part in @('Status', 'File')) { if ((Test-CWKey $wasParts[$name] $part) -and $wasParts[$name][$part]) { $parts[$part] = [string]$wasParts[$name][$part] } } }
            $kind = ''
            if ($null -ne $newest) { $kind = [string]$newest['Result'] }
            if ($kind -ceq 'Failed') { $current.Add([ordered]@{ Type = 'SourceFailed'; Subject = $name; Detail = [string]$newest['Failure']; Continues = ((Test-CWKey $newest 'Covered') -and [bool]$newest['Covered']) }) }
            if ($kind -ceq '' -or $kind -ceq 'Failed') {
                # 新しい記録が無いか、取得できなかった。前に読めた記録についての問題は、そのままにする。
                # NVD の変更分のファイルに、読めない記録があれば、前からのものと合わせて知らせる（7.1 の「API から読めないとき」）。
                $own = @()
                if ($name -ceq 'NVD' -and $null -ne $newest) { $own = Get-CWItems $newest['Unread'] }
                if ($own.Count -gt 0) { $current.Add((Get-CWUnreadProblem -Source $name -Unread $own)) }
                foreach ($problem in $previousProblems) {
                    if ([string]$problem['Subject'] -cne $name) { continue }
                    if (([string]$problem['Type'] -ceq 'SourceUnread' -and $own.Count -eq 0) -or ($kind -ceq '' -and [string]$problem['Type'] -ceq 'SourceFailed')) { $current.Add($problem) }
                }
            }
            elseif ($kind -cne 'Unused') {
                $unread = Get-CWItems $newest['Unread']
                if ($unread.Count -gt 0) { $current.Add((Get-CWUnreadProblem -Source $name -Unread $unread)) }
                if ($name -ceq 'RedHat') { $parts['File'] = Get-CWRedHatFileWarning -Record $newest -Zone $Zone }
            }
            # 判定の知らない状態名（5.2）。判定しなかった回は、前の判定のままにする。
            if ($null -ne $judged) {
                $parts['Status'] = $null
                if ($statusWords.ContainsKey($name)) {
                    $words = $statusWords[$name].ToArray()
                    [Array]::Sort($words, [StringComparer]::Ordinal)
                    $parts['Status'] = '判定の知らない状態名: ' + ($words -join '、') + '（調査中として扱った）'
                }
            }
            $texts = [Collections.Generic.List[string]]::new()
            foreach ($part in @('Status', 'File')) { if ($parts[$part]) { $texts.Add([string]$parts[$part]) } }
            if ($texts.Count -gt 0) { $current.Add([ordered]@{ Type = 'SourceWarning'; Subject = $name; Detail = ($texts.ToArray() -join '。'); Parts = $parts }) }
        }
        # NotRead = この回に、何も読めていない取得元。出来事の知らせに、「今回は取得できず」と書く。
        $notRead = [Collections.Generic.List[string]]::new()
        foreach ($problem in $current) {
            if ([string]$problem['Type'] -cne 'SourceFailed') { continue }
            $failed.Add([string]$problem['Subject'])
            # NVD の変更分のファイルで読めたものがあれば、補えていなくても（抜けがあるか、ファイルが古い）、入れない。
            $newest = $resolved[[string]$problem['Subject']].Newest
            if ((Test-CWKey $problem 'Continues') -and $problem['Continues']) { continue }
            if ($null -ne $newest -and (Test-CWKey $newest 'Count') -and [int]$newest['Count'] -gt 0) { continue }
            $notRead.Add([string]$problem['Subject'])
        }
        if ($null -ne $rds) { $rds['Failed'] = $failed -ccontains 'RdsMySQL' }
        # 読めないファイルは、人が別の場所に移すまで続く（5.6）。
        foreach ($problem in $previousProblems) {
            if ([string]$problem['Type'] -cne 'UnreadableFile') { continue }
            $path = [string]$problem['Subject']
            if ([IO.File]::Exists((Join-Path $DataDirectory $path)) -and -not $unreadable.Contains($path)) { $unreadable.Add($path) }
        }
        foreach ($path in $unreadable) {
            $detail = '調査の記録として読めない'
            if ($path.StartsWith('judgements\', [StringComparison]::Ordinal)) { $detail = '判定の記録として読めない' }
            elseif ($path.StartsWith('teams\', [StringComparison]::Ordinal)) { $detail = 'Teams の受理記録として読めない。そのメッセージを、もう一度送る' }
            $current.Add([ordered]@{ Type = 'UnreadableFile'; Subject = $path; Detail = $detail })
            Write-CWProgress $context ('読めないファイル: ' + $path)
        }
        if ($null -ne $settingsProblem) { $current.Add($settingsProblem) }
        foreach ($problem in $listRead.Problems) { $current.Add($problem) }
        if ($null -ne $webhook -and $webhook.Problem) {
            $current.Add([ordered]@{ Type = 'SecretUnreadable'; Subject = 'Teams の Webhook'; Detail = $webhook.Problem })
            Write-CWProgress $context ('Teams の Webhook: ' + $webhook.Problem)
        }
        $problems = Get-CWProblemChange -Previous $previousProblems -Current $current.ToArray() -Stopped $stopped -Sources $use -Listed $listRead.Products -RunId $judgementId

        # 届けるメッセージ（5.7）。並びは送る順: 重大の出来事、監視の開始、運用の問題（5.8）。
        # 重要の出来事は、すぐには送らず、次の定期報告に載せる（5.7）。
        $messages = [Collections.Generic.List[object]]::new()
        $events = @()
        $start = $null
        $warnings = @()
        $urgent = 0
        if ($null -ne $judged) {
            $events = @($judged.Events)
            $start = $judged.Start
            $warnings = @($judged.Warnings)
            foreach ($event in $events) {
                if ([string]$event['Level'] -ceq 'Important') { continue }
                $urgent++
                $message = New-CWEventMessage -Event $event -Failed $notRead.ToArray() -Rds $rds -Collection $runId -Zone $Zone
                $messages.Add([ordered]@{ Id = $message.Id; Kind = $message.Kind; Text = $message.Text })
            }
            if ($null -ne $start) {
                $coverage = [Collections.Generic.List[object]]::new()
                foreach ($name in $use) {
                    $unread = 0
                    $newest = $resolved[$name].Newest
                    if ($null -ne $newest -and @('Complete', 'Partial', 'Same') -ccontains [string]$newest['Result']) { $unread = (Get-CWItems $newest['Unread']).Count }
                    $entry = [ordered]@{ Source = $name; Read = (Test-CWKey $completed $name); Unread = $unread }
                    if ($name -ceq 'NVD') {
                        $covered = [Collections.Generic.List[object]]::new()
                        $pending = [Collections.Generic.List[string]]::new()
                        foreach ($target in $settings.Software) {
                            if (Test-CWKey $software ([string]$target.Key)) { $covered.Add([ordered]@{ Name = [string]$target.Name; Since = [string]$software[[string]$target.Key]['Since']; Versioned = ($target.Versions.Length -gt 0) }) }
                            else { $pending.Add([string]$target.Name) }
                        }
                        $entry['Since'] = $covered.ToArray()
                        $entry['Pending'] = $pending.ToArray()
                    }
                    $coverage.Add($entry)
                }
                $counts = [ordered]@{ Products = @($settings.Products).Count; Software = @($settings.Software).Count }
                # 全件の一覧（5.5）。知らせに場所を書くので、判定の記録より先に作る。
                $listPath = 'lists\' + $start.Id + '.csv'
                Write-CWNewFile -Path (Join-Path $DataDirectory $listPath) -Text (ConvertTo-CWStartCsv $start) -Bom
                foreach ($message in (New-CWStartMessages -Start $start -Coverage $coverage.ToArray() -Counts $counts -ListPath $listPath -Lists (Get-CWListInfo -Read $listRead) -Collection $runId -Zone $Zone)) { $messages.Add([ordered]@{ Id = $message.Id; Kind = $message.Kind; Text = $message.Text }) }
            }
        }
        foreach ($event in $problems.Events) {
            $message = New-CWProblemMessage -Problem $event -Collection $runId -Zone $Zone
            $messages.Add([ordered]@{ Id = $message.Id; Kind = $message.Kind; Text = $message.Text })
        }

        # 定期報告（5.7）。日付が変わった、最初の収集が作る。取得元を1つだけ渡した収集と、通った設定が
        # 無い収集は、作らない。いちばん最初の収集は、起点の日付だけを書く（First。まだ報告を作っていない）。
        $day = [TimeZoneInfo]::ConvertTime($startedAt, $Zone).ToString('yyyyMMdd', $script:CWInvariant)
        $reported = $null
        if ($null -ne $latest -and (Test-CWKey $latest 'Report')) { $reported = $latest['Report'] }
        if (-not $Source -and $null -ne $settings) {
            if ($null -ne $reported -and [string]::CompareOrdinal($day, [string]$reported['Day']) -gt 0) {
                $oldest = $null
                $sendable = $null -ne $webhook -and [bool]$webhook.Value
                if ($sendable) {
                    $unsent = Get-CWUnsentMessages -DataDirectory $DataDirectory -Receipt $receipt.Value -First $webhook.First
                    if ($unsent.Messages.Length -gt 0) { $oldest = [ordered]@{ Id = $unsent.Messages[0].Id; RunId = $unsent.Messages[0].Judgement } }
                }
                $fileTime = $null
                if ($resolved.Contains('RedHat') -and $null -ne $resolved['RedHat'].Newest -and (Test-CWKey $resolved['RedHat'].Newest 'Updated')) { $fileTime = $resolved['RedHat'].Newest['Updated'] }
                # 修正版の無いものの件数（5.7）。判定しなかった回は、判定の記録から、過去の一覧を組み立てて数える。
                $after = $null
                if ($null -ne $judged) { $after = $judged.State } else { $after = Read-CWJudgedRecords -DataDirectory $DataDirectory }
                $standing = Get-CWStanding -State $after -Settings $settings -Software $software -Rds $rds -Lists $listRead.Lists
                $report = Get-CWReport -DataDirectory $DataDirectory -Previous $reported -RunId $runId -Day $day -Events $events -Start $start -Problems $problems.Active -Sources $use -Completed $completed -FileTime $fileTime -Settings $settings -OldestUnsent $oldest -Sendable:$sendable -Standing $standing -Lists (Get-CWListInfo -Read $listRead) -Updated $updated.Length -Restart $restart -Unused $unused.Length -Idle $idle.Length -Streams $streams -Finished (& $Clock)
                foreach ($message in (New-CWReportMessages -Report $report -Zone $Zone)) { $messages.Add([ordered]@{ Id = $message.Id; Kind = $message.Kind; Text = $message.Text }) }
                $reported = [ordered]@{ Day = $day; Judgement = $judgementId; First = $false }
            }
            if ($null -eq $reported) { $reported = [ordered]@{ Day = $day; Judgement = $judgementId; First = $true } }
        }

        # 判定の記録（7.2）。脆弱性の判定を行わなかった回も、保存する。ここで、出来事と、メッセージの
        # 内容が確定する。通った設定が無い回は、前の判定の Inputs、Completed、Software を、そのまま写す。
        $settingsData = $null
        $targets = [Collections.Generic.List[object]]::new()
        if ($null -ne $settings) {
            $settingsData = ConvertTo-CWSettingsData $settings
            foreach ($target in $settings.Targets) { $targets.Add([ordered]@{ Name = [string]$target.Name; Kind = [string]$target.Kind }) }
        }
        else { $inputIds = Get-CWOrderedCopy $previousInputs; $completed = Get-CWOrderedCopy $previousCompleted; $software = Get-CWOrderedCopy $previousSoftware }
        $record = [ordered]@{
            RunId = $judgementId; Started = (Format-CWTimeText $judgedAt); Finished = (Format-CWTimeText (& $Clock)); Collection = $runId
            Settings = $settingsData; Inputs = $inputIds; Completed = $completed; Targets = $targets.ToArray(); Software = $software
            Changed = $change.Changed; Seen = $change.Seen; SeenRows = $change.SeenRows
            Events = $events; Start = $start; Warnings = $warnings; Report = $reported
            Problems = $problems.Active; ProblemEvents = $problems.Events; Messages = $messages.ToArray()
        }
        # 絞り込みに使った一覧。次の収集で、一覧が使えないときと、一覧が変わったかを決めるときに使う（7.4、8章）。
        $usedLists = $listRead.Lists
        if ($null -eq $settings) { $usedLists = $wasLists }
        if ($null -ne $usedLists -and $usedLists.Count -gt 0) { $record['Servers'] = $usedLists; $record['Updated'] = $updated; $record['Restart'] = $restart; $record['Unused'] = $unused; $record['Idle'] = $idle; $record['Streams'] = $streams }
        if ($software.Count -gt 0) { $record['Others'] = $others }
        Write-CWNewFile -Path (Join-Path (Join-Path $DataDirectory 'judgements') ($judgementId + '.json')) -Text (ConvertTo-CWJson $record)
        $problemText = Get-CWProblemSummary $problems
        if ($null -ne $judged) {
            if ($null -eq $before -or (Get-CWSettingsText $before) -cne (Get-CWSettingsText $settings) -or -not $sameLists) { Write-CWSettingsChange -Context $context -Settings $settings -Before $before -Judged $judged }
            $text = '判定: 出来事 ' + (Format-CWCount $events.Count) + ' 件（重大 ' + (Format-CWCount $urgent) + ' 件、重要 ' + (Format-CWCount ($events.Count - $urgent)) + ' 件）'
            if ($null -ne $start) { $text += '。監視の開始 ' + (Format-CWStartCounts $start) }
            if ($updated.Length -gt 0) { $text += '。更新済みなので知らせないもの ' + (Format-CWCount $updated.Length) + ' 件' }
            if ($unused.Length -gt 0) { $text += '。コンテナーか Flatpak の分で、使っていないので知らせないもの ' + (Format-CWCount $unused.Length) + ' 件' }
            if ($idle.Length -gt 0) { $text += '。kernel の部品が動くことが無いので知らせないもの ' + (Format-CWCount $idle.Length) + ' 件' }
            if ($others.Length -gt 0) { $text += '。ほかの開発元の製品なので、1件ずつは知らせないもの ' + (Format-CWCount $others.Length) + ' 件' }
            Write-CWProgress $context ($text + '。残している記録 ' + (Format-CWCount $judged.State.Records.Count) + ' 件（変わった記録 ' + (Format-CWCount $change.Changed.Count) + ' 件）。' + $problemText)
        }
        elseif ($null -eq $settings) { Write-CWProgress $context ('判定: 通った設定が無い。脆弱性の判定は行わない。' + $problemText) }
        else { Write-CWProgress $context ('判定: 新しい観測が無く、設定も同じ。脆弱性の判定は行わない。' + $problemText) }
        foreach ($message in $messages) { Write-CWProgress $context ('メッセージ: ' + $message.Id) }
        $steps.Add([ordered]@{ RunId = $judgementId; Kind = 'Judgement'; Result = $events.Count })

        # 送信（8章の手順7）。判定の記録を保存した後に行う。
        $teams = $null
        $secretIds = @()
        if ($null -ne $webhook) { $secretIds = @($webhook.Id) }
        if ($null -ne $webhook -and $webhook.Value) { $teams = Send-CWUnsentMessages -Context $context -Secret $webhook -Receipt $receipt.Value }
        elseif ($SecretDirectory) { Write-CWProgress $context 'Teams: 使える Webhook が無いので、送らない' }

        # 収集の記録（7.2）と、終了コード（9章）。
        $exitCode = 0
        if ($problems.Active.Length -gt 0 -or ($null -ne $teams -and $null -ne $teams.Failure)) { $exitCode = 2 }
        $only = $null
        if ($Source) { $only = $Source }
        $run = [ordered]@{
            RunId = $runId; Started = (Format-CWTimeText $startedAt); Finished = (Format-CWTimeText (& $Clock)); ExitCode = $exitCode
            Secrets = $secretIds; Only = $only; Teams = $teams; Steps = $steps.ToArray()
        }
        $path = Join-Path (Join-Path $DataDirectory 'runs') ($runId + '.json')
        Write-CWNewFile -Path $path -Text (ConvertTo-CWJson $run)
        if ($failed.Count -gt 0) {
            $labels = [Collections.Generic.List[string]]::new()
            foreach ($name in $failed) { $labels.Add($script:CWSiteLabels[$name]) }
            Write-CWProgress $context ('取得できなかった調査: ' + ($labels.ToArray() -join '、') + '。次の収集で、もう一度取る。終了コード ' + $exitCode)
        }
        else { Write-CWProgress $context ('取得できなかった調査は無い。終了コード ' + $exitCode) }
        return [pscustomobject]@{
            RunId = $runId; Path = $path; ExitCode = $exitCode; JudgementId = $judgementId; Judged = ($null -ne $judged)
            Events = $events.Count; Start = ($null -ne $start); Messages = $messages.Count; Problems = $problems.Active.Length; Teams = $teams; Steps = $steps.ToArray()
        }
    }
    catch {
        Write-CWProgress $context ('収集を終えられなかった: ' + $_.Exception.Message)
        throw
    }
    finally { $context.Log.Dispose() }
}
