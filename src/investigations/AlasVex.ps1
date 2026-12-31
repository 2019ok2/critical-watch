# Amazon Linux の VEX の調査（docs/design.md 7.1）: Amazon Linux 2023 の、修正版がまだ無い脆弱性を、CVE ごとの文書から読む。
# changes.csv を前に読んだときと比べ、無かった文書と、変わった文書だけを取る。初めての回は、すべて（約4万個、約16分）。
# 記録には、いつも、今の全体を書く（Records）。どの文書を、いつの時刻で読んだかも書く（Read）。
# 途中で止まった回は「取得できず」にし、そこまでに読めたものを記録に書く。次の調査は、続きから取る。
# 応答の読み方は、src/sources/AlasVex.ps1 にある。src/Investigate.ps1 と、それが要る。

# 1回の調査で、文書を取るのに使う時間。過ぎたら、続きは次の調査で取る（7.1）。
$script:CWAlasVexLimitMinutes = 25
# 1度に求める文書の数。この数ごとに読んで、文を捨てる。すべてを一度にメモリーに持たないため。
$script:CWAlasVexBlock = 200
# 失敗を答えた文書が、これより多ければ、続きをやめる。1つに約15秒かかるため（7.1）。
$script:CWAlasVexRefused = 12

function Read-CWAlasVexEarlier {
    # 今の全体（Records と Read）を持つ、いちばん新しい調査の記録。無ければ $null。前と同じだった回の記録は、Records を持たない。
    param([Parameter(Mandatory = $true)]$Context)
    $ids = Get-CWStoredIds -Folder (Get-CWSiteFolder $Context.DataDirectory 'AmazonLinuxVEX') -Extension '.json' -Pattern $script:CWRunIdPattern
    for ($i = $ids.Length - 1; $i -ge 0; $i--) {
        $record = Read-CWSiteRecord -DataDirectory $Context.DataDirectory -Source 'AmazonLinuxVEX' -Id $ids[$i]
        if ($null -eq $record) { continue }
        # 「使わない」の後は、初めてのときと同じに扱う（5.5）。
        if ([string]$record['Result'] -ceq 'Unused') { return $null }
        if ((Test-CWKey $record 'Read') -and (Test-CWKey $record 'Records')) { return $record }
    }
    return $null
}

function Merge-CWAlasVexRows {
    # 前に影響ありだったパッケージの行を、今の文書に合わせる。影響なしと書かれていれば、影響なしの行にする。
    # 影響ありから消えて、影響なしとも書かれていないのは、修正版が出たとき。行を残し、修正版は ALAS の勧告から決める（7.1）。
    # 残した行には Gone を付ける。同じパッケージの勧告の修正版が、すべてのサーバーに入れば、判定が、更新済みとして除く（7.4）。
    param([Parameter(Mandatory = $true)]$Read, [Parameter(Mandatory = $true)]$Earlier)
    $rows = [Collections.Generic.List[object]]::new()
    $named = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($row in $Read.Observation.Rows) { $rows.Add($row); [void]$named.Add([string]$row['Item']) }
    foreach ($row in (Get-CWItems $Earlier['Rows'])) {
        if (-not $named.Add([string]$row['Item'])) { continue }
        if ($Read.Clear -ccontains [string]$row['Item']) { $row = [ordered]@{ Name = $row['Name']; Item = $row['Item']; Scope = $null; Status = 'NotAffected' } }
        else { $row = [ordered]@{ Name = $row['Name']; Item = $row['Item']; Scope = $row['Scope']; Status = $row['Status']; Fix = $row['Fix']; Gone = $true }; if (-not $row['Fix']) { $row.Remove('Fix') } }
        $rows.Add($row)
    }
    # 行がすべて消えた文書では、説明とスコアを読んでいない。前のものを使う。
    $observation = $Read.Observation
    if ($observation.Rows.Length -eq 0) { $observation = [ordered]@{}; foreach ($name in $Earlier.Keys) { $observation[[string]$name] = $Earlier[$name] } }
    $observation['Rows'] = $rows.ToArray()
    return $observation
}

function Invoke-CWAlasVexInvestigation {
    # 1回の調査。調査の記録を保存し、@{ RunId; Source; Result } を返す。
    param([Parameter(Mandatory = $true)]$Context)
    return Invoke-CWListInvestigation -Context $Context -Source 'AmazonLinuxVEX' -Read {
        param($Context, $Plan, $Previous)
        # 前に読めなかった文書があれば、changes.csv が変わっていなくても、もう一度取る。
        $again = $null -ne $Previous -and (Get-CWItems $Previous['Unread']).Length -gt 0
        $changes = Get-CWSiteResponse -Context $Context -Plan $Plan -Url ($script:CWAlasVexUrl + 'changes.csv') -Unconditional:$again
        if ($changes.Status -eq 304) { return @{ Same = $true } }
        $listed = ConvertFrom-CWAlasVexChanges -Text $changes.Text
        $records = [ordered]@{}
        $read = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
        $earlier = Read-CWAlasVexEarlier -Context $Context
        if ($null -ne $earlier) {
            foreach ($key in $earlier['Records'].Keys) { $records[[string]$key] = $earlier['Records'][$key] }
            foreach ($line in ([string]$earlier['Read']).Split([char[]]@("`n"), [StringSplitOptions]::RemoveEmptyEntries)) { $parts = $line.Split(' '); $read[$parts[0]] = $parts[1] }
        }
        # 時刻が前と違うものをすべて。新しい時刻だけを見ると、後から加わった、時刻の古い文書を見落とす。
        $wanted = [Collections.Generic.List[string]]::new()
        foreach ($name in $listed.Keys) { $was = $null; if (-not $read.TryGetValue($name, [ref]$was) -or $was -cne $listed[$name]) { $wanted.Add($name) } }
        if ($wanted.Count -gt $script:CWAlasVexBlock) { Write-CWProgress $Context ('Amazon Linux の VEX の調査: ' + (Format-CWCount $wanted.Count) + ' 個の文書を取る') }
        $unread = [Collections.Generic.List[object]]::new()
        $begun = & $Context.Clock
        $refused = 0
        $stopped = $null
        for ($at = 0; $at -lt $wanted.Count -and $null -eq $stopped; $at += $script:CWAlasVexBlock) {
            $urls = [Collections.Generic.List[string]]::new()
            foreach ($name in $wanted.GetRange($at, [Math]::Min($script:CWAlasVexBlock, $wanted.Count - $at))) { $urls.Add($script:CWAlasVexUrl + $name) }
            $response = & $Context.Fetch @{ Urls = $urls.ToArray() }
            foreach ($item in $response['Items']) {
                $name = ([string]$item['Url']).Substring($script:CWAlasVexUrl.Length)
                $cve = $name.Substring(5, $name.Length - 10).ToUpperInvariant()
                if ($null -ne $item['Refused']) { $refused++; $unread.Add((New-CWUnread $cve ('文書を受け取れない: ' + $item['Refused']))); continue }
                try { $document = ConvertFrom-CWAlasVex -Text $item['Text'] -Cve $cve }
                catch { $unread.Add((New-CWUnread $cve ('文書を読めない: ' + $_.Exception.GetBaseException().Message))); continue }
                if ($records.Contains($cve)) { $records[$cve] = Merge-CWAlasVexRows -Read $document -Earlier $records[$cve] }
                elseif ($document.Observation.Rows.Length -gt 0) { $records[$cve] = $document.Observation }
                $read[$name] = $listed[$name]
            }
            $stopped = $response['Stopped']
            $done = [Math]::Min($at + $script:CWAlasVexBlock, $wanted.Count)
            if ($null -eq $stopped -and $refused -gt $script:CWAlasVexRefused) { $stopped = '失敗を答えた文書が、' + $refused + ' 個になった' }
            if ($null -eq $stopped -and $done -lt $wanted.Count -and ((& $Context.Clock) - $begun).TotalMinutes -ge $script:CWAlasVexLimitMinutes) { $stopped = $script:CWAlasVexLimitMinutes.ToString() + '分で、読み終えなかった' }
            if ($done % 4000 -eq 0) { Write-CWProgress $Context ('Amazon Linux の VEX の調査: ' + (Format-CWCount $done) + ' 個まで取った') }
        }
        $lines = [Collections.Generic.List[string]]::new()
        foreach ($name in $listed.Keys) { $was = $null; if ($read.TryGetValue($name, [ref]$was)) { $lines.Add($name + ' ' + $was) } }
        $lines.Sort([StringComparer]::Ordinal)
        $mark = $lines.ToArray() -join "`n"
        if ($null -ne $stopped) {
            $left = 0
            foreach ($name in $wanted) { $was = $null; if (-not $read.TryGetValue($name, [ref]$was) -or $was -cne $listed[$name]) { $left++ } }
            $problem = [InvalidOperationException]::new('残り ' + (Format-CWCount $left) + ' 個の文書を確かめていない（' + $stopped + '）。次の収集で、続きから取る')
            $problem.Data['CWKeep'] = [ordered]@{ Records = (Get-CWSortedRecords $records); Read = $mark }
            throw $problem
        }
        $summary = (Format-CWCount $records.Count) + ' 件（取った文書 ' + (Format-CWCount $wanted.Count) + ' 個、一覧の文書 ' + (Format-CWCount $listed.Count) + ' 個）'
        return @{ Records = $records; Unread = $unread.ToArray(); Responses = @($changes.Entry); Extra = [ordered]@{ Read = $mark }; Summary = $summary }
    }
}
