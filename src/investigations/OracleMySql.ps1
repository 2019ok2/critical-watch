# Oracle の MySQL の調査（docs/design.md 7.1）: RSS に載っている勧告の文書（CSAF）を、すべて取る。
# RSS と、どの文書も変わっていなければ、受け取らない。1つでも変わっていれば、すべての文書を
# 受け取り直す。観測は、すべての文書の記載を、CVE ごとに合わせて作るため。受け取れたが読めない
# 文書は、読めない記録にして、読めた文書を使う。受け取れない文書が1つでもあれば、その調査は
# 「取得できず」。応答の読み方は、src/sources/OracleRss.ps1 と OracleCsaf.ps1 にある。
# src/Investigate.ps1 と、その2つが要る。

function Get-CWOracleEarlierDocument {
    # 前の調査の記録（観測のある、いちばん新しいもの）の記載を、いちばん古い文書の形にしたもの。
    # 無ければ $null。読めない文書があるときに、ほかの文書と合わせる。読めなくなった文書にだけ
    # あった行とスコアが、消えたように見えないため（7.1）。
    param([Parameter(Mandatory = $true)]$Context)
    $ids = Get-CWStoredIds -Folder (Get-CWSiteFolder $Context.DataDirectory 'OracleMySQL') -Extension '.json' -Pattern $script:CWRunIdPattern
    for ($i = $ids.Length - 1; $i -ge 0; $i--) {
        $record = Read-CWSiteRecord -DataDirectory $Context.DataDirectory -Source 'OracleMySQL' -Id $ids[$i]
        if ($null -eq $record) { continue }
        # 「使わない」の後は、初めてのときと同じに扱う（5.5）。
        if ([string]$record['Result'] -ceq 'Unused') { return $null }
        if (-not (Test-CWKey $record 'Records')) { continue }
        return [ordered]@{ Id = ''; Current = '0001-01-01T00:00:00Z'; MySqlProducts = 0; Records = $record['Records']; Unread = @() }
    }
    return $null
}

function Invoke-CWOracleMySqlInvestigation {
    # 1回の調査。調査の記録を保存し、@{ RunId; Source; Result } を返す。
    param([Parameter(Mandatory = $true)]$Context)
    return Invoke-CWListInvestigation -Context $Context -Source 'OracleMySQL' -Read {
        param($Context, $Plan, $Previous)
        $rssText = $null
        if ($Plan.Conditional) {
            # RSS と、前に受け取った文書のそれぞれに、前の値を付けて確かめる。
            $rss = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $script:CWOracleRssUrl
            $changed = $rss.Status -ne 304
            if ($changed) { $rssText = $rss.Text }
            else {
                foreach ($url in $Plan.Responses.Keys) {
                    if ([string]$url -ceq $script:CWOracleRssUrl) { continue }
                    if ((Get-CWSiteResponse -Context $Context -Plan $Plan -Url ([string]$url)).Status -ne 304) { $changed = $true; break }
                }
            }
            if (-not $changed) { return @{ Same = $true } }
        }
        # すべてを、値を付けずに受け取る。
        $responses = [Collections.Generic.List[object]]::new()
        if ($null -eq $rssText) {
            $rss = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $script:CWOracleRssUrl -Unconditional
            $rssText = $rss.Text
        }
        $responses.Add($rss.Entry)
        $documents = [Collections.Generic.List[object]]::new()
        $broken = [Collections.Generic.List[object]]::new()
        foreach ($url in (ConvertFrom-CWOracleRss -Text $rssText)) {
            $response = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $url -Unconditional
            $responses.Add($response.Entry)
            try { $documents.Add((ConvertFrom-CWOracleCsaf -Text $response.Text -Url $url)) }
            catch {
                # 読めない文書は、ファイルの名前を ID とする、読めない記録にする。理由の文から、名前で
                # 分かる URL を除く。知らせに載せる理由は、長さに限りがあるため。
                $reason = $_.Exception.GetBaseException().Message.Replace('Oracle の文書 ' + $url + ': ', '')
                $broken.Add((New-CWUnread $url.Split('/')[-1] ('文書を読めない: ' + $reason)))
            }
        }
        $count = $documents.Count
        if ($count -eq 0) { throw ('Oracle の文書を、1つも読めませんでした。最初の理由: ' + (Get-CWUnreadText $broken[0] -1)) }
        if ($broken.Count -gt 0) {
            $earlier = Get-CWOracleEarlierDocument -Context $Context
            if ($null -ne $earlier) { $documents.Add($earlier) }
        }
        $read = Merge-CWOracleDocuments -Documents $documents.ToArray()
        foreach ($entry in $read.Unread) { $broken.Add($entry) }
        $summary = (Format-CWCount $read.Records.Count) + ' 件（読めた文書 ' + (Format-CWCount $count) + ' 個）'
        return @{ Records = $read.Records; Unread = $broken.ToArray(); Responses = $responses.ToArray(); Summary = $summary }
    }
}
