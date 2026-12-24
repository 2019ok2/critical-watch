# Oracle の MySQL の調査（docs/design.md 7.1）: RSS に載っている勧告の文書（CSAF）を、すべて取る。
# RSS と、どの文書も変わっていなければ、受け取らない。1つでも変わっていれば、すべての文書を
# 受け取り直す。観測は、すべての文書の記載を、CVE ごとに合わせて作るため。1つでも取れなければ、
# その調査は「取得できず」。応答の読み方は、src/sources/OracleRss.ps1 と OracleCsaf.ps1 にある。
# src/Investigate.ps1 と、その2つが要る。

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
        foreach ($url in (ConvertFrom-CWOracleRss -Text $rssText)) {
            $response = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $url -Unconditional
            $responses.Add($response.Entry)
            $documents.Add((ConvertFrom-CWOracleCsaf -Text $response.Text -Url $url))
        }
        $read = Merge-CWOracleDocuments -Documents $documents.ToArray()
        $summary = (Format-CWCount $read.Records.Count) + ' 件（文書 ' + (Format-CWCount $documents.Count) + ' 個）'
        return @{ Records = $read.Records; Unread = $read.Unread; Responses = $responses.ToArray(); Summary = $summary }
    }
}
