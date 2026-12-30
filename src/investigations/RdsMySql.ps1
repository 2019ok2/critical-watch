# RDS の修正版の調査（docs/design.md 7.1 の「RDS の修正版」）: AWS の RDS for MySQL の版のページを、1回の
# 要求で取る。変わっていなければ、受け取らない。応答の読み方は、src/sources/RdsMySql.ps1 にある。
# Oracle の MySQL の調査とは別なので、失敗しても、MySQL の判定は止まらない。
# src/Investigate.ps1 と src/sources/RdsMySql.ps1 が要る。

function Invoke-CWRdsMySqlInvestigation {
    # 1回の調査。調査の記録を保存し、@{ RunId; Source; Result } を返す。
    param([Parameter(Mandatory = $true)]$Context)
    return Invoke-CWListInvestigation -Context $Context -Source 'RdsMySQL' -Read {
        param($Context, $Plan, $Previous)
        $response = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $script:CWRdsUrl
        if ($response.Status -eq 304) { return @{ Same = $true } }
        $read = ConvertFrom-CWRdsVersions -Text $response.Text
        $summary = '直った CVE ' + (Format-CWCount $read.Records.Count) + ' 件（版 ' + (Format-CWCount $read.Count) + ' 個）'
        return @{ Records = $read.Records; Unread = $read.Unread; Responses = @($response.Entry); Summary = $summary }
    }
}
