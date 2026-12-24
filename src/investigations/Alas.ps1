# ALAS の調査（docs/design.md 7.1）: Amazon Linux 2023 の勧告の一覧（1ページ）を、すべて取る。
# 変わっていなければ、受け取らない。応答の読み方は、src/sources/Alas.ps1 にある。
# src/Investigate.ps1 と src/sources/Alas.ps1 が要る。

function Invoke-CWAlasInvestigation {
    # 1回の調査。調査の記録を保存し、@{ RunId; Source; Result } を返す。
    param([Parameter(Mandatory = $true)]$Context)
    return Invoke-CWListInvestigation -Context $Context -Source 'AmazonLinux2023' -Read {
        param($Context, $Plan, $Previous)
        $response = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $script:CWAlasUrl
        if ($response.Status -eq 304) { return @{ Same = $true } }
        $read = ConvertFrom-CWAlasList -Text $response.Text
        $summary = (Format-CWCount $read.Records.Count) + ' 件（勧告 ' + (Format-CWCount $read.Advisories) + ' 件と、勧告に載っている CVE）'
        return @{ Records = $read.Records; Unread = $read.Unread; Responses = @($response.Entry); Summary = $summary }
    }
}
