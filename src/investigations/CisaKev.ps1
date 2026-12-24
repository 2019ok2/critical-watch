# CISA KEV の調査（docs/design.md 7.1）: 悪用が確認された脆弱性の一覧を、1回の要求ですべて取る。
# 変わっていなければ、受け取らない。応答の読み方は、src/sources/CisaKev.ps1 にある。
# src/Investigate.ps1 と src/sources/CisaKev.ps1 が要る。

function Invoke-CWCisaKevInvestigation {
    # 1回の調査。調査の記録を保存し、@{ RunId; Source; Result } を返す。
    param([Parameter(Mandatory = $true)]$Context)
    return Invoke-CWListInvestigation -Context $Context -Source 'CISAKEV' -Read {
        param($Context, $Plan, $Previous)
        $response = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $script:CWKevUrl
        if ($response.Status -eq 304) { return @{ Same = $true } }
        $read = ConvertFrom-CWKevCatalog -Text $response.Text
        return @{ Records = $read.Records; Unread = $read.Unread; Responses = @($response.Entry) }
    }
}
