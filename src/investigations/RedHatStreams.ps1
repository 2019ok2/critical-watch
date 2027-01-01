# RHEL 8 の部品の期限の調査（docs/design.md 7.1 の「RHEL 8 の部品の期限」）: Red Hat の Application Streams のページを、1回の
# 要求で取る。変わっていなければ、受け取らない。応答の読み方は、src/sources/RedHatStreams.ps1 にある。
# Red Hat の脆弱性の調査とは別なので、失敗しても、脆弱性の判定は止まらない。
# src/Investigate.ps1 と src/sources/RedHatStreams.ps1 が要る。

function Invoke-CWRedHatStreamsInvestigation {
    # 1回の調査。調査の記録を保存し、@{ RunId; Source; Result } を返す。
    param([Parameter(Mandatory = $true)]$Context)
    return Invoke-CWListInvestigation -Context $Context -Source 'RedHatStreams' -Read {
        param($Context, $Plan, $Previous)
        $response = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $script:CWStreamsUrl
        if ($response.Status -eq 304) { return @{ Same = $true } }
        $read = ConvertFrom-CWRedHatStreams -Text $response.Text
        return @{ Records = $read.Records; Unread = $read.Unread; Responses = @($response.Entry); Summary = '部品 ' + (Format-CWCount $read.Records.Count) + ' 個の期限' }
    }
}
