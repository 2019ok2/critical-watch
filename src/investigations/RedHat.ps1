# Red Hat の調査（docs/design.md 7.1 の「Red Hat のファイル」）: Red Hat が扱うすべての CVE を載せた
# ファイル（cvemap.xml）を、1回の要求で取る。変わっていなければ、受け取らない。応答は、gzip で
# 圧縮されたまま受け取り、読み取りの部品（src/sources/RedHatCveMap.ps1）が、解きながら読む。
# 調査の記録に書くのは、RHEL 8 に影響ありか調査中の行がある CVE の観測と、RHEL 8 の行が
# 影響なしだけの CVE の ID。ファイルが作られた時刻（Updated）も書く。古さの警告は、判定が出す。
# src/Investigate.ps1 と src/sources/RedHatCveMap.ps1 が要る。

# 受け取りに使える秒数。試し直しを含めて、合わせて5分まで（7.1）。
$script:CWRedHatLimitSeconds = 300

function Get-CWRedHatFileText {
    # 進行ログに出す、ファイルの時点（「ファイルは 09:12 の時点（51分前）」）。
    param([Parameter(Mandatory = $true)]$Context, [AllowNull()]$Updated)
    if (-not $Updated) { return 'ファイルの時点は読めない' }
    $age = (& $Context.Clock) - (ConvertFrom-CWTimeText ([string]$Updated))
    return 'ファイルは ' + (Format-CWLogTime $Context $Updated) + ' の時点（' + (Format-CWAgo $age) + '）'
}

function Invoke-CWRedHatInvestigation {
    # 1回の調査。調査の記録を保存し、@{ RunId; Source; Result } を返す。
    param([Parameter(Mandatory = $true)]$Context)
    return Invoke-CWListInvestigation -Context $Context -Source 'RedHat' -Read {
        param($Context, $Plan, $Previous)
        $response = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $script:CWRedHatCveMapUrl -KeepGzip -LimitSeconds $script:CWRedHatLimitSeconds
        if ($response.Status -eq 304) { return @{ Same = $true; Tail = (Get-CWRedHatFileText -Context $Context -Updated $Previous['Updated']) } }
        $stream = [IO.MemoryStream]::new([byte[]]$response.Bytes, $false)
        try { $read = ConvertFrom-CWRedHatCveMap -Stream $stream }
        finally { $stream.Dispose() }
        $file = Get-CWRedHatFileText -Context $Context -Updated $read.Updated
        $summary = $file + '。' + (Format-CWCount $read.Total) + ' 件のうち、監視製品に影響ありの ' + (Format-CWCount $read.Records.Count) + ' 件を記録'
        return @{
            Records = $read.Records; Unread = $read.Unread; Cleared = $read.Cleared; Responses = @($response.Entry)
            Extra = [ordered]@{ Updated = $read.Updated; Total = $read.Total }
            Summary = $summary; What = 'RHEL 8 の内容'; Tail = $file
        }
    }
}
