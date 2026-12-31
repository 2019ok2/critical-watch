# ALAS の調査（docs/design.md 7.1）: Amazon Linux 2023 の勧告の一覧（1ページ）を、すべて取る。
# 変わっていなければ、受け取らない。応答の読み方は、src/sources/Alas.ps1 にある。
# 更新済みの判定（7.4）に使う、修正版の版は、AWS の更新情報から取る。更新情報が変わったときだけ受け取り、変わっていなければ、
# 前の調査の記録から写す。勧告の版は、後から変わらないため。更新情報を取れなくても、勧告は知らせる。
# src/Investigate.ps1 と src/sources/Alas.ps1 が要る。

function Read-CWAlasEarlierFixes {
    # 観測を持つ、いちばん新しい調査の記録にある、勧告の ID -> 修正版の名前。無ければ、空。
    param([Parameter(Mandatory = $true)]$Context)
    $texts = @{}
    $ids = Get-CWStoredIds -Folder (Get-CWSiteFolder $Context.DataDirectory 'AmazonLinux2023') -Extension '.json' -Pattern $script:CWRunIdPattern
    for ($i = $ids.Length - 1; $i -ge 0; $i--) {
        $record = Read-CWSiteRecord -DataDirectory $Context.DataDirectory -Source 'AmazonLinux2023' -Id $ids[$i]
        if ($null -eq $record -or -not (Test-CWKey $record 'Records')) { continue }
        foreach ($key in $record['Records'].Keys) {
            if (-not ([string]$key).StartsWith('ALAS', [StringComparison]::Ordinal)) { continue }
            $parts = ([string](Get-CWItems $record['Records'][$key]['Rows'])[0]['Scope']).Split([char]'、')
            if ($parts.Length -eq 2) { $texts[[string]$key] = $parts[0] }
        }
        break
    }
    return $texts
}

function Get-CWAlasUpdates {
    # 更新情報を、置き場の今の場所（Mirror）から取る。中身が、目録（repomd.xml）の値と違えば、例外を投げる。
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Plan, [Parameter(Mandatory = $true)][string]$Mirror)
    $place = $Mirror.Trim()
    if ($place -cnotmatch $script:CWAlasMirrorPattern) { throw ('Amazon のパッケージの置き場の場所が、決まった形ではありません: ' + $place) }
    $place = $place.TrimEnd('/') + '/repodata/'
    $index = [regex]::Match((Get-CWSiteResponse -Context $Context -Plan $Plan -Url ($place + 'repomd.xml') -Unconditional).Text, '(?s)<data type="updateinfo">.*?<checksum type="sha256">([0-9a-f]{64})</checksum>.*?<location href="repodata/([A-Za-z0-9._-]+)"')
    if (-not $index.Success) { throw 'Amazon のパッケージの置き場の目録に、更新情報がありません。' }
    $bytes = [byte[]](Get-CWSiteResponse -Context $Context -Plan $Plan -Url ($place + $index.Groups[2].Value) -Packed -Unconditional).Bytes
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $digest = ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
    if ($digest -cne $index.Groups[1].Value) { throw 'Amazon の更新情報の中身が、目録の値と違います。' }
    return (ConvertFrom-CWAlasUpdates -Bytes $bytes)
}

function Invoke-CWAlasInvestigation {
    # 1回の調査。調査の記録を保存し、@{ RunId; Source; Result } を返す。
    param([Parameter(Mandatory = $true)]$Context)
    return Invoke-CWListInvestigation -Context $Context -Source 'AmazonLinux2023' -Read {
        param($Context, $Plan, $Previous)
        $response = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $script:CWAlasUrl
        $updates = $null
        $entry = $null
        $failure = $null
        try {
            $mirror = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $script:CWAlasMirrorUrl
            if ($mirror.Status -eq 304) { $entry = $Plan.Responses[$script:CWAlasMirrorUrl] }
            else { $updates = Get-CWAlasUpdates -Context $Context -Plan $Plan -Mirror $mirror.Text; $entry = $mirror.Entry }
        }
        catch { $failure = $_.Exception.Message }
        if ($response.Status -eq 304) {
            if ($null -eq $updates -and $null -eq $failure) { return @{ Same = $true } }
            $response = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $script:CWAlasUrl -Unconditional
        }
        $read = ConvertFrom-CWAlasList -Text $response.Text
        $texts = Read-CWAlasEarlierFixes -Context $Context
        if ($null -ne $updates) {
            foreach ($id in $updates.Keys) {
                if (-not $read.Records.Contains($id)) { continue }
                $text = Get-CWAlasFixText -Updates $updates -Advisory $id -Package ([string]$read.Records[$id]['Rows'][0]['Item'])
                if ($text) { $texts[$id] = $text } else { $texts.Remove($id) }
            }
        }
        Add-CWAlasFixes -Records $read.Records -Texts $texts
        $unread = Get-CWItems $read.Unread
        # 取れなかったことは、読めない記録として知らせる。次の調査は、場所の1行から、もう一度取る。
        if ($null -ne $failure) { $unread += (New-CWUnread $null ('修正版の版（AWS の更新情報）を取れない。前に取れた版だけを使い、新しい勧告は、更新済みでも知らせる: ' + $failure)) }
        $summary = (Format-CWCount $read.Records.Count) + ' 件（勧告 ' + (Format-CWCount $read.Advisories) + ' 件と、勧告に載っている CVE。修正版の版が分かる勧告 ' + (Format-CWCount $texts.Count) + ' 件）'
        return @{ Records = $read.Records; Unread = $unread; Responses = @(@($response.Entry, $entry) | Where-Object { $null -ne $_ }); Summary = $summary }
    }
}
