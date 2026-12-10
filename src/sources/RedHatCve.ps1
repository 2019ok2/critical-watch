# Red Hat への照会（docs/design.md 7.1）: 1つの CVE について Red Hat が書いた記録を読む。
# 取得する URL: https://access.redhat.com/hydra/rest/securitydata/cve/<CVE>.json
# 記録が無いときの応答は HTTP 404 で、ここには渡さない（収集が「記録なし」とする）。
# src/Store.ps1（JSON）と src/Observations.ps1 が要る。

$script:CWRedHatCveUrl = 'https://access.redhat.com/hydra/rest/securitydata/cve/'
# パッケージの状態の行の fix_state を、判定が知っている関係の語に当てる（7.1 の表）。
$script:CWRedHatFixStates = @{
    'Affected' = 'Affected'; 'Will not fix' = 'Affected'; 'Fix deferred' = 'Affected'; 'Out of support scope' = 'Affected'
    'Under investigation' = 'UnderInvestigation'; 'New' = 'UnderInvestigation'; 'Not affected' = 'NotAffected'
}
# 関係の語そのものを言う fix_state。これ以外は、行の範囲に原文を添える。
$script:CWRedHatPlainFixStates = @('Affected', 'Under investigation', 'Not affected')

function Get-CWRedHatCveUrl {
    param([Parameter(Mandatory = $true)][string]$Cve)
    if ($Cve -cnotmatch $script:CWCvePattern) { throw ('CVE の ID ではありません: ' + $Cve) }
    return $script:CWRedHatCveUrl + $Cve + '.json'
}

function ConvertFrom-CWRedHatCve {
    # 照会の応答（HTTP 200）: その CVE の観測。応答は Red Hat が書いた行のすべてなので、行が
    # 無ければ空の一覧にする。どの項目が省略や null になりうるかの仕様を、Red Hat は公開して
    # いない。必須は、オブジェクトそのもの、name、行の product_name と fix_state だけにする。
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][string]$Cve)
    $where = 'Red Hat の ' + $Cve
    $record = Get-CWJsonObject (ConvertFrom-CWJson -Text $Text) $where
    $name = Get-CWJsonValue $record 'name' Text $where
    if ($name -cne $Cve) { throw ($where + ': 照会した CVE と違う記録が返りました: ' + $name) }
    $observation = New-CWObservation
    if ($record['public_date']) { $observation.Published = [string]$record['public_date'] }
    if ($record['bugzilla'] -is [Collections.IDictionary] -and $record['bugzilla']['description']) { $observation.Description = [string]$record['bugzilla']['description'] }
    if ($record['threat_severity']) { $observation.Ratings = @([ordered]@{ Rater = 'Red Hat'; Level = (ConvertTo-CWLevel ([string]$record['threat_severity'])) }) }
    $scores = [Collections.Generic.List[object]]::new()
    if ($record['cvss3'] -is [Collections.IDictionary] -and $null -ne $record['cvss3']['cvss3_base_score']) {
        $version = Get-CWCvssVersion -Vector ([string]$record['cvss3']['cvss3_scoring_vector']) -Default '3'
        $scores.Add([ordered]@{ Scorer = 'Red Hat'; Version = $version; Score = (ConvertTo-CWScore $record['cvss3']['cvss3_base_score'] ($where + ': cvss3_base_score')) })
    }
    if ($record['cvss'] -is [Collections.IDictionary] -and $null -ne $record['cvss']['cvss_base_score']) {
        $scores.Add([ordered]@{ Scorer = 'Red Hat'; Version = '2.0'; Score = (ConvertTo-CWScore $record['cvss']['cvss_base_score'] ($where + ': cvss_base_score')) })
    }
    $observation.Scores = $scores.ToArray()

    $rows = [Collections.Generic.List[object]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new()
    # 修正版の行: Red Hat が、その製品の修正版を出した。
    if ($null -ne $record['affected_release']) {
        foreach ($item in (Get-CWJsonList $record['affected_release'] ($where + ': affected_release'))) {
            $item = Get-CWJsonObject $item ($where + ': affected_release の項目')
            $product = Get-CWJsonValue $item 'product_name' Text ($where + ': affected_release の項目')
            $parts = [Collections.Generic.List[string]]::new()
            foreach ($field in @('package', 'advisory')) { if ($item[$field]) { $parts.Add([string]$item[$field]) } }
            $scope = $null
            if ($parts.Count -gt 0) { $scope = $parts.ToArray() -join '、' }
            if ($seen.Add($product + '|' + [string]$scope + '|Affected')) { $rows.Add([ordered]@{ Name = $product; Scope = $scope; Status = 'Affected' }) }
        }
    }
    # パッケージの状態の行: 修正版の無い製品とパッケージについて、Red Hat が書いた状態。
    if ($null -ne $record['package_state']) {
        foreach ($item in (Get-CWJsonList $record['package_state'] ($where + ': package_state'))) {
            $item = Get-CWJsonObject $item ($where + ': package_state の項目')
            $product = Get-CWJsonValue $item 'product_name' Text ($where + ': package_state の項目')
            $state = Get-CWJsonValue $item 'fix_state' Text ($where + ': package_state の項目')
            if (-not $state) { throw ($where + ': package_state の項目: fix_state が空です。') }
            # 知らない語は、そのまま状態にする。判定が調査中として扱い、警告にする（5.2）。
            $status = $state
            if ($script:CWRedHatFixStates.ContainsKey($state)) { $status = $script:CWRedHatFixStates[$state] }
            $parts = [Collections.Generic.List[string]]::new()
            if ($item['package_name']) { $parts.Add([string]$item['package_name']) }
            if ($script:CWRedHatFixStates.ContainsKey($state) -and $script:CWRedHatPlainFixStates -cnotcontains $state) { $parts.Add($state) }
            $scope = $null
            if ($parts.Count -gt 0) { $scope = $parts.ToArray() -join '、' }
            if ($seen.Add($product + '|' + [string]$scope + '|' + $status)) { $rows.Add([ordered]@{ Name = $product; Scope = $scope; Status = $status }) }
        }
    }
    $observation.Rows = $rows.ToArray()
    return $observation
}
