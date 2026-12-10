# Red Hat の VEX 文書（docs/design.md 7.1）: 照会が 404 だった CVE について、Red Hat が公開
# している VEX 文書（CSAF 2.0）から、製品の行だけを読む。
# 取得する URL: https://security.access.redhat.com/data/csaf/v2/vex/<年>/<cve>.json（場所は索引が示す）
# src/Store.ps1（JSON）、src/Observations.ps1、src/Csaf.ps1 が要る。

$script:CWRedHatVexUrl = 'https://security.access.redhat.com/data/csaf/v2/vex/'

function Get-CWRedHatVexUrl {
    # Path は、索引（src/sources/RedHatVexIndex.ps1）が示した文書の場所。
    param([Parameter(Mandatory = $true)][string]$Path)
    if ($Path -cnotmatch '^[0-9]{4}/cve-[0-9]{4}-[0-9]{4,}\.json$') { throw ('VEX 文書の場所の形ではありません: ' + $Path) }
    return $script:CWRedHatVexUrl + $Path
}

function ConvertFrom-CWRedHatVex {
    # VEX 文書: その CVE の観測。行だけを持つ。採点と評価は記載なし（$null）にして、前の値を
    # 保つ。文書の採点は、製品の状態を表さない参考の値と書かれているため（7.1）。
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][string]$Cve)
    $where = 'Red Hat の VEX 文書 ' + $Cve
    $document = Get-CWJsonObject (ConvertFrom-CWJson -Text $Text) $where
    $products = Get-CWCsafProducts -Document $document -Where $where
    $found = [Collections.Generic.List[object]]::new()
    foreach ($vulnerability in (Get-CWCsafVulnerabilities -Document $document -Where $where)) {
        if ((Get-CWJsonValue $vulnerability 'cve' Text ($where + ': vulnerabilities の項目') -Optional) -ceq $Cve) { $found.Add($vulnerability) }
    }
    if ($found.Count -ne 1) { throw ($where + ': 照会した CVE の項目が ' + $found.Count + ' 件あります。') }
    $rows = [Collections.Generic.List[object]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new()
    foreach ($item in (Get-CWCsafStatuses -Vulnerability $found[0] -Products $products -Where $where)) {
        foreach ($product in $products[$item.Id]) {
            $name = [string]$product.Name
            $scope = $null
            # 部品と製品の組: 名前は製品、範囲は部品。
            if ($product.Parent) {
                $name = [string](Get-CWCsafProduct -Products $products -Id $product.Parent -Where ($where + ': relationships'))[0].Name
                $scope = [string](Get-CWCsafProduct -Products $products -Id $product.Component -Where ($where + ': relationships'))[0].Name
            }
            if ($seen.Add($name + '|' + [string]$scope + '|' + $item.Status)) { $rows.Add([ordered]@{ Name = $name; Scope = $scope; Status = $item.Status }) }
        }
    }
    $observation = New-CWObservation
    $observation.Scores = $null
    $observation.Ratings = $null
    $observation.Rows = $rows.ToArray()
    return $observation
}
