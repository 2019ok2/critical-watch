# CSAF 2.0 の文書（docs/design.md 7.1）: Oracle の文書（src/sources/OracleCsaf.ps1）と Red Hat の
# VEX 文書（src/sources/RedHatVex.ps1）が共通に使う、製品の一覧と状態の語の読み方。
# 項目の必須と省略は、CSAF 2.0 の仕様（https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html）に
# 照らして確かめる。
# src/Store.ps1（JSON）と src/Observations.ps1 が要る。

# product_status の区分を、判定が知っている関係の語に当てる（7.1 の表）。
$script:CWCsafStatuses = @{
    known_affected = 'Affected'; first_affected = 'Affected'; last_affected = 'Affected'; fixed = 'Affected'; first_fixed = 'Affected'
    under_investigation = 'UnderInvestigation'; known_not_affected = 'NotAffected'
}
# 推奨する版の案内で、影響の有無を述べていない区分。行にしない。
$script:CWCsafSkippedStatuses = @('recommended')
$script:CWCsafScoreFields = @('cvss_v2', 'cvss_v3', 'cvss_v4')

function Add-CWCsafBranches {
    # branches の木をたどり、製品を Products に加える。Path は、根からその枝までの
    # @{ Category; Name } の一覧。
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Branches, [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Path,
        [Parameter(Mandatory = $true)][Collections.IDictionary]$Products, [Parameter(Mandatory = $true)][string]$Where
    )
    foreach ($branch in $Branches) {
        $branch = Get-CWJsonObject $branch ($Where + ': branches の項目')
        $category = Get-CWJsonValue $branch 'category' Text ($Where + ': branches の項目')
        $name = Get-CWJsonValue $branch 'name' Text ($Where + ': branches の項目')
        $here = $Path + @([ordered]@{ Category = $category; Name = $name })
        $product = Get-CWJsonValue $branch 'product' Object ($Where + ': branches の項目') -Optional
        if ($null -ne $product) { Add-CWCsafProduct -Product $product -Path $here -Products $Products -Where $Where }
        $children = Get-CWJsonValue $branch 'branches' List ($Where + ': branches の項目') -Optional -Minimum 1
        if ($null -ne $children) { Add-CWCsafBranches -Branches $children -Path $here -Products $Products -Where $Where }
    }
}

function Add-CWCsafProduct {
    param(
        [Parameter(Mandatory = $true)][Collections.IDictionary]$Product, [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Path,
        [Parameter(Mandatory = $true)][Collections.IDictionary]$Products, [Parameter(Mandatory = $true)][string]$Where,
        [AllowNull()][string]$Component, [AllowNull()][string]$Parent
    )
    $id = Get-CWJsonValue $Product 'product_id' Text ($Where + ': 製品')
    $name = Get-CWJsonValue $Product 'name' Text ($Where + ': 製品 ' + $id)
    if (-not $id) { throw ($Where + ': product_id が空の製品があります。') }
    # Oracle の文書には、同じ ID に複数の製品を定義したものがある。その ID は、定義された
    # すべての製品を指すものとして読む（7.1）。
    if (-not $Products.ContainsKey($id)) { $Products[$id] = [Collections.Generic.List[object]]::new() }
    $Products[$id].Add([ordered]@{ Name = $name; Path = $Path; Component = $Component; Parent = $Parent })
}

function Get-CWCsafProducts {
    # 文書の製品の一覧: 製品の ID -> @{ Name; Path; Component; Parent } の一覧（ふつうは1つ）。
    # Path は、branches の根からの枝。Component と Parent は、部品と製品の組（relationships）の
    # ときの、部品の ID と製品の ID（そうでなければ $null）。ID は、大文字と小文字を区別する。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Document, [Parameter(Mandatory = $true)][string]$Where)
    $tree = Get-CWJsonValue $Document 'product_tree' Object $Where
    $where = $Where + ': product_tree'
    $products = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $branches = Get-CWJsonValue $tree 'branches' List $where -Optional -Minimum 1
    if ($null -ne $branches) { Add-CWCsafBranches -Branches $branches -Path @() -Products $products -Where $where }
    $named = Get-CWJsonValue $tree 'full_product_names' List $where -Optional -Minimum 1
    foreach ($product in $named) { Add-CWCsafProduct -Product (Get-CWJsonObject $product ($where + ': full_product_names の項目')) -Path @() -Products $products -Where $where }
    $relationships = Get-CWJsonValue $tree 'relationships' List $where -Optional -Minimum 1
    foreach ($relationship in $relationships) {
        $relationship = Get-CWJsonObject $relationship ($where + ': relationships の項目')
        $component = Get-CWJsonValue $relationship 'product_reference' Text ($where + ': relationships の項目')
        $parent = Get-CWJsonValue $relationship 'relates_to_product_reference' Text ($where + ': relationships の項目')
        $product = Get-CWJsonValue $relationship 'full_product_name' Object ($where + ': relationships の項目')
        Add-CWCsafProduct -Product $product -Path @() -Products $products -Where $where -Component $component -Parent $parent
    }
    return , $products
}

function Get-CWCsafProduct {
    # Id が指す製品の一覧。製品の一覧に無ければ、文書が想定した形でないので例外を投げる。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Products, [AllowNull()]$Id, [Parameter(Mandatory = $true)][string]$Where)
    if ($Id -isnot [string] -or -not $Products.ContainsKey($Id)) { throw ($Where + ': 製品の一覧に無い製品の ID です: ' + [string]$Id) }
    return , $Products[$Id].ToArray()
}

function Get-CWCsafStatuses {
    # 1つの脆弱性の product_status: @{ Id = 製品の ID; Status = 関係の語 } の一覧。知らない区分は、
    # 区分の名前をそのまま Status にする（判定が調査中として扱い、警告にする。5.2）。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Vulnerability, [Parameter(Mandatory = $true)][Collections.IDictionary]$Products, [Parameter(Mandatory = $true)][string]$Where)
    $items = [Collections.Generic.List[object]]::new()
    $statuses = Get-CWJsonValue $Vulnerability 'product_status' Object $Where -Optional
    if ($null -eq $statuses) { return , $items.ToArray() }
    foreach ($category in @($statuses.Keys)) {
        $name = [string]$category
        $ids = Get-CWJsonValue $statuses $name List ($Where + ': product_status') -Minimum 1
        foreach ($id in $ids) { [void](Get-CWCsafProduct -Products $Products -Id $id -Where ($Where + ': product_status の ' + $name)) }
        if ($script:CWCsafSkippedStatuses -ccontains $name) { continue }
        $status = $name
        if ($script:CWCsafStatuses.ContainsKey($name)) { $status = $script:CWCsafStatuses[$name] }
        foreach ($id in $ids) { $items.Add([ordered]@{ Id = [string]$id; Status = $status }) }
    }
    return , $items.ToArray()
}

function Get-CWCsafVulnerabilities {
    # 文書の vulnerabilities。CSAF は、あるなら1件以上を求める。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Document, [Parameter(Mandatory = $true)][string]$Where)
    $items = [Collections.Generic.List[object]]::new()
    foreach ($item in (Get-CWJsonValue $Document 'vulnerabilities' List $Where -Minimum 1)) { $items.Add((Get-CWJsonObject $item ($Where + ': vulnerabilities の項目'))) }
    return , $items.ToArray()
}
