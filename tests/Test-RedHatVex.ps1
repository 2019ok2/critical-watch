#Requires -Version 5.1
# Red Hat の VEX 文書（docs/design.md 7.1）: 照会が 404 だった CVE の文書から、行だけを読む。
# 形の違う文書は例外を投げる。失敗は、狙った項目で起きたかまで確かめ、ほかの項目が無い
# ことで合格にならないようにする。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'SourceTests.ps1')

# 1. 保存した実データと同じ形: Red Hat のすべての製品を、影響なしとする文書。
function New-GenericDocument {
    return [ordered]@{
        document = [ordered]@{ category = 'csaf_vex'; csaf_version = '2.0'; title = 'drupal: SQL Injection'; tracking = [ordered]@{ id = 'CVE-2026-0070'; status = 'final'; version = '3' } }
        product_tree = [ordered]@{ branches = @([ordered]@{ category = 'vendor'; name = 'Red Hat'; product = [ordered]@{ name = 'All currently supported Red Hat products'; product_id = 'red_hat_products'; product_identification_helper = [ordered]@{ cpe = 'cpe:/a:redhat' } } }) }
        vulnerabilities = @([ordered]@{
                cve = 'CVE-2026-0070'; product_status = [ordered]@{ known_not_affected = @('red_hat_products') }
                scores = @([ordered]@{ cvss_v3 = [ordered]@{ baseScore = 9.8; baseSeverity = 'CRITICAL'; version = '3.1' }; products = @('red_hat_products') })
                threats = @([ordered]@{ category = 'impact'; details = 'Critical'; product_ids = @('red_hat_products') })
            })
    }
}
function Read-Document($Document) { return ConvertFrom-CWRedHatVex -Text (ConvertTo-CWJson $Document) -Cve 'CVE-2026-0070' }
$read = Read-Document (New-GenericDocument)
Assert-CWEqual 'All currently supported Red Hat products [] NotAffected' (Get-RowText $read) '文書が書いた製品の範囲と状態を、そのまま行にする。'
Assert-CWTrue ($null -eq $read.Scores -and $null -eq $read.Ratings) '採点と評価は記載なし。文書の採点は、製品の状態を表さない参考の値。'
$judged = Get-CWRecordJudgment -Settings $settings -Sources ([ordered]@{ RedHat = [ordered]@{ Content = $read; RowsChecked = $day1 } })
Assert-CWEqual 'False|None|All currently supported Red Hat products' ([string]$judged.Critical + '|' + $judged.Relations['RHEL'].Value + '|' + ($judged.Relations['RHEL'].Others -join ',')) '文書だけでは重大にならない。「すべての製品」の影響なしを、RHEL の影響なしに広げない。'

# 2. 部品と製品の組: 名前は製品、範囲は部品。状態の区分を関係に当てる。
function New-ComponentDocument {
    $document = New-GenericDocument
    $document.product_tree = [ordered]@{
        branches = @([ordered]@{ category = 'vendor'; name = 'Red Hat'; branches = @(
                    [ordered]@{ category = 'product_family'; name = 'Red Hat Enterprise Linux'; branches = @(
                            [ordered]@{ category = 'product_name'; name = 'Red Hat Enterprise Linux 9'; product = [ordered]@{ name = 'Red Hat Enterprise Linux 9'; product_id = 'rhel_9' } }
                            [ordered]@{ category = 'product_name'; name = 'Red Hat Enterprise Linux 8'; product = [ordered]@{ name = 'Red Hat Enterprise Linux 8'; product_id = 'rhel_8' } }
                        ) }
                    [ordered]@{ category = 'product_version'; name = 'xz'; product = [ordered]@{ name = 'xz'; product_id = 'xz' } }
                    [ordered]@{ category = 'product_version'; name = 'xz-0:5.2.5-8.el9_0'; product = [ordered]@{ name = 'xz-0:5.2.5-8.el9_0'; product_id = 'xz-fixed' } }
                ) })
        relationships = @(
            [ordered]@{ category = 'default_component_of'; full_product_name = [ordered]@{ name = 'xz as a component of Red Hat Enterprise Linux 8'; product_id = 'rhel_8:xz' }; product_reference = 'xz'; relates_to_product_reference = 'rhel_8' }
            [ordered]@{ category = 'default_component_of'; full_product_name = [ordered]@{ name = 'xz as a component of Red Hat Enterprise Linux 9'; product_id = 'rhel_9:xz' }; product_reference = 'xz'; relates_to_product_reference = 'rhel_9' }
            [ordered]@{ category = 'default_component_of'; full_product_name = [ordered]@{ name = 'xz-0:5.2.5-8.el9_0 as a component of Red Hat Enterprise Linux 9'; product_id = 'rhel_9:xz-fixed' }; product_reference = 'xz-fixed'; relates_to_product_reference = 'rhel_9' }
        )
    }
    $document.vulnerabilities[0].Remove('scores')
    $document.vulnerabilities[0].Remove('threats')
    $document.vulnerabilities[0].product_status = [ordered]@{ fixed = @('rhel_9:xz-fixed'); known_not_affected = @('rhel_8:xz'); recommended = @('rhel_9:xz-fixed') }
    return $document
}
$read = Read-Document (New-ComponentDocument)
Assert-CWEqual 'Red Hat Enterprise Linux 9 [xz-0:5.2.5-8.el9_0] Affected|Red Hat Enterprise Linux 8 [xz] NotAffected' (Get-RowText $read) '修正版（fixed）は影響あり。推奨する版（recommended）は行にしない。'
$judged = Get-CWRecordJudgment -Settings $settings -Sources ([ordered]@{ RedHat = [ordered]@{ Content = $read; RowsChecked = $day1 } })
Assert-CWEqual 'Affected' $judged.Relations['RHEL'].Value '別の版の影響なしで、修正版の出た版の関係ありを消さない。'
foreach ($case in @(@('known_affected', 'Affected'), @('first_affected', 'Affected'), @('last_affected', 'Affected'), @('first_fixed', 'Affected'), @('under_investigation', 'UnderInvestigation'), @('known_not_affected', 'NotAffected'), @('pending_review', 'pending_review'))) {
    $document = New-ComponentDocument
    $document.vulnerabilities[0].product_status = [ordered]@{ $case[0] = @('rhel_9:xz') }
    Assert-CWEqual ('Red Hat Enterprise Linux 9 [xz] ' + $case[1]) (Get-RowText (Read-Document $document)) ('状態の区分: ' + $case[0])
}

# 3. 形の違う文書。
$where = 'Red Hat の VEX 文書 CVE-2026-0070'
function Assert-DocumentFails([scriptblock]$Change, [string]$Expected, [string]$Message) {
    $document = New-ComponentDocument
    & $Change $document
    Assert-ReadFails { Read-Document $document } $Expected $Message
}
Assert-DocumentFails { param($d) $d.vulnerabilities[0].cve = 'CVE-2026-0071' } ($where + ': 照会した CVE の項目が 0 件あります。') '別の CVE の文書は失敗にする。'
Assert-DocumentFails { param($d) $d.vulnerabilities = @($d.vulnerabilities[0], $d.vulnerabilities[0]) } ($where + ': 照会した CVE の項目が 2 件あります。') '同じ CVE の項目が2つある文書は失敗にする。'
Assert-DocumentFails { param($d) $d.Remove('vulnerabilities') } ($where + ': vulnerabilities がありません。') 'vulnerabilities の無い文書は失敗にする。'
Assert-DocumentFails { param($d) $d.vulnerabilities = @() } ('項目が 1 件未満です: ' + $where + ': vulnerabilities') 'vulnerabilities が空の文書は失敗にする。'
Assert-DocumentFails { param($d) $d.Remove('product_tree') } ($where + ': product_tree がありません。') '製品の一覧の無い文書は失敗にする。'
Assert-DocumentFails { param($d) $d.vulnerabilities[0].product_status.fixed = @('rhel_10:xz') } ($where + ': product_status の fixed: 製品の一覧に無い製品の ID です: rhel_10:xz') '製品の一覧に無い ID は失敗にする。'
Assert-DocumentFails { param($d) $d.vulnerabilities[0].product_status.fixed = @('RHEL_9:xz-fixed') } ($where + ': product_status の fixed: 製品の一覧に無い製品の ID です: RHEL_9:xz-fixed') '製品の ID は、大文字と小文字を区別する。'
Assert-DocumentFails { param($d) $d.vulnerabilities[0].product_status.fixed = $null } ($where + ': product_status: fixed が null です。') 'null の区分は失敗にする。'
Assert-DocumentFails { param($d) $d.product_tree.relationships[0].relates_to_product_reference = 'rhel_7' } ($where + ': relationships: 製品の一覧に無い製品の ID です: rhel_7') '組が指す製品が無ければ失敗にする。'
Assert-DocumentFails { param($d) $d.product_tree.branches[0].branches[0].branches[0].product.Remove('name') } ($where + ': product_tree: 製品 rhel_9: name がありません。') '名前の無い製品は失敗にする。'
$document = New-ComponentDocument
$document.vulnerabilities[0].Remove('product_status')
Assert-CWTrue ($null -ne (Read-Document $document).Rows -and @((Read-Document $document).Rows).Count -eq 0) 'product_status の無い文書は、行が無い。'

Confirm-SourceRules 'src\sources\RedHatVex.ps1'

Write-Output ('合格 Test-RedHatVex（PowerShell ' + $PSVersionTable.PSVersion + '）')
