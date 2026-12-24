#Requires -Version 5.1
# Oracle の文書（docs/design.md 7.1）: CSAF の文書から、MySQL の系統の製品についての記載だけを
# 読み、複数の文書の記載を CVE ごとに合わせる。
# 形の違う文書は例外を投げる。失敗は、狙った項目で起きたかまで確かめ、ほかの項目が無い
# ことで合格にならないようにする。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'SourceTests.ps1')

$url = 'https://www.oracle.com/a/tech/docs/security-alerts/cpuoct2026csaf.json'

function New-Version([string]$Category, [string]$Name, [string]$Id, [string]$Product) {
    return [ordered]@{ category = $Category; name = $Name; product = [ordered]@{ name = $Product; product_id = $Id } }
}
# スコアは (9.8) のように式で渡す。Windows PowerShell は、コマンドの引数に書いた数を、
# JSON に入れられない包みに入れて保つため。
function New-Score($Score, [string[]]$Products) {
    return [ordered]@{ cvss_v3 = [ordered]@{ baseScore = $Score; baseSeverity = 'x'; vectorString = 'CVSS:3.1/AV:N'; version = '3.1' }; products = $Products }
}
# 保存した実データと同じ形: 製品は、vendor、product_family、product_name、版の順の枝にある。
function New-Document {
    return [ordered]@{
        document = [ordered]@{
            category = 'csaf_security_advisory'; csaf_version = '2.0'; title = 'Oracle Critical Patch Update Advisory - October 2026'
            references = @([ordered]@{ url = 'https://www.oracle.com/security-alerts/cpuoct2026.html' }, [ordered]@{ category = 'self'; url = $url })
            tracking = [ordered]@{ current_release_date = '2026-10-20T13:00:00-07:00'; id = 'cpuoct2026csaf'; initial_release_date = '2026-10-20T13:00:00-07:00'; status = 'final'; version = '1' }
        }
        product_tree = [ordered]@{ branches = @([ordered]@{ category = 'vendor'; name = 'Oracle'; branches = @(
                        [ordered]@{ category = 'product_family'; name = 'Oracle MySQL'; branches = @(
                                [ordered]@{ category = 'product_name'; name = 'MySQL Server'; branches = @(
                                        (New-Version 'product_version_range' '>=8.4.0|<=8.4.12' 'P-8478(MySQL Server)V-8.4.0-8.4.12' 'MySQL Server Version 8.4.0-8.4.12')
                                        (New-Version 'product_version_range' '>=9.7.0|<=9.7.3' 'P-8478(MySQL Server)V-9.7.0-9.7.3' 'MySQL Server Version 9.7.0-9.7.3')
                                    ) }
                                [ordered]@{ category = 'product_name'; name = 'MySQL Cluster'; branches = @((New-Version 'product_version' 'MySQL Cluster Version 9.7.3' 'P-8479V-9.7.3' 'MySQL Cluster Version 9.7.3')) }
                            ) }
                        [ordered]@{ category = 'product_family'; name = 'Oracle Fusion Middleware'; branches = @(
                                [ordered]@{ category = 'product_name'; name = 'Oracle WebLogic Server'; branches = @((New-Version 'product_version' 'Oracle WebLogic Server Version 14.1.2.0.0' 'P-1042V-14.1.2.0.0' 'Oracle WebLogic Server Version 14.1.2.0.0')) }
                            ) }
                    ) }) }
        vulnerabilities = @(
            # MySQL と、ほかの製品の両方に載る CVE。スコアは製品ごとに違う。
            [ordered]@{
                cve = 'CVE-2026-0090'
                notes = @([ordered]@{ category = 'description'; text = 'Vulnerability in the Oracle WebLogic Server product.'; title = 'Vulnerability Description' }, [ordered]@{ category = 'description'; text = 'Vulnerability in the MySQL Server product of Oracle MySQL.'; title = 'Vulnerability Description' })
                product_status = [ordered]@{ known_affected = @('P-1042V-14.1.2.0.0', 'P-8478(MySQL Server)V-8.4.0-8.4.12', 'P-8478(MySQL Server)V-9.7.0-9.7.3'); known_not_affected = @('P-8479V-9.7.3') }
                scores = @((New-Score 9.8 @('P-1042V-14.1.2.0.0')), (New-Score 7.5 @('P-8478(MySQL Server)V-8.4.0-8.4.12', 'P-8478(MySQL Server)V-9.7.0-9.7.3')))
            }
            # ほかの製品だけの CVE。
            [ordered]@{ cve = 'CVE-2026-0091'; notes = @([ordered]@{ category = 'description'; text = 'Vulnerability in the Oracle WebLogic Server product.' }); product_status = [ordered]@{ known_affected = @('P-1042V-14.1.2.0.0') }; scores = @((New-Score (10.0) @('P-1042V-14.1.2.0.0'))) }
            # スコアの無い MySQL の CVE。保存した実データにもある。
            [ordered]@{ cve = 'CVE-2026-0092'; notes = @([ordered]@{ category = 'description'; text = 'Vulnerability in the MySQL Cluster product of Oracle MySQL.' }); product_status = [ordered]@{ known_affected = @('P-8479V-9.7.3') } }
        )
    }
}
function Read-Document([scriptblock]$Change = { param($d) }) {
    $document = New-Document
    & $Change $document
    return ConvertFrom-CWOracleCsaf -Text (ConvertTo-CWJson $document) -Url $url
}

# 1. MySQL の系統の製品についての記載だけを読む。
$read = Read-Document
Assert-CWEqual 'cpuoct2026csaf|2026-10-20T13:00:00-07:00|3|CVE-2026-0090,CVE-2026-0092' ($read.Id + '|' + $read.Current + '|' + $read.MySqlProducts + '|' + (@($read.Records.Keys) -join ',')) '文書の ID、改訂日、MySQL の系統の製品の数、MySQL の CVE。ほかの製品だけの CVE は読まない。'
$one = $read.Records['CVE-2026-0090']
Assert-CWEqual 'Oracle 3.1 7.5' (Get-ScoreText $one) 'MySQL の製品に付いたスコアだけを読む。ほかの製品の 9.8 は読まない。'
Assert-CWEqual 'MySQL Server Version 8.4.0-8.4.12 <MySQL Server> [] Affected|MySQL Server Version 9.7.0-9.7.3 <MySQL Server> [] Affected|MySQL Cluster Version 9.7.3 <MySQL Cluster> [] NotAffected' (Get-RowText $one) '行は、MySQL の製品の名前と状態。除くときの名前は、版を含まない製品の名前。ほかの製品の行は無い。'
Assert-CWEqual 'Vulnerability in the MySQL Server product of Oracle MySQL.|2026-10-20T13:00:00-07:00|https://www.oracle.com/security-alerts/cpuoct2026.html' ($one.Description + '|' + $one.Published + '|' + $one.Url) '説明文は MySQL のもの。公開日は文書の公開日。リンクは人が読む勧告のページ。'
Assert-CWTrue ($null -ne $read.Records['CVE-2026-0092'].Scores -and @($read.Records['CVE-2026-0092'].Scores).Count -eq 0) 'スコアの無い MySQL の CVE は、スコアが無いという事実。'
$judged = Get-JudgedContent 'OracleMySQL' $one
Assert-CWEqual 'False|True|Affected|7.5' ([string]$judged.Critical + '|' + $judged.High + '|' + $judged.Products['MySQL'].Value + '|' + (Format-CWScoreValue $judged.Products['MySQL'].MaxScore)) 'MySQL のスコア 7.5 は高。ある版の影響なしで、別の版の関係ありを消さない。'
# 設定の Except に書いた製品の行は、無いものとして扱う（5.2、7.3）。
$withoutCluster = New-TestSettings -Products @(@{ Name = 'MySQL'; Except = @('MySQL Cluster') })
$judged = Get-JudgedContent 'OracleMySQL' $read.Records['CVE-2026-0092'] $withoutCluster
Assert-CWEqual 'None|1' ($judged.Products['MySQL'].Value + '|' + $judged.Products['MySQL'].Excluded['mysql cluster']) '行が MySQL Cluster だけの CVE は、MySQL Cluster を除けば、根拠なしになる。'
$judged = Get-JudgedContent 'OracleMySQL' $one $withoutCluster
Assert-CWEqual 'Affected|2' ($judged.Products['MySQL'].Value + '|' + @($judged.Products['MySQL'].Rows).Count) 'MySQL Server の行は残る。除いた行は、影響なしの根拠にもしない。'
Assert-CWEqual $url (Read-Document { param($d) $d.document.Remove('references') }).Records['CVE-2026-0090'].Url '勧告のページが無ければ、文書の URL を示す。'
Assert-CWEqual 'Oracle 2.0 9.3 | Oracle 4.0 9.5' (Get-ScoreText (Read-Document { param($d) $d.vulnerabilities[2].scores = @([ordered]@{ cvss_v2 = [ordered]@{ baseScore = 9.3; version = '2.0' }; cvss_v4 = [ordered]@{ baseScore = 9.5; version = '4.0' }; products = @('P-8479V-9.7.3') }) }).Records['CVE-2026-0092']) 'CVSS v2 と v4 のスコアも読む。'
Assert-CWEqual 0 (Read-Document { param($d) $d.product_tree.branches[0].branches = @($d.product_tree.branches[0].branches[1]); foreach ($v in $d.vulnerabilities) { $v.product_status = [ordered]@{ known_affected = @('P-1042V-14.1.2.0.0') }; $v.Remove('scores') } }).MySqlProducts 'MySQL の系統の無い文書は、MySQL の製品が0。'
# 保存した実データにある形: 同じ製品の ID に、2つの製品が定義されている。
$shared = Read-Document { param($d) $d.product_tree.branches[0].branches[0].branches += [ordered]@{ category = 'product_name'; name = 'MySQL Shell'; branches = @((New-Version 'product_version' 'MySQL Shell Version 9.7.3' 'P-8479V-9.7.3' 'MySQL Shell Version 9.7.3')) } }
Assert-CWEqual 'MySQL Cluster Version 9.7.3 <MySQL Cluster> [] Affected|MySQL Shell Version 9.7.3 <MySQL Shell> [] Affected' (Get-RowText $shared.Records['CVE-2026-0092']) '同じ ID に複数の製品があれば、そのすべてを行にする。'

# 2. 形の違う文書。
$where = 'Oracle の文書 ' + $url
$failures = @(
    @({ param($d) $d.Remove('document') }, ($where + ': document がありません。')),
    @({ param($d) $d.document.tracking.Remove('id') }, ($where + ': tracking: id がありません。')),
    @({ param($d) $d.document.tracking.Remove('current_release_date') }, ($where + ': tracking: current_release_date がありません。')),
    @({ param($d) $d.document.tracking.initial_release_date = 'October 2026' }, ($where + ': initial_release_date が日時ではありません: October 2026')),
    @({ param($d) $d.Remove('product_tree') }, ($where + ': product_tree がありません。')),
    @({ param($d) $d.Remove('vulnerabilities') }, ($where + ': vulnerabilities がありません。')),
    @({ param($d) $d.vulnerabilities = $null }, ($where + ': vulnerabilities が null です。')),
    @({ param($d) $d.vulnerabilities = @() }, ('項目が 1 件未満です: ' + $where + ': vulnerabilities')),
    @({ param($d) $d.vulnerabilities[0].Remove('cve') }, ($where + ': MySQL の vulnerabilities の項目: cve がありません。')),
    @({ param($d) $d.vulnerabilities[0].cve = 'cve-2026-0090' }, ($where + ': MySQL の項目の cve が、CVE の ID ではありません: cve-2026-0090')),
    @({ param($d) $d.product_tree.branches[0].branches[0].branches[0].branches[0].product.Remove('product_id') }, ($where + ': product_tree: 製品: product_id がありません。'))
)
foreach ($case in $failures) { Assert-ReadFails { [void](Read-Document $case[0]) } $case[1] ('Oracle の文書の失敗: ' + $case[1]) }
# vulnerabilities の項目の形が違い、その CVE を読めたときは、その CVE を読めない項目にする。ほかの
# CVE は読む。
$unreadable = @(
    @({ param($d) $d.vulnerabilities[2].cve = 'CVE-2026-0090' }, ($where + ': CVE-2026-0090 が2回あります。')),
    @({ param($d) $d.vulnerabilities[0].product_status.known_affected = @('P-0000') }, ($where + ': product_status の known_affected: 製品の一覧に無い製品の ID です: P-0000')),
    @({ param($d) $d.vulnerabilities[0].product_status.known_affected = @('p-8479v-9.7.3') }, ($where + ': product_status の known_affected: 製品の一覧に無い製品の ID です: p-8479v-9.7.3')),
    @({ param($d) $d.vulnerabilities[0].scores[1].products = @('P-0000') }, ($where + ': scores の products: 製品の一覧に無い製品の ID です: P-0000')),
    @({ param($d) $d.vulnerabilities[0].scores[1].Remove('products') }, ($where + ': scores の項目: products がありません。')),
    @({ param($d) $d.vulnerabilities[0].scores[1].cvss_v5 = [ordered]@{ baseScore = 9.9; version = '5.0' } }, ($where + ': MySQL の scores に、知らない採点の項目があります: cvss_v5')),
    @({ param($d) $d.vulnerabilities[0].scores[1].cvss_v3.Remove('version') }, ($where + ': scores の cvss_v3: version がありません。')),
    @({ param($d) $d.vulnerabilities[0].scores[1].cvss_v3.baseScore = 'HIGH' }, ($where + ': scores の cvss_v3 baseScore: CVSS の基本スコアではありません: HIGH'))
)
foreach ($case in $unreadable) {
    Assert-Unread { Read-Document $case[0] } 'CVE-2026-0090' $case[1] ('Oracle の文書の読めない項目: ' + $case[1])
    Assert-CWTrue ((Read-Document $case[0]).Records.Contains('CVE-2026-0092') -or $case[1].EndsWith('CVE-2026-0090 が2回あります。')) ('読めない項目があっても、ほかの CVE は読む: ' + $case[1])
}
Assert-CWEqual 'CVE-2026-0090,CVE-2026-0092' (@((Read-Document { param($d) $d.vulnerabilities[1].Remove('cve'); $d.vulnerabilities[1].scores[0].cvss_v5 = [ordered]@{ baseScore = 9.9 } }).Records.Keys) -join ',') 'ほかの製品だけの項目は読まないので、その形の違いでは失敗にしない。'
Assert-CWEqual 'pending_review' (Read-Document { param($d) $d.vulnerabilities[2].product_status = [ordered]@{ pending_review = @('P-8479V-9.7.3') } }).Records['CVE-2026-0092'].Rows[0].Status '知らない状態の区分は、そのまま残す。判定が調査中として扱い、警告にする。'

# 3. 複数の文書の記載を、CVE ごとに合わせる。
$october = Read-Document
$november = Read-Document { param($d)
    $d.document.tracking.id = 'cspunov2026csaf'
    $d.document.tracking.initial_release_date = '2026-11-17T13:00:00-07:00'
    $d.document.tracking.current_release_date = '2026-12-04T10:00:00-07:00'
    $d.document.references[0].url = 'https://www.oracle.com/security-alerts/cspunov2026.html'
    $d.vulnerabilities = @($d.vulnerabilities[0])
    $d.vulnerabilities[0].notes[1].text = 'Vulnerability in the MySQL Server product of Oracle MySQL (revised).'
    $d.vulnerabilities[0].product_status = [ordered]@{ known_affected = @('P-8478(MySQL Server)V-9.7.0-9.7.3', 'P-8479V-9.7.3') }
    $d.vulnerabilities[0].scores = @((New-Score 9.1 @('P-8479V-9.7.3')))
}
$alert = Read-Document { param($d)
    $d.document.tracking.id = 'cve-2026-0093csaf'
    $d.product_tree.branches[0].branches = @($d.product_tree.branches[0].branches[1])
    $d.vulnerabilities = @($d.vulnerabilities[1])
}
foreach ($order in @(@($october, $november, $alert), @($alert, $november, $october))) {
    $merged = (Merge-CWOracleDocuments -Documents $order).Records
    Assert-CWEqual 'CVE-2026-0090,CVE-2026-0092' ((Get-CWSortedKeys $merged) -join ',') '合わせた記録は、どの文書の MySQL の CVE も含む。'
    $one = $merged['CVE-2026-0090']
    Assert-CWEqual 'Oracle 3.1 9.1 | Oracle 3.1 7.5' (Get-ScoreText $one) 'スコアは、すべての文書のもの。'
    Assert-CWEqual 'MySQL Server Version 9.7.0-9.7.3 <MySQL Server> [] Affected|MySQL Cluster Version 9.7.3 <MySQL Cluster> [] Affected|MySQL Server Version 8.4.0-8.4.12 <MySQL Server> [] Affected|MySQL Cluster Version 9.7.3 <MySQL Cluster> [] NotAffected' (Get-RowText $one) '行は、すべての文書のもの。新しい文書の行が先で、同じ行は1回。'
    Assert-CWEqual '2026-10-20T13:00:00-07:00|https://www.oracle.com/security-alerts/cspunov2026.html|Vulnerability in the MySQL Server product of Oracle MySQL (revised).' ($one.Published + '|' + $one.Url + '|' + $one.Description) '公開日はいちばん古い文書の日。リンクと説明文はいちばん新しい文書のもの。文書を渡す順には左右されない。'
}
$judged = Get-JudgedContent 'OracleMySQL' $merged['CVE-2026-0090']
Assert-CWEqual 'True|True|Oracle 9.1' ([string]$judged.Problem + '|' + $judged.Products['MySQL'].Critical + '|' + $judged.Products['MySQL'].Scores[0].Scorer + ' ' + (Format-CWScoreValue $judged.Products['MySQL'].Scores[0].Score)) '改訂で 9.1 になった MySQL の CVE は重大。評価の語を付けない取得元では、スコアだけで決める。'
Assert-ReadFails { Merge-CWOracleDocuments -Documents @($alert, $alert) } 'Oracle の 2 つの文書のどれにも、MySQL の系統の製品がありません。' 'どの文書にも MySQL の系統が無ければ、系統の名前が変わったとみなして失敗にする。'
# ある文書で読めなかった CVE は、ほかの文書に記載があっても、観測を作らない。欠けた記載を
# 合わせると、スコアや製品が減ったように見えるため。
$odd = Read-Document { param($d) $d.vulnerabilities[0].scores[1].cvss_v3.baseScore = 'HIGH' }
$partial = Merge-CWOracleDocuments -Documents @($odd, $november)
Assert-CWEqual 'CVE-2026-0092|CVE-2026-0090' (((Get-CWSortedKeys $partial.Records) -join ',') + '|' + (@($partial.Unread | ForEach-Object { $_['Key'] }) -join ',')) 'ある文書で読めなかった CVE は、合わせた記録に入れず、読めない項目として返す。'

Confirm-SourceRules 'src\sources\OracleCsaf.ps1'

Write-Output ('合格 Test-OracleCsaf（PowerShell ' + $PSVersionTable.PSVersion + '）')
