#Requires -Version 5.1
# NVD（docs/design.md 7.1 の「個別に入れたソフト」）: CVE API 2.0 のページのうち、設定のソフトの
# 名前に当たった CVE だけが、判定が読む観測になる。
# 形の違う応答は例外を投げる。失敗は、狙った項目で起きたかまで確かめ、ほかの項目が無い
# ことで合格にならないようにする。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'SourceTests.ps1')

# スコアは (10.0) のように式で渡す。Windows PowerShell は、コマンドの引数に書いた数を、
# JSON に入れられない包みに入れて保つため。
function New-Metric([string]$Source, [string]$Type, [string]$Version, $Score) {
    return [ordered]@{ source = $Source; type = $Type; cvssData = [ordered]@{ version = $Version; vectorString = 'x'; baseScore = $Score } }
}

function New-NvdPage {
    param([object[]]$Cves, [int]$Total = -1)
    if ($Total -lt 0) { $Total = $Cves.Count }
    $items = [Collections.Generic.List[object]]::new()
    foreach ($cve in $Cves) { $items.Add([ordered]@{ cve = $cve }) }
    return ConvertTo-CWJson ([ordered]@{ resultsPerPage = $Cves.Count; startIndex = 0; totalResults = $Total; format = 'NVD_CVE'; version = '2.0'; vulnerabilities = $items.ToArray() })
}

function New-Cpe([string]$Criteria, [bool]$Vulnerable = $true) { return [ordered]@{ vulnerable = $Vulnerable; criteria = $Criteria; matchCriteriaId = '0' } }

function New-Listed {
    # 9.8 の CVE。Affected は、届け出た組織が書いた製品（@{ vendor; product; versions }）。Cpes は、
    # NVD が付けた CPE の照合。どちらも渡さなければ、製品の記載が無い記録になる。
    param([string]$Id, [string]$Text = 'A flaw.', [object[]]$Affected, [object[]]$Cpes)
    $cve = [ordered]@{
        id = $Id; published = '2026-12-07T00:00:00.000'; vulnStatus = 'Analyzed'; descriptions = @([ordered]@{ lang = 'en'; value = $Text })
        metrics = [ordered]@{ cvssMetricV31 = @((New-Metric 'nvd@nist.gov' 'Primary' '3.1' 9.8)) }
    }
    if ($null -ne $Affected) { $cve.affected = @([ordered]@{ source = 'cna@example.com'; affectedData = $Affected }) }
    if ($null -ne $Cpes) { $cve.configurations = @([ordered]@{ nodes = @([ordered]@{ operator = 'OR'; negate = $false; cpeMatch = $Cpes }) }) }
    return $cve
}

$names = @('nginx', 'Apache HTTP Server', 'git')
function Read-Page {
    param([object[]]$Cves, [int]$Total = -1)
    return ConvertFrom-CWNvdPage -Text (New-NvdPage $Cves -Total $Total) -Names $names
}

# 0. URL: 変更された期間と位置を、NVD が求める形で書く。
Assert-CWEqual 'https://services.nvd.nist.gov/rest/json/cves/2.0?lastModStartDate=2026-12-08T16%3A06%3A22.881Z&lastModEndDate=2026-12-09T16%3A06%3A22.881Z&startIndex=2000&resultsPerPage=2000' (Get-CWNvdUrl -Start ([DateTimeOffset]'2026-12-09T01:06:22.881+09:00') -End ([DateTimeOffset]'2026-12-09T16:06:22.881Z') -StartIndex 2000) '保存した応答を取ったときと同じ URL になる。'

# 1. 観測にするのは、ソフトの名前に当たった CVE だけ。名前は、届け出た組織が書いた製品と、NVD が
# 脆弱とした CPE の、開発元と製品の部分に当てる。どちらも無い記録は、説明文に当てる。
$cves = @(
    (New-Listed 'CVE-2026-1001' -Affected @([ordered]@{ vendor = 'F5'; product = 'NGINX Plus'; versions = @([ordered]@{ version = 'R30'; lessThan = 'R33'; status = 'affected'; versionType = 'custom' }) }))
    (New-Listed 'CVE-2026-1002' -Affected @([ordered]@{ vendor = '0xJacky'; product = 'nginx-ui'; versions = @([ordered]@{ version = '0'; lessThanOrEqual = '2.0.0'; status = 'affected' }, [ordered]@{ version = '2.0.1'; status = 'unaffected' }) }))
    (New-Listed 'CVE-2026-1003' -Text 'A flaw in Widget, not in nginx.' -Affected @([ordered]@{ vendor = 'Acme'; product = 'Widget' }))
    (New-Listed 'CVE-2026-1004' -Cpes @((New-Cpe 'cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*')))
    (New-Listed 'CVE-2026-1005' -Cpes @((New-Cpe 'cpe:2.3:a:gitlab:gitlab:*:*:*:*:community:*:*:*')))
    (New-Listed 'CVE-2026-1006' -Text 'An issue in NGINX before 1.27.4 allows a crash.')
    (New-Listed 'CVE-2026-1007' -Text 'A flaw in Widget when run behind nginx.' -Cpes @((New-Cpe 'cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*'), (New-Cpe 'cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*' $false)))
    (New-Listed 'CVE-2026-1008' -Affected @([ordered]@{ vendor = 'git'; packageName = 'git-for-windows' }))
)
$page = Read-Page $cves -Total 2008
Assert-CWEqual '2008|0|8|CVE-2026-1001,CVE-2026-1002,CVE-2026-1004,CVE-2026-1006,CVE-2026-1008|0' ([string]$page.Total + '|' + $page.Start + '|' + $page.Count + '|' + (@($page.Records.Keys) -join ',') + '|' + @($page.Unread).Count) 'ページの件数、位置、項目の数と、名前に当たった CVE。語の途中（gitlab の git）、動く環境の CPE、製品の記載がある記録の説明文には当てない。'
Assert-CWEqual 'F5 NGINX Plus <NGINX Plus> [>= R30, < R33] Affected' (Get-RowText $page.Records['CVE-2026-1001']) '届け出た組織が書いた製品の行。名前は開発元と製品名、除くときの名前は製品名、範囲は版の記載。'
Assert-CWEqual '0xJacky nginx-ui <nginx-ui> [<= 2.0.0; 2.0.1（unaffected）] Affected' (Get-RowText $page.Records['CVE-2026-1002']) '始めが 0 の範囲は、上の端だけを書く。影響ありでない版には、語を添える。'
Assert-CWEqual 'cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:* <http_server> [] Affected' (Get-RowText $page.Records['CVE-2026-1004']) 'NVD が脆弱とした CPE の行。除くときの名前は、CPE の製品の部分。'
Assert-CWTrue ($null -eq $page.Records['CVE-2026-1006'].Rows) '製品の記載が無い記録は、行が記載なし。'
Assert-CWEqual 'git git-for-windows <git-for-windows> [] Affected' (Get-RowText $page.Records['CVE-2026-1008']) '製品名が無く、パッケージ名がある行は、パッケージ名を、除くときの名前にする。'
Assert-CWEqual 0 (ConvertFrom-CWNvdPage -Text (New-NvdPage $cves) -Names @()).Records.Count 'ソフトの名前が1つも無ければ、何も観測にしない。'
# 判定（5.1、5.2）: 個別に入れたソフトは、名前に当たった行で関係ありになり、NVD のスコアで重大を決める。
$software = New-TestSettings -Products @() -Software @('nginx', 'Apache HTTP Server')
$judged = Get-JudgedContent 'NVD' $page.Records['CVE-2026-1001'] $software
Assert-CWEqual 'True|True|nginx|NVD 9.8|F5 NGINX Plus' ([string]$judged.Problem + '|' + $judged.Critical + '|' + ($judged.Related -join ',') + '|' + $judged.Products['nginx'].Scores[0].Scorer + ' ' + (Format-CWScoreValue $judged.Products['nginx'].MaxScore) + '|' + $judged.Products['nginx'].Rows[0].Name) 'NGINX Plus の 9.8 の CVE は、nginx の名前で重大。根拠の行を持つ。'
$judged = Get-JudgedContent 'NVD' $page.Records['CVE-2026-1006'] $software
Assert-CWEqual ('True|nginx|' + $script:CWDescriptionRowName) ([string]$judged.Problem + '|' + ($judged.Related -join ',') + '|' + $judged.Products['nginx'].Rows[0].Name) '製品の記載が無い記録は、説明文に名前があれば、関係ありにする。その旨の行を持つ。'
$judged = Get-JudgedContent 'NVD' $page.Records['CVE-2026-1004'] $software
Assert-CWEqual 'True|Apache HTTP Server' ([string]$judged.Problem + '|' + ($judged.Related -join ',')) 'CPE の開発元と製品の部分（apache http_server）が、Apache HTTP Server に当たる。'
$withoutUi = New-TestSettings -Products @() -Software @(@{ Name = 'nginx'; Except = @('nginx-ui') })
Assert-CWEqual 'False|None|True' ([string](Get-JudgedContent 'NVD' $page.Records['CVE-2026-1002'] $withoutUi).Problem + '|' + (Get-JudgedContent 'NVD' $page.Records['CVE-2026-1002'] $withoutUi).Products['nginx'].Value + '|' + (Get-JudgedContent 'NVD' $page.Records['CVE-2026-1001'] $withoutUi).Problem) '設定の Except に nginx-ui を書くと、nginx-ui の CVE は関係なしになる。NGINX Plus の CVE は残る。'

# 2. v2〜v4.0 の、主と副のすべての CVSS のスコア。SSVC はスコアではない。
$ssvc = @([ordered]@{ source = 'cisa'; ssvcData = [ordered]@{ id = 'CVE-2026-0001'; options = @([ordered]@{ exploitation = 'active' }, [ordered]@{ technicalImpact = 'total' }); version = '2.0.3' } })
$full = [ordered]@{
    id = 'CVE-2026-0001'; published = '2026-12-07T12:15:47.123'; vulnStatus = 'Analyzed'
    descriptions = @([ordered]@{ lang = 'es'; value = 'Una falla.' }, [ordered]@{ lang = 'en'; value = 'A flaw.' })
    metrics = [ordered]@{
        cvssMetricV40 = @((New-Metric 'cna@example.com' 'Secondary' '4.0' 9.3))
        cvssMetricV31 = @((New-Metric 'nvd@nist.gov' 'Primary' '3.1' 9.8), (New-Metric 'cna@example.com' 'Secondary' '3.1' 7.5))
        cvssMetricV30 = @((New-Metric 'cna@example.com' 'Secondary' '3.0' 8.1))
        cvssMetricV2 = @((New-Metric 'nvd@nist.gov' 'Primary' '2.0' (10.0)))
        ssvcV203 = $ssvc
    }
    configurations = @([ordered]@{ nodes = @([ordered]@{ operator = 'OR'; negate = $false; cpeMatch = @(
                    [ordered]@{ vulnerable = $true; criteria = 'cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*'; versionStartIncluding = '2.4.0'; versionEndExcluding = '2.4.63' }
                    [ordered]@{ vulnerable = $false; criteria = 'cpe:2.3:o:redhat:enterprise_linux:9.0:*:*:*:*:*:*:*' }
                    [ordered]@{ vulnerable = $true; criteria = 'cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*'; versionStartIncluding = '2.4.0'; versionEndExcluding = '2.4.63' }
                    [ordered]@{ vulnerable = $true; criteria = 'cpe:2.3:o:fedoraproject:fedora:41:*:*:*:*:*:*:*' }
                ) }) })
}
$described = @([ordered]@{ lang = 'en'; value = 'A flaw in nginx.' })
$ssvcOnly = [ordered]@{ id = 'CVE-2026-0002'; published = '2026-12-07T00:00:00.000'; vulnStatus = 'Awaiting Analysis'; descriptions = $described; metrics = [ordered]@{ ssvcV203 = $ssvc } }
$rejected = [ordered]@{ id = 'CVE-2026-0003'; published = '2026-12-07T00:00:00.000'; vulnStatus = 'Rejected'; descriptions = $described; metrics = [ordered]@{ cvssMetricV31 = @((New-Metric 'nvd@nist.gov' 'Primary' '3.1' 9.8)) } }
$page = Read-Page @($full, $ssvcOnly, $rejected) -Total 2003
Assert-CWEqual '2003|0|CVE-2026-0001,CVE-2026-0002,CVE-2026-0003' ([string]$page.Total + '|' + $page.Start + '|' + (@($page.Records.Keys) -join ',')) 'ページの件数、位置、CVE。'
$one = $page.Records['CVE-2026-0001']
Assert-CWEqual 'NVD 2.0 10.0 | cna@example.com 3.0 8.1 | NVD 3.1 9.8 | cna@example.com 3.1 7.5 | cna@example.com 4.0 9.3' (Get-ScoreText $one) 'すべての CVSS のスコアを、採点者と版付きで読む。NVD は名前で示す。'
Assert-CWEqual 'A flaw.|2026-12-07T12:15:47.123|False' ($one.Description + '|' + $one.Published + '|' + $one.Rejected) '英語の説明文、公開日、却下されていないこと。'
Assert-CWEqual 'cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:* <http_server> [>= 2.4.0, < 2.4.63] Affected|cpe:2.3:o:fedoraproject:fedora:41:*:*:*:*:*:*:* <fedora> [] Affected' (Get-RowText $one) '影響を受ける CPE を、版付きで1回ずつ。動く環境は行にしない。'
Assert-CWEqual 0 @($page.Records['CVE-2026-0002'].Scores).Count 'SSVC は CVSS のスコアではない。'
$judged = Get-JudgedContent 'NVD' $page.Records['CVE-2026-0002'] $software
Assert-CWTrue ($judged.Related -ccontains 'nginx' -and -not $judged.Critical -and -not $judged.High -and -not $judged.Problem) 'SSVC だけの CVE は、関係ありでも、重大でも高でもない。'
$judged = Get-JudgedContent 'NVD' $one $software
Assert-CWEqual 'True|Apache HTTP Server|10.0|1' ([string]$judged.Critical + '|' + ($judged.Related -join ',') + '|' + (Format-CWScoreValue $judged.MaxScore) + '|' + @($judged.Products['Apache HTTP Server'].Rows).Count) 'ページのスコアで重大になり、名前に当たった CPE の行だけが、そのソフトの根拠になる。'
Assert-CWTrue ($page.Records['CVE-2026-0003'].Rejected) '却下された CVE は、そう示す。'
$judged = Get-JudgedContent 'NVD' $page.Records['CVE-2026-0003'] $software
Assert-CWEqual 'False|0' ([string]$judged.Problem + '|' + @($judged.Related).Count) '却下された CVE の、NVD 自身の根拠は数えない。'
$saved = ConvertFrom-CWJson -Text (ConvertTo-CWJson $page.Records)
Assert-CWEqual (Get-ScoreText $one) (Get-ScoreText $saved['CVE-2026-0001']) '観測は、JSON を通してもスコアを保つ。'

# 3. 形の違う記録は、スコアを落とさずに、読めない記録にする。ページのほかの記録は読む。
# 読めない記録にするのは、名前に当たったものだけ。ページそのものの形が違えば、取得元の失敗にする。
$unknown = [ordered]@{ id = 'CVE-2026-0004'; published = '2026-12-07T00:00:00.000'; vulnStatus = 'Received'; descriptions = $described; metrics = [ordered]@{ cvssMetricV50 = @((New-Metric 'x' 'Primary' '5.0' 9.9)) } }
Assert-Unread { Read-Page @($unknown) } 'CVE-2026-0004' '知らない CVSS の項目があります: cvssMetricV50' '知らない CVSS の項目がある記録は、読めない記録にする。'
$badScore = [ordered]@{ id = 'CVE-2026-0005'; published = '2026-12-07T00:00:00.000'; vulnStatus = 'Received'; descriptions = $described; metrics = [ordered]@{ cvssMetricV31 = @((New-Metric 'x' 'Primary' '3.1' 'high')) } }
Assert-Unread { Read-Page @($badScore) } 'CVE-2026-0005' 'NVD の CVE-2026-0005: cvssMetricV31 baseScore: CVSS の基本スコアではありません: high' '数でないスコアのある記録は、読めない記録にする。'
$mixed = Read-Page @($full, $badScore, $rejected) -Total 2003
Assert-CWEqual '3|CVE-2026-0001,CVE-2026-0003|CVE-2026-0005' ([string]$mixed.Count + '|' + (@($mixed.Records.Keys) -join ',') + '|' + (@($mixed.Unread | ForEach-Object { $_['Key'] }) -join ',')) '読めない記録が1件あっても、ページのほかの記録は読む。ページの項目の数は、読めない記録も数える。'
Assert-CWEqual 'NVD 2.0 10.0 | cna@example.com 3.0 8.1 | NVD 3.1 9.8 | cna@example.com 3.1 7.5 | cna@example.com 4.0 9.3' (Get-ScoreText $mixed.Records['CVE-2026-0001']) '読めた記録の中身は、読めない記録が無いときと同じ。'
Assert-Unread { Read-Page @($ssvcOnly, $ssvcOnly) } 'CVE-2026-0002' 'NVD が、1ページに CVE-2026-0002 を2回返しました。' '1ページに同じ CVE が2回あれば、どちらも使わずに、読めない記録にする。'
# 形の崩れた記録が2件。どのソフトの名前も含まない1件は、数えない。名前を含む1件は、読めない記録にする。
$brokenOther = [ordered]@{ id = 'CVE-2026-0006'; published = '2026-12-07T00:00:00.000'; descriptions = @([ordered]@{ lang = 'en'; value = 'A flaw in Widget.' }); configurations = 'none'; metrics = [ordered]@{ cvssMetricV50 = @() } }
$brokenNamed = [ordered]@{ id = 'CVE-2026-0007'; published = '2026-12-07T00:00:00.000'; descriptions = @([ordered]@{ lang = 'en'; value = 'A flaw in nginx.' }); configurations = 'none' }
$broken = Read-Page @($brokenOther, $brokenNamed, $full)
Assert-CWEqual '3|CVE-2026-0001|CVE-2026-0007|JSON の一覧ではありません: NVD の CVE: configurations' ([string]$broken.Count + '|' + (@($broken.Records.Keys) -join ',') + '|' + (@($broken.Unread | ForEach-Object { $_['Key'] }) -join ',') + '|' + [string]$broken.Unread[0]['Detail']) '関係の無い CVE の形の崩れは、何も知らせない。名前を含む記録の崩れは、ID と理由付きの読めない記録になる。'
Assert-ReadFails { ConvertFrom-CWNvdPage -Text '{"startIndex":0,"vulnerabilities":[]}' -Names $names } 'NVD の応答: totalResults がありません。' '総数の無いページは失敗にする。'
Assert-ReadFails { ConvertFrom-CWNvdPage -Text '{"totalResults":0,"vulnerabilities":[]}' -Names $names } 'NVD の応答: startIndex がありません。' '位置の無いページは失敗にする。'
Assert-ReadFails { ConvertFrom-CWNvdPage -Text '{"startIndex":0,"totalResults":5}' -Names $names } 'NVD の応答: vulnerabilities がありません。' '一覧の無いページは失敗にする。'
Assert-ReadFails { ConvertFrom-CWNvdPage -Text '{"startIndex":0,"totalResults":5,"vulnerabilities":null}' -Names $names } 'NVD の応答: vulnerabilities が null です。' '一覧が null のページは失敗にする。'
Assert-CWEqual 0 @((ConvertFrom-CWNvdPage -Text '{"startIndex":0,"totalResults":0,"vulnerabilities":[]}' -Names $names).Records.Keys).Count '空のページは空として読む。'

# 3a. 項目が無い、null、空を、NVD のスキーマのとおりに項目ごとに確かめる。省略できるものは
# 「記載なし」（$null）、必須のものが無い記録と null のある記録は、読めない記録。空の一覧は、スキーマが件数を
# 求めない限り事実として読む。
$nginxCpe = 'cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*'
function New-Cve([string]$Status = 'Analyzed') {
    return [ordered]@{
        id = 'CVE-2026-0040'; published = '2026-12-07T00:00:00.000'; vulnStatus = $Status; descriptions = @([ordered]@{ lang = 'en'; value = 'A flaw in nginx.' })
        metrics = [ordered]@{ cvssMetricV31 = @((New-Metric 'nvd@nist.gov' 'Primary' '3.1' 9.8)); cvssMetricV2 = @((New-Metric 'nvd@nist.gov' 'Primary' '2.0' 7.5)) }
        configurations = @([ordered]@{ nodes = @([ordered]@{ operator = 'OR'; negate = $false; cpeMatch = @([ordered]@{ vulnerable = $true; criteria = $nginxCpe; versionEndExcluding = '1.27.4'; matchCriteriaId = '0' }) }) })
    }
}
function Read-CvePage([scriptblock]$Change) {
    $cve = New-Cve
    & $Change $cve
    return (Read-Page @($cve))
}
function Read-Cve([scriptblock]$Change) { return (Read-CvePage $Change).Records['CVE-2026-0040'] }
$where = 'NVD の CVE-2026-0040: '
# 名前を当てる項目（製品と CPE）の形が違うときは、ID を読む前に分かるので、理由に ID が付かない。
# 読めない記録の ID は付く。
$failures = @(
    @({ param($c) $c.Remove('id') }, 'NVD の CVE: id がありません。'),
    @({ param($c) $c.Remove('published') }, ($where + 'published がありません。')),
    @({ param($c) $c.vulnStatus = $null }, ($where + 'vulnStatus が null です。')),
    @({ param($c) $c.Remove('descriptions') }, ($where + 'descriptions がありません。')),
    @({ param($c) $c.descriptions = $null }, ($where + 'descriptions が null です。')),
    @({ param($c) $c.descriptions = @() }, ('項目が 1 件未満です: ' + $where + 'descriptions')),
    @({ param($c) $c.descriptions[0].Remove('lang') }, ($where + 'descriptions の項目: lang がありません。')),
    @({ param($c) $c.metrics = $null }, ($where + 'metrics が null です。')),
    @({ param($c) $c.metrics.cvssMetricV31 = $null }, ($where + 'metrics: cvssMetricV31 が null です。')),
    @({ param($c) $c.metrics.cvssMetricV31[0].Remove('source') }, ($where + 'cvssMetricV31: source がありません。')),
    @({ param($c) $c.metrics.cvssMetricV31[0].Remove('cvssData') }, ($where + 'cvssMetricV31: cvssData がありません。')),
    @({ param($c) $c.metrics.cvssMetricV31[0].cvssData.Remove('version') }, ($where + 'cvssMetricV31 cvssData: version がありません。')),
    @({ param($c) $c.metrics.cvssMetricV31[0].cvssData.Remove('baseScore') }, ($where + 'cvssMetricV31 baseScore: CVSS の基本スコアではありません')),
    @({ param($c) $c.configurations = $null }, 'NVD の CVE: configurations が null です。'),
    @({ param($c) $c.configurations[0].nodes = $null }, 'NVD の CVE: configurations の項目: nodes が null です。'),
    @({ param($c) $c.configurations[0].nodes[0].Remove('cpeMatch') }, 'NVD の CVE: nodes の項目: cpeMatch がありません。'),
    @({ param($c) $c.configurations[0].nodes[0].cpeMatch = $null }, 'NVD の CVE: nodes の項目: cpeMatch が null です。'),
    @({ param($c) $c.configurations[0].nodes[0].cpeMatch[0].Remove('vulnerable') }, 'NVD の CVE: cpeMatch の項目: vulnerable がありません。'),
    @({ param($c) $c.configurations[0].nodes[0].cpeMatch[0].criteria = $null }, 'NVD の CVE: cpeMatch の項目: criteria が null です。'),
    @({ param($c) $c.configurations[0].nodes[0].cpeMatch[0].versionEndExcluding = $null }, ($where + 'cpeMatch の項目: versionEndExcluding が null です。')),
    @({ param($c) $c.affected = $null }, 'NVD の CVE: affected が null です。'),
    @({ param($c) $c.affected = @([ordered]@{ affectedData = @([ordered]@{ vendor = 'F5'; product = $null }) }) }, 'NVD の CVE: affectedData の項目: product が null です。'),
    @({ param($c) $c.affected = @([ordered]@{ affectedData = @([ordered]@{ vendor = 'F5'; product = 'NGINX'; versions = 'all' }) }) }, ('JSON の一覧ではありません: ' + $where + 'affectedData の項目: versions'))
)
foreach ($case in $failures) {
    # ID の無い記録は、ID を読めない記録になる。
    $key = 'CVE-2026-0040'
    if ($case[1] -ceq 'NVD の CVE: id がありません。') { $key = $null }
    Assert-Unread { Read-CvePage $case[0] } $key $case[1] ('NVD の読めない記録: ' + $case[1])
}
$read = Read-Cve { param($c) }
Assert-CWEqual ('NVD 2.0 7.5 | NVD 3.1 9.8|' + $nginxCpe + ' < 1.27.4') ((Get-ScoreText $read) + '|' + $read.Rows[0].Name + ' ' + $read.Rows[0].Scope) 'すべてそろった CVE は読める。'
$read = Read-Cve { param($c) $c.Remove('metrics') }
Assert-CWTrue ($null -eq $read.Scores -and @($read.Rows).Count -eq 1) 'metrics が無ければ、応答はスコアについて何も記載していない。'
$read = Read-Cve { param($c) $c.metrics = [ordered]@{} }
Assert-CWTrue ($null -ne $read.Scores -and @($read.Scores).Count -eq 0) '空の metrics は、CVE にスコアが無いことを示す。'
$read = Read-Cve { param($c) $c.metrics.Remove('cvssMetricV31') }
Assert-CWEqual 'NVD 2.0 7.5' (Get-ScoreText $read) '項目の無い版はスコアが無く、ほかの版は残る。'
$read = Read-Cve { param($c) $c.metrics.cvssMetricV31 = @() }
Assert-CWEqual 'NVD 2.0 7.5' (Get-ScoreText $read) '空の版の一覧には、スコアが無い。'
$read = Read-Cve { param($c) $c.Remove('configurations') }
Assert-CWTrue ($null -eq $read.Rows -and @($read.Scores).Count -eq 2) 'configurations も affected も無ければ、応答は製品について何も記載していない。説明文で当たる。'
$read = Read-Cve { param($c) $c.configurations = @() }
Assert-CWTrue ($null -ne $read.Rows -and @($read.Rows).Count -eq 0) '空の configurations は、製品が無いことを示す。'
$read = Read-Cve { param($c) $c.configurations = @([ordered]@{}) }
Assert-CWTrue ($null -eq $read.Rows -and @($read.Scores).Count -eq 2) 'nodes の無い項目だけの configurations は、製品について何も記載していない。スコアは読む。'
$read = Read-Cve { param($c) $c.configurations = @([ordered]@{}, $c.configurations[0]) }
Assert-CWEqual ('1|' + $nginxCpe) ([string]@($read.Rows).Count + '|' + $read.Rows[0].Name) 'nodes の無い項目があっても、nodes のある項目の行は読む。'
$read = Read-Cve { param($c) $c.configurations[0].nodes = @() }
Assert-CWTrue ($null -ne $read.Rows -and @($read.Rows).Count -eq 0) 'nodes は空でもよい: スキーマに件数の下限が無い。'
$read = Read-Cve { param($c) $c.configurations[0].nodes[0].cpeMatch = @() }
Assert-CWTrue ($null -ne $read.Rows -and @($read.Rows).Count -eq 0) 'cpeMatch は空でもよい: スキーマに件数の下限が無い。'
$read = Read-Cve { param($c) $c.Remove('vulnStatus') }
Assert-CWTrue (-not $read.Rejected) 'vulnStatus は省略できる。'
$read = Read-Cve { param($c) $c.affected = @([ordered]@{ source = 'x'; affectedData = @([ordered]@{ vendor = 'F5'; product = 'NGINX Open Source'; versions = @([ordered]@{ version = '1.25.0'; lessThan = '1.27.4'; status = 'affected' }) }, [ordered]@{ vendor = 'F5' }) }) }
Assert-CWEqual ('F5 NGINX Open Source <NGINX Open Source> [>= 1.25.0, < 1.27.4] Affected|' + $nginxCpe + ' <nginx> [< 1.27.4] Affected') (Get-RowText $read) '届け出た組織の製品の行と、CPE の行の両方を持つ。製品名もパッケージ名も無い項目は、行にしない。'

# 3b. 応答に記載の無いことでは、何も終わらず、訂正もされない。判定は、その取得元の前の
# スコアと行、行が記載された回を保つ。明示した空のスコアは事実なので、終わりになる。
$nginxOnly = New-TestSettings -Products @() -Software @('nginx')
function Invoke-NvdJudge {
    param($Previous = (New-CWJudgeState), [object[]]$Cves, [string]$RunId)
    return Invoke-TestJudge -Previous $Previous -Settings $nginxOnly -RunId $RunId -Reads ([ordered]@{ NVD = (ConvertFrom-CWNvdPage -Text (New-NvdPage $Cves) -Names @('nginx')).Records })
}
$first = Invoke-NvdJudge -Cves @((New-Cve)) -RunId $day1
Assert-CWEqual 'nginx|1|0|CVE-2026-0040' (Get-StartText $first.Start) '初めての回は、監視の開始に入る。'
$state = Copy-State $first.State
$deferred = New-Cve 'Deferred'
$deferred.Remove('configurations')
$deferred.Remove('metrics')
$next = Invoke-NvdJudge -Previous $state -Cves @($deferred) -RunId $day2
$product = (Get-Judged $next.State 'CVE-2026-0040' $nginxOnly).Products['nginx']
Assert-CWEqual ('0|True|Affected|' + $day1 + '|' + $nginxCpe) ([string]@($next.Events).Count + '|' + $product.Critical + '|' + $product.Value + '|' + $product.Checked + '|' + $product.Rows[0].Name) 'configurations も metrics も無い Deferred の CVE は、関係と、それが記載された回と、スコアを保つ。何も知らせない。'
Assert-CWEqual $day2 $next.State.Records['CVE-2026-0040']['Sources']['NVD']['LastChecked'] 'その回も、取得元は記録を返した。'
$again = Invoke-NvdJudge -Previous (Copy-State $next.State) -Cves @($deferred) -RunId $day3
Assert-CWEqual ('0|' + $day1) ([string]@($again.Events).Count + '|' + $again.State.Records['CVE-2026-0040']['Sources']['NVD']['RowsChecked']) '保存した状態を通して、回を重ねても保たれる。'
$hollow = New-Cve
$hollow.configurations = @([ordered]@{})
$next = Invoke-NvdJudge -Previous $state -Cves @($hollow) -RunId $day2
$product = (Get-Judged $next.State 'CVE-2026-0040' $nginxOnly).Products['nginx']
Assert-CWEqual ('0|Affected|' + $day1) ([string]@($next.Events).Count + '|' + $product.Value + '|' + $product.Checked) 'nodes の無い項目だけの configurations では、前に得た関係を取り消さず、出来事も出ない。'
# NVD が、CPE を別の製品のものに付け替えた: 名前に当たる行が無くなり、製品との関係が訂正される。
$moved = New-Cve
$moved.configurations[0].nodes[0].cpeMatch[0].criteria = 'cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*'
$moved.affected = @([ordered]@{ affectedData = @([ordered]@{ vendor = 'nginx'; product = 'placeholder' }) })
$next = Invoke-NvdJudge -Previous $state -Cves @($moved) -RunId $day2
Assert-CWEqual 0 @($next.Events).Count '開発元の名前（nginx）が当たる行が残っていれば、関係は続く。'
$moved.affected = @([ordered]@{ affectedData = @([ordered]@{ vendor = 'Acme'; product = 'Widget for nginx-proxy' }) })
$next = Invoke-NvdJudge -Previous $state -Cves @($moved) -RunId $day2
Assert-CWEqual 0 @($next.Events).Count '製品名の中に、語として nginx があれば、関係は続く。'
$unscored = New-Cve
$unscored.metrics = [ordered]@{}
$next = Invoke-NvdJudge -Previous $state -Cves @($unscored) -RunId $day2
Assert-CWEqual ('Ended CVE-2026-0040 Ended|' + $script:CWReasonLabels['Ended'] + '  CVE-2026-0040') ((Get-EventText $next.Events) + '|' + (Get-Headlines $next.Events)) '明示した空のスコアで終わり、メッセージもそう示す。'
Assert-CWEqual ($script:CWReasonLabels['Ended'] + ': 重大の条件から外れた（CVSS 9.8 → なし（NVD、v3.1）、CVSS 7.5 → なし（NVD、v2.0））') (Get-CardLines (New-CWEventMessage -Event $next.Events[0] -Zone $tokyo))[1] '前の値を示す。'

Confirm-SourceRules 'src\sources\Nvd.ps1'

Write-Output ('合格 Test-Nvd（PowerShell ' + $PSVersionTable.PSVersion + '）')
