#Requires -Version 5.1
# NVD（docs/design.md 7.1）: CVE API 2.0 のページが、判定が読む観測になる。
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

# 0. URL: 変更された期間と位置を、NVD が求める形で書く。
Assert-CWEqual 'https://services.nvd.nist.gov/rest/json/cves/2.0?lastModStartDate=2026-12-08T16%3A06%3A22.881Z&lastModEndDate=2026-12-09T16%3A06%3A22.881Z&startIndex=2000&resultsPerPage=2000' (Get-CWNvdUrl -Start ([DateTimeOffset]'2026-12-09T01:06:22.881+09:00') -End ([DateTimeOffset]'2026-12-09T16:06:22.881Z') -StartIndex 2000) '保存した応答を取ったときと同じ URL になる。'

# 1. NVD: v2〜v4.0 の、主と副のすべての CVSS のスコア。SSVC はスコアではない。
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
                    [ordered]@{ vulnerable = $true; criteria = 'cpe:2.3:o:redhat:enterprise_linux:8.0:*:*:*:*:*:*:*' }
                ) }) })
}
$described = @([ordered]@{ lang = 'en'; value = 'A flaw.' })
$ssvcOnly = [ordered]@{ id = 'CVE-2026-0002'; published = '2026-12-07T00:00:00.000'; vulnStatus = 'Awaiting Analysis'; descriptions = $described; metrics = [ordered]@{ ssvcV203 = $ssvc } }
$rejected = [ordered]@{ id = 'CVE-2026-0003'; published = '2026-12-07T00:00:00.000'; vulnStatus = 'Rejected'; descriptions = $described; metrics = [ordered]@{ cvssMetricV31 = @((New-Metric 'nvd@nist.gov' 'Primary' '3.1' 9.8)) } }
$page = ConvertFrom-CWNvdPage -Text (New-NvdPage @($full, $ssvcOnly, $rejected) -Total 2003)
Assert-CWEqual '2003|0|CVE-2026-0001,CVE-2026-0002,CVE-2026-0003' ([string]$page.Total + '|' + $page.Start + '|' + (@($page.Records.Keys) -join ',')) 'ページの件数、位置、CVE。'
$one = $page.Records['CVE-2026-0001']
Assert-CWEqual 'NVD 2.0 10.0 | cna@example.com 3.0 8.1 | NVD 3.1 9.8 | cna@example.com 3.1 7.5 | cna@example.com 4.0 9.3' (Get-ScoreText $one) 'すべての CVSS のスコアを、採点者と版付きで読む。NVD は名前で示す。'
Assert-CWEqual 'A flaw.|2026-12-07T12:15:47.123|False' ($one.Description + '|' + $one.Published + '|' + $one.Rejected) '英語の説明文、公開日、却下されていないこと。'
Assert-CWEqual 'cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:* [>= 2.4.0, < 2.4.63] Affected|cpe:2.3:o:redhat:enterprise_linux:8.0:*:*:*:*:*:*:* [] Affected' (Get-RowText $one) '影響を受ける CPE を、版付きで1回ずつ。動く環境は行にしない。'
Assert-CWEqual 0 @($page.Records['CVE-2026-0002'].Scores).Count 'SSVC は CVSS のスコアではない。'
$judged = Get-CWRecordJudgment -Settings $settings -Sources ([ordered]@{ NVD = [ordered]@{ Content = $page.Records['CVE-2026-0002'] } })
Assert-CWTrue (-not $judged.Critical -and -not $judged.High) 'SSVC だけの CVE は重大ではない。'
$judged = Get-CWRecordJudgment -Settings $settings -Sources ([ordered]@{ NVD = [ordered]@{ Content = $one } })
Assert-CWTrue ($judged.Critical -and $judged.Relations['RHEL'].Value -ceq 'Affected') 'ページのスコアで重大になり、影響を受ける RHEL の CPE で関係する。'
Assert-CWTrue ($page.Records['CVE-2026-0003'].Rejected) '却下された CVE は、そう示す。'
$saved = ConvertFrom-CWJson -Text (ConvertTo-CWJson $page.Records)
Assert-CWEqual (Get-ScoreText $one) (Get-ScoreText $saved['CVE-2026-0001']) '観測は、JSON を通してもスコアを保つ。'

# 2. 形の違う NVD の応答は、スコアを落とさずに、取得元を失敗にする。
$unknown = [ordered]@{ id = 'CVE-2026-0004'; published = '2026-12-07T00:00:00.000'; vulnStatus = 'Received'; descriptions = $described; metrics = [ordered]@{ cvssMetricV50 = @((New-Metric 'x' 'Primary' '5.0' 9.9)) } }
Assert-ReadFails { ConvertFrom-CWNvdPage -Text (New-NvdPage @($unknown)) } '知らない CVSS の項目があります: cvssMetricV50' '知らない CVSS の項目は失敗にする。'
$badScore = [ordered]@{ id = 'CVE-2026-0005'; published = '2026-12-07T00:00:00.000'; vulnStatus = 'Received'; descriptions = $described; metrics = [ordered]@{ cvssMetricV31 = @((New-Metric 'x' 'Primary' '3.1' 'high')) } }
Assert-ReadFails { ConvertFrom-CWNvdPage -Text (New-NvdPage @($badScore)) } 'NVD の CVE-2026-0005: cvssMetricV31 baseScore: CVSS の基本スコアではありません: high' '数でないスコアは失敗にする。'
Assert-ReadFails { ConvertFrom-CWNvdPage -Text (New-NvdPage @($ssvcOnly, $ssvcOnly)) } 'NVD が、1ページに CVE-2026-0002 を2回返しました。' '1ページに同じ CVE が2回あれば失敗にする。'
Assert-ReadFails { ConvertFrom-CWNvdPage -Text '{"startIndex":0,"vulnerabilities":[]}' } 'NVD の応答: totalResults がありません。' '総数の無いページは失敗にする。'
Assert-ReadFails { ConvertFrom-CWNvdPage -Text '{"totalResults":0,"vulnerabilities":[]}' } 'NVD の応答: startIndex がありません。' '位置の無いページは失敗にする。'
Assert-ReadFails { ConvertFrom-CWNvdPage -Text '{"startIndex":0,"totalResults":5}' } 'NVD の応答: vulnerabilities がありません。' '一覧の無いページは失敗にする。'
Assert-ReadFails { ConvertFrom-CWNvdPage -Text '{"startIndex":0,"totalResults":5,"vulnerabilities":null}' } 'NVD の応答: vulnerabilities が null です。' '一覧が null のページは失敗にする。'
Assert-CWEqual 0 @((ConvertFrom-CWNvdPage -Text '{"startIndex":0,"totalResults":0,"vulnerabilities":[]}').Records.Keys).Count '空のページは空として読む。'

# 2a. 項目が無い、null、空を、NVD のスキーマのとおりに項目ごとに確かめる。省略できるものは
# 「記載なし」（$null）、必須のものは失敗、null はいつも失敗。空の一覧は、スキーマが件数を
# 求めない限り事実として読む。
$rhelCpe = 'cpe:2.3:o:redhat:enterprise_linux:9.0:*:*:*:*:*:*:*'
function New-Cve([string]$Status = 'Analyzed') {
    return [ordered]@{
        id = 'CVE-2026-0040'; published = '2026-12-07T00:00:00.000'; vulnStatus = $Status; descriptions = @([ordered]@{ lang = 'en'; value = 'A flaw.' })
        metrics = [ordered]@{ cvssMetricV31 = @((New-Metric 'nvd@nist.gov' 'Primary' '3.1' 9.8)); cvssMetricV2 = @((New-Metric 'nvd@nist.gov' 'Primary' '2.0' 7.5)) }
        configurations = @([ordered]@{ nodes = @([ordered]@{ operator = 'OR'; negate = $false; cpeMatch = @([ordered]@{ vulnerable = $true; criteria = $rhelCpe; versionEndExcluding = '9.6'; matchCriteriaId = '0' }) }) })
    }
}
function Read-Cve([scriptblock]$Change) {
    $cve = New-Cve
    & $Change $cve
    return (ConvertFrom-CWNvdPage -Text (New-NvdPage @($cve))).Records['CVE-2026-0040']
}
$where = 'NVD の CVE-2026-0040: '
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
    @({ param($c) $c.configurations = $null }, ($where + 'configurations が null です。')),
    @({ param($c) $c.configurations[0].Remove('nodes') }, ($where + 'configurations の項目: nodes がありません。')),
    @({ param($c) $c.configurations[0].nodes = $null }, ($where + 'configurations の項目: nodes が null です。')),
    @({ param($c) $c.configurations[0].nodes[0].Remove('cpeMatch') }, ($where + 'nodes の項目: cpeMatch がありません。')),
    @({ param($c) $c.configurations[0].nodes[0].cpeMatch = $null }, ($where + 'nodes の項目: cpeMatch が null です。')),
    @({ param($c) $c.configurations[0].nodes[0].cpeMatch[0].Remove('vulnerable') }, ($where + 'cpeMatch の項目: vulnerable がありません。')),
    @({ param($c) $c.configurations[0].nodes[0].cpeMatch[0].criteria = $null }, ($where + 'cpeMatch の項目: criteria が null です。')),
    @({ param($c) $c.configurations[0].nodes[0].cpeMatch[0].versionEndExcluding = $null }, ($where + 'cpeMatch の項目: versionEndExcluding が null です。'))
)
foreach ($case in $failures) { Assert-ReadFails { [void](Read-Cve $case[0]) } $case[1] ('NVD の失敗: ' + $case[1]) }
$read = Read-Cve { param($c) }
Assert-CWEqual ('NVD 2.0 7.5 | NVD 3.1 9.8|' + $rhelCpe + ' < 9.6') ((Get-ScoreText $read) + '|' + $read.Rows[0].Name + ' ' + $read.Rows[0].Scope) 'すべてそろった CVE は読める。'
$read = Read-Cve { param($c) $c.Remove('metrics') }
Assert-CWTrue ($null -eq $read.Scores -and @($read.Rows).Count -eq 1) 'metrics が無ければ、応答はスコアについて何も記載していない。'
$read = Read-Cve { param($c) $c.metrics = [ordered]@{} }
Assert-CWTrue ($null -ne $read.Scores -and @($read.Scores).Count -eq 0) '空の metrics は、CVE にスコアが無いことを示す。'
$read = Read-Cve { param($c) $c.metrics.Remove('cvssMetricV31') }
Assert-CWEqual 'NVD 2.0 7.5' (Get-ScoreText $read) '項目の無い版はスコアが無く、ほかの版は残る。'
$read = Read-Cve { param($c) $c.metrics.cvssMetricV31 = @() }
Assert-CWEqual 'NVD 2.0 7.5' (Get-ScoreText $read) '空の版の一覧には、スコアが無い。'
$read = Read-Cve { param($c) $c.Remove('configurations') }
Assert-CWTrue ($null -eq $read.Rows -and @($read.Scores).Count -eq 2) 'configurations が無ければ、応答は製品について何も記載していない。'
$read = Read-Cve { param($c) $c.configurations = @() }
Assert-CWTrue ($null -ne $read.Rows -and @($read.Rows).Count -eq 0) '空の configurations は、製品が無いことを示す。'
$read = Read-Cve { param($c) $c.configurations[0].nodes = @() }
Assert-CWTrue ($null -ne $read.Rows -and @($read.Rows).Count -eq 0) 'nodes は空でもよい: スキーマに件数の下限が無い。'
$read = Read-Cve { param($c) $c.configurations[0].nodes[0].cpeMatch = @() }
Assert-CWTrue ($null -ne $read.Rows -and @($read.Rows).Count -eq 0) 'cpeMatch は空でもよい: スキーマに件数の下限が無い。'
$read = Read-Cve { param($c) $c.Remove('vulnStatus') }
Assert-CWTrue (-not $read.Rejected) 'vulnStatus は省略できる。'

# 2b. 応答に記載の無いことでは、何も終わらず、訂正もされない。判定は、その取得元の前の
# スコアと行、行が記載された回を保つ。明示した空の一覧は事実なので、終わりや訂正になる。
function New-NvdObserved([object[]]$Cves) {
    $observed = [ordered]@{}
    foreach ($source in @('RedHat', 'AmazonLinux2023', 'OracleMySQL', 'CISAKEV')) { $observed[$source] = [ordered]@{ Complete = $true; Records = [ordered]@{} } }
    $observed['NVD'] = [ordered]@{ Complete = $true; Records = (ConvertFrom-CWNvdPage -Text (New-NvdPage $Cves)).Records }
    return $observed
}
$first = Invoke-CWJudge -Previous (New-CWJudgeState) -Observed (New-NvdObserved @((New-Cve))) -Settings $settings -RunId $day1
$state = ConvertFrom-CWJson -Text (ConvertTo-CWJson $first.State)
$deferred = New-Cve 'Deferred'
$deferred.Remove('configurations')
$deferred.Remove('metrics')
$next = Invoke-CWJudge -Previous $state -Observed (New-NvdObserved @($deferred)) -Settings $settings -RunId $day2
$judged = Get-CWRecordJudgment -Sources $next.State.Records['CVE-2026-0040']['Sources'] -Settings $settings
Assert-CWEqual ('0|True|Affected|' + $day1 + '|' + $rhelCpe) ([string]@($next.Events).Count + '|' + $judged.Critical + '|' + $judged.Relations['RHEL'].Value + '|' + $judged.Relations['RHEL'].Checked + '|' + $judged.Relations['RHEL'].Rows[0].Name) 'configurations も metrics も無い Deferred の CVE は、関係と、それが記載された日と、スコアを保つ。何も知らせない。'
Assert-CWEqual $day2 $next.State.Records['CVE-2026-0040']['Sources']['NVD']['LastChecked'] 'その回も、取得元は記録を返した。'
$again = Invoke-CWJudge -Previous (ConvertFrom-CWJson -Text (ConvertTo-CWJson $next.State)) -Observed (New-NvdObserved @($deferred)) -Settings $settings -RunId '20261210T010000000Z'
Assert-CWEqual ('0|' + $day1) ([string]@($again.Events).Count + '|' + $again.State.Records['CVE-2026-0040']['Sources']['NVD']['RowsChecked']) '保存した状態を通して、回を重ねても保たれる。'
$none = New-Cve
$none.configurations = @()
$next = Invoke-CWJudge -Previous $state -Observed (New-NvdObserved @($none)) -Settings $settings -RunId $day2
Assert-CWEqual 'Changed Corrected' (@($next.Events | ForEach-Object { [string]$_.Kind + ' ' + (@($_.Reasons | ForEach-Object { $_.Name }) -join '+') }) -join ',') '明示した空の configurations は行を取り除く: 訂正。'
$unscored = New-Cve
$unscored.metrics = [ordered]@{}
$next = Invoke-CWJudge -Previous $state -Observed (New-NvdObserved @($unscored)) -Settings $settings -RunId $day2
Assert-CWEqual ('Ended CVE-2026-0040|' + $script:CWReasonLabels['Ended'] + '  CVE-2026-0040') ((@($next.Events | ForEach-Object { [string]$_.Kind + ' ' + $_.Key }) -join ',') + '|' + (Get-Headlines $next.Events)) '明示した空のスコアで終わり、メッセージもそう示す。'

Confirm-SourceRules 'src\sources\Nvd.ps1'

Write-Output ('合格 Test-Nvd（PowerShell ' + $PSVersionTable.PSVersion + '）')
