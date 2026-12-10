#Requires -Version 5.1
# 観測（docs/design.md 7.1）: NVD、CISA KEV、Red Hat の一覧の応答が、判定が読む観測になる。
# 形の違う応答は例外を投げる。失敗は、狙った項目で起きたかまで確かめ、ほかの項目が無い
# ことで合格にならないようにする。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $PSScriptRoot 'SourceRules.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Store.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Settings.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Judge.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Messages.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Observations.ps1')

$settings = (Read-CWSettings -DataDirectory (New-CWTestFolder 'observations-settings')).Settings
$tokyo = [TimeZoneInfo]::FindSystemTimeZoneById('Tokyo Standard Time')

function Assert-ReadFails {
    # 読み取りが例外を投げ、その理由が、その場合に狙ったものであること。
    param([Parameter(Mandatory = $true)][scriptblock]$Script, [Parameter(Mandatory = $true)][string]$Expected, [Parameter(Mandatory = $true)][string]$Message)
    $caught = Assert-CWThrows $Script $Message
    if (-not $caught.Message.Contains($Expected)) { throw ('失敗（ほかの理由で例外が起きた: ' + $caught.Message + '）: ' + $Message) }
}

function Get-Headlines {
    # 出来事ごとの Teams のメッセージの1行目。送るときのとおりに読む。
    param([AllowEmptyCollection()][object[]]$Events = @())
    $lines = New-Object 'Collections.Generic.List[string]'
    foreach ($event in $Events) {
        $card = (ConvertFrom-CWJson -Text (New-CWEventMessage -Event $event -Settings $settings -Zone $tokyo).Text)['attachments'][0]['content']
        $lines.Add([string]$card['body'][0]['inlines'][0]['text'])
    }
    return ($lines.ToArray() -join ',')
}

# スコアは (10.0) のように式で渡す。Windows PowerShell は、コマンドの引数に書いた数を、
# JSON に入れられない包みに入れて保つため。
function New-Metric([string]$Source, [string]$Type, [string]$Version, $Score) {
    return [ordered]@{ source = $Source; type = $Type; cvssData = [ordered]@{ version = $Version; vectorString = 'x'; baseScore = $Score } }
}

function New-NvdPage {
    param([object[]]$Cves, [int]$Total = -1)
    if ($Total -lt 0) { $Total = $Cves.Count }
    $items = New-Object 'Collections.Generic.List[object]'
    foreach ($cve in $Cves) { $items.Add([ordered]@{ cve = $cve }) }
    return ConvertTo-CWJson ([ordered]@{ resultsPerPage = $Cves.Count; startIndex = 0; totalResults = $Total; format = 'NVD_CVE'; version = '2.0'; vulnerabilities = $items.ToArray() })
}

function Get-ScoreText($Observation) {
    $parts = New-Object 'Collections.Generic.List[string]'
    foreach ($score in $Observation.Scores) { $parts.Add($score.Scorer + ' ' + $score.Version + ' ' + ([decimal]$score.Score).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture)) }
    return ($parts.ToArray() -join ' | ')
}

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
$rows = New-Object 'Collections.Generic.List[string]'
foreach ($row in $one.Rows) { $rows.Add($row.Name + ' [' + [string]$row.Scope + '] ' + $row.Status) }
Assert-CWEqual 'cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:* [>= 2.4.0, < 2.4.63] Affected|cpe:2.3:o:redhat:enterprise_linux:8.0:*:*:*:*:*:*:* [] Affected' ($rows.ToArray() -join '|') '影響を受ける CPE を、版付きで1回ずつ。動く環境は行にしない。'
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
$day1 = '20261208T010000000Z'
$day2 = '20261209T010000000Z'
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

# 3. CISA KEV: 追加された日、説明文、行としての製品。
$kev = ConvertTo-CWJson ([ordered]@{ catalogVersion = '2026.12.08'; count = 2; vulnerabilities = @(
            [ordered]@{ cveID = 'CVE-2026-0010'; vendorProject = 'Red Hat'; product = 'Enterprise Linux'; dateAdded = '2026-12-08'; shortDescription = 'A KEV flaw.' }
            [ordered]@{ cveID = 'CVE-2026-0011'; vendorProject = 'Microsoft'; product = 'Windows'; dateAdded = '2026-12-01'; shortDescription = 'Another.' }
        ) })
$listed = ConvertFrom-CWKevCatalog -Text $kev
$entry = $listed['CVE-2026-0010']
Assert-CWEqual '2026-12-08|A KEV flaw.|Red Hat Enterprise Linux Affected' ($entry.KevAdded + '|' + $entry.Description + '|' + $entry.Rows[0].Name + ' ' + $entry.Rows[0].Status) 'KEV の項目。'
$judged = Get-CWRecordJudgment -Settings $settings -Sources ([ordered]@{ CISAKEV = [ordered]@{ Content = $entry } })
Assert-CWTrue ($judged.Critical -and $judged.Relations['RHEL'].Value -ceq 'Affected') 'KEV で重大になり、その製品で関係する。'
Assert-ReadFails { ConvertFrom-CWKevCatalog -Text ($kev.Replace('"count":2', '"count":3')) } 'CISA KEV のカタログは 3 件と書いているのに、2 件あります。' '欠けたカタログは失敗にする。'
Assert-ReadFails { ConvertFrom-CWKevCatalog -Text ($kev.Replace('"count":2,', '')) } 'CISA KEV のカタログ: count がありません。' '件数の無いカタログは失敗にする。'
foreach ($field in @('cveID', 'dateAdded', 'vendorProject', 'product', 'shortDescription')) {
    $value = ConvertFrom-CWJson -Text $kev
    [void]$value['vulnerabilities'][0].Remove($field)
    $expected = 'CISA KEV の CVE-2026-0010: ' + $field + ' がありません。'
    if ($field -ceq 'cveID') { $expected = 'CISA KEV の項目: cveID がありません。' }
    Assert-ReadFails { ConvertFrom-CWKevCatalog -Text (ConvertTo-CWJson $value) } $expected ('必須の項目が無い KEV の項目は失敗する: ' + $field)
    $value['vulnerabilities'][0][$field] = $null
    Assert-ReadFails { ConvertFrom-CWKevCatalog -Text (ConvertTo-CWJson $value) } ($expected.Replace(' がありません。', ' が null です。')) ('null の項目がある KEV の項目は失敗する: ' + $field)
}

# 3a. 一覧の無いカタログは失敗にするので、前の掲載が保たれ、何も終わらない。明示した空の
# カタログは読み、KEV だけで知っていた記録が終わる。
function New-KevObserved([string]$Text) {
    # 収集が判定に渡すもの: ほかの取得元は何も無く読めたとし、KEV は読めたか、読み取りが
    # 例外を投げたら失敗とする。
    $observed = [ordered]@{}
    foreach ($source in @('NVD', 'RedHat', 'AmazonLinux2023', 'OracleMySQL')) { $observed[$source] = [ordered]@{ Complete = $true; Records = [ordered]@{} } }
    try { $observed['CISAKEV'] = [ordered]@{ Complete = $true; Records = (ConvertFrom-CWKevCatalog -Text $Text) } }
    catch { $observed['CISAKEV'] = [ordered]@{ Complete = $false; Records = [ordered]@{} } }
    return $observed
}
$one = ConvertTo-CWJson ([ordered]@{ count = 1; vulnerabilities = @([ordered]@{ cveID = 'CVE-2026-0030'; vendorProject = 'Microsoft'; product = 'Windows'; dateAdded = '2026-12-01'; shortDescription = 'Listed.' }) })
$first = Invoke-CWJudge -Previous (New-CWJudgeState) -Observed (New-KevObserved $one) -Settings $settings -RunId '20261208T010000000Z'
$state = ConvertFrom-CWJson -Text (ConvertTo-CWJson $first.State)
Assert-CWEqual 'CVE-2026-0030' (@($first.Start.Items | ForEach-Object { $_.Key }) -join ',') '壊れたカタログの前は、KEV だけで重大な記録がある。'
foreach ($broken in @(@('{"count":0}', 'がありません。'), @('{"count":0,"vulnerabilities":null}', 'が null です。'))) {
    Assert-ReadFails { ConvertFrom-CWKevCatalog -Text $broken[0] } ('CISA KEV のカタログ: vulnerabilities ' + $broken[1]) ('一覧の無いカタログは、一覧が原因で失敗する: ' + $broken[0])
    $next = Invoke-CWJudge -Previous $state -Observed (New-KevObserved $broken[0]) -Settings $settings -RunId '20261209T010000000Z'
    Assert-CWEqual 0 @($next.Events).Count ('カタログに一覧が無くても、何も終わらない: ' + $broken[0])
    Assert-CWTrue ($null -eq (New-CWRunToast -Events @($next.Events) -Start $next.Start)) ('記録についての Teams のメッセージも Windows 通知も無い: ' + $broken[0])
    $judged = Get-CWRecordJudgment -Sources $next.State.Records['CVE-2026-0030']['Sources'] -Settings $settings
    Assert-CWEqual ('2026-12-01|True|20261208T010000000Z') ([string]$judged.KevAdded + '|' + $judged.Critical + '|' + $next.State.Records['CVE-2026-0030']['Sources']['CISAKEV']['LastChecked']) ('前の掲載が、読んだ日のまま保たれる: ' + $broken[0])
}
$empty = '{"count":0,"vulnerabilities":[]}'
Assert-CWEqual 0 @((ConvertFrom-CWKevCatalog -Text $empty).Keys).Count '明示した空のカタログは読める。'
$next = Invoke-CWJudge -Previous $state -Observed (New-KevObserved $empty) -Settings $settings -RunId '20261209T010000000Z'
Assert-CWEqual 'Ended CVE-2026-0030' (@($next.Events | ForEach-Object { [string]$_.Kind + ' ' + $_.Key }) -join ',') '明示した空のカタログは、KEV だけが載せていたものを終える。'
Assert-CWEqual ($script:CWReasonLabels['Ended'] + '  CVE-2026-0030') (Get-Headlines $next.Events) 'Teams のメッセージは、終わったことを示す。'
$toast = New-CWRunToast -Events @($next.Events) -Start $next.Start
Assert-CWTrue ($toast.Title.Contains(' 1') -and $toast.Lines[0].StartsWith('CVE-2026-0030 ' + $script:CWReasonLabels['Ended'])) 'Windows 通知も、そう示す。'

# 4. Red Hat: JSON の文字列に入った一覧、ページの終わり、1件のページ。
$list = @(
    [ordered]@{ CVE = 'CVE-2026-0020'; severity = 'critical'; public_date = '2026-12-07T12:35:36Z'; bugzilla_description = 'pkg: a flaw'; cvss_score = $null; cvss3_scoring_vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'; cvss3_score = '9.8'; affected_packages = @(); package_state = $null }
    [ordered]@{ CVE = 'CVE-2026-0021'; severity = 'important'; public_date = '2026-12-06T00:00:00Z'; bugzilla_description = 'pkg: another'; cvss_score = '9.3'; cvss3_scoring_vector = $null; cvss3_score = $null; affected_packages = @(); package_state = $null }
)
$encoded = ConvertTo-CWJson (ConvertTo-CWJson $list)
Assert-CWTrue ($encoded.StartsWith('"[')) 'テストは、Red Hat と同じく、一覧を JSON の文字列で渡す。'
$result = ConvertFrom-CWRedHatListPage -Text $encoded
$first = $result.Records['CVE-2026-0020']
$second = $result.Records['CVE-2026-0021']
Assert-CWEqual 'False|Red Hat Critical|Red Hat 3.1 9.8|Red Hat Important|Red Hat 2.0 9.3|pkg: a flaw|True' ([string]$result.End + '|' + $first.Ratings[0].Rater + ' ' + $first.Ratings[0].Level + '|' + (Get-ScoreText $first) + '|' + $second.Ratings[0].Rater + ' ' + $second.Ratings[0].Level + '|' + (Get-ScoreText $second) + '|' + $first.Description + '|' + ($null -eq $first.Rows)) '深刻度とスコアは一覧から読む。一覧は製品について何も記載していない。'
Assert-CWEqual 'True|0' ([string](ConvertFrom-CWRedHatListPage -Text '"[]"').End + '|' + @((ConvertFrom-CWRedHatListPage -Text '"[]"').Records.Keys).Count) '空の一覧でページが終わる。'
Assert-CWEqual 'False|CVE-2026-0020' ([string](ConvertFrom-CWRedHatListPage -Text (ConvertTo-CWJson (ConvertTo-CWJson @($list[0])))).End + '|' + (@((ConvertFrom-CWRedHatListPage -Text (ConvertTo-CWJson (ConvertTo-CWJson @($list[0])))).Records.Keys) -join ',')) '1件のページは、1件の一覧になる。'
Assert-CWEqual 2 @((ConvertFrom-CWRedHatListPage -Text (ConvertTo-CWJson $list)).Records.Keys).Count '文字列に入っていない一覧も読める。'
Assert-ReadFails { ConvertFrom-CWRedHatListPage -Text 'null' } 'Red Hat の CVE 一覧が null です。' 'null でページは終わらない。'
Assert-ReadFails { ConvertFrom-CWRedHatListPage -Text '"null"' } 'Red Hat の CVE 一覧が null です。' '文字列に入った null でも、ページは終わらない。'
Assert-ReadFails { ConvertFrom-CWRedHatListPage -Text '"{}"' } 'JSON の一覧ではありません: Red Hat の CVE 一覧' 'オブジェクトは一覧ではない。'

# 4a. 一覧は、Red Hat が前に CVE について記載した行（CVE ごとの照会、7.1）を消さない。
# 記録は RHEL と関係したままで、何も知らせない。
$queried = New-CWObservation
$queried.Ratings = @([ordered]@{ Rater = 'Red Hat'; Level = 'Critical' })
$queried.Scores = @([ordered]@{ Scorer = 'Red Hat'; Version = '3.1'; Score = [decimal]'9.8' })
$queried.Rows = @([ordered]@{ Name = 'Red Hat Enterprise Linux 9'; Scope = 'openssl'; Status = 'Affected' })
$observed = [ordered]@{}
foreach ($source in @('NVD', 'AmazonLinux2023', 'OracleMySQL', 'CISAKEV')) { $observed[$source] = [ordered]@{ Complete = $true; Records = [ordered]@{} } }
$observed['RedHat'] = [ordered]@{ Complete = $true; Records = [ordered]@{ 'CVE-2026-0020' = $queried } }
$before = Invoke-CWJudge -Previous (New-CWJudgeState) -Observed $observed -Settings $settings -RunId $day1
$observed['RedHat'] = [ordered]@{ Complete = $true; Records = (ConvertFrom-CWRedHatListPage -Text (ConvertTo-CWJson (ConvertTo-CWJson @($list[0])))).Records }
$next = Invoke-CWJudge -Previous (ConvertFrom-CWJson -Text (ConvertTo-CWJson $before.State)) -Observed $observed -Settings $settings -RunId $day2
$judged = Get-CWRecordJudgment -Sources $next.State.Records['CVE-2026-0020']['Sources'] -Settings $settings
Assert-CWEqual ('0|Affected|' + $day1 + '|Red Hat 3.1 9.8') ([string]@($next.Events).Count + '|' + $judged.Relations['RHEL'].Value + '|' + $judged.Relations['RHEL'].Checked + '|' + (Get-ScoreText $next.State.Records['CVE-2026-0020']['Sources']['RedHat']['Content'])) '一覧は、記載された行とその日を保ち、自分のスコアを加える。'

Assert-CWEqual '' ((Get-CWRuleViolations -Path (Join-Path $script:CWRepositoryRoot 'src\Observations.ps1')) -join [Environment]::NewLine) '読み取りの部品は、ソースの規則を守る。'

Write-Output ('合格 Test-Observations（PowerShell ' + $PSVersionTable.PSVersion + '）')
