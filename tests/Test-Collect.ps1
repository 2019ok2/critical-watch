# 収集（docs/design.md 7.1、7.2、8章）を、偽の取得元と固定した時計で、1回ずつ日を進めて確かめる
# （R8）。確かめるのは、利用者に届くもの（保存したメッセージ）、次の回に残るもの（続きの位置、
# 照会の順、続いている問題）、保存した記録から組み立て直した状態が同じになること（R3）。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'SourceTests.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Http.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Collect.ps1')

# ---- 偽の取得元: 取得元ごとに、今の中身を持つ。URL を受けて、実際の応答と同じ形の文を返す。 ----
function New-NvdCve {
    param([string]$Id, $Score, [string]$Published = '2026-12-01T00:00:00.000', [string[]]$Cpes = @())
    $cve = [ordered]@{ id = $Id; published = $Published; vulnStatus = 'Analyzed'; descriptions = @([ordered]@{ lang = 'en'; value = ('A flaw in ' + $Id) }) }
    if ($null -ne $Score) { $cve.metrics = [ordered]@{ cvssMetricV31 = @([ordered]@{ source = 'nvd@nist.gov'; type = 'Primary'; cvssData = [ordered]@{ version = '3.1'; vectorString = 'x'; baseScore = [decimal]$Score } }) } }
    if ($Cpes.Count -gt 0) {
        $matches = [Collections.Generic.List[object]]::new()
        foreach ($cpe in $Cpes) { $matches.Add([ordered]@{ vulnerable = $true; criteria = $cpe; matchCriteriaId = 'x' }) }
        $cve.configurations = @([ordered]@{ nodes = @([ordered]@{ operator = 'OR'; negate = $false; cpeMatch = $matches.ToArray() }) })
    }
    return $cve
}
function New-KevEntry([string]$Id, [string]$Vendor, [string]$Product, [string]$Added) {
    return [ordered]@{ cveID = $Id; vendorProject = $Vendor; product = $Product; dateAdded = $Added; shortDescription = ($Id + ' is exploited.') }
}
function New-RedHatListItem([string]$Id, [string]$Severity, [string]$Score) {
    return [ordered]@{ CVE = $Id; severity = $Severity; public_date = '2026-11-20T00:00:00Z'; bugzilla_description = ('pkg: ' + $Id); cvss3_scoring_vector = 'CVSS:3.1/AV:N'; cvss3_score = $Score }
}
function New-RedHatCve {
    param([string]$Id, [string]$Severity, [string]$Score, [object[]]$Fixed = @(), [object[]]$States = @())
    return [ordered]@{
        name = $Id; threat_severity = $Severity; public_date = '2026-11-20T00:00:00Z'; bugzilla = [ordered]@{ description = ('pkg: ' + $Id) }
        cvss3 = [ordered]@{ cvss3_base_score = $Score; cvss3_scoring_vector = 'CVSS:3.1/AV:N' }; affected_release = $Fixed; package_state = $States
    }
}
function New-Vex([string]$Id) {
    return [ordered]@{
        document = [ordered]@{ category = 'csaf_vex'; csaf_version = '2.0'; title = 'a flaw'; tracking = [ordered]@{ id = $Id; status = 'final'; version = '1' } }
        product_tree = [ordered]@{ branches = @([ordered]@{ category = 'vendor'; name = 'Red Hat'; product = [ordered]@{ name = 'All currently supported Red Hat products'; product_id = 'red_hat_products' } }) }
        vulnerabilities = @([ordered]@{ cve = $Id; product_status = [ordered]@{ known_not_affected = @('red_hat_products') } })
    }
}
function New-AlasRow([string]$Id, [string]$Released, [string]$Level, [string]$Package, [string[]]$Cves) {
    $links = [Collections.Generic.List[string]]::new()
    foreach ($cve in $Cves) { $links.Add("<a href='https://explore.alas.aws.amazon.com/$cve.html'>$cve</a>") }
    return "<tr id='$Id'><td>$Released</td><td>$Released</td><td><a id='$Id-link' href='AL2023/$Id.html'>$Id</a></td><td>$Level</td><td><span>$Package</span></td><td>$($links.ToArray() -join ' ')</td></tr>"
}
function New-OracleDocument([string]$Id, [string]$Cve, $Score) {
    return [ordered]@{
        document = [ordered]@{
            category = 'csaf_security_advisory'; csaf_version = '2.0'; title = 'Oracle Critical Patch Update Advisory'
            references = @([ordered]@{ url = ('https://www.oracle.com/security-alerts/' + $Id + '.html') })
            tracking = [ordered]@{ current_release_date = '2026-10-20T13:00:00-07:00'; id = ($Id + 'csaf'); initial_release_date = '2026-10-20T13:00:00-07:00'; status = 'final'; version = '1' }
        }
        product_tree = [ordered]@{ branches = @([ordered]@{ category = 'vendor'; name = 'Oracle'; branches = @(
                        [ordered]@{ category = 'product_family'; name = 'Oracle MySQL'; branches = @(
                                [ordered]@{ category = 'product_name'; name = 'MySQL Server'; branches = @([ordered]@{ category = 'product_version'; name = '8.4.0'; product = [ordered]@{ name = 'MySQL Server Version 8.4.0-8.4.12'; product_id = 'P-8478V-8.4' } }) }
                            ) }
                    ) }) }
        vulnerabilities = @([ordered]@{
                cve = $Cve; notes = @([ordered]@{ category = 'description'; text = 'Vulnerability in the MySQL Server product of Oracle MySQL.' })
                product_status = [ordered]@{ known_affected = @('P-8478V-8.4') }
                scores = @([ordered]@{ cvss_v3 = [ordered]@{ baseScore = [decimal]$Score; vectorString = 'CVSS:3.1/AV:N'; version = '3.1' }; products = @('P-8478V-8.4') })
            })
    }
}

function New-World {
    return @{
        Now = [DateTimeOffset]'2026-12-07T01:00:00Z'; Cost = 0; Requests = [Collections.Generic.List[string]]::new(); Waits = [Collections.Generic.List[double]]::new()
        Down = [Collections.Generic.List[string]]::new()
        Nvd = [Collections.Generic.List[object]]::new(); NvdPageSize = 2000
        Kev = [Collections.Generic.List[object]]::new()
        RedHatList = @{ 'severity=critical' = [Collections.Generic.List[object]]::new(); 'cvss3_score=9.0' = [Collections.Generic.List[object]]::new(); 'cvss_score=9.0' = [Collections.Generic.List[object]]::new() }
        RedHatCve = @{}; VexIndex = [Collections.Generic.List[string]]::new(); Vex = @{}
        Alas = [Collections.Generic.List[string]]::new()
        Oracle = [ordered]@{}
    }
}

function Get-FakeResponse([string]$Url, [double]$LimitSeconds) {
    # 1つの要求は Cost 秒かかる。使える秒数に収まらなければ、時間切れ（Status 0）。
    $world.Requests.Add($Url)
    if ($LimitSeconds -ge 0 -and $world.Cost -gt $LimitSeconds) { $world.Now = $world.Now.AddSeconds($LimitSeconds); return @{ Status = 0; Text = $null } }
    $world.Now = $world.Now.AddSeconds($world.Cost)
    foreach ($prefix in $world.Down) { if ($Url.StartsWith($prefix, [StringComparison]::Ordinal)) { throw ($Url + ': HTTP 503、HTTP 503、HTTP 503（偽の取得元が止まっている）') } }
    $ok = { param([string]$Text) return @{ Status = 200; Text = $Text } }
    if ($Url.StartsWith($script:CWNvdUrl + '?', [StringComparison]::Ordinal)) {
        $index = [int]([regex]::Match($Url, '&startIndex=([0-9]+)&').Groups[1].Value)
        $items = [Collections.Generic.List[object]]::new()
        for ($i = $index; $i -lt [Math]::Min($world.Nvd.Count, $index + $world.NvdPageSize); $i++) { $items.Add([ordered]@{ cve = $world.Nvd[$i] }) }
        return (& $ok (ConvertTo-CWJson ([ordered]@{ resultsPerPage = $items.Count; startIndex = $index; totalResults = $world.Nvd.Count; vulnerabilities = $items.ToArray() })))
    }
    if ($Url -ceq $script:CWKevUrl) { return (& $ok (ConvertTo-CWJson ([ordered]@{ catalogVersion = 'x'; count = $world.Kev.Count; vulnerabilities = $world.Kev.ToArray() }))) }
    if ($Url.StartsWith($script:CWRedHatListUrl + '?', [StringComparison]::Ordinal)) {
        $parts = [regex]::Match($Url, '\?(.+)&per_page=1000&page=([0-9]+)&isCompressed=false$')
        $items = @()
        if ($parts.Groups[2].Value -ceq '1') { $items = $world.RedHatList[$parts.Groups[1].Value].ToArray() }
        return (& $ok (ConvertTo-CWJson (ConvertTo-CWJson $items)))
    }
    if ($Url -ceq $script:CWRedHatVexIndexUrl) { return (& $ok (($world.VexIndex.ToArray() -join "`n") + "`n")) }
    if ($Url.StartsWith($script:CWRedHatVexUrl, [StringComparison]::Ordinal)) {
        $path = $Url.Substring($script:CWRedHatVexUrl.Length)
        if (-not $world.Vex.ContainsKey($path)) { return @{ Status = 404; Text = $null } }
        return (& $ok (ConvertTo-CWJson $world.Vex[$path]))
    }
    if ($Url.StartsWith($script:CWRedHatCveUrl, [StringComparison]::Ordinal)) {
        $cve = $Url.Substring($script:CWRedHatCveUrl.Length).Replace('.json', '')
        if (-not $world.RedHatCve.ContainsKey($cve)) { return @{ Status = 404; Text = $null } }
        return (& $ok (ConvertTo-CWJson $world.RedHatCve[$cve]))
    }
    if ($Url -ceq $script:CWAlasUrl) { return (& $ok ("<!doctype html>`n<html><body><table id='ALAStable'><thead><tr><th>x</th></tr></thead><tbody>`n" + ($world.Alas.ToArray() -join "`n") + "`n</tbody></table></body>`n</html>`n")) }
    if ($Url -ceq $script:CWOracleRssUrl) {
        $items = [Collections.Generic.List[string]]::new()
        foreach ($link in $world.Oracle.Keys) { $items.Add('<item><title>x</title><link>' + $link + '</link></item>') }
        return (& $ok ('<rss version="2.0"><channel><title>Oracle Security Alerts</title>' + ($items.ToArray() -join '') + '</channel></rss>'))
    }
    if ($world.Oracle.Contains($Url)) { return (& $ok (ConvertTo-CWJson $world.Oracle[$Url])) }
    throw ('偽の取得元に無い URL です: ' + $Url)
}

function Get-StateText($Records) {
    # 状態の記録を、キーの順に1つの文にする。組み立て直した状態と比べるため。
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($key in (Get-CWSortedKeys $Records)) { $parts.Add($key + ' ' + (ConvertTo-CWJson $Records[$key])) }
    return ($parts.ToArray() -join "`n")
}

function Get-MessageLines($Message) {
    # 保存したメッセージの、カードの行。
    $lines = [Collections.Generic.List[string]]::new()
    foreach ($block in (ConvertFrom-CWJson -Text ([string]$Message['Text']))['attachments'][0]['content']['body']) {
        if ([string]$block['type'] -ceq 'RichTextBlock') { $lines.Add([string]$block['inlines'][0]['text']) } else { $lines.Add('LINKS ' + [string]$block['text']) }
    }
    return , $lines.ToArray()
}

function Invoke-Run {
    # Day 日の 10:00（日本時間）に1回収集し、保存した収集の記録を読む。保存した記録から組み立て
    # 直した状態が、その回の後の状態と同じであることを、毎回確かめる（R3）。
    param([int]$Day, [string]$Data = $script:data)
    $world.Now = [DateTimeOffset]::new(2026, 12, $Day, 1, 0, 0, [TimeSpan]::Zero)
    $world.Requests.Clear()
    $world.Waits.Clear()
    $result = Invoke-CWCollection -DataDirectory $Data -Fetch { param($Url, $LimitSeconds) Get-FakeResponse $Url $LimitSeconds } -Clock { $world.Now } -Wait { param($Seconds) $world.Waits.Add($Seconds); $world.Now = $world.Now.AddSeconds($Seconds) } -Zone $tokyo
    $read = Read-CWJsonFile -Path $result.Path
    Assert-CWTrue $read.Ok ('収集の記録を読める: ' + $result.Path)
    $rebuilt = Read-CWHistory -DataDirectory $Data -RunId '99991231T000000000Z'
    Assert-CWEqual (Get-StateText $result.State.Records) (Get-StateText $rebuilt.State.Records) ($Day.ToString() + '日: 保存した記録から組み立て直した状態は、その回の後の状態と同じ。')
    Assert-CWEqual (ConvertTo-CWJson $result.State.Completed) (ConvertTo-CWJson $rebuilt.State.Completed) ($Day.ToString() + '日: 最後まで取れた回も、組み立て直すと同じ。')
    return [pscustomobject]@{ Result = $result; Run = $read.Value; Lines = @($read.Value['Messages'] | ForEach-Object { , (Get-MessageLines $_) }) }
}

function Get-MessageIds($Run) { return (@($Run['Messages'] | ForEach-Object { [string]$_['Id'] }) -join ',') }
function Get-RunId([int]$Day) { return ('202612{0:00}T010000000Z' -f $Day) }

$rhelCpe = 'cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*'
$world = New-World
$data = New-CWTestFolder 'collect'

# ---- 1. 初めての収集: 5つの取得元をすべて読み、既に重大なものを、監視の開始の1通にまとめる。 ----
$world.Nvd.Add((New-NvdCve 'CVE-2026-1001' 9.8))
$world.Kev.Add((New-KevEntry 'CVE-2026-2001' 'Linux' 'Kernel' '2026-12-01'))
$world.Kev.Add((New-KevEntry 'CVE-2026-2002' 'Microsoft' 'Windows' '2026-11-01'))
$world.RedHatList['severity=critical'].Add((New-RedHatListItem 'CVE-2026-3001' 'critical' '9.8'))
$world.RedHatList['cvss3_score=9.0'].Add((New-RedHatListItem 'CVE-2026-3001' 'critical' '9.8'))
$world.VexIndex.Add('2026/cve-2026-2001.json')
$world.RedHatCve['CVE-2026-2001'] = New-RedHatCve 'CVE-2026-2001' 'Important' '7.8' -Fixed @([ordered]@{ product_name = 'Red Hat Enterprise Linux 9'; advisory = 'RHSA-2026:1000'; package = 'kernel-0:5.14.0-570.el9' })
$world.Alas.Add((New-AlasRow 'ALAS2023-2026-100' '2026-12-02' 'Critical' 'kernel' @('CVE-2026-2001')))
$world.Alas.Add((New-AlasRow 'ALAS2023-2026-101' '2026-12-01' 'Medium' 'curl' @('CVE-2026-4001')))
$world.Oracle['https://www.oracle.com/docs/tech/security-alerts/cpuoct2026csaf.json'] = New-OracleDocument 'cpuoct2026' 'CVE-2026-5001' 9.8

$first = Invoke-Run 7
Assert-CWEqual 0 $first.Result.ExitCode '初めての収集は、成功で終わる。'
Assert-CWEqual (Get-RunId 7) $first.Result.RunId '実行ID は、収集を始めた時刻。'
Assert-CWEqual 0 @($first.Run['Events']).Count '初めての収集は、出来事を作らない。'
Assert-CWEqual ((Get-RunId 7) + '_start') (Get-MessageIds $first.Run) '届けるのは、監視の開始の1通だけ。'
Assert-CWEqual '監視の開始  初めての収集で重大 6件（うち KEV 2件）' $first.Lines[0][0] '重大なものを、CVE（CVE の無いものは勧告）ごとに数える。'
Assert-CWEqual '確かめた範囲: NVD は 2026-12-06 以降の変更。Red Hat は全件。ALAS は全件。Oracle は全件。CISA KEV は全件' $first.Lines[0][1] '確かめた範囲を書く。NVD は、さかのぼった日から。'
Assert-CWEqual '確かめていない範囲: NVD の 2026-12-06 より前の変更' $first.Lines[0][2] '確かめていない範囲を書く。'
Assert-CWEqual 'CVE-2026-2001  CVSS 7.8・KEV・RHEL 関係あり・Amazon Linux 関係あり' $first.Lines[0][3] 'KEV の CVE は、Red Hat への照会と ALAS の行で、製品との関係が付く。'
Assert-CWEqual 'ALAS2023-2026-100,CVE-2026-1001,CVE-2026-2001,CVE-2026-2002,CVE-2026-3001,CVE-2026-5001' ((Get-CWSortedKeys $first.Result.State.Records) -join ',') '重大な記録だけを残す。Medium の勧告と、その CVE は残さない。'
Assert-CWEqual 'True,True,True,True,True' (@('NVD', 'RedHat', 'AmazonLinux2023', 'OracleMySQL', 'CISAKEV' | ForEach-Object { [string]$first.Run['Sources'][$_]['Complete'] }) -join ',') 'すべての取得元を最後まで取れた。'
Assert-CWEqual '2026-12-06T01:00:00.000Z|2026-12-07T01:00:00.000Z' ([string]$first.Run['Sources']['NVD']['Start'] + '|' + [string]$first.Run['Sources']['NVD']['Position']) 'NVD は1日前から取り、続きの位置を、収集を始めた時刻に進める。'
Assert-CWEqual 'Found' $first.Run['QueryResults']['CVE-2026-2001'] 'KEV に載り、VEX の索引に文書がある CVE を照会した。'
Assert-CWEqual 1 $first.Run['QueryResults'].Count 'ほかの CVE は照会しない。'
Assert-CWTrue ($world.Requests -ccontains 'https://services.nvd.nist.gov/rest/json/cves/2.0?lastModStartDate=2026-12-06T01%3A00%3A00.000Z&lastModEndDate=2026-12-07T01%3A00%3A00.000Z&startIndex=0&resultsPerPage=2000') 'NVD に、変更の期間を渡す。'
$listRequests = @($world.Requests | Where-Object { $_.StartsWith($script:CWRedHatListUrl) } | ForEach-Object { $_.Substring($script:CWRedHatListUrl.Length) })
Assert-CWEqual '?severity=critical&per_page=1000&page=1&isCompressed=false ?severity=critical&per_page=1000&page=2&isCompressed=false ?cvss3_score=9.0&per_page=1000&page=1&isCompressed=false ?cvss3_score=9.0&per_page=1000&page=2&isCompressed=false ?cvss_score=9.0&per_page=1000&page=1&isCompressed=false' ($listRequests -join ' ') 'Red Hat の一覧は、3つの条件を、空のページまで読む。'
$log = Read-CWText -Path (Join-Path $data ('logs\' + (Get-RunId 7) + '.log'))
Assert-CWTrue ($log.Contains('収集を始める: ' + (Get-RunId 7)) -and $log.Contains('収集を終える。終了コード 0')) '進行ログに、始めと終わりを書く。'
Assert-CWTrue ($log.Contains('メッセージ: ' + (Get-RunId 7) + '_start')) '進行ログに、保存したメッセージの ID を書く。'

# ---- 2. 次の回: NVD の新しい重大な CVE が、1件の出来事になる。変わった記録だけを保存する。 ----
$world.Nvd.Clear()
$world.Nvd.Add((New-NvdCve 'CVE-2026-1002' 9.1 -Published '2026-12-07T12:00:00.000' -Cpes @($rhelCpe)))
$second = Invoke-Run 8
Assert-CWEqual ((Get-RunId 8) + '_CVE-2026-1002') (Get-MessageIds $second.Run) '新しい重大な CVE が、1通になる。監視の開始は重ねて届かない。'
Assert-CWEqual '新規  CVE-2026-1002' $second.Lines[0][0] '前の収集の後に公開されたので、新規。'
Assert-CWTrue ($second.Lines[0] -ccontains 'RHEL: 関係あり（影響を確認）。NVD の記載: cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*は影響あり') '通知に、関係の根拠にした行を載せる。'
Assert-CWTrue ($world.Requests[0].Contains('lastModStartDate=2026-12-07T01%3A00%3A00.000Z&lastModEndDate=2026-12-08T01%3A00%3A00.000Z')) 'NVD は、前回の続きの位置から取る。'
Assert-CWEqual 'CVE-2026-1002' (@($second.Run['Changed'].Keys) -join ',') '保存するのは、内容が変わった記録だけ。'
Assert-CWEqual 'CVE-2026-2001,CVE-2026-3001' (@($second.Run['Seen']['RedHat']) -join ',') 'その回に返された記録は、キーだけを残す。'
Assert-CWEqual 'CVE-2026-2001' (@($second.Run['SeenRows']['RedHat']) -join ',') '行の記載があったのは、照会した CVE だけ。一覧は行を持たない。'
Assert-CWEqual '2026-12-06T01:00:00.000Z' $second.Run['Since']['NVD'] '監視を始めたときに取った範囲の始めを、持ち続ける。'

# ---- 3. 何も変わらない回: 出来事もメッセージも無く、変わった記録も無い。 ----
$world.Nvd.Clear()
$third = Invoke-Run 9
Assert-CWEqual '0|0|0|0' ([string]$third.Result.ExitCode + '|' + @($third.Run['Events']).Count + '|' + @($third.Run['Messages']).Count + '|' + $third.Run['Changed'].Count) '変化の無い回は、何も知らせず、変わった記録も無い。'
Assert-CWEqual (Get-RunId 9) $third.Result.State.Records['CVE-2026-5001']['Sources']['OracleMySQL']['LastChecked'] '変わらなくても、最後に確かめた回は進む。'

# ---- 4. 取得元の失敗: その取得元の記録は条件から外れず、ほかの取得元の出来事は届く。 ----
$world.Down.Add($script:CWOracleRssUrl)
$world.Nvd.Add((New-NvdCve 'CVE-2026-1003' 10.0 -Published '2026-12-09T12:00:00.000'))
$fourth = Invoke-Run 10
Assert-CWEqual 2 $fourth.Result.ExitCode '取得元の失敗は、終了コード 2。'
Assert-CWEqual ((Get-RunId 10) + '_CVE-2026-1003,' + (Get-RunId 10) + '_source-failed-OracleMySQL_raised') (Get-MessageIds $fourth.Run) 'ほかの取得元の出来事と、取得元の失敗の発生が届く。'
Assert-CWEqual '発生  取得元の失敗: Oracle' $fourth.Lines[1][0] '失敗した取得元が分かる。'
Assert-CWEqual 'この間、Oracle の範囲は確かめていない。0件という意味ではない' $fourth.Lines[1][2] '確かめていないことが分かる。'
Assert-CWEqual 'False' ([string]$fourth.Run['Sources']['OracleMySQL']['Complete']) 'Oracle は「取得できず」。'
Assert-CWEqual (Get-RunId 9) $fourth.Result.State.Records['CVE-2026-5001']['Sources']['OracleMySQL']['LastChecked'] 'Oracle の記録は残り、最後に確かめた回は前のまま。'
Assert-CWEqual (Get-RunId 9) $fourth.Run['Completed']['OracleMySQL'] 'Oracle を最後まで取れた最後の回は、前のまま。'
# 失敗が続いても、繰り返し知らせない。直ったら、復旧を1回知らせる。
$fifth = Invoke-Run 11
Assert-CWEqual '2|' ([string]$fifth.Result.ExitCode + '|' + (Get-MessageIds $fifth.Run)) '失敗が続く間は、繰り返し知らせない。'
Assert-CWEqual (Get-RunId 10) $fifth.Run['Problems'][0]['Since'] '続いている問題と、始まった回を持ち続ける。'
$world.Down.Clear()
$sixth = Invoke-Run 12
Assert-CWEqual ('0|' + (Get-RunId 12) + '_source-failed-OracleMySQL_resolved') ([string]$sixth.Result.ExitCode + '|' + (Get-MessageIds $sixth.Run)) '取得できたら、復旧を1回知らせる。'
Assert-CWEqual '2026-12-12 10:00 に取得できた。止まっていた期間は 2026-12-10 10:00〜10:00' $sixth.Lines[0][1] '止まっていた期間が分かる。'

# ---- 5. NVD: 失敗した回は続きの位置を進めない。次の回は、同じ位置からページを最後まで読む。 ----
$world.Down.Add($script:CWNvdUrl)
$failed = Invoke-Run 13
Assert-CWEqual '2026-12-12T01:00:00.000Z' $failed.Run['Sources']['NVD']['Position'] 'NVD を取れなかった回は、続きの位置を進めない。'
$world.Down.Clear()
$world.Nvd.Clear()
$world.NvdPageSize = 2
foreach ($id in @('CVE-2026-1010', 'CVE-2026-1011', 'CVE-2026-1012')) { $world.Nvd.Add((New-NvdCve $id 9.0 -Published '2026-12-13T12:00:00.000')) }
$paged = Invoke-Run 14
$nvdRequests = @($world.Requests | Where-Object { $_.StartsWith($script:CWNvdUrl) })
Assert-CWEqual 2 $nvdRequests.Count '3件を、2件ずつの2ページで読む。'
Assert-CWTrue ($nvdRequests[0].Contains('lastModStartDate=2026-12-12T01%3A00%3A00.000Z&lastModEndDate=2026-12-14T01%3A00%3A00.000Z&startIndex=0') -and $nvdRequests[1].Contains('&startIndex=2&')) '取れなかった回の分も含めて、前の続きの位置から取る。'
Assert-CWEqual '6.5' ($world.Waits -join ',') 'NVD への要求の間は、6.5秒空ける。'
Assert-CWEqual 3 @($paged.Run['Events']).Count '2ページ目の CVE も出来事になる。'
Assert-CWEqual ((Get-RunId 14) + '_source-failed-NVD_resolved') ([string]$paged.Run['Messages'][3]['Id']) 'NVD の復旧も届く。'
$world.Nvd.Clear()
$world.NvdPageSize = 2000

# ---- 6. Red Hat の一覧から CVE が消える: 照会で今の値を確かめるまでは、問題のまま。 ----
$world.RedHatList['severity=critical'].Clear()
$world.RedHatList['cvss3_score=9.0'].Clear()
$world.Down.Add((Get-CWRedHatCveUrl -Cve 'CVE-2026-3001'))
$gone = Invoke-Run 15
Assert-CWEqual 'Failed' $gone.Run['QueryResults']['CVE-2026-3001'] '一覧から消えた CVE を照会し、失敗した。'
Assert-CWEqual ((Get-RunId 15) + '_source-failed-RedHat_raised') (Get-MessageIds $gone.Run) '照会の失敗は、取得元の失敗として届く。条件から外れたとは届かない。'
Assert-CWTrue ($gone.Lines[0][1].Contains('CVE-2026-3001 の照会')) 'どの照会が失敗したかが分かる。'
Assert-CWEqual 'True' ([string]$gone.Run['Sources']['RedHat']['Complete']) '一覧を最後まで取れていれば、Red Hat の一覧の観測は使う。'
# 照会で記録が無い（404）: 条件から外れたとはしない。
$world.Down.Clear()
$none = Invoke-Run 16
Assert-CWEqual ('NotFound|' + (Get-RunId 16) + '_source-failed-RedHat_resolved') ([string]$none.Run['QueryResults']['CVE-2026-3001'] + '|' + (Get-MessageIds $none.Run)) '記録を取れなくても、条件から外れたとはしない。照会の失敗は直った。'
# 照会で、Red Hat が格下げしたと分かる: 重大の条件から外れたとして届く。
$world.RedHatCve['CVE-2026-3001'] = New-RedHatCve 'CVE-2026-3001' 'Moderate' '5.0'
$lowered = Invoke-Run 17
Assert-CWEqual ((Get-RunId 17) + '_CVE-2026-3001') (Get-MessageIds $lowered.Run) '格下げが、1件の出来事として届く。'
Assert-CWEqual 'Ended' $lowered.Run['Events'][0]['Kind'] '重大の条件から外れた。'
Assert-CWEqual ((Get-RunId 16) + ',' + (Get-RunId 17)) ([string]$none.Run['Queries']['CVE-2026-3001']['Tried'] + ',' + [string]$lowered.Run['Queries']['CVE-2026-3001']['Tried']) '照会を最後に試行した回を残す。'

# ---- 7. KEV に載った CVE を Red Hat が扱っていない（404）: VEX 文書の範囲だけを示す。 ----
$world.Kev.Add((New-KevEntry 'CVE-2026-2003' 'Drupal' 'Drupal Core' '2026-12-17'))
$world.VexIndex.Add('2026/cve-2026-2003.json')
$world.Vex['2026/cve-2026-2003.json'] = New-Vex 'CVE-2026-2003'
$vex = Invoke-Run 18
Assert-CWEqual ((Get-RunId 18) + '_CVE-2026-2003') (Get-MessageIds $vex.Run) 'KEV の重大案件として、初報が届く。'
Assert-CWEqual 'NotFound' $vex.Run['QueryResults']['CVE-2026-2003'] '照会の結果は、記録なし。'
Assert-CWTrue ($vex.Lines[0] -ccontains 'RHEL: 監視製品との関係を示す記載なし（記載: All currently supported Red Hat products ほか1件）') 'Red Hat が明示した範囲を示し、RHEL の影響なしには広げない。'
Assert-CWTrue ($null -eq $vex.Result.State.Records['CVE-2026-2003']['Sources']['RedHat']['Content']['Scores']) 'VEX 文書からは、行だけを読む。'

# ---- 8. Red Hat が知らない状態名を返す: 元の値を残し、取得元の警告として知らせる。 ----
$world.RedHatCve['CVE-2026-2001'] = New-RedHatCve 'CVE-2026-2001' 'Important' '7.8' -States @([ordered]@{ product_name = 'Red Hat Enterprise Linux 9'; fix_state = 'Deferred to vendor'; package_name = 'kernel' })
$warned = Invoke-Run 19
Assert-CWEqual 2 $warned.Result.ExitCode '取得元の警告は、終了コード 2。'
Assert-CWTrue ((Get-MessageIds $warned.Run).Contains((Get-RunId 19) + '_source-warning-RedHat_raised')) '取得元の警告が届く。'
$warning = @($warned.Run['ProblemEvents'])[0]
Assert-CWEqual '判定の知らない状態名: Deferred to vendor' $warning['Detail'] 'どの状態名を知らないかが分かる。'
Assert-CWEqual 'Deferred to vendor' $warned.Result.State.Records['CVE-2026-2001']['Sources']['RedHat']['Content']['Rows'][0]['Status'] '元の値を、そのまま記録に残す。'
$world.RedHatCve['CVE-2026-2001'] = New-RedHatCve 'CVE-2026-2001' 'Important' '7.8' -Fixed @([ordered]@{ product_name = 'Red Hat Enterprise Linux 9'; advisory = 'RHSA-2026:1000'; package = 'kernel-0:5.14.0-570.el9' })
$cleared = Invoke-Run 20
Assert-CWTrue ((Get-MessageIds $cleared.Run).Contains((Get-RunId 20) + '_source-warning-RedHat_resolved')) '警告が無くなったら、復旧が届く。'
Assert-CWEqual 0 $cleared.Result.ExitCode '問題が無くなれば、成功で終わる。'

# ---- 9. 取得を始められない回（設定を読めない）: 例外で止まり、次の回が、収集の中断として知らせる。 ----
$broken = Join-Path (New-CWTestFolder 'collect-settings') 'settings.json'
[IO.File]::WriteAllText($broken, '{"Targets":')
$world.Now = [DateTimeOffset]'2026-12-21T01:00:00Z'
$caught = Assert-CWThrows { Invoke-CWCollection -DataDirectory $data -Fetch { param($Url, $LimitSeconds) Get-FakeResponse $Url $LimitSeconds } -Clock { $world.Now } -Wait { param($Seconds) } -Zone $tokyo -DefaultSettingsPath $broken } '設定を読めなければ、取得を始めずに止まる。'
Assert-CWTrue ($caught.Message.Contains('既定の設定を読めません')) '止まった理由が分かる。'
Assert-CWTrue (-not [IO.File]::Exists((Join-Path $data ('runs\' + (Get-RunId 21) + '.json')))) '止まった回は、収集の記録を作らない。'
Assert-CWTrue ((Read-CWText -Path (Join-Path $data ('logs\' + (Get-RunId 21) + '.log'))).Contains('収集を終えられなかった: ')) '進行ログに、止まった理由が残る。'
# 収集の記録を書いている途中で止まった回: 書きかけのファイルが残る。
[IO.File]::WriteAllText((Join-Path $data ('runs\' + (Get-RunId 22) + '.json')), '{"RunId":"' + (Get-RunId 22) + '","Changed":{"CVE-2026-9999":')
$world.Nvd.Add((New-NvdCve 'CVE-2026-1020' 9.8 -Published '2026-12-22T12:00:00.000'))
$after = Invoke-Run 23
Assert-CWEqual 2 $after.Result.ExitCode '読めないファイルがある間は、終了コード 2。'
Assert-CWEqual ((Get-RunId 23) + '_CVE-2026-1020,' + (Get-RunId 23) + '_unreadable-file-runs-' + (Get-RunId 22) + '.json_raised,' + (Get-RunId 23) + '_collection-stopped-' + (Get-RunId 21) + '_raised,' + (Get-RunId 23) + '_collection-stopped-' + (Get-RunId 21) + '_resolved') (Get-MessageIds $after.Run) '前回までの記録から比べ直した出来事と、読めないファイル、収集の中断が届く。'
Assert-CWTrue ($world.Requests[0].Contains('lastModStartDate=2026-12-20T01%3A00%3A00.000Z')) '止まった回と書きかけの回は、続きの位置を進めていない。'
Assert-CWTrue (-not (Test-CWKey $after.Result.State.Records 'CVE-2026-9999')) '書きかけの記録の中身は使わない。'
$world.Nvd.Clear()
$quiet = Invoke-Run 24
Assert-CWEqual '2|' ([string]$quiet.Result.ExitCode + '|' + (Get-MessageIds $quiet.Run)) '読めないファイルは続いている問題として残り、中断は繰り返し知らせない。'

# ---- 10. 他のプログラムが、前の収集の記録と進行ログを開いたままでも、収集は最後まで進む（R5）。 ----
$holders = @(
    (Start-CWHolder -Path (Join-Path $data ('runs\' + (Get-RunId 24) + '.json')) -Access Read -Share 'Read'),
    (Start-CWHolder -Path (Join-Path $data ('logs\' + (Get-RunId 24) + '.log')) -Access Read -Share 'Read'),
    (Start-CWHolder -Path (Join-Path $data ('runs\' + (Get-RunId 22) + '.json')) -Access Read -Share 'Read')
)
$grabber = Start-CWGrabber -Root $data
try {
    foreach ($holder in $holders) { Assert-CWEqual 'opened' $holder.Result '別のプログラムが、ファイルを開いた。' }
    $world.Nvd.Add((New-NvdCve 'CVE-2026-1030' 9.8 -Published '2026-12-24T12:00:00.000'))
    $held = Invoke-Run 25
    Assert-CWEqual ((Get-RunId 25) + '_CVE-2026-1030') (Get-MessageIds $held.Run) '開かれたままでも、出来事を1回だけ確定する。'
    $world.Nvd.Clear()
    $next = Invoke-Run 26
    Assert-CWEqual '' (Get-MessageIds $next.Run) '次の回に、同じ出来事を作り直さない。'
}
finally {
    foreach ($holder in $holders) { Stop-CWHolder $holder }
    $grabbed = Stop-CWGrabber $grabber
}
Assert-CWTrue ($grabbed -ge 2) ('新しいファイルを開くプログラムが、作ったばかりのファイルを開いていた（' + $grabbed + ' 個）。')

# ---- 11. 照会の順と時間の上限: 1回に照会できる数が限られても、何回かで、すべてに順番が回る。 ----
$world = New-World
$slow = New-CWTestFolder 'collect-queries'
for ($i = 1; $i -le 30; $i++) {
    $id = 'CVE-2026-{0:0000}' -f (7000 + $i)
    $world.Kev.Add((New-KevEntry $id 'Linux' 'Kernel' '2026-12-01'))
    $world.VexIndex.Add('2026/' + $id.ToLowerInvariant() + '.json')
    $world.RedHatCve[$id] = New-RedHatCve $id 'Important' '7.8' -States @([ordered]@{ product_name = 'Red Hat Enterprise Linux 9'; fix_state = 'Affected'; package_name = 'kernel' })
}
$world.Alas.Add((New-AlasRow 'ALAS2023-2026-101' '2026-12-01' 'Medium' 'curl' @('CVE-2026-4001')))
$world.Oracle['https://www.oracle.com/docs/tech/security-alerts/cpuoct2026csaf.json'] = New-OracleDocument 'cpuoct2026' 'CVE-2026-5001' 9.8
# 1つの要求に20秒かかる: 300秒の上限では、1回に15件まで照会できる。
$world.Cost = 20
$one = Invoke-Run 7 -Data $slow
$tried = @($one.Run['QueryResults'].Keys | Where-Object { $one.Run['QueryResults'][$_] -ceq 'Found' })
$waiting = @($one.Run['QueryResults'].Keys | Where-Object { $one.Run['QueryResults'][$_] -ceq 'NotTried' })
Assert-CWEqual '15|15' ([string]$tried.Count + '|' + $waiting.Count) '上限までに照会できたのは15件。残りは未試行で、失敗ではない。'
Assert-CWEqual 0 $one.Result.ExitCode '未試行は、取得元の失敗ではない。'
Assert-CWEqual 'CVE-2026-7001' $tried[0] 'まだ試行していないものは、ID の順に照会する。'
Assert-CWTrue ($world.Now -le [DateTimeOffset]'2026-12-07T01:10:00Z') '照会が収集に加える時間は、上限の内に収まる。'
Assert-CWEqual '監視の開始  初めての収集で重大 31件（うち KEV 30件）' $one.Lines[0][0] '照会できなかった CVE も、KEV の重大案件として数える。'
$two = Invoke-Run 8 -Data $slow
$second = @($two.Run['QueryResults'].Keys | Where-Object { $two.Run['QueryResults'][$_] -ceq 'Found' })
Assert-CWEqual (($waiting | Sort-Object) -join ',') (($second | Sort-Object) -join ',') '次の回は、まだ試行していない15件から照会する。'
Assert-CWEqual 15 @($two.Run['Events']).Count '照会で RHEL との関係が分かった15件が、その回に届く。'
Assert-CWEqual '対象に該当・スコアの変化  CVE-2026-7016' $two.Lines[0][0] '関係の判明が、対象に該当として届く。Red Hat の採点が加わったことも、同じ1通に載る。'
Assert-CWEqual 30 $two.Run['Queries'].Count '2回で、30件すべてを試行した。'
$three = Invoke-Run 9 -Data $slow
$third = @($three.Run['QueryResults'].Keys | Where-Object { $three.Run['QueryResults'][$_] -ceq 'Found' })
Assert-CWEqual (($tried | Sort-Object) -join ',') (($third | Sort-Object) -join ',') 'その次の回は、最後に試行した回が古い15件から照会する。'
Assert-CWEqual 0 @($three.Run['Events']).Count '同じ内容の照会では、出来事を作らない。'

Confirm-SourceRules 'src\Collect.ps1'

Write-Output ('合格 Test-Collect（PowerShell ' + $PSVersionTable.PSVersion + '）')
