#Requires -Version 5.1
# 取得元から保存した応答を、作り直しの部品に通して再生する。読み取り、判定、Teams と
# Windows 通知の文まで通す（docs/design.md 11章の、2026-12-09 に保存した応答の行）。
# 保存した応答は大きく、Git に入れないので、オフラインの全テストには含めない。両方の
# エンジンで実行する。
# 例: powershell -File tests\Replay-SavedResponses.ps1 -Folder output\system-test-1796832340182 -Became 208 -Changed 8
#
# 前回の状態: 1日前に、同じ Red Hat の一覧、CISA KEV のカタログ、ALAS の一覧、Oracle の
# 文書を最後まで読み、NVD はこの範囲をまだ知らないまま最後まで読んだ状態。試す回は、
# その後で NVD のこの範囲を読む。
# 重大になるべきものを、読み取りや判定を使わずに、元の応答からここで数え直し、作った
# 出来事と文の ID と照らし合わせる。
param(
    [Parameter(Mandatory = $true)][string]$Folder,
    # このフォルダーについて設計が見込む件数。-1 のときは ID だけを確かめる。
    [int]$Became = -1, [int]$Changed = -1
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Store.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Settings.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Judge.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Messages.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Observations.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Csaf.ps1')
foreach ($file in (Get-ChildItem -LiteralPath (Join-Path $script:CWRepositoryRoot 'src\sources') -Filter '*.ps1' -File | Sort-Object Name)) { . $file.FullName }

$clock = [Diagnostics.Stopwatch]::StartNew()
$Folder = (Resolve-Path -LiteralPath $Folder).Path
$invariant = [Globalization.CultureInfo]::InvariantCulture
$cvssFields = @('cvssMetricV2', 'cvssMetricV30', 'cvssMetricV31', 'cvssMetricV40')

function New-KeySet { return , ([Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)) }

function Get-SortedText {
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()]$Keys)
    $list = [Collections.Generic.List[string]]::new()
    foreach ($key in $Keys) { $list.Add([string]$key) }
    $array = $list.ToArray()
    [Array]::Sort($array, [StringComparer]::Ordinal)
    return ($array -join ',')
}

function Test-Score($Value) {
    # 基本スコアが 9.0 以上か。読み取りを使わずに、ここで数える。
    $score = [decimal]0
    return ($null -ne $Value -and [decimal]::TryParse([Convert]::ToString($Value, $invariant), [Globalization.NumberStyles]::Float, $invariant, [ref]$score) -and $score -ge 9)
}

# 1. 保存したすべての応答を1回ずつ読む。読み取りに通すとともに、元の JSON から数え直す。
$nvd = [ordered]@{}
$nvdTotal = $null
$redHat = [ordered]@{}
$redHatQueries = @{}
$kev = $null
$nvdCritical = New-KeySet
$nvdScored = New-KeySet
$wasCritical = New-KeySet
$skipped = 0
$alas = $null
$alasRows = 0
$alasCritical = New-KeySet
$oracleUrls = $null
$oracleDocuments = [ordered]@{}
$oracleListed = New-KeySet
$oracleCritical = New-KeySet

function Add-OracleRaw($Document) {
    # Oracle の文書から、MySQL の系統の製品に載っている CVE と、そのうち MySQL のスコアが 9.0
    # 以上のものを、読み取りを使わずに数える。
    $mysql = New-KeySet
    $stack = [Collections.Generic.Stack[object]]::new()
    foreach ($branch in $Document['product_tree']['branches']) { $stack.Push(@($branch, $false)) }
    while ($stack.Count -gt 0) {
        $entry = $stack.Pop()
        $branch = $entry[0]
        $inside = $entry[1] -or ([string]$branch['category'] -ceq 'product_family' -and ([string]$branch['name']).IndexOf('MySQL', [StringComparison]::OrdinalIgnoreCase) -ge 0)
        if ($inside -and $branch.ContainsKey('product')) { [void]$mysql.Add([string]$branch['product']['product_id']) }
        if ($branch.ContainsKey('branches')) { foreach ($child in $branch['branches']) { $stack.Push(@($child, $inside)) } }
    }
    foreach ($item in $Document['vulnerabilities']) {
        $listed = $false
        $critical = $false
        if ($item.ContainsKey('product_status')) {
            foreach ($ids in $item['product_status'].Values) { foreach ($id in $ids) { if ($mysql.Contains([string]$id)) { $listed = $true } } }
        }
        if ($item.ContainsKey('scores')) {
            foreach ($score in $item['scores']) {
                $applies = $false
                foreach ($id in $score['products']) { if ($mysql.Contains([string]$id)) { $applies = $true } }
                if (-not $applies) { continue }
                $listed = $true
                if (Test-Score $score['cvss_v3']['baseScore']) { $critical = $true }
            }
        }
        if ($listed) { [void]$oracleListed.Add([string]$item['cve']) }
        if ($critical) { [void]$oracleCritical.Add([string]$item['cve']); [void]$wasCritical.Add([string]$item['cve']) }
    }
}
foreach ($line in (Read-CWText -Path (Join-Path $Folder 'requests.ndjson')).Split("`n")) {
    if (-not $line.Trim()) { continue }
    $request = ConvertFrom-CWJson -Text $line
    $url = [string]$request['url']
    if ([int]$request['status'] -ne 200) { throw ('保存した応答が 200 ではありません: ' + $url) }
    $text = Read-CWText -Path (Join-Path (Join-Path $Folder 'responses') ([string]$request['file']))
    if ($url.StartsWith('https://services.nvd.nist.gov/', [StringComparison]::Ordinal)) {
        $page = ConvertFrom-CWNvdPage -Text $text
        Assert-CWEqual 0 @($page.Unread).Count ('保存した NVD のページに、読めない記録は無い: ' + $url)
        if ($null -ne $nvdTotal -and $nvdTotal -ne $page.Total) { throw 'NVD のページの総数が食い違っています。' }
        $nvdTotal = $page.Total
        foreach ($key in $page.Records.Keys) {
            if ($nvd.Contains($key)) { throw ('NVD が、2つのページで ' + $key + ' を返しました。') }
            $nvd[$key] = $page.Records[$key]
        }
        foreach ($item in (ConvertFrom-CWJson -Text $text)['vulnerabilities']) {
            $cve = $item['cve']
            foreach ($field in $cvssFields) {
                foreach ($metric in @($cve['metrics'][$field])) {
                    if ($null -eq $metric) { continue }
                    [void]$nvdScored.Add([string]$cve['id'])
                    if (Test-Score $metric['cvssData']['baseScore']) { [void]$nvdCritical.Add([string]$cve['id']) }
                }
            }
        }
    }
    elseif ($url.StartsWith('https://access.redhat.com/hydra/rest/securitydata/cve.json?', [StringComparison]::Ordinal)) {
        $page = ConvertFrom-CWRedHatListPage -Text $text
        Assert-CWEqual 0 @($page.Unread).Count ('保存した Red Hat の一覧のページに、読めない記録は無い: ' + $url)
        $query = [regex]::Replace($url, '&page=[0-9]+', '')
        if (-not $redHatQueries.ContainsKey($query)) { $redHatQueries[$query] = $false }
        if ($page.End) { $redHatQueries[$query] = $true }
        foreach ($key in $page.Records.Keys) { $redHat[$key] = $page.Records[$key] }
        $raw = ConvertFrom-CWJson -Text $text
        if ($raw -is [string]) { $raw = ConvertFrom-CWJson -Text $raw }
        foreach ($item in $raw) {
            if ([string]$item['severity'] -ieq 'critical' -or (Test-Score $item['cvss3_score']) -or (Test-Score $item['cvss_score'])) { [void]$wasCritical.Add([string]$item['CVE']) }
        }
    }
    elseif ($url.EndsWith('/known_exploited_vulnerabilities.json', [StringComparison]::Ordinal)) {
        $kevRead = ConvertFrom-CWKevCatalog -Text $text
        Assert-CWEqual 0 @($kevRead.Unread).Count '保存した CISA KEV のカタログに、読めない記録は無い。'
        $kev = $kevRead.Records
        foreach ($item in (ConvertFrom-CWJson -Text $text)['vulnerabilities']) { [void]$wasCritical.Add([string]$item['cveID']) }
    }
    elseif ($url -ceq $script:CWAlasUrl) {
        $alas = ConvertFrom-CWAlasList -Text $text
        Assert-CWEqual 0 @($alas.Unread).Count '保存した ALAS の一覧に、読めない行は無い。'
        foreach ($row in [regex]::Matches($text, "<tr id='([^']+)'>(.*?)</tr>", [Text.RegularExpressions.RegexOptions]::Singleline)) {
            $alasRows++
            if ($row.Groups[2].Value.Contains('>Critical</td>')) { [void]$alasCritical.Add($row.Groups[1].Value); [void]$wasCritical.Add($row.Groups[1].Value) }
        }
    }
    elseif ($url -ceq $script:CWOracleRssUrl) { $oracleUrls = ConvertFrom-CWOracleRss -Text $text }
    elseif ($url.StartsWith('https://www.oracle.com/', [StringComparison]::Ordinal) -and $url.EndsWith('.json', [StringComparison]::Ordinal)) {
        $oracleDocuments[$url] = ConvertFrom-CWOracleCsaf -Text $text -Url $url
        Add-OracleRaw (ConvertFrom-CWJson -Text $text)
    }
    else { $skipped++ }
}
Assert-CWEqual $nvdTotal $nvd.Count 'NVD の範囲の記録を、すべて読んだ。'
foreach ($query in $redHatQueries.Keys) { Assert-CWTrue $redHatQueries[$query] ('Red Hat の一覧を最後まで読んだ: ' + $query) }
Assert-CWTrue ($null -ne $kev) 'CISA KEV のカタログを読んだ。'
Assert-CWEqual 0 $skipped '保存したすべての応答を読んだ。'

# ALAS: 勧告の数と、Critical の勧告が、元の HTML から数えたものと一致する。
Assert-CWTrue ($null -ne $alas) 'ALAS の一覧を読んだ。'
Assert-CWEqual $alasRows $alas.Advisories 'ALAS の勧告を、すべて読んだ。'
$alasRead = New-KeySet
foreach ($key in $alas.Records.Keys) {
    $ratings = @($alas.Records[$key].Ratings)
    if ($ratings.Count -gt 0 -and $ratings[0].Level -ceq 'Critical') { [void]$alasRead.Add([string]$key) }
}
Assert-CWEqual (Get-SortedText $alasCritical) (Get-SortedText $alasRead) 'ALAS の Critical の勧告は、元の HTML から数えたものと一致する。'

# Oracle: RSS に載っている文書をすべて読み、MySQL の CVE と、そのうち 9.0 以上のものが、
# 元の文書から数えたものと一致する。
Assert-CWTrue ($null -ne $oracleUrls) 'Oracle の文書の一覧を読んだ。'
$documents = [Collections.Generic.List[object]]::new()
foreach ($document in $oracleUrls) {
    Assert-CWTrue $oracleDocuments.Contains($document) ('Oracle の一覧に載っている文書を読んだ: ' + $document)
    $documents.Add($oracleDocuments[$document])
}
Assert-CWEqual $oracleUrls.Count $oracleDocuments.Count '読んだ Oracle の文書は、一覧に載っているものだけ。'
$oracleMerged = Merge-CWOracleDocuments -Documents $documents.ToArray()
Assert-CWEqual 0 @($oracleMerged.Unread).Count '保存した Oracle の文書に、読めない項目は無い。'
$oracle = $oracleMerged.Records
Assert-CWEqual (Get-SortedText $oracleListed) (Get-SortedText $oracle.Keys) 'Oracle の MySQL の CVE は、元の文書から数えたものと一致する。'
$oracleRead = New-KeySet
foreach ($key in $oracle.Keys) { foreach ($score in $oracle[$key].Scores) { if ($score.Score -ge 9) { [void]$oracleRead.Add([string]$key) } } }
Assert-CWEqual (Get-SortedText $oracleCritical) (Get-SortedText $oracleRead) 'Oracle の MySQL の 9.0 以上の CVE は、元の文書から数えたものと一致する。'

# 試す回が知らせるべきもの: 前は重大でなかった NVD の重大な記録は、重大になる。前から
# 重大で、NVD が今回採点した記録は、新しい採点者による変化になる（5.4）。
$expectBecame = New-KeySet
foreach ($key in $nvdCritical) { if (-not $wasCritical.Contains($key)) { [void]$expectBecame.Add($key) } }
$expectChanged = New-KeySet
foreach ($key in $nvdScored) { if ($wasCritical.Contains($key)) { [void]$expectChanged.Add($key) } }

# 既定の設定（5つの取得元と、3つの監視製品）を使う。
$settings = (Read-CWSettings -DataDirectory (New-CWTestFolder 'replay-settings')).Settings
$cutoff = [DateTimeOffset]::Parse([string](ConvertFrom-CWJson -Text (Read-CWText -Path (Join-Path $Folder 'system-test-results.json')))['cutoff'], $invariant)

function New-ReplayObserved($NvdRecords) {
    return [ordered]@{
        NVD = [ordered]@{ Complete = $true; Records = $NvdRecords }
        RedHat = [ordered]@{ Complete = $true; Records = $redHat }
        CISAKEV = [ordered]@{ Complete = $true; Records = $kev }
        AmazonLinux2023 = [ordered]@{ Complete = $true; Records = $alas.Records }
        OracleMySQL = [ordered]@{ Complete = $true; Records = $oracle }
    }
}

function Invoke-ReplayRun($Previous, $Observed, [DateTimeOffset]$At) {
    $result = Invoke-CWJudge -Previous $Previous -Observed $Observed -Settings $settings -RunId (Format-CWTime $At)
    # 収集が回と回の間にするのと同じく、保存して読み直す。
    $result.State = ConvertFrom-CWJson -Text (ConvertTo-CWJson $result.State)
    return $result
}

# 2. 前日: 最初の回。既に重大だったもので、監視を始める。
$before = Invoke-ReplayRun (New-CWJudgeState) (New-ReplayObserved ([ordered]@{})) $cutoff.AddDays(-1)
Assert-CWEqual 0 @($before.Events).Count '最初の回は、出来事を作らない。'
$startKeys = [Collections.Generic.List[string]]::new()
foreach ($item in $before.Start.Items) { $startKeys.Add([string]$item.Key) }
Assert-CWEqual (Get-SortedText $wasCritical) (Get-SortedText $startKeys) '監視の開始には、一覧、ALAS の Critical の勧告、Oracle の MySQL の 9.0 以上の CVE が、過不足なく入る。'
$startMessage = New-CWStartMessage -Start $before.Start
Assert-CWTrue ($startMessage.Bytes -le $script:CWTeamsLimitBytes) '監視の開始は、1通のメッセージに収まる。'

# 3. 試す回。
$run = Invoke-ReplayRun $before.State (New-ReplayObserved $nvd) $cutoff
Assert-CWTrue ($null -eq $run.Start) '始める取得元も製品も無い: 監視の開始は無い。'
$kinds = @{ Became = ([Collections.Generic.List[string]]::new()); Changed = ([Collections.Generic.List[string]]::new()); Ended = ([Collections.Generic.List[string]]::new()) }
foreach ($event in $run.Events) { $kinds[[string]$event.Kind].Add([string]$event.Key) }
Assert-CWEqual (Get-SortedText $expectBecame) (Get-SortedText $kinds.Became) '重大になったものは、元の応答から数えた、重大になったものと一致する。'
Assert-CWEqual (Get-SortedText $expectChanged) (Get-SortedText $kinds.Changed) '変わったものは、前から重大で、NVD が今回採点したものと一致する。'
Assert-CWEqual 0 $kinds.Ended.Count '何も終わらない: 一覧は変わっていない。'
if ($Became -ge 0) { Assert-CWEqual $Became $kinds.Became.Count '重大になった件数が、設計の見込みどおり。' }
if ($Changed -ge 0) { Assert-CWEqual $Changed $kinds.Changed.Count '変わった件数が、設計の見込みどおり。' }

# 出来事はそれぞれ Teams の1通になり、その1通が出来事を示す。欠けも重なりも無い。
$shown = [Collections.Generic.List[string]]::new()
$ids = New-KeySet
$largest = 0
foreach ($event in $run.Events) {
    $message = New-CWEventMessage -Event $event -Settings $settings
    $card = (ConvertFrom-CWJson -Text $message.Text)['attachments'][0]['content']['body']
    $shown.Add(([string]$card[0]['inlines'][0]['text'] -split '  ')[-1])
    $footer = [string]$card[$card.Count - 1]['inlines'][0]['text']
    Assert-CWTrue ($footer.EndsWith(' ' + $event.Id)) ('フッターが出来事を示す: ' + $event.Id)
    Assert-CWTrue ($ids.Add($message.Id)) ('出来事の ID ごとに1通: ' + $message.Id)
    if ($message.Bytes -gt $largest) { $largest = $message.Bytes }
}
$told = New-KeySet
foreach ($key in $shown) { Assert-CWTrue ($told.Add($key)) ('2通に載った記録: ' + $key) }
Assert-CWEqual (Get-SortedText (@($kinds.Became) + @($kinds.Changed))) (Get-SortedText $shown) 'メッセージは、出来事を過不足なく示す。'
$missing = [Collections.Generic.List[string]]::new()
foreach ($key in $nvdCritical) { if (-not $told.Contains($key)) { $missing.Add($key) } }
Assert-CWEqual '' ($missing.ToArray() -join ',') 'NVD の重大な記録は、すべてメッセージに載る。'
$toast = New-CWRunToast -Events $run.Events -Start $null
Assert-CWTrue ($toast.Title.Contains(' ' + @($run.Events).Count + '件')) 'Windows 通知は、すべての出来事を数える。'

# 4. 次の日に同じ応答をもう一度読む: 知らせることはもう無い。
$again = Invoke-ReplayRun $run.State (New-ReplayObserved $nvd) $cutoff.AddDays(1)
Assert-CWEqual 0 @($again.Events).Count '同じ応答をもう一度読んでも、出来事は作らない。'
Assert-CWTrue ($null -eq $again.Start) '同じ応答をもう一度読んでも、何も始めない。'

Write-Output ('NVD の記録 {0}、うち重大 {1}。前から重大 {2}（監視の開始の1通に、その一部を {3} バイトで載せる）' -f $nvd.Count, $nvdCritical.Count, $wasCritical.Count, $startMessage.Bytes)
Write-Output ('ALAS の勧告 {0}（Critical {1}）、記録 {2}。Oracle の文書 {3}、MySQL の CVE {4}（9.0 以上 {5}）' -f $alas.Advisories, $alasCritical.Count, $alas.Records.Count, $oracleDocuments.Count, $oracle.Count, $oracleCritical.Count)
Write-Output ('重大化 {0}、変更 {1}、本文 {2} 通（最大 {3} バイト）、再処理の出来事 {4}。残した記録 {5}。{6} 秒' -f $kinds.Became.Count, $kinds.Changed.Count, $ids.Count, $largest, @($again.Events).Count, $again.State.Records.Count, [int]$clock.Elapsed.TotalSeconds)
Write-Output ('合格 Replay-SavedResponses（PowerShell ' + $PSVersionTable.PSVersion + '）')
