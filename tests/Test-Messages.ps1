#Requires -Version 5.1
# 通知の文面（docs/design.md 5.8）: 判定が確定した出来事から作る、Teams のカードと Windows
# 通知の文。どの行も、送るはずの JSON から読み直して確かめる。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $PSScriptRoot 'SourceRules.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Store.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Settings.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Judge.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Messages.ps1')

$settings = (Read-CWSettings -DataDirectory (New-CWTestFolder 'messages-settings')).Settings
$tokyo = [TimeZoneInfo]::FindSystemTimeZoneById('Tokyo Standard Time')
$rhelCpe = 'cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*'

function Get-RunId([int]$Day, [int]$Hour = 1) { return ('202612{0:00}T{1:00}0000000Z' -f $Day, $Hour) }

function New-Obs {
    param($Score, [string]$Rating, [string]$Kev, [object[]]$Rows = @(), [string]$Published = '2026-11-01T00:00:00', [string]$Description = 'An example flaw.')
    $scores = @()
    if ($null -ne $Score) { $scores = @([ordered]@{ Scorer = 'NVD'; Version = '3.1'; Score = [decimal]$Score }) }
    $ratings = @()
    if ($Rating) { $ratings = @([ordered]@{ Rater = 'Red Hat'; Level = $Rating }) }
    $kevAdded = $null
    if ($Kev) { $kevAdded = $Kev }
    return [ordered]@{ Published = $Published; Description = $Description; Url = $null; Scores = $scores; Ratings = $ratings; KevAdded = $kevAdded; Rejected = $false; Rows = $Rows }
}

function New-Row([string]$Name, [string]$Status, [string]$Scope) {
    $value = $null
    if ($Scope) { $value = $Scope }
    return [ordered]@{ Name = $Name; Scope = $value; Status = $Status }
}

function New-Observed {
    param([hashtable]$Records = @{})
    $observed = [ordered]@{}
    foreach ($source in @('NVD', 'RedHat', 'AmazonLinux2023', 'OracleMySQL', 'CISAKEV')) {
        $map = [ordered]@{}
        if ($Records.ContainsKey($source)) { foreach ($key in $Records[$source].Keys) { $map[$key] = $Records[$source][$key] } }
        $observed[$source] = [ordered]@{ Complete = $true; Records = $map }
    }
    return $observed
}

function Invoke-Step {
    param($State, $Observed, [string]$RunId, [hashtable]$Reviews = @{})
    $result = Invoke-CWJudge -Previous $State -Observed $Observed -Settings $script:settings -RunId $RunId -Reviews $Reviews
    $result.State = ConvertFrom-CWJson -Text (ConvertTo-CWJson $result.State)
    return $result
}

function Get-CardLines {
    # カードの各ブロックを文字列にする。RichTextBlock なら TextRun、TextBlock なら "LINKS " と
    # その Markdown。今の版が送る外側の形も確かめる。
    param([Parameter(Mandatory = $true)]$Message)
    Assert-CWEqual ([Text.Encoding]::UTF8.GetByteCount($Message.Text)) $Message.Bytes 'Bytes は、送る文の UTF-8 での大きさ。'
    Assert-CWTrue ($Message.Bytes -le 25600) 'メッセージは上限に収まる。'
    $value = ConvertFrom-CWJson -Text $Message.Text
    Assert-CWEqual 'message' $value['type'] 'Teams のメッセージ。'
    $attachment = $value['attachments'][0]
    Assert-CWEqual 'application/vnd.microsoft.card.adaptive' $attachment['contentType'] 'カードは Adaptive Card。'
    Assert-CWEqual '1.4' $attachment['content']['version'] '今の版が送るのと同じ、版 1.4。'
    $lines = New-Object 'Collections.Generic.List[string]'
    foreach ($block in $attachment['content']['body']) {
        if ($block['type'] -ceq 'RichTextBlock') { $lines.Add([string]$block['inlines'][0]['text']) }
        else { $lines.Add('LINKS ' + [string]$block['text']) }
    }
    return , $lines.ToArray()
}

function Assert-Lines {
    param([string[]]$Expected, [string[]]$Actual, [string]$Message)
    Assert-CWEqual ($Expected -join "`n") ($Actual -join "`n") $Message
}

$ready = (Invoke-Step (New-CWJudgeState) (New-Observed) (Get-RunId 6)).State

# 1. KEV に載り、RHEL と関係する新しい CVE。説明文は切り、Markdown に見えても、そのまま
# 表示する。
$description = '[click](https://example.com/x) **bold** _under_ ' + ('word ' * 40)
$new = Invoke-Step $ready (New-Observed @{
        NVD     = @{ 'CVE-2026-12345' = (New-Obs 9.8 -Published '2026-12-06T12:00:00' -Description $description) }
        CISAKEV = @{ 'CVE-2026-12345' = (New-Obs -Kev '2026-12-09') }
        RedHat  = @{ 'CVE-2026-12345' = (New-Obs -Rows @((New-Row 'Red Hat Enterprise Linux 9' 'Affected'))) }
    }) (Get-RunId 10)
$message = New-CWEventMessage -Event $new.Events[0] -Settings $settings -Zone $tokyo
$cut = ([regex]::Replace($description, '\s+', ' ')).Trim().Substring(0, 120) + '…'
Assert-Lines @(
    '新規・KEV 追加  CVE-2026-12345'
    '新規: 公開日 2026-12-06'
    'CVSS 9.8（NVD、v3.1）・CISA KEV 掲載 2026-12-09'
    $cut
    'RHEL: 関係あり（影響を確認）。Red Hat の記載: Red Hat Enterprise Linux 9は影響あり'
    'Amazon Linux: 公開資料で確認できず'
    'MySQL: 公開資料で確認できず'
    'LINKS [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-12345) [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-12345) [Red Hat](https://access.redhat.com/security/cve/cve-2026-12345)'
    '2026-12-10 10:00 の収集 ・ 20261210T010000000Z_CVE-2026-12345'
) (Get-CardLines $message) '新しい CVE: 見出し、理由、根拠、説明文、製品、リンク、フッター。'
Assert-CWEqual 'Event|20261210T010000000Z_CVE-2026-12345' ($message.Kind + '|' + $message.Id) 'メッセージの ID は、出来事の ID。'
$saved = ConvertFrom-CWJson -Text (ConvertTo-CWJson $new.Events[0])
Assert-CWEqual $message.Text (New-CWEventMessage -Event $saved -Settings $settings -Zone $tokyo).Text 'JSON から読み直した出来事も、同じメッセージになる。'

# 2. 確認済みの後、終わり、その後、RHEL が調査中のまま、もう一度重大になる。
$a = Invoke-Step $ready (New-Observed @{ NVD = @{ 'CVE-2026-23456' = (New-Obs 9.8) } }) (Get-RunId 7)
$b = Invoke-Step $a.State (New-Observed @{ NVD = @{ 'CVE-2026-23456' = (New-Obs 5.0) } }) (Get-RunId 8)
Assert-Lines @(
    '重大の条件から外れた  CVE-2026-23456'
    '重大の条件から外れた: CVSS 9.8 → 5.0（NVD、v3.1）'
    '今の値: CVSS 5.0（NVD、v3.1）'
    'An example flaw.'
    'RHEL: 公開資料で確認できず'
    'Amazon Linux: 公開資料で確認できず'
    'MySQL: 公開資料で確認できず'
    'LINKS [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-23456)'
    '2026-12-08 10:00 の収集 ・ 20261208T010000000Z_CVE-2026-23456'
) (Get-CardLines (New-CWEventMessage -Event $b.Events[0] -Settings $settings -Zone $tokyo)) '問題の終わり。'
$headline = (ConvertFrom-CWJson -Text (New-CWEventMessage -Event $b.Events[0] -Settings $settings -Zone $tokyo).Text)['attachments'][0]['content']['body'][0]['inlines'][0]
Assert-CWTrue (-not $headline.ContainsKey('color')) '終わりは赤で示さない。'
$c = Invoke-Step $b.State (New-Observed @{
        NVD    = @{ 'CVE-2026-23456' = (New-Obs 9.8) }
        RedHat = @{ 'CVE-2026-23456' = (New-Obs -Rows @((New-Row 'Red Hat Enterprise Linux 9' 'UnderInvestigation'))) }
    }) (Get-RunId 9) -Reviews @{ 'CVE-2026-23456' = 'Done' }
$lines = Get-CardLines (New-CWEventMessage -Event $c.Events[0] -Settings $settings -Zone $tokyo -Queries @{ 'CVE-2026-23456' = 'Failed' })
Assert-Lines @(
    'クリティカル化・対象に該当  CVE-2026-23456'
    'クリティカル化: CVSS 5.0 → 9.8（NVD、v3.1）'
    '対象に該当: Red Hat が RHEL への影響を調査中'
    'CVSS 9.8（NVD、v3.1）'
    'An example flaw.'
    'RHEL: 関係あり（調査中、12/09 に確認）。Red Hat の記載: Red Hat Enterprise Linux 9は調査中。今回の照会は失敗'
    'Amazon Linux: 公開資料で確認できず'
    'MySQL: 公開資料で確認できず'
    '確認済みから未確認に戻した。前のメモは画面で見られる'
    'LINKS [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-23456) [Red Hat](https://access.redhat.com/security/cve/cve-2026-23456)'
    '2026-12-09 10:00 の収集 ・ 20261209T010000000Z_CVE-2026-23456'
) $lines 'もう一度クリティカル、調査中、照会の失敗、確認状態が戻ること。'
$d = Invoke-Step $b.State (New-Observed @{ CISAKEV = @{ 'CVE-2026-23456' = (New-Obs -Kev '2026-12-09') } }) (Get-RunId 9)
Assert-CWEqual 'クリティカル化: CVSS 5.0（NVD、v3.1） → CISA KEV 掲載 2026-12-09' (Get-CardLines (New-CWEventMessage -Event $d.Events[0] -Settings $settings -Zone $tokyo))[1] '種類が変わったときは、前後の両方をすべて示す。'

# 3. 照会に失敗したか、まだ照会していない Red Hat の製品は、未確認ではなく不明のまま。
$lines = Get-CardLines (New-CWEventMessage -Event $a.Events[0] -Settings $settings -Zone $tokyo -Queries @{ 'CVE-2026-23456' = 'NotTried' })
Assert-CWEqual 'RHEL: 照会できず|Amazon Linux: 公開資料で確認できず' ($lines[4] + '|' + $lines[5]) 'Red Hat が記載する立場の製品だけが不明になる。'

# 4. リンクは決まった形だけ。ALAS と Oracle は、それぞれのサイトにだけリンクし、Markdown の
# リンクを閉じてしまうものは入れない。
$links = [ordered]@{ NVD = $null; AmazonLinux2023 = 'https://alas.aws.amazon.com/AL2023/ALAS-2026-001.html'; OracleMySQL = 'https://evil.example.com/x' }
Assert-CWEqual '[NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-0001) [ALAS](https://alas.aws.amazon.com/AL2023/ALAS-2026-001.html)' (Get-CWLinkText -Key 'CVE-2026-0001' -Links $links) 'CVE の ID からのリンクと、それぞれのサイトのアドバイザリへのリンク。'
$links.AmazonLinux2023 = 'https://alas.aws.amazon.com/x)[y](https://evil.example.com'
$links.OracleMySQL = 'https://www.oracle.com/security-alerts/cpujan2027.html'
Assert-CWEqual '[Oracle](https://www.oracle.com/security-alerts/cpujan2027.html)' (Get-CWLinkText -Key 'ALAS2023-2026-001' -Links $links) 'アドバイザリの ID からはリンクを作らず、リンクを閉じてしまう文字列も入れない。'

# 5. 基準値からのスコアの変化。
$a = Invoke-Step $ready (New-Observed @{ NVD = @{ 'CVE-2026-34567' = (New-Obs 9.1) } }) (Get-RunId 7)
$b = Invoke-Step $a.State (New-Observed @{ NVD = @{ 'CVE-2026-34567' = (New-Obs 9.6) } }) (Get-RunId 8)
$lines = Get-CardLines (New-CWEventMessage -Event $b.Events[0] -Settings $settings -Zone $tokyo)
Assert-CWEqual 'スコアの変化  CVE-2026-34567|スコアの変化: CVSS 9.1 → 9.6（NVD、v3.1）' ($lines[0] + '|' + $lines[1]) '基準値からのスコアの変化。'

# 6. 監視の開始: 何を確かめたかと、1通に収まるだけの記録。
$many = @{}
$listed = @{}
for ($i = 1; $i -le 300; $i++) {
    $key = 'CVE-2026-{0:00000}' -f $i
    $many[$key] = (New-Obs (9 + ($i % 10) / 10))
    $listed[$key] = (New-Obs -Kev '2026-12-01')
}
$first = Invoke-CWJudge -Previous (New-CWJudgeState) -Observed (New-Observed @{ NVD = $many; CISAKEV = $listed }) -Settings $settings -RunId (Get-RunId 10)
$coverage = @(
    [ordered]@{ Source = 'NVD'; Read = $true; Since = '2026-12-05T01:00:00Z' }
    [ordered]@{ Source = 'RedHat'; Read = $true; Since = $null }
    [ordered]@{ Source = 'OracleMySQL'; Read = $false; Since = $null }
)
$lines = Get-CardLines (New-CWStartMessage -Start $first.Start -Coverage $coverage -Zone $tokyo)
Assert-CWEqual '監視の開始  初めての収集で重大 300件（うち KEV 300件）' $lines[0] '見出しは、数えたものの件数を示す。'
Assert-CWEqual '確かめた範囲: NVD は 2026-12-05 以降の変更。Red Hat は全件' $lines[1] '確かめたもの。'
Assert-CWEqual '確かめていない範囲: NVD の 2026-12-05 より前の変更。Oracle は取得できず' $lines[2] '確かめていないもの。'
Assert-CWEqual 'CVE-2026-00009  CVSS 9.9・KEV' $lines[3] 'KEV を先に、次にスコアの高い順。'
$shown = $lines.Count - 5
Assert-CWTrue ($shown -gt 10 -and $shown -lt 300) '300件のうち、一部が収まる。'
Assert-CWEqual ('本文に ' + $shown + '件。全 300件は収集の PC の画面で見られる') $lines[$lines.Count - 2] '残りは画面にある。'
$small = Invoke-CWJudge -Previous (New-CWJudgeState) -Observed (New-Observed @{ NVD = @{ 'CVE-2026-0001' = (New-Obs 9.8) } }) -Settings $settings -RunId (Get-RunId 10)
$lines = Get-CardLines (New-CWStartMessage -Start $small.Start -Zone $tokyo)
Assert-Lines @(
    '監視の開始  初めての収集で重大 1件（うち KEV 0件）'
    'CVE-2026-0001  CVSS 9.8'
    '2026-12-10 10:00 の収集 ・ 20261210T010000000Z_start'
) $lines 'すべての記録が収まる: 残りについての行は無い。'

# 7. 運用の問題: 取得元から来た文は、そのまま表示する。Windows 通知だけの問題は、Teams の
# メッセージにしない。
$raised = [ordered]@{ Id = '20261210T010000000Z_source-failed-RedHat_raised'; RunId = (Get-RunId 10); State = 'Raised'; Type = 'SourceFailed'; Subject = 'RedHat'; Since = '2026-12-10T01:02:00Z'; Until = $null; Detail = 'No response [x](https://example.com) in 30 s' }
Assert-Lines @(
    '発生  取得元の失敗: Red Hat'
    '2026-12-10 10:02 から。No response [x](https://example.com) in 30 s'
    'この間、Red Hat の範囲は確かめていない。0件という意味ではない'
    '2026-12-10 10:00 の収集 ・ 20261210T010000000Z_source-failed-RedHat_raised'
) (Get-CardLines (New-CWProblemMessage -Problem $raised -Zone $tokyo)) '取得元の失敗。'
$resolved = [ordered]@{ Id = '20261210T030000000Z_source-failed-RedHat_resolved'; RunId = (Get-RunId 10 3); State = 'Resolved'; Type = 'SourceFailed'; Subject = 'RedHat'; Since = '2026-12-10T01:02:00Z'; Until = '2026-12-10T03:03:00Z'; Detail = $null }
Assert-CWEqual '2026-12-10 12:03 に取得できた。止まっていた期間は 2026-12-10 10:02〜12:03' (Get-CardLines (New-CWProblemMessage -Problem $resolved -Zone $tokyo))[1] '復旧。'
$teamsFailed = [ordered]@{ Id = 'x'; RunId = (Get-RunId 10); State = 'Raised'; Type = 'TeamsFailed'; Subject = 'Teams'; Since = '2026-12-10T01:02:00Z'; Until = $null; Detail = $null }
[void](Assert-CWThrows { New-CWProblemMessage -Problem $teamsFailed -Zone $tokyo } 'Teams への送信の失敗は、Teams に送らない。')

# 8. 定期報告: すべての取得元を確かめた報告と、取得元が失敗した、遅れた報告。
$report = [ordered]@{
    Id = 'report_20261210T0100Z'; RunId = (Get-RunId 10); Scheduled = '2026-12-10T01:00:00Z'; PreviousScheduled = '2026-12-09T01:00:00Z'
    FinishedAt = '2026-12-10T01:04:00Z'; Late = $false; Runs = 3
    Sources = @(
        [ordered]@{ Source = 'NVD'; LastSuccess = '2026-12-10T01:01:00Z'; FailedSince = $null }
        [ordered]@{ Source = 'RedHat'; LastSuccess = '2026-12-09T08:03:00Z'; FailedSince = $null }
    )
    EventReasons = @('New', 'Critical', 'Kev'); Unreviewed = 12; NoEvidence = 5; QueryFailed = 0; Waiting = 2; LongestWaitDays = 1
    Problems = @(); OldestUnsent = $null
}
Assert-Lines @(
    '定期報告  2026-12-10（木）10:00 の予定'
    '使っている2つの取得元をすべて確かめた。通知の対象の更新は3件'
    '期間: 2026-12-09 10:00 の報告から。収集 3回。確認を終えた時刻 2026-12-10 10:04'
    '出来事: 3件（新規 1、クリティカル化 1、KEV 追加 1）。未確認 12件'
    '最後に成功した時刻: NVD 10:01、Red Hat 12-09 17:03'
    '確かめていない範囲: なし'
    '製品との関係: 公開資料で確認できず 5件、照会できず 0件。照会待ち 2件（最長 1日）'
    '続いている問題: なし'
    'いちばん古い未送信: なし'
    '2026-12-10 10:00 の収集 ・ report_20261210T0100Z'
) (Get-CardLines (New-CWReportMessage -Report $report -Zone $tokyo)) 'すべての取得元を確かめた定期報告。'
$report.Late = $true
$report.RunId = '20261210T020200000Z'
$report.Sources[1].FailedSince = '2026-12-10T01:02:00Z'
$report.EventReasons = @()
$report.Problems = @([ordered]@{ Type = 'SourceFailed'; Subject = 'RedHat'; Since = '2026-12-10T01:02:00Z' })
$report.OldestUnsent = [ordered]@{ Id = '20261209T080000000Z_CVE-2026-0001'; RunId = '20261209T080000000Z' }
$lines = Get-CardLines (New-CWReportMessage -Report $report -Zone $tokyo)
Assert-Lines @(
    '定期報告  2026-12-10（木）10:00 の予定'
    '10:00 の予定の収集が無く、11:02 の収集で作った'
    '1つの取得元を確かめた。確かめた範囲で更新は0件。Red Hat は取得できず'
) @($lines[0], $lines[1], $lines[2]) '遅れた報告は、遅れたことと、確かめられなかったものを示す。'
Assert-CWEqual '確かめていない範囲: Red Hat は 2026-12-10 10:02 から取得できず' $lines[6] '確かめられなかった取得元と、いつからか。'
Assert-CWEqual '続いている問題: 取得元の失敗: Red Hat（2026-12-10 10:02 から）' $lines[8] '続いている問題。'
Assert-CWEqual 'いちばん古い未送信: 20261209T080000000Z_CVE-2026-0001（2026-12-09 17:00 の収集）' $lines[9] 'いちばん古い未送信のメッセージ。'

# 9. Windows 通知: 記録は収集の回ごとに1つ、問題は1件ごとに1つ。
$events = Get-CWOrdered @($c.Events[0], $new.Events[0], $b.Events[0])
$toast = New-CWRunToast -Events $events -Start $null
Assert-CWEqual 'Critical Watch: 脆弱性 3件（うち KEV 1件）' $toast.Title 'タイトルに件数。'
Assert-Lines @('CVE-2026-12345 新規・KEV 追加 9.8', 'CVE-2026-23456 クリティカル化・対象に該当 5.0 → 9.8 ほか1件') $toast.Lines 'Teams と同じ順で先頭の2件と、残りの件数。'
$toast = New-CWRunToast -Events @() -Start $small.Start
Assert-CWEqual 'Critical Watch: 監視の開始 重大 1件（うち KEV 0件）' $toast.Title '監視の開始だけ。'
Assert-Lines @('CVE-2026-0001  CVSS 9.8') $toast.Lines '先頭の記録付き。'
Assert-CWTrue ($null -eq (New-CWRunToast -Events @() -Start $null)) '知らせることが無い: 通知しない。'
$toast = New-CWProblemToast -Problem $raised -Zone $tokyo
Assert-Lines @('Critical Watch: 発生 取得元の失敗', 'Red Hat: No response [x](https://example.com) in 30 s', '2026-12-10 10:02 から') (@($toast.Title) + $toast.Lines) '問題の発生。'
$late = [ordered]@{ Id = 'y'; RunId = $null; State = 'Raised'; Type = 'CollectionNotStarted'; Subject = '2026-12-10T01:00:00Z'; Since = '2026-12-10T01:30:00Z'; Until = $null; Detail = $null }
Assert-Lines @('Critical Watch: 発生 収集の止まり', '10:00 の予定の収集が始まっていない', '2026-12-10 10:30 に確認') (@((New-CWProblemToast -Problem $late -Zone $tokyo).Title) + (New-CWProblemToast -Problem $late -Zone $tokyo).Lines) '始まらなかった収集。'

# 10. 取得元が書いたとおりの関係（5.2、5.8）: 人が「RHEL 9 は影響なし」と「RHEL 8 は不明」を、
# また「ほかの製品の記載あり」と「記載なし」を見分けられる。
function Get-ProductLines {
    param([hashtable]$Records, [string]$Key, [int]$Day)
    $result = Invoke-Step $ready (New-Observed $Records) (Get-RunId $Day)
    $lines = Get-CardLines (New-CWEventMessage -Event $result.Events[0] -Settings $settings -Zone $tokyo)
    return , @($lines | Where-Object { $_ -match '^(RHEL|Amazon Linux|MySQL): ' })
}
$kev = @{ 'CVE-2026-40001' = (New-Obs -Kev '2026-12-09') }
$lines = Get-ProductLines @{ CISAKEV = $kev; RedHat = @{ 'CVE-2026-40001' = (New-Obs -Rows @((New-Row 'Red Hat Enterprise Linux 9' 'NotAffected' 'openssl'))) } } 'CVE-2026-40001' 10
Assert-CWEqual 'RHEL: 影響なしと明示。Red Hat の記載: Red Hat Enterprise Linux 9（openssl）は影響なし。記載の無い版とパッケージは未確認' $lines[0] '影響なしは版とパッケージを示し、ほかは不明のままにする。'
$lines = Get-ProductLines @{ CISAKEV = @{ 'CVE-2026-40002' = (New-Obs -Kev '2026-12-09') }; RedHat = @{ 'CVE-2026-40002' = (New-Obs -Rows @(
                (New-Row 'Red Hat Enterprise Linux 8' 'NotAffected' 'openssl'), (New-Row 'Red Hat Enterprise Linux 9' 'Will not fix' 'openssl'), (New-Row 'Red Hat Enterprise Linux 9' 'Affected' 'openssl-libs'))) } } 'CVE-2026-40002' 10
Assert-CWEqual 'RHEL: 関係あり（影響を確認）。Red Hat の記載: Red Hat Enterprise Linux 9（openssl-libs）は影響あり、Red Hat Enterprise Linux 9（openssl）は「Will not fix」、Red Hat Enterprise Linux 8（openssl）は影響なし' $lines[0] '影響ありの行を先に、知らない語は書かれたとおりに、その後に影響なし。'
$many = @(for ($i = 1; $i -le 8; $i++) { New-Row ('Red Hat Enterprise Linux ' + $i) 'Affected' 'kernel' })
$lines = Get-ProductLines @{ CISAKEV = @{ 'CVE-2026-40003' = (New-Obs -Kev '2026-12-09') }; RedHat = @{ 'CVE-2026-40003' = (New-Obs -Rows $many) } } 'CVE-2026-40003' 10
Assert-CWTrue ($lines[0].EndsWith('Red Hat Enterprise Linux 5（kernel）は影響あり、ほか 3行')) '5行と、残りの行数。'
$cpe = 'cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*'
$lines = Get-ProductLines @{ NVD = @{ 'CVE-2026-40004' = (New-Obs 9.8 -Rows @((New-Row $cpe 'Affected' 'before 9.9p2'), (New-Row 'cpe:2.3:a:openbsd:openssh:9.9:p1:*:*:*:*:*:*' 'Affected'), (New-Row $cpe 'Affected' '9.9p2'))) } } 'CVE-2026-40004' 10
Assert-Lines @(
    ('RHEL: 監視製品との関係を示す記載なし（記載: ' + $cpe + ' ほか1件）')
    'Amazon Linux: 公開資料で確認できず'
    'MySQL: 公開資料で確認できず'
) $lines '製品が使う取得元が記載したほかの製品と、記載が無いこと。'

# 11. 製品の当たらない通常の回（11章）: 重大な記録は、今の版が表示する20件を超えても、条件が
# 1つでも3つでも、Teams に1回ずつ届く。高だけのものは届かない。
$records = @{ NVD = @{}; RedHat = @{}; CISAKEV = @{} }
$records.NVD['CVE-2026-50001'] = (New-Obs 9.0)
$records.RedHat['CVE-2026-50002'] = (New-Obs -Rating 'Critical')
$records.CISAKEV['CVE-2026-50003'] = (New-Obs -Kev '2026-12-09')
$records.NVD['CVE-2026-50004'] = (New-Obs 9.8)
$records.RedHat['CVE-2026-50004'] = (New-Obs -Rating 'Critical')
$records.CISAKEV['CVE-2026-50004'] = (New-Obs -Kev '2026-12-09')
$records.NVD['CVE-2026-50005'] = (New-Obs 8.9)
$records.RedHat['CVE-2026-50005'] = (New-Obs -Rating 'Important')
for ($i = 10; $i -lt 35; $i++) { $records.NVD[('CVE-2026-500{0:00}' -f $i)] = (New-Obs 9.1) }
$run = Invoke-Step $ready (New-Observed $records) (Get-RunId 10)
$expected = New-Object 'Collections.Generic.List[string]'
foreach ($key in @('CVE-2026-50001', 'CVE-2026-50002', 'CVE-2026-50003', 'CVE-2026-50004')) { $expected.Add($key) }
for ($i = 10; $i -lt 35; $i++) { $expected.Add(('CVE-2026-500{0:00}' -f $i)) }
$headlines = New-Object 'Collections.Generic.List[string]'
foreach ($event in $run.Events) {
    $lines = Get-CardLines (New-CWEventMessage -Event $event -Settings $settings -Zone $tokyo)
    $headlines.Add(($lines[0] -split '  ')[1])
    if ($event.Key -ceq 'CVE-2026-50004') { Assert-CWEqual 'CVSS 9.8（NVD、v3.1）・Red Hat の評価 Critical・CISA KEV 掲載 2026-12-09' $lines[2] '条件が3つ: 3つを載せた1通のメッセージ。' }
}
$sortedExpected = $expected.ToArray(); [Array]::Sort($sortedExpected, [StringComparer]::Ordinal)
$sortedShown = $headlines.ToArray(); [Array]::Sort($sortedShown, [StringComparer]::Ordinal)
Assert-CWEqual ($sortedExpected -join ',') ($sortedShown -join ',') '重大な記録は、それぞれちょうど1通に載る。高いだけの記録は、どれにも載らない。'
Assert-CWEqual 'Critical Watch: 脆弱性 29件（うち KEV 2件）' (New-CWRunToast -Events $run.Events -Start $null).Title 'Windows 通知は、すべてを数える。'

Assert-CWEqual '' ((Get-CWRuleViolations -Path (Join-Path $script:CWRepositoryRoot 'src\Messages.ps1')) -join [Environment]::NewLine) '通知の文面の部品は、ソースの規則を守る。'

Write-Output ('合格 Test-Messages（PowerShell ' + $PSVersionTable.PSVersion + '）')
