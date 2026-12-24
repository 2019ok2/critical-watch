#Requires -Version 5.1
# 通知の文面（docs/design.md 5.8）: 判定が確定した出来事、監視の開始、運用の問題、定期報告から
# 作る、Teams のカードと Windows 通知の文。出来事は、実際の判定を動かして作る。どの行も、送る
# はずの JSON から読み直して確かめる。期待する文は、設計の 5.8 の文例から決める。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'JudgeTests.ps1')

$rhelOnly = New-TestSettings -Products @('RHEL 8')
$three = New-TestSettings
$mixed = New-TestSettings -Products @('RHEL 8') -Software @('nginx')

function Get-Card {
    # 出来事の Teams のメッセージの行。
    param([Parameter(Mandatory = $true)]$Event, [string[]]$Failed = @())
    return , (Get-CardLines (New-CWEventMessage -Event $Event -Failed $Failed -Zone $tokyo))
}

function Get-EventOf {
    # その回の出来事のうち、Key のもの。
    param([Parameter(Mandatory = $true)]$Result, [Parameter(Mandatory = $true)][string]$Key)
    foreach ($event in $Result.Events) { if ($event.Key -ceq $Key) { return $event } }
    throw ('失敗: ' + $Key + ' の出来事がありません。あるのは: ' + (Get-EventText $Result.Events))
}

function Get-CardBody($Message) { return (ConvertFrom-CWJson -Text $Message.Text)['attachments'][0]['content']['body'] }

function Get-BlockTypes($Message) {
    # カードのブロックの種類。R は、Markdown を解釈しない RichTextBlock。T は、Markdown の TextBlock。
    $types = [Collections.Generic.List[string]]::new()
    foreach ($block in (Get-CardBody $Message)) {
        if ([string]$block['type'] -ceq 'RichTextBlock') { $types.Add('R') } elseif ([string]$block['type'] -ceq 'TextBlock') { $types.Add('T') } else { $types.Add('?') }
    }
    return ($types.ToArray() -join '')
}

function Get-HeadColor($Message) { return [string](Get-CardBody $Message)[0]['inlines'][0]['color'] }

# 1. 出来事の通知。設計の3つの文例: 新規・KEV 追加、KEV 追加、確認済みを未確認に戻すクリティカル化。
$begin = Invoke-TestJudge -Settings $rhelOnly -RunId '20261205T010000000Z'
$long = 'A flaw was found in httpd. A remote attacker can bypass authentication via a crafted request that [is](https://example.com/x) **not** _checked_ by the server ' + ('word ' * 30)
$httpd = New-RedHat -Score 9.8 -Rating Critical -Rows @((New-Row $rhel 'httpd:2.4' -Scope 'httpd:2.4')) -Published '2026-12-06T02:00:00Z'
$httpd.Description = $long
$kernel = New-RedHat -Score 7.8 -Rating Important -Rows @((New-Row $rhel 'kernel' -Scope 'kernel-0:4.18.0-553.el8_10、RHSA-2026:1234'))
$kernel.Description = 'A use-after-free flaw was found in the Linux kernel.'
$openssh = New-RedHat -Score 7.5 -Rating Important -Rows @((New-Row $rhel 'openssh' -Status UnderInvestigation -Scope 'openssh'))
$openssh.Description = 'A race condition was found in the OpenSSH signal handler.'
$httpdKev = New-Kev -Vendor 'Apache' -Product 'HTTP Server' -Added '2026-12-09'
$run1 = Invoke-Next $begin -RunId '20261210T010000123Z' -With $rhelOnly -Reads @{
    RedHat  = [ordered]@{ 'CVE-2026-12345' = $httpd; 'CVE-2026-34567' = $kernel; 'CVE-2026-23456' = $openssh }
    CISAKEV = [ordered]@{ 'CVE-2026-12345' = $httpdKev }
}
Assert-CWEqual 'Became CVE-2026-12345 New+Kev' (Get-EventText $run1.Events) '新しく公開された、KEV に載った重大な CVE。'
$e1 = $run1.Events[0]
$message = New-CWEventMessage -Event $e1 -Zone $tokyo
Assert-Lines @(
    '新規・KEV 追加  CVE-2026-12345'
    '新規: 公開日 2026-12-06'
    'RHEL 8: 影響あり。Red Hat の評価 Critical・CVSS 9.8（Red Hat、v3.1）'
    '  Red Hat の記載: Red Hat Enterprise Linux 8（httpd:2.4）は影響あり'
    'CISA KEV 掲載 2026-12-09（KEV の記載: Apache HTTP Server）'
    ($long.Substring(0, 120) + '…')
    '[Red Hat](https://access.redhat.com/security/cve/cve-2026-12345) [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-12345)'
    '2026-12-10 10:00 の収集 ・ 20261210T010000123Z_CVE-2026-12345'
) (Get-CardLines $message) '新規・KEV 追加の通知は、設計の文例のとおり。'
# 外側の形は、今の版が送っているものと同じ。文は、Markdown を解釈しないブロックに入れる。
$sent = ConvertFrom-CWJson -Text $message.Text
$card = $sent['attachments'][0]['content']
Assert-CWEqual 'message|application/vnd.microsoft.card.adaptive|AdaptiveCard|1.4|Full' ([string]$sent['type'] + '|' + $sent['attachments'][0]['contentType'] + '|' + $card['type'] + '|' + $card['version'] + '|' + $card['msteams']['width']) 'Adaptive Card（版 1.4、幅いっぱい）で送る。'
Assert-CWEqual ('20261210T010000123Z_CVE-2026-12345|Event|' + [Text.Encoding]::UTF8.GetByteCount($message.Text)) ($message.Id + '|' + $message.Kind + '|' + $message.Bytes) 'メッセージは、ID、種類、送る文の UTF-8 での大きさを持つ。'
Assert-CWEqual 'RRRRRRTR|Attention' ((Get-BlockTypes $message) + '|' + (Get-HeadColor $message)) '取得元から来た文は、Markdown を解釈しないブロックに入れる。リンクだけが Markdown。見出しは赤。'

$kev2 = [ordered]@{ 'CVE-2026-12345' = $httpdKev; 'CVE-2026-34567' = New-Kev -Added '2026-12-10' }
$run2 = Invoke-Next $run1 -RunId '20261210T030000456Z' -With $rhelOnly -Reads @{ CISAKEV = $kev2 }
Assert-CWEqual 'Became CVE-2026-34567 Kev' (Get-EventText $run2.Events) '高い記録が KEV に載る。'
$e2 = $run2.Events[0]
Assert-Lines @(
    'KEV 追加  CVE-2026-34567'
    'RHEL 8: 影響あり。Red Hat の評価 Important・CVSS 7.8（Red Hat、v3.1）'
    '  Red Hat の記載: Red Hat Enterprise Linux 8（kernel-0:4.18.0-553.el8_10、RHSA-2026:1234）は影響あり。除くときの名前: kernel'
    'CISA KEV 掲載 2026-12-10（KEV の記載: Linux Kernel）'
    'A use-after-free flaw was found in the Linux kernel.'
    '[Red Hat](https://access.redhat.com/security/cve/cve-2026-34567) [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-34567)'
    '2026-12-10 12:00 の収集 ・ 20261210T030000456Z_CVE-2026-34567'
) (Get-Card $e2) 'KEV 追加の通知。掲載日は CISA KEV の行に書く。行には、Except に書ける名前が付く。'

$openssh91 = New-RedHat -Score 9.1 -Rating Important -Rows @((New-Row $rhel 'openssh' -Status UnderInvestigation -Scope 'openssh'))
$openssh91.Description = $openssh.Description
$run3 = Invoke-Next $run2 -RunId '20261210T080000789Z' -With $rhelOnly -Reviews @{ 'CVE-2026-23456' = 'Done' } -Reads @{ RedHat = [ordered]@{ 'CVE-2026-23456' = $openssh91 } }
$e3 = $run3.Events[0]
Assert-Lines @(
    'クリティカル化  CVE-2026-23456'
    'クリティカル化: CVSS 7.5 → 9.1（Red Hat、v3.1）'
    'RHEL 8: 調査中。Red Hat の評価 Important・CVSS 9.1（Red Hat、v3.1）'
    '  Red Hat の記載: Red Hat Enterprise Linux 8（openssh）は調査中'
    'A race condition was found in the OpenSSH signal handler.'
    '確認済みから未確認に戻した。前のメモは画面で見られる'
    '[Red Hat](https://access.redhat.com/security/cve/cve-2026-23456)'
    '2026-12-10 17:00 の収集 ・ 20261210T080000789Z_CVE-2026-23456'
) (Get-Card $e3) 'クリティカル化の通知。前の値と、確認状態を戻したことが分かる。'
$inProgress = Invoke-Next $run2 -RunId '20261210T080000789Z' -With $rhelOnly -Reviews @{ 'CVE-2026-23456' = 'InProgress' } -Reads @{ RedHat = [ordered]@{ 'CVE-2026-23456' = $openssh91 } }
Assert-CWEqual '確認中から未確認に戻した。前のメモは画面で見られる' (Get-Card $inProgress.Events[0])[5] '確認中だったことも分かる。'
$unreviewed = Invoke-Next $run2 -RunId '20261210T080000789Z' -With $rhelOnly -Reads @{ RedHat = [ordered]@{ 'CVE-2026-23456' = $openssh91 } }
Assert-CWEqual 7 (Get-Card $unreviewed.Events[0]).Count '確認状態を戻していなければ、その行は無い。'
# 上限を超えるメッセージは、説明文を、次に根拠の行を載せない。
$limit = $script:CWTeamsLimitBytes
try {
    $script:CWTeamsLimitBytes = $message.Bytes - 1
    $shorter = New-CWEventMessage -Event $e1 -Zone $tokyo
    $lines = Get-CardLines $shorter
    Assert-CWEqual ('7|' + '  Red Hat の記載: Red Hat Enterprise Linux 8（httpd:2.4）は影響あり|CISA KEV 掲載 2026-12-09（KEV の記載: Apache HTTP Server）|[Red Hat]') ([string]$lines.Count + '|' + $lines[3] + '|' + $lines[4] + '|' + $lines[5].Substring(0, 9)) '上限を超えたら、まず説明文を載せない。'
    $script:CWTeamsLimitBytes = $shorter.Bytes - 1
    $shortest = New-CWEventMessage -Event $e1 -Zone $tokyo
    Assert-CWEqual '  根拠の 1行は、収集の PC の画面で見られる' (Get-CardLines $shortest)[3] '次に、根拠の行を載せない。'
    $script:CWTeamsLimitBytes = $shortest.Bytes - 1
    Assert-ReadFails { New-CWEventMessage -Event $e1 -Zone $tokyo } 'バイトを超えます。' 'それでも収まらなければ、切り詰めずに、例外にする。'
}
finally { $script:CWTeamsLimitBytes = $limit }

# 2. 理由ごとの1行と、監視製品の行。
# 2a. 製品が増える。MySQL で重大な CVE が、RHEL 8 にも影響ありと分かる。
$begin = Invoke-TestJudge -Settings $three -RunId (Get-Day 1)
$oracle = New-Oracle -Score 9.8
$oracle.Url = 'https://www.oracle.com/security-alerts/cpujan2027.html'
$oracle.Description = 'Vulnerability in the MySQL Server product of Oracle MySQL.'
$oracle75 = New-Oracle -Score 7.5
$oracle75.Url = $oracle.Url
$run = Invoke-Next $begin 2 -With $three -Reads @{ OracleMySQL = [ordered]@{ 'CVE-2026-1040' = $oracle; 'CVE-2026-1041' = $oracle75 } }
$run = Invoke-Next $run 3 -With $three -Reads @{
    RedHat      = [ordered]@{
        'CVE-2026-1040' = New-RedHat -Score 5.0 -Rating Moderate -Rows @((New-Row $rhel 'mysql:8.0' -Scope 'mysql:8.0/mysql'))
        'CVE-2026-1041' = New-RedHat -Score 5.0 -Rating Moderate -Rows @((New-Row $rhel 'mysql:8.0' -Status UnderInvestigation -Scope 'mysql:8.0/mysql'))
    }
    OracleMySQL = [ordered]@{ 'CVE-2026-1040' = $oracle; 'CVE-2026-1041' = $oracle }
}
Assert-CWEqual 'Changed CVE-2026-1040 Target,Became CVE-2026-1041 Critical+Target' (Get-EventText $run.Events) '製品が増えた2件。'
$target = Get-EventOf $run 'CVE-2026-1040'
Assert-Lines @(
    '対象に該当  CVE-2026-1040'
    '対象に該当: 対象製品に RHEL 8 が加わった'
    'RHEL 8: 影響あり。Red Hat の評価 Moderate・CVSS 5.0（Red Hat、v3.1）'
    '  Red Hat の記載: Red Hat Enterprise Linux 8（mysql:8.0/mysql）は影響あり。除くときの名前: mysql:8.0'
    'MySQL: 影響あり。CVSS 9.8（Oracle、v3.1）'
    '  Oracle の記載: MySQL Server は影響あり'
    'Vulnerability in the MySQL Server product of Oracle MySQL.'
    '[Red Hat](https://access.redhat.com/security/cve/cve-2026-1040) [Oracle](https://www.oracle.com/security-alerts/cpujan2027.html)'
    '2026-12-10 10:00 の収集 ・ 20261210T010000000Z_CVE-2026-1040'
) (Get-Card $target) '関係ありの製品を、1つずつ、その製品の取得元の値で書く。説明文は、最初に観測した取得元のもの。'
$lines = Get-Card (Get-EventOf $run 'CVE-2026-1041')
Assert-Lines @(
    'クリティカル化・対象に該当  CVE-2026-1041'
    'クリティカル化: CVSS なし → 5.0（Red Hat、v3.1）、CVSS 7.5 → 9.8（Oracle、v3.1）、Red Hat の評価 なし → Moderate'
    '対象に該当: Red Hat が RHEL 8 への影響を調査中'
    'RHEL 8: 調査中。Red Hat の評価 Moderate・CVSS 5.0（Red Hat、v3.1）'
) @($lines[0], $lines[1], $lines[2], $lines[3]) '1件の出来事に、当てはまる理由をすべて載せる。調査中の製品は、そう書く。'
# 関係ありの根拠を得た取得元を、今回は取得できなかった: 確かめた日と、取得できなかったことの両方を書く。
$lines = Get-Card $target -Failed @('RedHat')
Assert-CWEqual 'RHEL 8: 影響あり（12/10 に確認）。Red Hat の評価 Moderate・CVSS 5.0（Red Hat、v3.1）。今回は取得できず|MySQL: 影響あり。CVSS 9.8（Oracle、v3.1）' ($lines[2] + '|' + $lines[4]) '取得できなかった取得元の製品には、確かめた日と、今回は取得できなかったことを書く。'
# Red Hat が、RHEL 8 の行をすべて影響なしにする。MySQL は続く。
$run = Invoke-Next $run 4 -With $three -Reads @{ RedHat = (New-Read -Id (Get-Day 4) -Records ([ordered]@{}) -Cleared @('CVE-2026-1040')) }
$message = New-CWEventMessage -Event (Get-EventOf $run 'CVE-2026-1040') -Zone $tokyo
$lines = Get-CardLines $message
Assert-CWEqual '製品との関係の訂正  CVE-2026-1040|製品との関係の訂正: RHEL 8 への影響を訂正（影響なしと明示）。MySQL は継続|MySQL: 影響あり。CVSS 9.8（Oracle、v3.1）|Attention' ($lines[0] + '|' + $lines[1] + '|' + $lines[2] + '|' + (Get-HeadColor $message)) '関係ありの製品が減ったことと、続く製品が分かる。'

# 2b. 影響の確定、スコアの変化、条件から外れた出来事。
$begin = Invoke-TestJudge -Settings $rhelOnly -RunId (Get-Day 1)
$many = [Collections.Generic.List[object]]::new()
foreach ($number in 1..6) { $many.Add((New-Row $rhel ('pkg' + $number) -Scope ('pkg' + $number + '-0:1.0-1.el8'))) }
$many.Add((New-Row $rhel 'zlib' -Status NotAffected -Scope 'zlib'))
$run = Invoke-Next $begin 2 -With $rhelOnly -Reads @{
    RedHat  = [ordered]@{
        'CVE-2026-1050' = New-RedHat -Rating Critical -Status UnderInvestigation
        'CVE-2026-1060' = New-RedHat -Score 9.1 -Rating Critical
        'CVE-2026-1080' = New-RedHat -Score 9.8 -Rating Important
        'CVE-2026-1081' = New-RedHat -Score 9.8 -Rating Critical
        'CVE-2026-1125' = New-RedHat -Score 3.3 -Rating Low
        'CVE-2026-1140' = New-RedHat -Rating Critical -Rows $many.ToArray()
        'CVE-2026-1141' = New-RedHat -Rating Critical -Rows @((New-Row $rhel 'zlib' -Status NotAffected -Scope 'zlib'), (New-Row $rhel 'openssl' -Status 'Fix deferred' -Scope 'openssl'), (New-Row $rhel 'gnutls' -Scope 'gnutls'))
    }
    CISAKEV = [ordered]@{ 'CVE-2026-1125' = New-Kev }
}
Assert-CWEqual 7 @($run.Events).Count '7件が届く。'
$lines = Get-Card (Get-EventOf $run 'CVE-2026-1140')
Assert-Lines @(
    '既公開・今回初検知  CVE-2026-1140'
    '既公開・今回初検知: 公開日 2026-11-01'
    'RHEL 8: 影響あり。Red Hat の評価 Critical'
    '  Red Hat の記載: Red Hat Enterprise Linux 8（pkg1-0:1.0-1.el8）は影響あり。除くときの名前: pkg1'
) @($lines[0], $lines[1], $lines[2], $lines[3]) '既公開・今回初検知の通知。スコアが無ければ、評価だけを書く。'
Assert-CWEqual '  Red Hat の記載: Red Hat Enterprise Linux 8（pkg5-0:1.0-1.el8）は影響あり。除くときの名前: pkg5|  ほか 2行|An example flaw.' ($lines[7] + '|' + $lines[8] + '|' + $lines[9]) '根拠の行は、1製品につき5行まで。残りは行数だけを書く。載せていない影響なしの行については、何も書かない。'
$lines = Get-Card (Get-EventOf $run 'CVE-2026-1141')
Assert-Lines @(
    '  Red Hat の記載: Red Hat Enterprise Linux 8（gnutls）は影響あり'
    '  Red Hat の記載: Red Hat Enterprise Linux 8（openssl）は「Fix deferred」'
    '  Red Hat の記載: Red Hat Enterprise Linux 8（zlib）は影響なし'
    '  記載の無い版とパッケージは未確認'
) @($lines[3], $lines[4], $lines[5], $lines[6]) '影響ありの行を先に書く。知らない状態名は、書かれたとおりに出す。影響なしの行を書いたら、ほかは未確認と書く。'
$two = New-RedHat -Score 9.3 -Rating Important
$two.Scores = @((New-Score 'Red Hat' '3.1' 9.3), (New-Score 'Red Hat' '4.0' 9.2))
$run = Invoke-Next $run 3 -With $rhelOnly -Reads @{
    RedHat  = (New-Read -Id (Get-Day 3) -Cleared @('CVE-2026-1081') -Records ([ordered]@{
                'CVE-2026-1050' = New-RedHat -Rating Critical
                'CVE-2026-1060' = $two
                'CVE-2026-1080' = New-RedHat -Score 5.0 -Rating Important
            }))
    CISAKEV = [ordered]@{}
}
Assert-CWEqual 5 @($run.Events).Count '5件が変わる。'
$lines = Get-Card (Get-EventOf $run 'CVE-2026-1050')
Assert-CWEqual '影響の確定  CVE-2026-1050|影響の確定: RHEL 8 への影響を Red Hat が確認' ($lines[0] + '|' + $lines[1]) '影響の確定。'
$lines = Get-Card (Get-EventOf $run 'CVE-2026-1060')
Assert-CWEqual 'スコアの変化  CVE-2026-1060|スコアの変化: CVSS 9.1 → 9.3（Red Hat、v3.1）、CVSS なし → 9.2（Red Hat、v4.0）、Red Hat の評価 Critical → Important|RHEL 8: 影響あり。Red Hat の評価 Important・CVSS 9.3（Red Hat、v3.1）・CVSS 9.2（Red Hat、v4.0）' ($lines[0] + '|' + $lines[1] + '|' + $lines[2]) 'スコアの変化は、前の値と今の値を書く。製品の行のスコアは、採点元と版ごとに、高い順。'
$message = New-CWEventMessage -Event (Get-EventOf $run 'CVE-2026-1080') -Zone $tokyo
$lines = Get-CardLines $message
Assert-CWEqual '条件から外れた  CVE-2026-1080|条件から外れた: 重大の条件から外れた（CVSS 9.8 → 5.0（Red Hat、v3.1））|RHEL 8: 影響あり。Red Hat の評価 Important・CVSS 5.0（Red Hat、v3.1）|' ($lines[0] + '|' + $lines[1] + '|' + $lines[2] + '|' + (Get-HeadColor $message)) '条件から外れた出来事は、前の値付きで、今の値を書く。見出しは通常の色。'
Assert-Lines @(
    '条件から外れた・製品との関係の訂正  CVE-2026-1081'
    '条件から外れた: 関係ありの監視製品が無くなった'
    '製品との関係の訂正: RHEL 8 への影響を訂正（影響なしと明示）'
    '[Red Hat](https://access.redhat.com/security/cve/cve-2026-1081)'
    '2026-12-10 10:00 の収集 ・ 20261210T010000000Z_CVE-2026-1081'
) (Get-Card (Get-EventOf $run 'CVE-2026-1081')) '行がすべて影響なしになった CVE。関係ありの製品が無いので、製品の行は無い。'
$lines = Get-Card (Get-EventOf $run 'CVE-2026-1125')
Assert-CWEqual '条件から外れた  CVE-2026-1125|条件から外れた: CISA KEV の掲載が終わった|RHEL 8: 影響あり。Red Hat の評価 Low・CVSS 3.3（Red Hat、v3.1）' ($lines[0] + '|' + $lines[1] + '|' + $lines[2]) 'KEV の掲載が終わった CVE。'
$toast = New-CWRunToast -Events @((Get-EventOf $run 'CVE-2026-1080')) -Start $null
Assert-CWEqual 'Critical Watch: 脆弱性 1件（うち KEV 0件）|CVE-2026-1080 条件から外れた 9.8 → 5.0' ($toast.Title + '|' + ($toast.Lines -join '|')) 'Windows 通知にも、前の値と今の値が出る。'

# 2c. 個別に入れたソフト。NVD と KEV の、名前に当たった行を書く。
$begin = Invoke-TestJudge -Settings $mixed -RunId (Get-Day 1)
$nvd = [ordered]@{
    'CVE-2026-1100' = New-Nvd -Score 9.8 -Names @('F5 NGINX Plus')
    'CVE-2026-1101' = New-Obs -Score 9.8 -Scorer 'NVD' -Rows @((New-Row 'cpe:2.3:a:nginxui:nginx_ui:*:*:*:*:*:*:*:*' 'nginx_ui' -Scope '2.0.0 より前'))
    'CVE-2026-1104' = New-Obs -Score 9.1 -Scorer 'NVD' -Rows $null -Description 'A flaw in the NGINX ingress controller.'
}
$run = Invoke-Next $begin 2 -With $mixed -Reads @{ NVD = $nvd; CISAKEV = [ordered]@{ 'CVE-2026-1100' = New-Kev -Vendor 'F5' -Product 'NGINX Plus' -Added '2026-12-08' } }
Assert-Lines @(
    '既公開・今回初検知・KEV 追加  CVE-2026-1100'
    '既公開・今回初検知: 公開日 2026-11-01'
    'nginx: 影響あり。CVSS 9.8（NVD、v3.1）'
    '  NVD の記載: F5 NGINX Plus は影響あり。除くときの名前: NGINX Plus'
    '  CISA KEV の記載: F5 NGINX Plus は影響あり。除くときの名前: NGINX Plus'
    'CISA KEV 掲載 2026-12-08（KEV の記載: F5 NGINX Plus）'
    'An example flaw.'
    '[NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-1100) [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-1100)'
    '2026-12-09 10:00 の収集 ・ 20261209T010000000Z_CVE-2026-1100'
) (Get-Card (Get-EventOf $run 'CVE-2026-1100')) '個別に入れたソフトの通知。名前に当たった行と、Except に書ける名前が分かる。'
Assert-CWEqual '  NVD の記載: cpe:2.3:a:nginxui:nginx_ui:*:*:*:*:*:*:*:*（2.0.0 より前）は影響あり。除くときの名前: nginx_ui' (Get-Card (Get-EventOf $run 'CVE-2026-1101'))[3] 'CPE の行にも、Except に書ける名前が付く。'
Assert-CWEqual ('  NVD の記載: ' + $script:CWDescriptionRowName) (Get-Card (Get-EventOf $run 'CVE-2026-1104'))[3] '製品の記載が無く、説明文で当たったことが分かる。'
$run = Invoke-Next $run 3 -With $mixed -Reads @{ NVD = [ordered]@{ 'CVE-2026-1101' = New-Obs -Scorer 'NVD' -Rejected -Description 'Rejected reason: not a security issue.' } }
$lines = Get-Card (Get-EventOf $run 'CVE-2026-1101')
Assert-CWEqual '条件から外れた・製品との関係の訂正  CVE-2026-1101|条件から外れた: 関係ありの監視製品が無くなった|製品との関係の訂正: nginx との関係を示す記載が無くなった' ($lines[0] + '|' + $lines[1] + '|' + $lines[2]) 'NVD が取り下げた CVE。'

# 2d. リンクは、取得元ごとに決まった形の URL だけ。製品の取得元を先に、CISA KEV を最後に並べる。
$links = [ordered]@{ NVD = $null; CISAKEV = $null; AmazonLinux2023 = 'https://alas.aws.amazon.com/AL2023/ALAS2023-2026-001.html'; OracleMySQL = 'https://www.oracle.com/security-alerts/cpujan2027.html' }
Assert-CWEqual '[ALAS](https://alas.aws.amazon.com/AL2023/ALAS2023-2026-001.html) [Oracle](https://www.oracle.com/security-alerts/cpujan2027.html) [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-0001) [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-0001)' (Get-CWLinkText -Key 'CVE-2026-0001' -Links $links) 'CVE の ID から作るリンクと、その取得元のサイトの勧告の URL。'
$links.AmazonLinux2023 = 'https://alas.aws.amazon.com/x)[y](https://evil.example.com'
Assert-CWEqual '[Oracle](https://www.oracle.com/security-alerts/cpujan2027.html)' (Get-CWLinkText -Key 'ALAS2023-2026-001' -Links $links) '勧告の ID からはリンクを作らない。リンクを閉じてしまう文字のある URL は載せない。'
$links.OracleMySQL = 'https://example.com/security-alerts/cpujan2027.html'
Assert-CWEqual '' (Get-CWLinkText -Key 'ALAS2023-2026-001' -Links $links) 'その取得元のサイトでない URL は載せない。'

# 3. 監視の開始。
$all = New-TestSettings -Software @('nginx')
$first = Invoke-TestJudge -Settings $all -RunId '20261210T010000123Z' -Reads @{
    RedHat      = [ordered]@{
        'CVE-2026-2001' = New-RedHat -Score 9.8 -Rating Critical
        'CVE-2026-2002' = New-RedHat -Score 3.3 -Rating Low -Items @('kernel')
        'CVE-2026-2003' = New-RedHat -Rating Critical -Status UnderInvestigation
    }
    CISAKEV     = [ordered]@{ 'CVE-2026-2002' = New-Kev; 'CVE-2026-2005' = New-Kev -Vendor 'F5' -Product 'NGINX Plus' }
    OracleMySQL = [ordered]@{ 'CVE-2026-2004' = New-Oracle -Score 9.8 }
    NVD         = [ordered]@{ 'CVE-2026-2005' = New-Nvd -Score 9.8 -Names @('F5 NGINX Plus') }
}
$coverage = @(
    [ordered]@{ Source = 'NVD'; Read = $true; Unread = 0; Since = @([ordered]@{ Name = 'nginx'; Since = '2026-08-12T01:00:00.123Z' }); Pending = @() }
    [ordered]@{ Source = 'CISAKEV'; Read = $true; Unread = 0 }
    [ordered]@{ Source = 'AmazonLinux2023'; Read = $true; Unread = 0 }
    [ordered]@{ Source = 'OracleMySQL'; Read = $true; Unread = 0 }
    [ordered]@{ Source = 'RedHat'; Read = $true; Unread = 0 }
)
$counts = [ordered]@{ Products = 3; Software = 1 }
$message = New-CWStartMessage -Start $first.Start -Coverage $coverage -Counts $counts -Zone $tokyo
Assert-Lines @(
    '監視の開始  初めての収集で 5件（うち KEV 2件）'
    '確かめた範囲: CISA KEV、ALAS、Oracle、Red Hat は全件。NVD は 2026-08-12 以降の変更だけ（nginx）。監視製品は、基本の製品 3、個別に入れたソフト 1'
    '確かめていない範囲: NVD の 2026-08-12 より前の変更（nginx）'
    'RHEL 8: 通知の条件に当たった 3件。行の名前: openssl 2、kernel 1'
    'Amazon Linux 2023: 通知の条件に当たるものは無かった'
    'MySQL: 通知の条件に当たった 1件。行の名前: MySQL Server 1'
    'nginx: NVD と KEV で当たった CVE 1件（通知の条件に当たったのは 1件）。当たった製品名: NGINX Plus 1'
    'CVE-2026-2005  nginx・CVSS 9.8・KEV'
    'CVE-2026-2002  RHEL 8・CVSS 3.3・KEV'
    'CVE-2026-2001  RHEL 8・CVSS 9.8'
    'CVE-2026-2004  MySQL・CVSS 9.8'
    'CVE-2026-2003  RHEL 8（調査中）・Red Hat の評価 Critical'
    '2026-12-10 10:00 の収集 ・ 20261210T010000123Z_start'
) (Get-CardLines $message) '監視の開始は、何を数え、何を確かめ、何を確かめていないかを書く。KEV に載ったものが先で、次にスコアの高い順。'
Assert-CWEqual '20261210T010000123Z_start|Start|Attention' ($message.Id + '|' + $message.Kind + '|' + (Get-HeadColor $message)) '監視の開始のメッセージの ID と種類。'
# 確かめていない範囲: 取得できなかった取得元、読めない記録、NVD がまだ確かめていない名前。
$partial = @(
    [ordered]@{ Source = 'NVD'; Read = $true; Unread = 2; Since = @([ordered]@{ Name = 'nginx'; Since = '2026-08-12T01:00:00.123Z' }, [ordered]@{ Name = 'Redis'; Since = '2026-08-12T01:00:00.123Z' }, [ordered]@{ Name = 'Grafana'; Since = '2026-12-01T01:00:00.000Z' }); Pending = @('Zabbix') }
    [ordered]@{ Source = 'CISAKEV'; Read = $true; Unread = 0 }
    [ordered]@{ Source = 'OracleMySQL'; Read = $false; Unread = 0 }
)
Assert-Lines @(
    '確かめた範囲: CISA KEV は全件。NVD は 2026-08-12 以降の変更だけ（nginx、Redis）。NVD は 2026-12-01 以降の変更だけ（Grafana）'
    '確かめていない範囲: NVD の 2026-08-12 より前の変更（nginx、Redis）。NVD の 2026-12-01 より前の変更（Grafana）。NVD は、Zabbix をまだ確かめていない。NVD の読めない記録 2件。Oracle は取得できず'
) (Get-CWStartScopeLines -Coverage $partial -Counts $null -Zone $tokyo) '確かめた範囲と、確かめていない範囲を分けて書く。'
Assert-Lines @('確かめた範囲: なし', '確かめていない範囲: なし') (Get-CWStartScopeLines -Coverage @() -Counts $null -Zone $tokyo) '範囲を渡さなければ、なしと書く。'
# 見出しに、広がった範囲を書く。0件でも送る。
$begin = Invoke-TestJudge -Settings $rhelOnly -RunId (Get-Day 1)
Assert-CWEqual '監視の開始  初めての収集で 0件（うち KEV 0件）|RHEL 8: 通知の条件に当たるものは無かった' ((Get-CardLines (New-CWStartMessage -Start $begin.Start -Zone $tokyo))[0] + '|' + (Get-CardLines (New-CWStartMessage -Start $begin.Start -Zone $tokyo))[3]) '0件でも、監視の開始を送る。'
$webkit = [ordered]@{ 'CVE-2026-1022' = New-RedHat -Score 9.8 -Rating Critical -Items @('webkit2gtk3') }
$run = Invoke-Next $begin 2 -With $rhelOnly -Reads @{ RedHat = $webkit }
$without = New-TestSettings -Products @(@{ Name = 'RHEL 8'; Except = @('webkit2gtk3') })
$run = Invoke-Next $run 3 -With $without
$back = Invoke-Next $run 4 -With $rhelOnly
$lines = Get-CardLines (New-CWStartMessage -Start $back.Start -Zone $tokyo)
Assert-CWEqual '監視の開始  RHEL 8 の Except から webkit2gtk3 を外した。1件（うち KEV 0件）|RHEL 8: 通知の条件に当たった 1件。行の名前: webkit2gtk3 1|CVE-2026-1022  RHEL 8・CVSS 9.8' ($lines[0] + '|' + $lines[3] + '|' + $lines[4]) 'Except から名前を外した回の、監視の開始。'
$typo = New-TestSettings -Products @('RHEL 8', 'MySQL') -Software @('ngnix')
$added = Invoke-Next $back 5 -With $typo -Reads @{ NVD = $nvd; OracleMySQL = [ordered]@{ 'CVE-2026-2004' = New-Oracle -Score 9.8 } }
$since = @([ordered]@{ Source = 'NVD'; Read = $true; Unread = 0; Since = @([ordered]@{ Name = 'ngnix'; Since = '2026-08-14T01:00:00.000Z' }); Pending = @() })
$lines = Get-CardLines (New-CWStartMessage -Start $added.Start -Coverage $since -Zone $tokyo)
Assert-CWEqual '監視の開始  MySQL、ngnix の監視を始めた。1件（うち KEV 0件）|MySQL: 通知の条件に当たった 1件。行の名前: MySQL Server 1|ngnix: 過去120日に変更された CVE と、KEV に、この名前に当たるものは無かった。名前の書き方が違うかもしれない' ($lines[0] + '|' + $lines[3] + '|' + $lines[4]) '製品を加えた回の、監視の開始。当たるものが無い名前は、書き方が違うかもしれないと書く。'
Assert-CWEqual 'ngnix: KEV に、この名前に当たるものは無かった。NVD は、まだ確かめていない' (Get-CardLines (New-CWStartMessage -Start $added.Start -Zone $tokyo))[4] 'NVD がまだ確かめていない名前は、そう書く。'
# 1通に載せきれないときは、収まる件数だけを載せ、残りは画面で見られると書く。
$big = [ordered]@{}
foreach ($name in $first.Start.Keys) { $big[$name] = $first.Start[$name] }
$items = [Collections.Generic.List[object]]::new()
foreach ($number in 1..300) { $items.Add([ordered]@{ Key = ('CVE-2026-9{0:0000}' -f $number); Now = $first.Start.Items[0].Now }) }
$big.Items = $items.ToArray()
$big.Count = 300
$message = New-CWStartMessage -Start $big -Coverage $coverage -Counts $counts -Zone $tokyo
$lines = Get-CardLines $message
$shown = @($lines | Where-Object { $_.StartsWith('CVE-2026-9') }).Count
Assert-CWTrue ($shown -gt 10 -and $shown -lt 300 -and $message.Bytes -le $script:CWTeamsLimitBytes) ('300件のうち、1通に収まる件数だけを載せる（載せた件数: ' + $shown + '）。')
Assert-CWEqual ('本文に ' + $shown + '件。全 300件は収集の PC の画面で見られる') $lines[$lines.Count - 2] '残りは、画面で見られると書く。'

# 4. 運用の問題。設計の文例のとおり。取得元から来た文は、そのまま表示する。
$raised = [ordered]@{ Id = '20261210T010546123Z_source-failed-RedHat_raised'; RunId = '20261210T010000123Z'; State = 'Raised'; Type = 'SourceFailed'; Subject = 'RedHat'; Since = '20261210T010546123Z'; Until = $null; Detail = '合わせて5分で受け取り終えなかった'; Next = '2026-12-10T01:30:00Z' }
$message = New-CWProblemMessage -Problem $raised -Zone $tokyo
Assert-Lines @(
    '発生  取得元の失敗: Red Hat'
    '2026-12-10 10:05 から。合わせて5分で受け取り終えなかった'
    'この間、Red Hat の範囲は確かめていない。0件という意味ではない'
    '次の収集（10:30 の予定）で、もう一度取る'
    '2026-12-10 10:00 の収集 ・ 20261210T010546123Z_source-failed-RedHat_raised'
) (Get-CardLines $message) '取得元の失敗の発生。'
Assert-CWEqual '20261210T010546123Z_source-failed-RedHat_raised|Problem|Warning|RRRRR' ($message.Id + '|' + $message.Kind + '|' + (Get-HeadColor $message) + '|' + (Get-BlockTypes $message)) '発生の見出しは黄。'
$raised.Next = '2026-12-11T01:00:00Z'
Assert-CWEqual '次の収集（12/11 10:00 の予定）で、もう一度取る' (Get-CardLines (New-CWProblemMessage -Problem $raised -Zone $tokyo))[3] 'その日の最後の収集なら、次の予定のある日の最初の時刻を書く。'
$raised.Remove('Next')
$raised.Detail = 'HTTP 503: [x](https://example.com) **busy** ' + ('retry later ' * 30)
$lines = Get-CardLines (New-CWProblemMessage -Problem $raised -Zone $tokyo)
Assert-CWEqual ('2026-12-10 10:05 から。' + $raised.Detail.Substring(0, 200) + '…|次の収集で、もう一度取る') ($lines[1] + '|' + $lines[3]) 'エラーの文は、先頭の約200文字を、そのまま載せる。予定を読めないときは、時刻を書かない。'
$resolved = [ordered]@{ Id = '20261210T013117456Z_source-failed-RedHat_resolved'; RunId = '20261210T013000456Z'; State = 'Resolved'; Type = 'SourceFailed'; Subject = 'RedHat'; Since = '20261210T010546123Z'; Until = '20261210T013117456Z'; Detail = $null }
$message = New-CWProblemMessage -Problem $resolved -Zone $tokyo
Assert-Lines @(
    '復旧  取得元の失敗: Red Hat'
    '2026-12-10 10:31 に取得できた。止まっていた期間は 2026-12-10 10:05〜10:31'
    '2026-12-10 10:30 の収集 ・ 20261210T013117456Z_source-failed-RedHat_resolved'
) (Get-CardLines $message) '取得元の失敗の復旧。'
Assert-CWEqual 'Good' (Get-HeadColor $message) '復旧の見出しは緑。'
$resolved.Since = '2026-12-09T08:00:00Z'
Assert-CWEqual '2026-12-10 10:31 に取得できた。止まっていた期間は 2026-12-09 17:00〜2026-12-10 10:31' (Get-CardLines (New-CWProblemMessage -Problem $resolved -Zone $tokyo))[1] '日をまたいだ期間は、終わりにも日付を書く。'
$warning = [ordered]@{ Id = '20261211T030058123Z_source-warning-RedHat_raised'; RunId = '20261211T030000123Z'; State = 'Raised'; Type = 'SourceWarning'; Subject = 'RedHat'; Since = '20261211T030058123Z'; Until = $null; Detail = 'Red Hat のファイルが、6時間を超えて作り直されていない（ファイルの時点 2026-12-11 05:12）。内容は判定に使った。それより後の Red Hat の変更は入っていない' }
Assert-Lines @(
    '発生  取得元の警告: Red Hat'
    '2026-12-11 12:00 から。Red Hat のファイルが、6時間を超えて作り直されていない（ファイルの時点 2026-12-11 05:12）。内容は判定に使った。それより後の Red Hat の変更は入っていない'
    '2026-12-11 12:00 の収集 ・ 20261211T030058123Z_source-warning-RedHat_raised'
) (Get-CardLines (New-CWProblemMessage -Problem $warning -Zone $tokyo)) '取得元の警告。'
$detail = '読めない記録 1件: CVE-2026-148066（NVD の CVE-2026-148066: configurations の項目: nodes が null です。）'
$unread = [ordered]@{ Id = '20261211T010000123Z_source-unread-NVD_raised'; RunId = '20261211T010000123Z'; State = 'Raised'; Type = 'SourceUnread'; Subject = 'NVD'; Since = '2026-12-11T01:02:00Z'; Until = $null; Detail = $detail }
Assert-Lines @(
    '発生  読めない記録: NVD'
    ('2026-12-11 10:02 から。' + $detail)
    '読めた記録は判定に使った。読めない記録が重大かどうかは分からない。NVD の原典で確かめる'
    '2026-12-11 10:00 の収集 ・ 20261211T010000123Z_source-unread-NVD_raised'
) (Get-CardLines (New-CWProblemMessage -Problem $unread -Zone $tokyo)) '読めない記録。'
$unread.Detail = '読めない記録 12件: ' + ((1..10 | ForEach-Object { 'CVE-2026-1480{0:00}（理由）' -f $_ }) -join '、') + '、ほか 2件'
Assert-CWEqual ('2026-12-11 10:02 から。' + $unread.Detail) (Get-CardLines (New-CWProblemMessage -Problem $unread -Zone $tokyo))[1] '読めない記録の ID は、切らない。'
$settingsProblem = [ordered]@{ Id = '20261211T010000123Z_settings-problem_raised'; RunId = '20261211T010000123Z'; State = 'Raised'; Type = 'SettingsProblem'; Subject = 'config\settings.json'; Since = '2026-12-11T01:00:00Z'; Until = $null; Detail = '3行目: Products の 1 番目の Name が、決まった名前ではありません: RHEL8'; Continues = $true }
Assert-Lines @(
    '発生  設定の問題: config\settings.json'
    '2026-12-11 10:00 から。3行目: Products の 1 番目の Name が、決まった名前ではありません: RHEL8'
    '前に通った設定で、収集を続けている。設定ファイルを直すと、次の収集から効く'
    '2026-12-11 10:00 の収集 ・ 20261211T010000123Z_settings-problem_raised'
) (Get-CardLines (New-CWProblemMessage -Problem $settingsProblem -Zone $tokyo)) '設定の問題。場所と理由が分かり、前に通った設定で続けていることが分かる。'
$settingsProblem.Continues = $false
Assert-CWEqual '通った設定がまだ無いので、取得元を調べていない。設定ファイルを直すと、次の収集から調べる' (Get-CardLines (New-CWProblemMessage -Problem $settingsProblem -Zone $tokyo))[2] '通った設定がまだ無いときは、調べていないと書く。'
foreach ($case in @(@('SourceUnread', 'NVD', 'に、すべての記録を読めた。続いていた期間は '), @('SourceWarning', 'RedHat', 'に、警告が無くなった。続いていた期間は '), @('SettingsProblem', 'config\settings.json', 'に、設定ファイルが通った。続いていた期間は '), @('CollectionStopped', '20261211T010000123Z', 'に直った。続いていた期間は '))) {
    $fixed = [ordered]@{ Id = 'x_resolved'; RunId = '20261211T030000123Z'; State = 'Resolved'; Type = $case[0]; Subject = $case[1]; Since = '2026-12-11T01:00:00Z'; Until = '2026-12-11T03:00:30Z'; Detail = $null }
    Assert-CWEqual ('2026-12-11 12:00 ' + $case[2] + '2026-12-11 10:00〜12:00') (Get-CardLines (New-CWProblemMessage -Problem $fixed -Zone $tokyo))[1] ('復旧の文: ' + $case[0])
}
$teamsFailed = [ordered]@{ Id = 'x'; RunId = '20261210T010000123Z'; State = 'Raised'; Type = 'TeamsFailed'; Subject = 'Teams'; Since = '2026-12-10T01:02:00Z'; Until = $null; Detail = 'HTTP 500' }
Assert-ReadFails { New-CWProblemMessage -Problem $teamsFailed -Zone $tokyo } 'Teams には TeamsFailed を知らせません' 'Teams への送信の失敗は、Teams に送らない。'

# 5. 定期報告。
$report = [ordered]@{
    Id = 'report_20261210T0100Z'; RunId = '20261210T010000123Z'; Scheduled = '2026-12-10T01:00:00Z'; PreviousScheduled = '2026-12-09T01:00:00Z'
    FinishedAt = '2026-12-10T01:02:10Z'; Late = $false; Runs = 15
    Sources = @(
        [ordered]@{ Source = 'NVD'; LastSuccess = '2026-12-10T01:00:20Z'; FailedSince = $null; FileTime = $null }
        [ordered]@{ Source = 'CISAKEV'; LastSuccess = '2026-12-10T01:00:30Z'; FailedSince = $null; FileTime = $null }
        [ordered]@{ Source = 'AmazonLinux2023'; LastSuccess = '2026-12-10T01:00:40Z'; FailedSince = $null; FileTime = $null }
        [ordered]@{ Source = 'OracleMySQL'; LastSuccess = '2026-12-10T01:00:50Z'; FailedSince = $null; FileTime = $null }
        [ordered]@{ Source = 'RedHat'; LastSuccess = '2026-12-10T01:01:10Z'; FailedSince = $null; FileTime = '2026-12-10T00:12:00Z' }
    )
    EventReasons = @('New', 'Critical', 'Kev'); Unreviewed = 12; Counts = [ordered]@{ Products = 3; Software = 4 }
    Problems = @(); OldestUnsent = $null
}
$message = New-CWReportMessage -Report $report -Zone $tokyo
Assert-Lines @(
    '定期報告  2026-12-10（木）10:00 の予定'
    '使っている5つの取得元をすべて確かめた。通知の対象の更新は3件'
    '期間: 2026-12-09 10:00 の報告から。収集 15回。確認を終えた時刻 2026-12-10 10:02'
    '出来事: 3件（新規 1、クリティカル化 1、KEV 追加 1）。未確認 12件'
    '最後に成功した時刻: NVD 10:00、CISA KEV 10:00、ALAS 10:00、Oracle 10:00、Red Hat 10:01（ファイルは 09:12 の時点）'
    '監視製品: 基本の製品 3、個別に入れたソフト 4'
    '確かめていない範囲: なし'
    '続いている問題: なし'
    'いちばん古い未送信: なし'
    '2026-12-10 10:00 の収集 ・ report_20261210T0100Z'
) (Get-CardLines $message) 'すべての取得元を確かめた定期報告。'
Assert-CWEqual 'report_20261210T0100Z|Report|' ($message.Id + '|' + $message.Kind + '|' + (Get-HeadColor $message)) '定期報告のメッセージの ID と種類。見出しは通常の色。'
$report.Late = $true
$report.RunId = '20261210T020200000Z'
$report.PreviousScheduled = $null
$report.Sources[4].LastSuccess = '2026-12-09T08:03:00Z'
$report.Sources[4].FailedSince = '2026-12-10T00:31:00Z'
$report.Sources[4].FileTime = $null
$report.EventReasons = @()
$report.Problems = @([ordered]@{ Type = 'SourceFailed'; Subject = 'RedHat'; Since = '2026-12-10T00:31:00Z' }, [ordered]@{ Type = 'SettingsProblem'; Subject = 'config\settings.json'; Since = '2026-12-10T00:00:00Z' })
$report.OldestUnsent = [ordered]@{ Id = '20261209T080000000Z_CVE-2026-0001'; RunId = '20261209T080000000Z' }
Assert-Lines @(
    '定期報告  2026-12-10（木）10:00 の予定'
    '10:00 の予定の収集が無く、11:02 の収集で作った'
    '4つの取得元を確かめた。確かめた範囲で更新は0件。Red Hat は取得できず'
    '期間: 監視の開始から。収集 15回。確認を終えた時刻 2026-12-10 10:02'
    '出来事: 0件。未確認 12件'
    '最後に成功した時刻: NVD 10:00、CISA KEV 10:00、ALAS 10:00、Oracle 10:00、Red Hat 12-09 17:03'
    '監視製品: 基本の製品 3、個別に入れたソフト 4'
    '確かめていない範囲: Red Hat は 2026-12-10 09:31 から取得できず'
    '続いている問題: 取得元の失敗: Red Hat（2026-12-10 09:31 から）、設定の問題: config\settings.json（2026-12-10 09:00 から）'
    'いちばん古い未送信: 20261209T080000000Z_CVE-2026-0001（2026-12-09 17:00 の収集）'
    '2026-12-10 11:02 の収集 ・ report_20261210T0100Z'
) (Get-CardLines (New-CWReportMessage -Report $report -Zone $tokyo)) '遅れた報告は、遅れたことと、確かめられなかった範囲、続いている問題、いちばん古い未送信を示す。'

# 6. Windows 通知。脆弱性は、判定の回ごとに1つ。運用の問題は、発生と復旧ごとに1つ。
$toast = New-CWRunToast -Events (Get-CWOrdered @($e3, $e2, $e1)) -Start $null
Assert-Lines @('Critical Watch: 脆弱性 3件（うち KEV 2件）', 'CVE-2026-12345 新規・KEV 追加 9.8', 'CVE-2026-34567 KEV 追加 7.8 ほか1件') (@($toast.Title) + $toast.Lines) '見出しに件数。続く2行に、Teams と同じ並びで先頭の2件と、残りの件数。'
$toast = New-CWRunToast -Events @($e3) -Start $null
Assert-Lines @('Critical Watch: 脆弱性 1件（うち KEV 0件）', 'CVE-2026-23456 クリティカル化 7.5 → 9.1') (@($toast.Title) + $toast.Lines) 'クリティカル化には、前の値と今の値。'
$toast = New-CWRunToast -Events @($e1) -Start $first.Start
Assert-Lines @('Critical Watch: 脆弱性 1件（うち KEV 1件）', '監視の開始 5件（うち KEV 2件）', 'CVE-2026-12345 新規・KEV 追加 9.8') (@($toast.Title) + $toast.Lines) '監視の開始があれば、先頭に1行を置く。'
$toast = New-CWRunToast -Events @() -Start $first.Start
Assert-Lines @('Critical Watch: 監視の開始 5件（うち KEV 2件）', 'CVE-2026-2005  nginx・CVSS 9.8・KEV', 'CVE-2026-2002  RHEL 8・CVSS 3.3・KEV ほか3件') (@($toast.Title) + $toast.Lines) '監視の開始だけの回。'
$toast = New-CWRunToast -Events @() -Start $begin.Start
Assert-CWEqual 'Critical Watch: 監視の開始 0件（うち KEV 0件）|0' ($toast.Title + '|' + @($toast.Lines).Count) '0件の監視の開始も、知らせる。'
Assert-CWTrue ($null -eq (New-CWRunToast -Events @() -Start $null)) '知らせることが無い回は、通知しない。'
$raised.Detail = '合わせて5分で受け取り終えなかった'
$toast = New-CWProblemToast -Problem $raised -Zone $tokyo
Assert-Lines @('Critical Watch: 発生 取得元の失敗', 'Red Hat: 合わせて5分で受け取り終えなかった', '2026-12-10 10:05 から') (@($toast.Title) + $toast.Lines) '運用の問題の発生。'
$raised.Detail = 'HTTP 503: ' + ('retry later ' * 10)
Assert-CWEqual ('Red Hat: ' + $raised.Detail.Substring(0, 60) + '…') (New-CWProblemToast -Problem $raised -Zone $tokyo).Lines[0] 'Windows 通知の文は、先頭の約60文字。'
$toast = New-CWProblemToast -Problem $resolved -Zone $tokyo
Assert-Lines @('Critical Watch: 復旧 取得元の失敗', 'Red Hat', '2026-12-10 10:31 に直った') (@($toast.Title) + $toast.Lines) '運用の問題の復旧。'
$toast = New-CWProblemToast -Problem $teamsFailed -Zone $tokyo
Assert-Lines @('Critical Watch: 発生 Teams への送信の失敗', 'Teams: HTTP 500', '2026-12-10 10:02 から') (@($toast.Title) + $toast.Lines) 'Teams への送信の失敗は、Windows 通知だけに出す。'
$late = [ordered]@{ Id = 'y'; RunId = $null; State = 'Raised'; Type = 'CollectionNotStarted'; Subject = '2026-12-10T01:00:00Z'; Since = '2026-12-10T01:30:00Z'; Until = $null; Detail = $null }
$toast = New-CWProblemToast -Problem $late -Zone $tokyo
Assert-Lines @('Critical Watch: 発生 収集の止まり', '10:00 の予定の収集が始まっていない', '2026-12-10 10:30 に確認') (@($toast.Title) + $toast.Lines) '収集の止まりは、始まるはずの時刻と、見つけた時刻を書く。'
$late.State = 'Resolved'
$late.Until = '2026-12-10T02:00:10Z'
$toast = New-CWProblemToast -Problem $late -Zone $tokyo
Assert-Lines @('Critical Watch: 復旧 収集の止まり', '10:00 の予定の後に収集が始まった', '2026-12-10 11:00 に直った') (@($toast.Title) + $toast.Lines) '収集の止まりの復旧。'

Confirm-SourceRules 'src\Messages.ps1'

Write-Output ('合格 Test-Messages（PowerShell ' + $PSVersionTable.PSVersion + '）')
