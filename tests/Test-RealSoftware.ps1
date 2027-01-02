#Requires -Version 5.1
# 個別に入れたソフトの、版と名前のテスト（docs/design.md 5.5、7.1 の「個別に入れたソフト」、11章の「実際の取得元でのテスト」）。
# 実際の NVD と CISA KEV から、収集のコード（Invoke-CWCollection）で取り、次を確かめる。
#   (1) 版を書いたソフト: NVD の公式の検索が「その版に残っている」と答える CVE のうち、通知の条件に当たるものを、すべて知らせる。
#       公開元が、その版の系列の、直った版を書いていて、NVD が、いくつもの系列をまとめて書いているだけのものは、除く。
#   (2) 検索の答えに無いのに知らせたものは、どれも、記録の原文に、その版に影響があると書いてある。NVD と公開元のどちらかが、その版の
#       系列の、直った版を書いていて、もう一方が、系列をまとめて書いているだけのものは、知らせない。
#   (3) 版で決められないものは、直近2か月に変更されたか、KEV に載っているものだけを、すべて、「影響するかは確かめられない」として
#       知らせる。直近2か月に変更されたのに知らせなかったものは、どれも、その版に影響が無いと、原文に書いてある。
#       いちばん新しい版だけを書く公開元（Oracle の Java、Node.js）では、同じ系列の後の版に残っていると検索が答えるものも、すべて知らせる。
#       公開元が、設定と違う名前で書いたもの（OX Dovecot CE、Moby など）も、同じに比べる。
#   (4) 版を書いていないソフト: 直近2か月に変更されたものと、KEV に載っているものだけを、すべて知らせる。(10) のものは、除く。
#   (5) 製品名が「n/a」としか書かれていない CVE も、説明文に名前があれば、知らせる。
#   (6) 版を加え、Except を外した回は、NVD から取り直さず、増えた分だけを、監視の開始として知らせる。
#   (7) 版を新しいものに替えた回は、知らせたものを、もう一度知らせない。新しい版で初めて当たるものは、知らせる。
#   (8) サーバーの一覧で絞る RHEL 8 を加えた回は、RHEL 8 の分だけを新しく知らせ、ソフトの結果は変わらない。NVD を取らない回でも、ソフトの
#       知らせは増えない。
#   (9) 後から KEV に載った CVE を、前に取った NVD の記録と合わせて決める。前の KEV の一覧、今の一覧の順に収集した結果が、今の一覧で1回だけ
#       収集した結果と同じ（-OldKev を渡したときだけ）。
#   (10) 名前の一部だけが同じで、開発元も違う製品の記載しか無い CVE は、1件ずつ知らせない。判定の記録の Others と、次の日の定期報告の、
#       ソフトごとの件数と製品名が、原文から別に数えたものと同じ。KEV に載っているもの、開発元が同じか、書いていないもの、パッケージの名前が
#       そのソフトの名前のもの、そのソフトの部品を、配布元が書いたもの（Red Hat の netty-codec-mqtt）は、1件ずつ知らせる。
# 比べる相手は、収集のコードを使わずに作る。(1) は NVD の検索の応答、ほかは、収集が受け取った応答の原文を、テストが JSON として読んだもの
# （記録への分け方だけは、収集のコードを使う。tests\Test-RealNvd.ps1 が確かめる）。
# (8) は、tests\Test-RealNvdScore.ps1 が残した NVD のスコアの記録と、tests\Test-RealInstalledList.ps1 が残した本物の一覧を使う。
#   動かし方: tests\Test-RealSoftware.ps1 -Online [-Part NoName、Others、Servers または Kev] [-Again <前の回の記録の場所>] [-OldKev <控えた、前の KEV の一覧>]
# Part: NoName は、版を書かない設定で、(4) と (5) だけを確かめる。Others は (4)、(5)、(10) だけを、Servers は (8) だけを、Kev は (9) だけを確かめる。
# Again: 前の回に NVD から取った記録と応答を使う。判定は、やり直す。NVD の読み取りのほかを直したときに、すべてを取り直さないため。設定の
#   ソフトの名前は、前の回と同じでなければならない（名前が加わると、すべてを取り直すため）。版は、変えてよい。
# OldKev: CISA の公式サイトの、実際の応答を控えたもの（JSON）。
param([switch]$Online, [ValidateSet('', 'NoName', 'Others', 'Servers', 'Kev')][string]$Part = '', [string]$Again, [string]$OldKev)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealSoftware（実際の NVD につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
. (Join-Path $PSScriptRoot 'RealCount.ps1')
. (Join-Path $PSScriptRoot 'NvdAnswer.ps1')

# 版を書くソフト: 設定に書く名前、版と、NVD の検索に使う CPE。約1年前の版と、サポートの終わった版と、2019年の版（Java の 8u202、ImageMagick の
# 7.0.8-27）。Erlang/OTP と Vault は、系列ごとの修正版を、続けて並べて書く公開元。Vault の 1.13.11 は、公開元が、直った版（1.13.12）を
# 1.13.2 と書き間違えたもの（CVE-2023-6337）。Redis と RabbitMQ は、系列ごとの直った版を、片方（Redis は NVD、RabbitMQ は公開元）だけが
# 書いているもの。Redis の 7.2.16、Grafana の 13.2.8、Python の 3.13.19、BIND の 9.16.50 は、直った版と、その後の版。公開元が、系列ごとの
# 範囲を、どれも初めの版から書いたもの（Redis）、新しい系列の1つの版だけを書いた項目を並べたもの（Grafana）、直った版を、試しの版で
# 書いたもの（Python）、1つの範囲を、2つの項目に分けて書いたもの（BIND）で、もう直っているものを、知らせないことを見る。Samba は、公開元が、
# 範囲の終わりを書き間違えて、始めより前の版にしたもの（CVE-2025-10230 の「4.22.0 から 4.21.5 より前」）で、影響なしと決めないことを見る。
# Keycloak の 20.0.1 は、始めと終わりに同じ版を書いたもの（CVE-2022-3782 の「20.0.2 から 20.0.2 より前」）で、その版より前に影響があると読むことを見る。
# Tomcat の 10.0.27 は、サポートの終わった系列で、前後の系列だけに影響ありと書いたもの（CVE-2025-24813）を、影響なしと決めないことを見る。7.0.109 は、
# 公開元が「不明」（unknown）と書いたもの（CVE-2024-50379 の「3 から 8.5.0 より前」）を、影響なしと決めないことを見る。BIND の
# 9.10.4 は、NVD が、その前の「9.10.3 まで」と、後の 9.10.4-P2 だけを書いたもの（CVE-2016-9131）、9.9.8-P4 は、NVD の「9.9.8 まで」に入るもの。
# Explained は、NVD の検索の答えにあっても、原文を1件ずつ見て、影響が無いと分かったもの。CVE-2026-55276 と CVE-2026-59083 は、公開元が
# 「8.0.0 より前は、影響なし」と書いている。NVD は、系列をまとめて「9.0.119 より前」と書くか、影響なしの範囲を「8.0.0 まで、影響あり」と写している。
# Later は、同じ系列の、後の版の CPE。Others は、公開元が書く、ほかの名前。Java は、NVD の CPE では、oracle の JDK、JRE、OpenJDK。
$java = @('Oracle JDK', 'Oracle JRE', 'Oracle OpenJDK')
$javaLater = @(212, 221, 231, 241, 251, 261, 271, 281, 291, 301, 311, 321, 331, 333, 341, 345, 351, 361, 371, 381, 391, 401)
$versioned = @(
    @{ Name = 'Apache Tomcat'; Version = '9.0.113'; Cpe = 'a:apache:tomcat:9.0.113:*:*:*:*:*:*:*' }
    @{ Name = 'Apache Tomcat'; Version = '10.1.50'; Cpe = 'a:apache:tomcat:10.1.50:*:*:*:*:*:*:*' }
    @{ Name = 'Apache Tomcat'; Version = '10.0.27'; Cpe = 'a:apache:tomcat:10.0.27:*:*:*:*:*:*:*' }
    @{ Name = 'Apache Tomcat'; Version = '7.0.109'; Cpe = 'a:apache:tomcat:7.0.109:*:*:*:*:*:*:*'; Explained = @('CVE-2026-55276', 'CVE-2026-59083') }
    @{ Name = 'Apache HTTP Server'; Version = '2.4.66'; Cpe = 'a:apache:http_server:2.4.66:*:*:*:*:*:*:*' }
    @{ Name = 'OpenSSL'; Version = '3.5.4'; Cpe = 'a:openssl:openssl:3.5.4:*:*:*:*:*:*:*'; Others = @('OpenSSL Library') }
    @{ Name = 'OpenSSL'; Version = '1.1.1w'; Cpe = 'a:openssl:openssl:1.1.1w:*:*:*:*:*:*:*'; Others = @('OpenSSL Library') }
    @{ Name = 'Jenkins'; Version = '2.528.3'; Cpe = 'a:jenkins:jenkins:2.528.3:*:*:*:lts:*:*:*' }
    @{ Name = 'Grafana'; Version = '12.3.1'; Cpe = 'a:grafana:grafana:12.3.1:*:*:*:-:*:*:*' }
    @{ Name = 'Grafana'; Version = '13.2.8'; Cpe = 'a:grafana:grafana:13.2.8:*:*:*:-:*:*:*' }
    @{ Name = 'Redis'; Version = '7.2.12'; Cpe = 'a:redis:redis:7.2.12:*:*:*:*:*:*:*' }
    @{ Name = 'Redis'; Version = '7.2.16'; Cpe = 'a:redis:redis:7.2.16:*:*:*:*:*:*:*' }
    @{ Name = 'Log4j'; Version = '2.14.1'; Cpe = 'a:apache:log4j:2.14.1:*:*:*:*:*:*:*' }
    @{ Name = 'Python'; Version = '3.12.12'; Cpe = 'a:python:python:3.12.12:*:*:*:*:*:*:*'; Others = @('CPython') }
    @{ Name = 'Python'; Version = '3.13.19'; Cpe = 'a:python:python:3.13.19:*:*:*:*:*:*:*'; Others = @('CPython') }
    @{ Name = 'Netty'; Version = '4.1.130'; Cpe = 'a:netty:netty:4.1.130:*:*:*:*:*:*:*' }
    @{ Name = 'Samba'; Version = '4.22.3'; Cpe = 'a:samba:samba:4.22.3:*:*:*:*:*:*:*' }
    @{ Name = 'Keycloak'; Version = '20.0.1'; Cpe = 'a:redhat:keycloak:20.0.1:*:*:*:*:*:*:*' }
    @{ Name = 'LemonLDAP::NG'; Version = '2.0.6'; Cpe = 'a:lemonldap-ng:lemonldap\:\:ng:2.0.6:*:*:*:*:*:*:*' }
    @{ Name = 'Java SE'; Version = '17.0.17'; Cpe = 'a:oracle:jdk:17.0.17:*:*:*:*:*:*:*'; Others = $java; Later = @('a:oracle:jdk:17.0.18:*:*:*:*:*:*:*', 'a:oracle:jdk:17.0.19:*:*:*:*:*:*:*', 'a:oracle:jdk:17.0.20.1:*:*:*:*:*:*:*') }
    @{ Name = 'Java SE'; Version = '8u202'; Cpe = 'a:oracle:jdk:1.8.0:update202:*:*:*:*:*:*'; Others = $java; Later = @(foreach ($number in $javaLater) { 'a:oracle:jdk:1.8.0:update' + $number + ':*:*:*:*:*:*' }) }
    @{ Name = 'Java SE'; Version = '8u471'; Cpe = 'a:oracle:jdk:1.8.0:update471:*:*:-:*:*:*'; Others = $java; Later = @('a:oracle:jdk:1.8.0:update481:*:*:-:*:*:*', 'a:oracle:jdk:1.8.0:update491:*:*:-:*:*:*', 'a:oracle:jdk:1.8.0:update503:*:*:-:*:*:*') }
    @{ Name = 'Node.js'; Version = '22.21.1'; Cpe = 'a:nodejs:node.js:22.21.1:*:*:*:-:*:*:*'; Others = @('nodejs node') }
    @{ Name = 'Dovecot'; Version = '2.4.1'; Cpe = 'a:dovecot:dovecot:2.4.1:*:*:*:*:*:*:*'; Others = @('OX Dovecot CE') }
    @{ Name = 'MongoDB Server'; Version = '8.0.17'; Cpe = 'a:mongodb:mongodb:8.0.17:*:*:*:-:*:*:*'; Others = @('MongoDB') }
    @{ Name = 'BIND 9'; Version = '9.18.42'; Cpe = 'a:isc:bind:9.18.42:*:*:*:-:*:*:*'; Others = @('BIND') }
    @{ Name = 'BIND 9'; Version = '9.16.50'; Cpe = 'a:isc:bind:9.16.50:*:*:*:-:*:*:*'; Others = @('BIND') }
    @{ Name = 'BIND 9'; Version = '9.10.4'; Cpe = 'a:isc:bind:9.10.4:-:*:*:*:*:*:*'; Others = @('BIND') }
    @{ Name = 'BIND 9'; Version = '9.9.8-P4'; Cpe = 'a:isc:bind:9.9.8:p4:*:*:*:*:*:*'; Others = @('BIND') }
    @{ Name = 'WebLogic Server'; Version = '14.1.1.0.0'; Cpe = 'a:oracle:weblogic_server:14.1.1.0.0:*:*:*:*:*:*:*' }
    @{ Name = 'ImageMagick'; Version = '7.1.2-8'; Cpe = 'a:imagemagick:imagemagick:7.1.2-8:*:*:*:*:*:*:*' }
    @{ Name = 'ImageMagick'; Version = '7.0.8-27'; Cpe = 'a:imagemagick:imagemagick:7.0.8-27:*:*:*:*:*:*:*'; Later = @('a:imagemagick:imagemagick:7.0.8-36:q16:*:*:*:*:*:*', 'a:imagemagick:imagemagick:7.0.8-50:q16:*:*:*:*:*:*') }
    @{ Name = 'Erlang'; Version = '27.3.4.8'; Cpe = 'a:erlang:erlang\/otp:27.3.4.8:*:*:*:*:*:*:*'; Others = @('Erlang OTP') }
    @{ Name = 'Vault'; Version = '1.14.7'; Cpe = 'a:hashicorp:vault:1.14.7:*:*:*:-:*:*:*' }
    @{ Name = 'Vault'; Version = '1.13.11'; Cpe = 'a:hashicorp:vault:1.13.11:*:*:*:-:*:*:*' }
    @{ Name = 'Joomla'; Version = '5.4.1'; Cpe = 'a:joomla:joomla\!:5.4.1:*:*:*:*:*:*:*'; Others = @('Joomla! CMS') }
    @{ Name = 'RabbitMQ'; Version = '4.1.11'; Cpe = 'a:broadcom:rabbitmq_server:4.1.11:*:*:*:*:*:*:*' }
)
# 後から加える版と、NVD の検索の答えにあって、知らせないもの。CVE-2020-8022 は、SUSE のパッケージの版（8.0.53-29.32.1 より前）を、Tomcat の
# 版の範囲として書いたもの。Tomcat 8.5.100 には、影響しない。
$added = @{ Name = 'Apache Tomcat'; Version = '8.5.100'; Cpe = 'a:apache:tomcat:8.5.100:*:*:*:*:*:*:*' }
$explained = @('CVE-2020-8022')
# 版を書かないソフト。名前 -> 設定の Except。Docker は、公開元が Moby とも書く。
$plain = [ordered]@{ 'Docker' = @('Docker Desktop', 'Desktop'); 'Moodle' = @() }
$plainNames = @{ 'Docker' = @('Docker', 'Moby'); 'Moodle' = @('Moodle') }
$recentDays = 62
$invariant = [Globalization.CultureInfo]::InvariantCulture

$root = New-CWTestFolder 'real-software'
$data = Join-Path $root 'data'
# 最初の収集の記録の写しと、受け取った応答（gzip）。
$kept = Join-Path $root 'first'
$script:responses = Join-Path $root 'responses'
[void][IO.Directory]::CreateDirectory($script:responses)
Write-Output ('記録の場所: ' + $root)
$script:asked = [Collections.Generic.List[string]]::new()
$script:received = 0

function Compress-TestText([string]$Text) {
    # 応答の文を、gzip にする。
    $memory = [IO.MemoryStream]::new()
    $gzip = [IO.Compression.GZipStream]::new($memory, [IO.Compression.CompressionLevel]::Fastest, $true)
    $bytes = [Text.Encoding]::UTF8.GetBytes($Text)
    $gzip.Write($bytes, 0, $bytes.Length)
    $gzip.Dispose()
    return , $memory.ToArray()
}

# 収集に渡す通信の部品。実際の通信の部品を呼び、NVD の応答を控えて、そのまま返す。kevText があれば、KEV の応答は、それ（前の一覧）にする。
$script:kevText = ''
$script:watching = {
    param($Request)
    $url = [string]$Request['Url']
    $script:asked.Add($url)
    if ($script:kevText -and $url.Contains('known_exploited_vulnerabilities')) { return @{ Status = 200; Text = $script:kevText; LastModified = $null; ETag = $null } }
    $response = & $script:testReceive $Request
    if ($url.Contains('nvd.nist.gov/')) {
        $script:received++
        $bytes = $response['Bytes']
        if ($null -eq $bytes) { $bytes = Compress-TestText ([string]$response['Text']) }
        [IO.File]::WriteAllBytes((Join-Path $script:responses ($script:received.ToString('0000') + '.json.gz')), $bytes)
    }
    $response
}

# 収集の時計。testNow は、次の収集を始める時刻（$null なら、実際の時刻）。時計は、収集している間だけ進める。テストが比べている時間も進めると、
# PC が混んでいるときに、NVD を取り直す間隔（約2時間）や、日付の変わり目を過ぎて、比べる相手が変わるため。
$script:testShift = [TimeSpan]::Zero
$script:testNow = $null
$script:testZone = $null
function Set-TestClock([string]$Folder) {
    # 収集の時計を、記録のフォルダーの、NVD の調査が終わった時刻の1分後まで、戻す。NVD を取り直さない収集にするため。
    $script:testNow = (ConvertFrom-CWTimeText ([string](Read-TestSite $Folder 'NVD')['Finished'])).AddMinutes(1)
}

function Copy-TestFirst([string]$From, [string]$Folder) {
    # 前の回に NVD から取った調査の記録だけを、新しい記録のフォルダーに写し、時計を合わせる。
    $place = Join-Path $Folder 'sites\NVD'
    [void][IO.Directory]::CreateDirectory($place)
    $record = @([IO.Directory]::GetFiles((Join-Path $From 'first\sites\NVD'), '*.json'))[0]
    [IO.File]::Copy($record, (Join-Path $place ([IO.Path]::GetFileName($record))))
    Set-TestClock $Folder
}

function Invoke-TestRun([string]$Label, $Software, $Products = @(), [string]$Lists = '', [string]$Folder = $data) {
    # 設定を書いて、1回収集する。Lists は、サーバーの一覧のフォルダー、Folder は、記録のフォルダー。返すもの: @{ Run; Judgement }。
    $path = Join-Path $root ('settings-' + $Label + '.json')
    Write-CWNewFile -Path $path -Text (ConvertTo-CWJson ([ordered]@{
                Products = @($Products); Software = $Software
                ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
            }))
    $script:asked.Clear()
    $clock = [Diagnostics.Stopwatch]::StartNew()
    if ($null -ne $script:testNow) { $script:testShift = [DateTimeOffset]::UtcNow - $script:testNow }
    $more = @{ Clock = { [DateTimeOffset]::UtcNow - $script:testShift } }
    if ($Lists) { $more['ListDirectory'] = $Lists }
    if ($null -ne $script:testZone) { $more['Zone'] = $script:testZone }
    $run = Invoke-CWCollection -DataDirectory $Folder -SettingsPath $path @more -Fetch $script:watching -Echo
    $script:testNow = [DateTimeOffset]::UtcNow - $script:testShift
    foreach ($step in $run.Steps) { if ([string]$step['Kind'] -cne 'Judgement') { Assert-CWTrue (@('Complete', 'Same') -ccontains [string]$step['Result']) ('最後まで読めた: ' + $step.Kind) } }
    Write-Output ('収集（' + $Label + '）: ' + [int]$clock.Elapsed.TotalSeconds + ' 秒') | Out-Host
    return @{ Run = $run; Judgement = (Read-CWJsonFile -Path (Join-Path $Folder ('judgements\' + $run.JudgementId + '.json'))).Value }
}

function New-TestSoftware($Entries, $Names) {
    # 設定の Software。Entries は版を書くもの、Names は版を書かないもの。
    $list = [Collections.Generic.List[object]]::new()
    foreach ($group in ($Entries | Group-Object { $_.Name })) { $list.Add([ordered]@{ Name = $group.Name; Version = @($group.Group | ForEach-Object { $_.Version }) }) }
    foreach ($name in $Names.Keys) { $entry = [ordered]@{ Name = $name }; if (@($Names[$name]).Count -gt 0) { $entry['Except'] = @($Names[$name]) }; $list.Add($entry) }
    return , $list.ToArray()
}

function Get-TestWords([string]$Text) { return ([regex]::Replace($Text.ToLowerInvariant(), '[^a-z0-9]+', ' ')).Trim() }

function Test-TestName([string]$Text, [string[]]$Names) {
    # 文に、どれかの名前が、語のまとまりとして入っているか。名前のすぐ後の数字は、見ない。
    foreach ($name in $Names) { if ((' ' + (Get-TestWords $Text) + ' ') -cmatch (' ' + (Get-TestWords $name) + '[0-9]* ')) { return $true } }
    return $false
}

function Test-TestSame([string]$Vendor, [string]$Product, [string[]]$Names) {
    # 製品（開発元の名前を付けても、付けなくてもよい）が、どれかの名前のソフトそのものか。後に「Server」や番号だけが続くものも、同じ。
    foreach ($name in $Names) { foreach ($text in @($Product, ($Vendor + ' ' + $Product))) { if ((Get-TestWords $text) -cmatch ('^' + (Get-TestWords $name) + '[0-9]*(?: (?:server|core|oss|open source|community|edition|data center|[0-9]+))*$')) { return $true } } }
    return $false
}

function Test-TestItself($Place, [string[]]$Names) {
    # 記載（Read-TestPlaces の1つ）が、どれかの名前のソフトそのものか。届け出た組織の記載では、製品名の始めに、空白か「/」で区切って書いた
    # 開発元の名前を除いても見る（Apache Log4j、@feathersjs/mongodb）。
    if (Test-TestSame $Place.Vendor $Place.Product $Names) { return $true }
    if ($Place.Cpe) { return $false }
    $own = (Get-TestWords $Place.Vendor).Split(' ')
    $rest = [string]$Place.Product
    while ($rest -match '^[ /]*([^ /]+)[ /]+(.*)$') {
        $head, $rest = $Matches[1], $Matches[2]
        if (@((Get-TestWords $head).Split(' ') | Where-Object { $own -cnotcontains $_ }).Count -gt 0) { return $false }
        if (Test-TestSame '' $rest $Names) { return $true }
    }
    return $false
}

function ConvertTo-TestNumbers([string]$Text) {
    # 版の文を、先頭から比べられる数の並びにする: 数5つまで、英字、英字の番号、正式版か、その前の印、印の番号。
    # 英字は2つまで。OpenSSL の 1.1.1 は、1.1.1z の次が 1.1.1za で、1.1.1w は 1.1.1zk より古い。Java の 8u471 は、1.8.0 の 471。
    # 8u511b33-perf のような、組み立ての番号と「-perf」は、見ない。
    # ImageMagick の 7.1.2-13 は、「-」の後が、7.1.2 の中の番号（Build）。
    # 数の後の字の、順が分からなければ、数だけを比べる（Loose）。数の並びとして読めなければ $null。
    $rest = $Text.Trim().ToLowerInvariant() -replace '^v(?=[0-9])', '' -replace '^([1-8])u([0-9]+)(?:b[0-9]+)?(?:-perf)?', '1.$1.0.$2' -replace '^1\.([1-8])\.0(?:_|update)([0-9]+)', '1.$1.0.$2'
    $head = [regex]::Match($rest, '^[0-9]{1,15}(?:\.[0-9]{1,15}){0,4}(?!\.?[0-9])')
    if (-not $head.Success) { return $null }
    $tail = $rest.Substring($head.Length)
    if ($tail -cmatch '\s|^\.[x*]|^-[0-9.]+\.[0-9]|^-[0-9]+-') { return $null }
    $tail = $tail -creplace '^-(?=p[0-9]+$)', ''   # BIND の 9.9.8-P4
    $read = @{ Numbers = [long[]]::new(9); Loose = $false; Build = $false; Count = $head.Value.Split('.').Length }
    $at = 0
    foreach ($part in $head.Value.Split('.')) { $read.Numbers[$at] = [long]$part; $at++ }
    $read.Numbers[7] = 9
    if ($tail -cmatch '^[-._]?(alpha|beta|rc|milestone|[abm](?=[0-9]))[-._]?([0-9]{0,9})$') { $read.Numbers[7] = 1 + 'abmr'.IndexOf($Matches[1][0]); $read.Numbers[8] = [long]('0' + $Matches[2]) }
    elseif ($tail -cmatch '^([a-z]{1,2})([0-9]{0,9})$') {
        $read.Numbers[6] = [long]('0' + $Matches[2])
        foreach ($letter in $Matches[1].ToCharArray()) { $read.Numbers[5] = $read.Numbers[5] * 27 + [int]$letter - 96 }
    }
    elseif ($tail -cmatch '^-([0-9]{1,9})$') { $read.Numbers[8] = 1 + [long]$Matches[1]; $read.Build = $true }
    elseif ($tail -and $tail -cnotmatch '^[-._]?(?:final|ga|release)$') { $read.Loose = $true }
    return $read
}

function Compare-TestNumbers($One, $Two) {
    $count = 9
    if ($One.Loose -or $Two.Loose) { $count = 5 }
    for ($at = 0; $at -lt $count; $at++) { if ($One.Numbers[$at] -ne $Two.Numbers[$at]) { return [Math]::Sign($One.Numbers[$at] - $Two.Numbers[$at]) } }
    return 0
}

function Test-TestSeries($One, $Two) {
    # 2つの版が、同じ系列か。初めの2つの数が同じ。数が2つまでなら、初めの数が同じ。どちらも5つなら、初めの3つの数が同じ。
    $same = 1
    if ([Math]::Min($One.Count, $Two.Count) -gt 2) { $same = 2 }
    if ([Math]::Min($One.Count, $Two.Count) -gt 4) { $same = 3 }
    for ($at = 0; $at -lt $same; $at++) { if ($One.Numbers[$at] -ne $Two.Numbers[$at]) { return $false } }
    return $true
}

function Test-TestOlder($Version, [string]$Text) {
    # 版が、公開元が影響ありと書いた1つの版（Text）より古い、同じ系列の版か。
    $edge = ConvertTo-TestNumbers $Text
    return $null -ne $edge -and -not $edge.Loose -and (Compare-TestNumbers $Version $edge) -lt 0 -and (Test-TestSeries $Version $edge)
}

function Get-TestEnd($Bound) {
    # 範囲の終わり（@(記号, 版の文)）を、同じかどうかを比べるための文にする。「3.4.0 まで」と、「3.4.1rc1 より前」は、「3.4.1 より前」と同じ。
    $edge = ConvertTo-TestNumbers $Bound[1]
    if ($null -eq $edge -or $edge.Loose) { return $Bound[0] + ' ' + $Bound[1] }
    $sign = $Bound[0]
    if ($sign -ceq '<=' -and $Bound[1] -cmatch '^v?[0-9.]+$') { $sign = '<'; $edge.Numbers[$edge.Count - 1]++ }
    if ($sign -ceq '<' -and $edge.Numbers[7] -lt 9) { $edge.Numbers[7] = 9; $edge.Numbers[8] = 0 }
    return $sign + ' ' + ($edge.Numbers -join '.')
}

function Test-TestEnded($Version, $Ends, [int]$Near) {
    # 影響ありの範囲の終わり（@(記号, 版の文)）に、この版と同じ系列の版があって、この版が、その後か。影響ありと書かれた新しい版（この版と、
    # 始めから Near 個の数が同じ）より、終わりのほうが、この版に近いときだけ。BIND の 9.10.4 は、「9.10.3 まで」より、9.10.4-P2 に近い。
    foreach ($end in $Ends) {
        $edge = ConvertTo-TestNumbers $end[1]
        if ($null -eq $edge -or -not (Test-TestSeries $Version $edge)) { continue }
        $order = Compare-TestNumbers $Version $edge
        if (($order -gt 0 -or ($order -eq 0 -and $end[0] -ceq '<')) -and (Get-TestNear $Version $end[1]).Near -gt $Near) { return $true }
    }
    return $false
}

function Test-TestBetween($Version, $Spans) {
    # 影響ありの範囲（Spans。@(始めの版の文, 終わりの版の文)。書いてなければ、空の文）のどこにも、この版の系列の版が書いてなくて、それより
    # 古い系列と、同じだけ近いか、もっと近い、新しい系列に、影響があるか。公開元が、サポートの終わった系列を書いていないだけかもしれない。
    $before = -1
    $after = -1
    foreach ($span in $Spans) {
        $start = $null
        if ($span[0]) { $start = ConvertTo-TestNumbers ($span[0] -creplace '\.[*x]$', '') }
        $later = $null -ne $start -and (Compare-TestNumbers $Version $start) -lt 0
        $edge = $start
        if (-not $later -and $span[1]) { $edge = ConvertTo-TestNumbers $span[1] }
        if ($null -eq $edge) { continue }
        $edge.Count = [Math]::Max(3, $edge.Count)
        if (Test-TestSeries $Version $edge) { return $false }
        $near = 0
        while ($Version.Numbers[$near] -eq $edge.Numbers[$near]) { $near++ }
        if ($later) { $after = [Math]::Max($after, $near) } else { $before = [Math]::Max($before, $near) }
    }
    return $before -ge 0 -and $after -ge $before
}

function Test-TestNested($Version, $Hits, $Starts, $Ends) {
    # 1つの記載で、この版が入る範囲（終わり Hits、始め Starts）が、どれも、ほかの系列の版で終わり、この版の系列の直った版（Ends の
    # うちの「より前」）より前から始まっているか。系列ごとの範囲を、どれも初めの版から書いたもの（Redis）。
    $fixes = @(foreach ($end in $Ends) { $edge = ConvertTo-TestNumbers $end[1]; if ($end[0] -ceq '<' -and $null -ne $edge -and (Test-TestSeries $Version $edge) -and (Compare-TestNumbers $Version $edge) -ge 0) { $edge } })
    if ($fixes.Count -eq 0) { return $false }
    for ($at = 0; $at -lt $Hits.Count; $at++) {
        if (-not $Hits[$at] -or (Test-TestSeries $Version (ConvertTo-TestNumbers $Hits[$at][1]))) { return $false }
        if (-not $Starts[$at]) { continue }
        $start = ConvertTo-TestNumbers $Starts[$at]
        if (@($fixes | Where-Object { (Compare-TestNumbers $start $_) -lt 0 }).Count -eq 0) { return $false }
    }
    return $true
}

function Test-TestBefore($Version, $Hit, $Ends) {
    # 始めが失われた範囲の終わり（Hit。3つ目の値があるもの）と同じ終わりで、この版より後から始まる範囲（Ends の3つ目の版）が、あるか。
    if (-not $Hit -or $Hit.Length -lt 3) { return $false }
    foreach ($end in $Ends) {
        if ($end.Length -lt 3 -or -not $end[2] -or (Get-TestEnd $end) -cne (Get-TestEnd $Hit)) { continue }
        $start = ConvertTo-TestNumbers $end[2]
        if ($null -ne $start -and (Compare-TestNumbers $Version $start) -lt 0) { return $true }
    }
    return $false
}

function Test-TestFiner($Version, $Fine, $Coarse) {
    # 片方（Coarse）の影響ありの範囲が、いくつもの系列をまとめて書いただけのもので、もう一方（Fine）が、この版の系列の、直った版を書いて
    # いるか。どちらも @{ Count = 記載の数; Clear = この版に影響ありとも、読めないとも言っていない記載の数; Ends = 影響ありの範囲の
    # 終わり（@(記号, 版の文, 始めの版の文)）; Hits = この版が入る、影響ありの範囲の終わり。終わりの無いものは、空の文 }。Coarse の範囲の
    # 始めが失われていて（Node.js の「24.12.0 から 24.12.0 より前」）、Fine が書いた始めより、この版が前なら、その範囲は数えない。
    if ($Fine.Count -eq 0 -or $Fine.Clear -ne $Fine.Count -or $Coarse.Hits.Count -eq 0) { return $false }
    $hits = [Collections.Generic.List[object]]::new()
    foreach ($hit in $Coarse.Hits) { if (-not (Test-TestBefore $Version $hit $Fine.Ends)) { $hits.Add($hit) } }
    if ($hits.Count -eq 0) { return $true }
    $fixed = 0
    foreach ($end in $Fine.Ends) { $edge = ConvertTo-TestNumbers $end[1]; if ($end[0] -ceq '<' -and $null -ne $edge -and (Test-TestSeries $Version $edge) -and (Compare-TestNumbers $Version $edge) -ge 0) { $fixed++ } }
    if ($fixed -eq 0) { return $false }
    $ends = @(foreach ($end in $Fine.Ends) { Get-TestEnd $end })
    foreach ($hit in $hits) { if (-not $hit -or $ends -cnotcontains (Get-TestEnd $hit) -or (Test-TestSeries $Version (ConvertTo-TestNumbers $hit[1]))) { return $false } }
    return $true
}

function Get-TestNear($Version, [string]$Text) {
    # 版の文と、始めから続けて同じ数が、いくつあるか。@{ Near = 数; Past = その版か、それより後なら $true }。読めなければ $null。
    $edge = ConvertTo-TestNumbers $Text
    if ($null -eq $edge) { return $null }
    $near = 0
    while ($near -lt [Math]::Min($Version.Count, $edge.Count) -and $Version.Numbers[$near] -eq $edge.Numbers[$near]) { $near++ }
    return @{ Near = $near; Past = (Compare-TestNumbers $Version $edge) -ge 0 }
}

function Test-TestWaiting($Version, $Entry) {
    # 直った版だけを、系列ごとに並べた項目（Erlang/OTP、Vault）で、この版の系列に、まだ直っていない（直った版が、この版より後にある）か。
    # この版に近い系列の、直った版で決める。範囲の終わりの版も、直った版の1つ。
    if (@($Entry['changes'] | Where-Object { $_['status'] -cne 'unaffected' }).Count -gt 0) { return $false }
    $before = -1
    $after = -1
    foreach ($text in (@($Entry['changes'] | ForEach-Object { [string]$_['at'] }) + @([string]$Entry['lessThan'], [string]$Entry['lessThanOrEqual']))) {
        if (-not $text -or $text.Contains('*')) { continue }
        $near = Get-TestNear $Version $text
        if ($null -eq $near) { continue }
        if ($near.Past) { $before = [Math]::Max($before, $near.Near) } else { $after = [Math]::Max($after, $near.Near) }
    }
    return $after -ge 0 -and $after -ge $before
}

function Test-TestInside($Version, $Bounds, [bool]$Wide = $true) {
    # 版が、すべての端（@(記号, 版の文)）の内側か。読めない端があるか、どの版も入らない範囲（書き間違い）なら $null。Wide は、数が同じで、
    # 字の順が分からない端を、内側とするか。
    # 「-13」の付いた端は、設定の版に番号が無いことがあるので、影響ありの始めと、影響なしの終わりでは、数だけを見る。1つの版として
    # 書かれたものは、影響ありなら、その番号までとする。
    $low = $null
    $high = $null
    foreach ($bound in $Bounds) { if ($bound[0] -cmatch '^>') { $low = ConvertTo-TestNumbers $bound[1] } elseif ($bound[0] -cmatch '^<') { $high = ConvertTo-TestNumbers $bound[1] } }
    if ($null -ne $low -and $null -ne $high) {
        $order = Compare-TestNumbers $low $high
        if ($order -gt 0 -or ($order -eq 0 -and -not $low.Loose -and -not $high.Loose -and @($Bounds | Where-Object { @('<', '>') -ccontains $_[0] }).Count -gt 0)) { return $null }
    }
    foreach ($bound in $Bounds) {
        $edge = ConvertTo-TestNumbers $bound[1]
        if ($null -eq $edge -or ($edge.Loose -and $bound[0] -ceq '=')) { return $null }
        if ($edge.Build -and (($Wide -and $bound[0] -cmatch '^>') -or (-not $Wide -and $bound[0] -cmatch '^<'))) { $edge.Loose = $true }
        $order = Compare-TestNumbers $Version $edge
        if ($edge.Build -and $Wide -and $bound[0] -ceq '=' -and $order -lt 0) { $edge.Loose = $true; $order = Compare-TestNumbers $Version $edge }
        if ($edge.Loose -and $order -eq 0) { if ($Wide) { continue }; return $false }
        $ok = switch ($bound[0]) { '>=' { $order -ge 0 } '>' { $order -gt 0 } '<=' { $order -le 0 } '<' { $order -lt 0 } '=' { $order -eq 0 } default { $false } }
        if (-not $ok) { return $false }
    }
    return $true
}

function ConvertTo-TestJava([string]$Version, [string]$Update) {
    # NVD の CPE の、Java の版の文。8、8.0、1.8、1.8.0 は、どれも 1.8.0。更新の番号は、次の欄（update221、update_221、update7_b32）か、版の後ろ（5.0_update13）。
    $match = [regex]::Match($Version, '^(?:1\.)?([1-8])(?:\.0)*(_.+)?$')
    if (-not $match.Success) { return $Version }
    $text = '1.' + $match.Groups[1].Value + '.0'
    $number = [regex]::Match(($Update.Trim('*', '-') + $match.Groups[2].Value), '^_?(?:update_?)?([0-9]+)')
    if ($number.Success) { $text += '_' + $number.Groups[1].Value }
    return $text
}

function Split-TestCpe([string]$Cpe) {
    # CPE の欄。名前の中の「\:」は、区切りではない。
    return , @(foreach ($part in $Cpe.Replace('\:', "`t").Split(':')) { $part.Replace("`t", ':').Replace('\', '') })
}

function Test-TestStarts($Version, $Entries) {
    # 影響ありの版を、範囲を書かずに、系列（初めの2つの数）ごとに1つずつ並べ、その中に系列の始めの版（12.3.0）があるもの（Grafana）で、
    # この版が、並んだ版のどれかの後にあり、影響するかが分からないか。
    $list = @(foreach ($entry in $Entries) { if ($entry['status'] -ceq 'affected' -and -not $entry['lessThan'] -and -not $entry['lessThanOrEqual'] -and [string]$entry['version'] -match '^v?[0-9]+(\.[0-9]+)+$') { ([string]$entry['version']).TrimStart('v') } })
    $series = @($list | ForEach-Object { ($_.Split('.')[0, 1]) -join '.' })
    if ($list.Count -lt 2 -or @($series | Sort-Object -Unique).Count -ne $list.Count -or @($list | Where-Object { $_ -match '^[0-9]+\.[0-9]+(\.0+)*$' }).Count -eq 0) { return $false }
    $before = @($list | Where-Object { (Compare-TestNumbers $Version (ConvertTo-TestNumbers $_)) -gt 0 })
    $place = [Array]::IndexOf($series, (@($Version.Numbers)[0, 1]) -join '.')
    if ($place -ge 0) { return $before -ccontains $list[$place] }
    return $before.Count -gt 0 -and $before.Count -lt $list.Count
}

function Get-TestSaid($Cve, [string[]]$Names, [string]$Version) {
    # 記録の原文のうち、名前に当たる製品の記載が、この版について言っていること。@{ In; Out; Open = 記載の数; Own = ソフトの名前と
    # 同じ名前の製品の、影響ありの記載の数; Named = 届け出た組織が、この版を影響なしと名指ししているか; Older = 同じ系列の、新しい版だけを
    # 影響ありとした記載の数; Behind = そのうち、NVD と届け出た組織の、どちらの側でも直っていないものがあるか; Finer = NVD と届け出た
    # 組織の、どちらかが、系列をまとめて書いただけか（Test-TestFiner） }。
    $said = @{ In = 0; Out = 0; Open = 0; Own = 0; Named = $false; Older = 0; Behind = $false; Finer = $false }
    $own = ConvertTo-TestNumbers $Version
    # NVD の範囲は、CPE の版の欄だけを比べる。修正の番号（9.9.8-P4 の P4）は、次の欄にあるので、番号を除いた版でも見る。
    $plain = ConvertTo-TestNumbers ($Version -replace '-?p[0-9]+$', '')
    $new = { @{ Count = 0; Clear = 0; Silent = 0; Doubt = $false; Older = [Collections.Generic.List[int]]::new(); Ends = [Collections.Generic.List[object]]::new(); Hits = [Collections.Generic.List[object]]::new(); Spans = [Collections.Generic.List[object]]::new() } }
    $nvd = & $new
    $reporter = & $new
    foreach ($source in $Cve['affected']) {
        foreach ($product in $source['affectedData']) {
            $parts = @(foreach ($field in @('vendor', 'product', 'packageName')) { if ($product[$field] -and $product[$field] -notmatch '^\s*n/a\s*$') { $product[$field] } })
            if (-not (Test-TestName ($parts -join ' ') $Names)) { continue }
            $same = Test-TestSame ([string]$product['vendor']) ([string]$product['product']) $Names
            # コミットの番号（40桁の16進数）で書いた項目は、版ではないので、見ない。それだけの記載は、何も言っていないものとする。
            $entries = @(foreach ($entry in $product['versions']) { if (@($entry['version'], $entry['lessThan'], $entry['lessThanOrEqual'] | Where-Object { $_ -cmatch '^[0-9a-f]{40}$' }).Count -eq 0) { $entry } })
            if ($product['versions'] -and $entries.Count -eq 0) { continue }
            # 1つの範囲を、続く2つの項目（9.17.0 から unspecified より前、unspecified から 9.17.4 より前）に分けて書いたものを、つなぐ。
            $joined = [Collections.Generic.List[object]]::new()
            foreach ($entry in $entries) {
                $last = $joined.Count - 1
                if ($last -lt 0 -or $entry['version'] -cne 'unspecified' -or $joined[$last]['lessThan'] -cne 'unspecified' -or $joined[$last]['status'] -cne $entry['status']) { $joined.Add($entry); continue }
                $whole = @{}
                foreach ($field in @($entry.Keys)) { $whole[$field] = $entry[$field] }
                $whole['version'] = $joined[$last]['version']
                $joined[$last] = $whole
            }
            $entries = $joined.ToArray()
            $states = [Collections.Generic.List[string]]::new()
            $ends = [Collections.Generic.List[object]]::new()
            $hits = [Collections.Generic.List[object]]::new()
            $starts = [Collections.Generic.List[string]]::new()
            $spans = [Collections.Generic.List[object]]::new()
            $close = 0
            $listed = $false
            $older = $false
            $named = $false
            # 始めと終わりに同じ版を書いた項目（Node.js）。初めの数が同じものが1つだけなら、それより古い版にも影響がある。
            $points = @(foreach ($entry in $product['versions']) { if ($entry['status'] -ceq 'affected' -and $entry['version'] -and $entry['version'] -ceq $entry['lessThanOrEqual']) { $point = ConvertTo-TestNumbers ([string]$entry['version']); if ($null -ne $point -and $point.Numbers[0] -eq $own.Numbers[0]) { $point } } })
            $nearest = $points.Count -eq 1 -and (Compare-TestNumbers $own $points[0]) -lt 0
            foreach ($entry in $entries) {
                if ($entry['status'] -ceq 'affected') { $listed = $true }
                $text = [string]$entry['version']
                $bounds = [Collections.Generic.List[object]]::new()
                if ($text -match '^\s*[<>=]') { foreach ($piece in $text.Split(',')) { if ($piece -match '^\s*(>=|<=|>|<|=)\s*(\S+)\s*$') { $bounds.Add(@($Matches[1], $Matches[2])) } else { $bounds.Add(@('=', '読めない')) } } }
                # 1つの文に書いた範囲（4.0.0-4.4.9、13.0.1 to 13.0.2）。
                elseif (-not $entry['lessThan'] -and -not $entry['lessThanOrEqual'] -and $text -match '^\s*v?([0-9]+(?:\.[0-9]+)+)\s*(?:-|–|~|to|through)\s*v?([0-9]+(?:\.[0-9]+)+)\s*$') { $bounds.Add(@('>=', $Matches[1])); $bounds.Add(@('<=', $Matches[2])) }
                elseif ($entry['lessThan'] -or $entry['lessThanOrEqual']) {
                    # 影響ありの「20.0.2 から 20.0.2 より前」は、始めが失われたもの。終わりに、3つ目の値を付ける。
                    $startless = $entry['status'] -ceq 'affected' -and $text -ceq $entry['lessThan']
                    if (-not $startless -and @('0', '*', '', 'unspecified', 'n/a') -cnotcontains $text) { $bounds.Add(@('>=', ($text -replace '\.[*x]$', ''))) }
                    if ($startless) { $bounds.Add(@('<', $text, '始めが失われた')) }
                    elseif ($entry['lessThan'] -and $entry['lessThan'] -cne '*') { $bounds.Add(@('<', [string]$entry['lessThan'])) }
                    if ($entry['lessThanOrEqual'] -and $entry['lessThanOrEqual'] -cne '*') { $bounds.Add(@('<=', [string]$entry['lessThanOrEqual'])) }
                }
                elseif (@('*', 'all', 'all versions') -cnotcontains $text.Trim().ToLowerInvariant()) { $bounds.Add(@('=', $text)); if ($entry['status'] -ceq 'affected' -and (Test-TestOlder $own $text)) { $older = $true } }
                $inside = Test-TestInside $own $bounds ($entry['status'] -cne 'unaffected')
                # 影響ありの範囲の終わり。途中で状態が変わるもの（changes）は、終わりの無いものとして数える。
                $end = ''
                if ($entry['status'] -ceq 'affected' -and -not $entry['changes']) { foreach ($bound in $bounds) { if ($bound[0] -cmatch '^<') { $end = $bound; $ends.Add($bound) } } }
                if ($null -eq $inside) { $states.Add('unknown'); continue }
                if ($entry['status'] -ceq 'affected') {
                    $spans.Add(@([string](@($bounds | Where-Object { $_[0] -cmatch '^[>=]' } | ForEach-Object { $_[1] }) | Select-Object -First 1), [string]@($end)[1]))
                    if ($text -and -not $entry['lessThan'] -and @('', $text) -ccontains [string]$entry['lessThanOrEqual']) { $one = Get-TestNear $own $text; if ($null -ne $one) { $close = [Math]::Max($close, $one.Near) } }
                }
                if (-not $inside) { continue }
                $state = [string]$entry['status']
                if ($same -and $state -ceq 'unknown') { $reporter.Doubt = $true }
                foreach ($change in $entry['changes']) { $edge = Test-TestInside $own @(, @('>=', [string]$change['at'])) ($change['status'] -cne 'unaffected'); if ($null -eq $edge) { $state = 'unknown' } elseif ($edge) { $state = [string]$change['status'] } }
                if ($entry['changes'] -and $state -ceq 'unaffected' -and (Test-TestWaiting $own $entry)) { $state = [string]$entry['status'] }
                if ($state -ceq 'unaffected' -and $entry['status'] -ceq 'unaffected') { $named = $true }
                if ($state -ceq 'affected') { $hits.Add($end); $starts.Add([string](@($bounds | Where-Object { $_[0] -cmatch '^>' } | ForEach-Object { $_[1] }) | Select-Object -First 1)) }
                $states.Add($state)
            }
            if ($hits.Count -gt 0 -and -not $states.Contains('unknown') -and (Test-TestNested $own $hits $starts $ends)) { $hits.Clear(); [void]$states.RemoveAll({ param($one) $one -ceq 'affected' }); $states.Add('unaffected') }
            if ($states.Contains('affected')) { $said.In++; if ($same) { $said.Own++ } }
            elseif (-not $states.Contains('unaffected') -and ($nearest -or ($older -and $product['defaultStatus'] -cne 'unaffected'))) { $said.Older++; $hits.Add(''); if ($same) { $reporter.Older.Add($close) } }
            elseif ($states.Contains('unknown')) { $said.Open++ }
            elseif ($states.Contains('unaffected')) { $said.Out++; if ($named) { $said.Named = $true } }
            elseif ($product['defaultStatus'] -ceq 'unaffected' -and (Test-TestStarts $own $product['versions'])) { $said.Open++ }
            elseif ($product['defaultStatus'] -ceq 'unaffected') { $said.Out++; if ($same) { $reporter.Silent++ } }
            elseif ($product['defaultStatus'] -ceq 'affected' -and -not $listed) { $said.In++; $hits.Add(''); if ($same) { $said.Own++ } }
            else { $said.Open++ }
            if (-not $same) { continue }
            $reporter.Count++
            $reporter.Hits.AddRange($hits)
            $reporter.Ends.AddRange($ends)
            $reporter.Spans.AddRange($spans)
            if ($hits.Count -eq 0 -and -not $states.Contains('unknown')) { $reporter.Clear++ }
        }
    }
    foreach ($configuration in $Cve['configurations']) {
        foreach ($node in $configuration['nodes']) {
            foreach ($match in $node['cpeMatch']) {
                $cpe = Split-TestCpe ([string]$match['criteria'])
                if (-not $match['vulnerable'] -or -not (Test-TestName ($cpe[3] + ' ' + $cpe[4]) $Names)) { continue }
                $side = & $new
                if (Test-TestSame $cpe[3] $cpe[4] $Names) { $side = $nvd }
                $side.Count++
                $bounds = [Collections.Generic.List[object]]::new()
                $isJava = @('jdk', 'jre', 'openjdk', 'java_se') -ccontains $cpe[4]
                foreach ($field in @(@('versionStartIncluding', '>='), @('versionStartExcluding', '>'), @('versionEndIncluding', '<='), @('versionEndExcluding', '<'))) {
                    if (-not $match[$field[0]]) { continue }
                    $text = [string]$match[$field[0]]
                    if ($isJava) { $update = ''; if ($field[1] -cmatch '<') { $update = $cpe[6] }; $text = ConvertTo-TestJava $text $update }
                    $bounds.Add(@($field[1], $text))
                }
                if ($bounds.Count -eq 0 -and $cpe[5] -cne '*') {
                    $text = $cpe[5]
                    if ($isJava) { $text = ConvertTo-TestJava $cpe[5] $cpe[6] } elseif (@('*', '-') -cnotcontains $cpe[6]) { $text += $cpe[6] }
                    # 次の欄の字の順が分からないもの（q16、s1、ext-1）は、版の欄だけを見る。この版が、その数で始まり、それより細かければ、決められない。
                    $read = ConvertTo-TestNumbers $text
                    if ($null -eq $read -or $read.Loose) {
                        $text = $cpe[5]
                        $near = Get-TestNear $own $text
                        $read = ConvertTo-TestNumbers $text
                        if ($null -ne $read -and -not $read.Loose -and -not $read.Build -and $near.Past -and $near.Near -eq $read.Count -and (Compare-TestNumbers $own $read) -ne 0) { $said.Open++; continue }
                    }
                    $bounds.Add(@('=', $text))
                }
                $inside = Test-TestInside $own $bounds
                if ($inside -ceq $false -and $bounds.Count -gt 0 -and $bounds[0][0] -cne '=') { $inside = Test-TestInside $plain $bounds }
                $end = ''
                $start = ''
                foreach ($bound in $bounds) { if ($bound[0] -cmatch '^[>=]') { $start = $bound[1] } }
                foreach ($bound in $bounds) { if ($bound[0] -cmatch '^<') { $end = $bound; $side.Ends.Add(@($bound[0], $bound[1], $start)) } }
                if ($null -ne $inside) { $side.Spans.Add(@([string]$start, [string]@($end)[1])) }
                if ($null -eq $inside) { $said.Open++ }
                elseif ($inside) { $said.In++; $side.Hits.Add($end) }
                elseif ($bounds.Count -eq 1 -and $bounds[0][0] -ceq '=' -and (Test-TestOlder $own $bounds[0][1])) { $said.Older++; $side.Older.Add((Get-TestNear $own $bounds[0][1]).Near); $side.Hits.Add('') }
                else { $said.Out++; $side.Clear++; $side.Silent++ }
            }
        }
    }
    # いちばん新しい版だけを書いた記載は、同じ側に、この版の系列の影響の終わりも書いてあって、この版がその後なら、数えない。どの範囲にも
    # 入らないだけの記載は、どれもがそうで、この版の系列が、どちらの側にも書いてないか、届け出た組織が、この版を「不明」と書いていれば、
    # 影響なしと数えない。
    $left = 0
    $spans = [object[]]$nvd.Spans.ToArray() + [object[]]$reporter.Spans.ToArray()
    foreach ($side in @($nvd, $reporter)) {
        foreach ($near in $side.Older) { if (Test-TestEnded $own $side.Ends $near) { $said.Older--; $said.Out++; $side.Clear++; [void]$side.Hits.Remove('') } else { $left++ } }
        if ($side.Count -gt 0 -and $side.Silent -eq $side.Count -and ($reporter.Doubt -or (Test-TestBetween $own $spans))) { $said.Out -= $side.Silent; $said.Open += $side.Silent }
    }
    $said.Behind = $left -gt 0 -and ($reporter.Count -eq 0 -or $reporter.Clear -lt $reporter.Count)
    $said.Finer = (Test-TestFiner $own $nvd $reporter) -or (Test-TestFiner $own $reporter $nvd)
    return $said
}

function Get-TestTopOf($Cve) {
    # 記録の原文の、いちばん高いスコア。CVSS 4.0 は、基本値（tests\RealCount.ps1 の Get-TestBase）。
    return Get-TestTop @(foreach ($field in @($Cve['metrics'].Keys)) { if ($field -clike 'cvssMetric*') { foreach ($metric in $Cve['metrics'][$field]) { @{ Version = [string]$metric['cvssData']['version']; Score = [Math]::Max([double]$metric['cvssData']['baseScore'], (Get-TestBase $metric['cvssData'])) } } } })
}

function Test-TestWanted($Cve) {
    # 通知の条件に当たるか（範囲は重要まで）。
    return $Cve['vulnStatus'] -cne 'Rejected' -and ($script:kev.Contains([string]$Cve['id']) -or (Get-TestTopOf $Cve) -ge 7)
}

function Test-TestRecent($Cve) { return $script:kev.Contains([string]$Cve['id']) -or [DateTimeOffset]::Parse([string]$Cve['lastModified'], $invariant, [Globalization.DateTimeStyles]::AssumeUniversal) -ge $script:since }

function Read-TestSearch([string]$Cpe) {
    # NVD の公式の検索: その CPE に影響ありの CVE。要求の間は、6.5秒空ける。多くの CPE を続けて聞くので、その間に NVD が一時の失敗
    # （HTTP 500 など。約9分続いたことがある。15章の実験 BQ）を返すと、約50分のテストを、初めからやり直すことになる。それを避ける
    # ため、合わせて約31分まで待って、聞き直す。最後まで答えなければ、失敗する。件数の足りない応答も、聞き直す（tests\NvdAnswer.ps1）。
    $url = 'https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=cpe:2.3:' + $Cpe.Replace('\', '%5C') + '&isVulnerable&resultsPerPage=2000&startIndex=0'
    $found = ConvertFrom-CWJson -Text (Get-TestNvdAnswer -Url $url -WaitSeconds 10, 30, 60, 120, 240, 480, 900).Text
    Assert-CWEqual ([int]$found['totalResults']) @($found['vulnerabilities']).Count ('NVD の検索の答えが、1つの応答に収まった: ' + $Cpe)
    return , @(foreach ($item in $found['vulnerabilities']) { $item['cve'] })
}

function Read-TestTold($Start) {
    # 監視の開始の知らせ: 「製品<タブ>行の名前」-> CVE の一覧。版を書いたソフトでは、行の名前が「名前 版」。影響するかを確かめられない
    # ものは、行の名前の代わりに Unsure。版を2つ以上書いたソフトで、影響ありの版と、確かめられない版があるものは、両方。
    $told = @{}
    if ($null -eq $Start) { return $told }
    foreach ($item in $Start['Items']) {
        foreach ($name in $item['Products'].Keys) {
            $product = $item['Products'][$name]
            $places = @($product['Names'])
            if ([string]$product['Fix'] -ceq 'Unsure') { $places = @('Unsure') }
            elseif (@($product['Unfixed'] | Where-Object { $null -ne $_ -and [string]$_['Fix'] -ceq 'Unsure' }).Count -gt 0) { $places += 'Unsure' }
            foreach ($place in $places) {
                $key = [string]$name + "`t" + $place
                if (-not $told.ContainsKey($key)) { $told[$key] = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal) }
                [void]$told[$key].Add([string]$item['Key'])
            }
        }
    }
    return $told
}

function Get-TestTold($Told, [string]$Name, [string]$Place = '') {
    # その製品（Place があれば、その行の名前だけ）で知らせた CVE。
    $keys = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($key in $Told.Keys) { if (($Place -and $key -ceq ($Name + "`t" + $Place)) -or (-not $Place -and $key.StartsWith($Name + "`t", [StringComparison]::Ordinal))) { $keys.UnionWith([string[]]@($Told[$key])) } }
    return , $keys
}

function Read-TestBodies($Site, [string]$Folder) {
    # 控えた応答（Folder）から、調査の記録にある CVE と、製品名に n/a のある、名前に当たりそうな CVE と、設定と違う名前（nodejs、moby）だけで
    # 書かれていることのある CVE の原文を集める。調査の記録に無いことを、見つけるため。後の応答ほど、新しい。
    $script:raw = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $script:siteRecords = $Site['Records']
    $script:plainWords = [regex]::new('(?:' + (@($plainNames.Values | ForEach-Object { $_ }) -join '|') + ')', 'IgnoreCase')
    $script:otherWords = [regex]::new('"(?:nodejs|moby)"', 'IgnoreCase')
    foreach ($path in ([IO.Directory]::GetFiles($Folder) | Sort-Object)) {
        $reader = [IO.StreamReader]::new([IO.Compression.GZipStream]::new([IO.File]::OpenRead($path), [IO.Compression.CompressionMode]::Decompress), [Text.Encoding]::UTF8)
        [void](Read-CWNvdRecords -Reader $reader -Each {
                param([string[]]$Ids, [string[]]$Bodies)
                for ($at = 0; $at -lt $Ids.Length; $at++) {
                    if ($Bodies[$at].IndexOf('"CVSS:4.0/', [StringComparison]::Ordinal) -ge 0) { Add-TestBases $Bodies[$at] }
                    if ($script:siteRecords.ContainsKey($Ids[$at]) -or $script:otherWords.IsMatch($Bodies[$at]) -or ($Bodies[$at].IndexOf('"n/a"', [StringComparison]::OrdinalIgnoreCase) -ge 0 -and $script:plainWords.IsMatch($Bodies[$at]))) { $script:raw[$Ids[$at]] = $Bodies[$at] }
                    elseif ($script:raw.ContainsKey($Ids[$at])) { [void]$script:raw.Remove($Ids[$at]) }
                }
            })
        $reader.Dispose()
    }
    $script:cves = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    foreach ($id in $script:raw.Keys) { $script:cves[$id] = (ConvertFrom-CWJson -Text ([regex]::Replace($script:raw[$id], '(?:,|\]\s*\})\s*$', '')))['cve'] }
}

function Assert-TestServers($Told, $Software) {
    # (8)。最初の収集の記録の写しを使う。Told は、最初の収集で知らせたもの。Software は、最初の収集と同じ設定。
    $lists = Join-Path $root 'lists'
    [void][IO.Directory]::CreateDirectory($lists)
    $found = @(Get-ChildItem -Path (Join-Path $script:CWTestRoot '*-real-installed-*\wsl\rhel-1.txt') -File | Sort-Object LastWriteTime -Descending)
    Assert-CWTrue ($found.Count -gt 0) '本物の一覧がある（無ければ、tests\Test-RealInstalledList.ps1 -Online を先に動かす）。'
    [IO.File]::Copy($found[0].FullName, (Join-Path $lists 'test-a.txt'))
    $folder = Join-Path $root 'data-servers'
    Copy-Item -LiteralPath $kept -Destination $folder -Recurse
    Copy-TestNvd $folder
    $run = Invoke-TestRun 'servers' $Software @([ordered]@{ Name = 'RHEL 8'; Servers = @('test-a') }) $lists $folder
    $items = @($run.Judgement['Start']['Items'])
    $wrong = [Collections.Generic.List[string]]::new()
    $both = 0
    foreach ($item in $items) {
        $id = [string]$item['Key']
        if (-not (Test-CWKey $item['Products'] 'RHEL 8')) { $wrong.Add($id + '（RHEL 8 の分が無い）') }
        foreach ($name in $item['Products'].Keys) {
            if ($name -ceq 'RHEL 8') { continue }
            $both++
            if (-not (Get-TestTold $Told $name).Contains($id)) { $wrong.Add($id + '（' + $name + ' が増えた）') }
        }
    }
    Assert-TestNone $wrong '(8) RHEL 8 の分だけを、新しく知らせる。違うもの'
    # この収集は NVD を取らないので、ソフトの知らせが増えるのは、最初の収集の後で、KEV に載ったものだけ。
    $listed = (Read-TestSite $folder 'CISAKEV')['Records']
    foreach ($one in $run.Judgement['Events']) { $id = [string]$one['Key']; if ($script:kev.Contains($id) -or -not $listed.ContainsKey($id)) { $wrong.Add($id) } }
    Assert-TestNone $wrong '(8) NVD を取らない収集で、ソフトの知らせは増えない。増えたもの'
    Assert-CWTrue ($both -gt 0) '(8) RHEL 8 と、ソフトの両方に当たる CVE がある。'
    Write-Output ('確かめた: (8) サーバーの一覧で絞る RHEL 8 を加えた。新しく知らせた ' + $items.Count + ' 件は、どれも RHEL 8 の分。ソフトにも当たるもの ' + $both + ' 件は、どれも、前に知らせたもの')
}

function Read-TestEvents($Events) {
    # 1件ずつの知らせを、Read-TestTold と同じ形にする。
    $told = @{}
    foreach ($one in $Events) {
        foreach ($name in $one['Now']['Related']) {
            foreach ($row in $one['Now']['Products'][$name]['Rows']) {
                if ([string]$row['Status'] -ceq 'NotAffected') { continue }
                $place = Get-CWRowLabel $row
                if (Test-CWKey $row 'Unsure') { $place = 'Unsure' }
                $key = [string]$name + "`t" + $place
                if (-not $told.ContainsKey($key)) { $told[$key] = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal) }
                [void]$told[$key].Add([string]$one['Key'])
            }
        }
    }
    return $told
}

function Assert-TestKev($Told, $Software) {
    # (9)。最初の収集の、NVD の記録だけを写し、前の KEV の一覧で収集してから、今の一覧で収集する。時計は、NVD を取り直さない時刻にする。
    # Told は、最初の収集で知らせたもの。Software は、最初の収集と同じ設定。
    $folder = Join-Path $root 'data-kev'
    Copy-TestFirst $root $folder
    $nvd = Read-TestSite $folder 'NVD'
    $script:kevText = [IO.File]::ReadAllText($OldKev)
    $before = Invoke-TestRun 'kev-before' $Software @() '' $folder
    Assert-CWEqual 0 @($script:asked | Where-Object { $_.Contains('nvd.nist.gov/') }).Count '(9) 前の一覧での収集は、NVD から取り直さない。'
    $known = [Collections.Generic.HashSet[string]]::new([string[]]@((Read-TestSite $folder 'CISAKEV')['Records'].Keys), [StringComparer]::Ordinal)
    $script:kevText = ''
    $after = Invoke-TestRun 'kev-after' $Software @() '' $folder
    Assert-CWEqual 0 @($script:asked | Where-Object { $_.Contains('nvd.nist.gov/') }).Count '(9) 今の一覧での収集も、NVD から取り直さない。'
    $start = Read-TestTold $before.Judgement['Start']
    $events = Read-TestEvents $after.Judgement['Events']
    $wrong = [Collections.Generic.List[string]]::new()
    foreach ($key in $events.Keys) { foreach ($id in $events[$key]) { if ($script:kev.Contains($id) -and -not ($Told.ContainsKey($key) -and $Told[$key].Contains($id))) { $wrong.Add($id + '（' + $key.Replace("`t", ': ') + '）') } } }
    Assert-TestNone $wrong '(9) 今の一覧で1回だけ収集したときに届かないものは、後から KEV に載っても、届かない。届いたもの'
    foreach ($key in $Told.Keys) { foreach ($id in $Told[$key]) { if (-not ($start.ContainsKey($key) -and $start[$key].Contains($id)) -and -not ($events.ContainsKey($key) -and $events[$key].Contains($id))) { $wrong.Add($id + '（' + $key.Replace("`t", ': ') + '）') } } }
    Assert-TestNone $wrong '(9) 今の一覧で1回だけ収集したときに届くものは、2回のどちらかで、同じ版の分として届く。届かないもの'
    # 後から載ったもので、NVD の記録にあるもの。版に影響しないものと、影響するもの（KEV に載ったことが、届く）に分ける。
    $quiet = [Collections.Generic.List[string]]::new()
    $loud = [Collections.Generic.List[string]]::new()
    foreach ($id in $script:kev) {
        if ($known.Contains($id) -or -not $nvd['Records'].ContainsKey($id)) { continue }
        if (@($Told.Keys | Where-Object { $Told[$_].Contains($id) }).Count -eq 0) { $quiet.Add($id); continue }
        $loud.Add($id)
        $reasons = @(foreach ($one in $after.Judgement['Events']) { if ([string]$one['Key'] -ceq $id) { foreach ($reason in $one['Reasons']) { [string]$reason['Name'] } } })
        if ($reasons -cnotcontains 'Kev') { $wrong.Add($id) }
    }
    Assert-TestNone $wrong '(9) 影響する版のあるものが KEV に載ったことは、届く。届かないもの'
    Assert-CWTrue ($quiet.Count -gt 0) '(9) 後から KEV に載って、設定の版に影響しない CVE がある（無ければ、もっと前の一覧を渡す）。'
    Write-Output ('確かめた: (9) 前の KEV の一覧（' + $known.Count + ' 件）の後に、今の一覧で収集した。後から載ったもののうち、版に影響しない ' + $quiet.Count + ' 件（' + ($quiet -join '、') + '）は届かず、影響する ' + $loud.Count + ' 件（' + ($loud -join '、') + '）は、KEV に載ったことが届いた。ほかの知らせは、1回だけ収集したときと同じ')
}

function New-TestZone([DateTimeOffset]$Midnight) {
    # Midnight の時刻が、ちょうど日付の変わり目になる時間帯。NVD を取り直さない間（2時間）に、次の日の定期報告を作らせるため。
    $minutes = -[int][Math]::Floor($Midnight.UtcDateTime.TimeOfDay.TotalMinutes)
    if ($minutes -lt -720) { $minutes += 1440 }
    return [TimeZoneInfo]::CreateCustomTimeZone('test', [TimeSpan]::FromMinutes($minutes), 'test', 'test')
}

function Get-TestMaker([string]$Vendor) {
    # 開発元の名前を、そろえて、会社の形などの語を除き、つないだもの。書いていなければ、空の文字列。
    $text = Get-TestWords $Vendor
    if ($text -cmatch '^(?:n a|na|unknown|unspecified|none|)$') { return '' }
    $short = ($text -creplace '\b(?:the|inc|incorporated|ltd|limited|llc|gmbh|corp|corporation|co|company|software|foundation|project|org|com)\b', '').Replace(' ', '')
    if ($short) { return $short }
    return $text.Replace(' ', '')
}

function Read-TestPlaces {
    # 原文の、製品の記載を、同じ書き方のものごとにまとめる: @{ Words; Vendor; Product; Package; Maker; Cpe; All = CVE の一覧; Live = そのうち、影響
    # なしとだけ書いたものではない CVE の一覧 }。
    $found = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $clean = { param($Value) if ($Value -and $Value -notmatch '^\s*n/a\s*$') { return ([string]$Value).Trim() }; return '' }
    $add = {
        param([string]$Id, [string]$Vendor, [string]$Product, [string]$Package, [bool]$IsCpe, [bool]$IsLive)
        $key = $Vendor + "`t" + $Product + "`t" + $Package + "`t" + $IsCpe
        if (-not $found.ContainsKey($key)) { $found[$key] = [pscustomobject]@{ Words = ' ' + (Get-TestWords ($Vendor + ' ' + $Product + ' ' + $Package)) + ' '; Vendor = $Vendor; Product = $Product; Package = $Package; Maker = (Get-TestMaker $Vendor); Cpe = $IsCpe; All = [Collections.Generic.HashSet[string]]::new(); Live = [Collections.Generic.HashSet[string]]::new() } }
        [void]$found[$key].All.Add($Id)
        if ($IsLive) { [void]$found[$key].Live.Add($Id) }
    }
    foreach ($id in $script:cves.Keys) {
        $cve = $script:cves[$id]
        if ($cve['vulnStatus'] -ceq 'Rejected') { continue }
        foreach ($source in $cve['affected']) {
            foreach ($product in $source['affectedData']) {
                $affecting = @(foreach ($entry in $product['versions']) { if ($entry['status'] -cne 'unaffected' -or $entry['changes']) { $entry } })
                . $add $id (. $clean $product['vendor']) (. $clean $product['product']) (. $clean $product['packageName']) $false ($product['defaultStatus'] -cne 'unaffected' -or $affecting.Count -gt 0)
            }
        }
        $seen = [Collections.Generic.HashSet[string]]::new()
        foreach ($configuration in $cve['configurations']) { foreach ($node in $configuration['nodes']) { foreach ($match in $node['cpeMatch']) {
                    if (-not $match['vulnerable']) { continue }
                    $head = [regex]::Match([string]$match['criteria'], '^cpe:2\.3:[^:]*:(?:\\.|[^:\\])*:(?:\\.|[^:\\])*').Value
                    if (-not $seen.Add($head)) { continue }
                    $cpe = Split-TestCpe $head
                    . $add $id $cpe[3] $cpe[4] '' $true $true
                } } }
    }
    return , [object[]]@($found.Values)
}

function Get-TestOthers($Places, [string[]]$Names, [string[]]$Except) {
    # ソフト（Names）の名前に当たる記載が、どれも、開発元の違う、別の製品のものである CVE -> 「製品名（開発元）」の一覧。KEV に載っているもの、直近2か月に変更
    # されていないもの、通知の条件に当たらないものは、除く。
    $pattern = ' (?:' + (@($Names | ForEach-Object { Get-TestWords $_ }) -join '|') + ')[0-9]* '
    $hits = [Collections.Generic.List[object]]::new()
    $own = [Collections.Generic.HashSet[string]]::new()
    $counts = @{}
    foreach ($place in $Places) {
        if ($place.Words -cnotmatch $pattern) { continue }
        $hits.Add($place)
        if (-not (Test-TestItself $place $Names)) { continue }
        $own.UnionWith($place.All)
        if (-not $place.Maker) { continue }
        if (-not $counts.ContainsKey($place.Maker)) { $counts[$place.Maker] = [Collections.Generic.HashSet[string]]::new() }
        $counts[$place.Maker].UnionWith($place.All)
    }
    $makers = [string[]]@(@(foreach ($name in $counts.Keys) { if ($counts[$name].Count * 20 -ge $own.Count) { $name } }) + @(foreach ($name in $Names) { (Get-TestWords $name).Replace(' ', '') }))
    $blocked = [Collections.Generic.HashSet[string]]::new()
    $pieces = [Collections.Generic.HashSet[string]]::new()
    $named = @{}
    foreach ($place in $hits) {
        $same = -not $place.Maker -or $makers -ccontains $place.Maker -or (Test-TestItself $place $Names)
        if (-not $same -and $place.Package -and $place.Product) { foreach ($part in @($place.Package.Split('/')[-1], $place.Package.Split('/')[-1].Split(':')[0], $place.Package.Split([char[]]'/:')[0])) { if ($part -and (Test-TestSame '' $part $Names)) { $same = $true } } }
        if ($same) { $blocked.UnionWith($place.All); continue }
        # 製品名に無いソフトの名前で、パッケージの名前が始まり、説明文にもその名前がある CVE は、そのソフトの部品を、配布元が書いたもの。
        if ($place.Package -and (' ' + (Get-TestWords $place.Product) + ' ') -cnotmatch $pattern -and @($place.Package.Split('/')[-1].Split(':') | Where-Object { (' ' + (Get-TestWords $_) + ' ') -cmatch ('^' + $pattern) }).Count -gt 0) {
            foreach ($id in $place.All) { if (@($script:cves[$id]['descriptions'] | Where-Object { $_['lang'] -ceq 'en' -and (' ' + (Get-TestWords $_['value']) + ' ') -cmatch $pattern }).Count -gt 0) { [void]$pieces.Add($id) } }
        }
        $shown = $place.Product
        if (-not $shown) { $shown = $place.Package }
        if (-not $shown) { $shown = $place.Vendor }
        if ($place.Cpe) { $shown = $shown.Replace('_', ' ') }
        if ($Except -ccontains (Get-TestWords $shown)) { continue }
        # 製品名に、ソフトの名前が無ければ、パッケージの名前。どれにも、開発元を付ける。
        if (-not $place.Cpe -and $place.Package -and (' ' + (Get-TestWords $place.Product) + ' ') -cnotmatch $pattern) { $shown = $place.Package }
        $maker = $place.Vendor
        if ($place.Cpe) { $maker = $maker.Replace('_', ' ') }
        if ($place.Product -or $place.Package) { $shown += '（' + $maker + '）' }
        foreach ($id in $place.Live) { if (-not $named.ContainsKey($id)) { $named[$id] = @{ Maker = [Collections.Generic.List[string]]::new(); Cpe = [Collections.Generic.List[string]]::new() } }; if ($place.Cpe) { $named[$id].Cpe.Add($shown) } else { $named[$id].Maker.Add($shown) } }
    }
    $found = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    foreach ($id in $named.Keys) {
        if ($blocked.Contains($id) -or $pieces.Contains($id) -or $script:kev.Contains($id) -or -not (Test-TestWanted $script:cves[$id]) -or -not (Test-TestRecent $script:cves[$id])) { continue }
        if ($named[$id].Maker.Count -gt 0) { $found[$id] = $named[$id].Maker.ToArray() } else { $found[$id] = $named[$id].Cpe.ToArray() }
    }
    $number = @($pieces | Where-Object { -not $blocked.Contains($_) -and -not $script:kev.Contains($_) -and (Test-TestWanted $script:cves[$_]) -and (Test-TestRecent $script:cves[$_]) }).Count
    Write-Output ('開発元（' + $Names[0] + '）: ' + ((@($makers | Sort-Object -Unique)) -join '、') + '。ほかの開発元の製品だけのもの ' + $found.Count + ' 件。そのソフトの部品を、配布元が書いたもの ' + $number + ' 件') | Out-Host
    return $found
}

function Assert-TestOthers($First, $Told, $Software) {
    # (10)。First は、最初の収集の結果、Told は、そこで1件ずつ知らせたもの、Software は、その設定。
    $single = [Collections.Generic.HashSet[string]]::new()
    foreach ($key in $Told.Keys) { $single.UnionWith([string[]]@($Told[$key])) }
    $all = [Collections.Generic.HashSet[string]]::new()
    $wanted = [ordered]@{}
    $wrong = [Collections.Generic.List[string]]::new()
    foreach ($name in $script:others.Keys) {
        $mine = Get-TestTold $Told $name
        $left = @{ Count = 0; Names = [Collections.Generic.SortedSet[string]]::new([StringComparer]::OrdinalIgnoreCase) }
        foreach ($id in $script:others[$name].Keys) {
            if ($mine.Contains($id)) { $wrong.Add($name + ' ' + $id) }
            # ほかのソフトの分として、1件ずつ知らせたものは、ここには数えない。
            if ($single.Contains($id)) { continue }
            [void]$all.Add($id)
            $left.Count++
            foreach ($shown in $script:others[$name][$id]) { [void]$left.Names.Add($shown) }
        }
        if ($left.Count -gt 0) { $wanted[$name] = $left }
    }
    Assert-TestNone $wrong '(10) 開発元の違う、別の製品だけのものは、1件ずつ知らせない。知らせたもの'
    $record = [string[]]@($First.Judgement['Others'])
    foreach ($id in $all) { if ($record -cnotcontains $id) { $wrong.Add($id) } }
    Assert-TestNone $wrong '(10) 1件ずつ知らせないものは、判定の記録の Others にある。無いもの'
    foreach ($id in $record) { if (-not $all.Contains($id)) { $wrong.Add($id) } }
    Assert-TestNone $wrong '(10) 判定の記録の Others にあるものは、どれも、開発元の違う、別の製品だけのもの。違うもの'
    Assert-CWTrue ($all.Count -gt 0) '(10) 開発元の違う、別の製品だけのものがある。'
    # 監視の開始の知らせには、件数だけがある。
    $text = (Read-TestLines @(foreach ($message in $First.Judgement['Messages']) { if ([string]$message['Kind'] -ceq 'Start') { $message } })) -join "`n"
    Assert-CWTrue ($text.Contains('ほかの開発元の製品 ' + $all.Count + '件は、1件ずつは知らせない')) '(10) 監視の開始の知らせに、件数がある。'
    # 次の日の定期報告。最初の収集の記録の写しで、NVD を取り直さない間に、日付を変える。後の確かめの記録と時計は、動かさない。
    $folder = Join-Path $root 'data-report'
    Copy-Item -LiteralPath $kept -Destination $folder -Recurse
    $now = $script:testNow
    $script:testNow = $script:testMidnight.AddMinutes(15)
    $next = Invoke-TestRun 'report' $Software @() '' $folder
    $script:testNow = $now
    Assert-CWEqual 0 @($script:asked | Where-Object { $_.Contains('nvd.nist.gov/') }).Count '(10) 定期報告を作る収集は、NVD から取り直さない。'
    $reports = @(foreach ($message in $next.Judgement['Messages']) { if ([string]$message['Kind'] -ceq 'Report') { $message } })
    Assert-CWTrue ($reports.Count -gt 0) '(10) 次の日の定期報告がある。'
    $shown = [ordered]@{}
    $total = 0
    $name = ''
    foreach ($line in (Read-TestLines $reports)) {
        if ($line -cmatch '^ほかの開発元の製品 ([0-9,]+)件。') { $total = [int]$Matches[1].Replace(',', ''); continue }
        if ($total -eq 0) { if ($line -cmatch '^ほかの開発元の製品（名前の一部だけが同じ）') { Write-Output ('    ' + $line) | Out-Host }; continue }
        if ($line -cmatch '^(.+?) ([0-9]+)件: (.*)$' -and $wanted.Contains($Matches[1])) { $name = $Matches[1]; $shown[$name] = @{ Count = [int]$Matches[2]; Text = $Matches[3] } }
        elseif ($name -and $line.StartsWith($name + ' の続き: ', [StringComparison]::Ordinal)) { $shown[$name].Text += '、' + $line.Substring(($name + ' の続き: ').Length) }
    }
    Assert-CWEqual $all.Count $total '(10) 定期報告の件数。'
    Assert-CWEqual (@($wanted.Keys) -join '、') (@($shown.Keys) -join '、') '(10) 定期報告に並ぶソフト。'
    foreach ($name in $wanted.Keys) {
        Assert-CWEqual $wanted[$name].Count $shown[$name].Count ('(10) 定期報告の、' + $name + ' の件数。')
        $names = [string[]]@(foreach ($one in $wanted[$name].Names) { $flat = [regex]::Replace($one, '\s+', ' ').Trim(); if ($flat.Length -gt 60) { $flat.Substring(0, 60) + '…' } else { $flat } })
        Assert-CWEqual ($names -join '、') $shown[$name].Text ('(10) 定期報告の、' + $name + ' の製品名。')
    }
    Write-Output ('確かめた: (10) 開発元の違う、別の製品だけの ' + $all.Count + ' 件（' + (@(foreach ($name in $wanted.Keys) { $name + ' ' + $wanted[$name].Count }) -join '、') + '）を、1件ずつは知らせず、次の日の定期報告に、件数と製品名を載せた')
}

function Assert-TestNone([Collections.Generic.List[string]]$Wrong, [string]$Message) { Assert-CWEqual 0 $Wrong.Count ($Message + ': ' + (($Wrong | Select-Object -First 10) -join '、')) }

# 最初の収集。
$entries = $versioned
if ($Part -ceq 'NoName') { $entries = @() }
$software = New-TestSoftware $entries $plain
$bodies = $script:responses
if ($Again) {
    Write-Output ('前の回に NVD から取った記録を使う: ' + $Again)
    $bodies = Join-Path $Again 'responses'
    Copy-TestFirst $Again $data
}
# 定期報告を作らせるための、日付の変わり目。NVD の調査を始めた時刻の、90分後。
$began = [DateTimeOffset]::UtcNow
if ($Again) { $began = ConvertFrom-CWTimeText ([string](Read-TestSite $data 'NVD')['Started']) }
$script:testMidnight = [DateTimeOffset]::new($began.UtcDateTime.Date, [TimeSpan]::Zero).AddMinutes([Math]::Floor($began.UtcDateTime.TimeOfDay.TotalMinutes) + 90)
$script:testZone = New-TestZone $script:testMidnight
$first = Invoke-TestRun 'first' $software
if ($Again) { Assert-CWEqual 0 @($script:asked | Where-Object { $_.Contains('nvd.nist.gov/') }).Count '前の回の記録を使う収集は、NVD から取り直さない（設定のソフトの名前が、前の回と同じ）。' }
Copy-Item -LiteralPath $data -Destination $kept -Recurse
$site = Read-TestSite $data 'NVD'
$script:kev = [Collections.Generic.HashSet[string]]::new([string[]]@((Read-TestSite $data 'CISAKEV')['Records'].Keys), [StringComparer]::Ordinal)
$script:since = (ConvertFrom-CWTimeText ([string]$site['End'])).AddDays(-$recentDays)
$told = Read-TestTold $first.Judgement['Start']
if ($Part -ceq 'Servers') {
    Assert-TestServers $told $software
    Write-Output ('合格 Test-RealSoftware（確かめた部分は Servers で、使った版は ' + $PSVersionTable.PSVersion + '）')
    return
}
if ($Part -ceq 'Kev') {
    Assert-CWTrue ([bool]$OldKev) '(9) には、前の KEV の一覧（-OldKev）が要る。'
    Assert-TestKev $told $software
    Write-Output ('合格 Test-RealSoftware（確かめた部分は Kev で、使った版は ' + $PSVersionTable.PSVersion + '）')
    return
}
Read-TestBodies $site $bodies
$count = $site['Records'].Count
Write-Output ('名前に当たった CVE ' + $count + ' 件。原文を読み直した CVE ' + $script:cves.Count + ' 件')

# (5) 製品名が n/a だけの CVE。原文から、製品名もパッケージの名前も n/a で、脆弱とした CPE も無いものを選ぶ。
$bare = @{}
foreach ($id in $script:cves.Keys) {
    $cve = $script:cves[$id]
    $stated = $false
    foreach ($source in $cve['affected']) { foreach ($product in $source['affectedData']) { foreach ($field in @('product', 'packageName')) { if ($product[$field] -and $product[$field] -notmatch '^\s*n/a\s*$') { $stated = $true } } } }
    foreach ($configuration in $cve['configurations']) { foreach ($node in $configuration['nodes']) { foreach ($match in $node['cpeMatch']) { if ($match['vulnerable']) { $stated = $true } } } }
    if (-not $stated -and @($cve['affected']).Count -gt 0) { $bare[$id] = (@($cve['descriptions'] | Where-Object { $_['lang'] -ceq 'en' } | ForEach-Object { $_['value'] }) -join ' ') }
}
$wrong = [Collections.Generic.List[string]]::new()
$count = 0
foreach ($name in $plain.Keys) {
    $own = Get-TestTold $told $name
    foreach ($id in $bare.Keys) {
        if (-not (Test-TestName $bare[$id] $plainNames[$name]) -or -not (Test-TestWanted $script:cves[$id]) -or -not (Test-TestRecent $script:cves[$id])) { continue }
        $count++
        if (-not $own.Contains($id)) { $wrong.Add($name + ' ' + $id) }
    }
}
Assert-TestNone $wrong '(5) 製品名が n/a だけで、説明文に名前がある CVE を、すべて知らせる。知らせなかったもの'
if ($count -eq 0) { Write-Output '確かめていない: (5) 直近2か月に、製品名が n/a だけで、名前に当たる CVE が無かった' } else { Write-Output ('確かめた: (5) 製品名が n/a だけで、説明文に名前がある ' + $count + ' 件を、すべて知らせた') }

# (10) 名前の一部だけが同じで、開発元も違う製品だけのもの。ソフトの名前 -> CVE -> 製品名。
$places = Read-TestPlaces
$script:others = [ordered]@{}
foreach ($entry in $software) {
    $name = [string]$entry['Name']
    if ($plain.Contains($name)) { $script:others[$name] = Get-TestOthers $places $plainNames[$name] @($plain[$name] | ForEach-Object { Get-TestWords $_ }); continue }
    $names = [string[]]@(@($name) + @(foreach ($one in $versioned) { if ($one.Name -ceq $name -and $one.ContainsKey('Others')) { $one.Others } }) | Select-Object -Unique)
    $script:others[$name] = Get-TestOthers $places $names @()
}

# (4) 版を書いていないソフト。Except で除いた行だけの CVE は、数えない。
foreach ($name in $plain.Keys) {
    $own = Get-TestTold $told $name
    $keys = @($plain[$name] | ForEach-Object { Get-TestWords $_ })
    $wrong = [Collections.Generic.List[string]]::new()
    foreach ($id in $script:cves.Keys) {
        $cve = $script:cves[$id]
        $hits = 0
        foreach ($source in $cve['affected']) {
            foreach ($product in $source['affectedData']) {
                $parts = @(foreach ($field in @('vendor', 'product', 'packageName')) { if ($product[$field] -and $product[$field] -notmatch '^\s*n/a\s*$') { $product[$field] } })
                $item = @(foreach ($field in @('product', 'packageName')) { if ($product[$field] -and $product[$field] -notmatch '^\s*n/a\s*$') { $product[$field] } })
                if ($item.Count -eq 0 -or -not (Test-TestName ($parts -join ' ') $plainNames[$name]) -or $keys -ccontains (Get-TestWords $item[0])) { continue }
                # 影響なしとだけ書いた行は、数えない。versions が無いこともあるので、パイプには流さない。
                $affecting = @(foreach ($entry in $product['versions']) { if ($entry['status'] -cne 'unaffected' -or $entry['changes']) { $entry } })
                if ($product['defaultStatus'] -ceq 'unaffected' -and $affecting.Count -eq 0) { continue }
                $hits++
            }
        }
        foreach ($configuration in $cve['configurations']) { foreach ($node in $configuration['nodes']) { foreach ($match in $node['cpeMatch']) { $cpe = Split-TestCpe ([string]$match['criteria']); if ($match['vulnerable'] -and (Test-TestName ($cpe[3] + ' ' + $cpe[4]) $plainNames[$name]) -and $keys -cnotcontains (Get-TestWords $cpe[4])) { $hits++ } } } }
        if ($bare.ContainsKey($id) -and (Test-TestName $bare[$id] $plainNames[$name])) { $hits++ }
        $wanted = $hits -gt 0 -and (Test-TestWanted $cve) -and (Test-TestRecent $cve) -and -not $script:others[$name].ContainsKey($id)
        if ($wanted -ne $own.Contains($id)) { $wrong.Add($id) }
    }
    Assert-TestNone $wrong ('(4) 版を書いていない ' + $name + ' は、直近2か月に変更されたものと、KEV に載っているものだけを知らせる。違うもの')
    Write-Output ('確かめた: (4) ' + $name + ' ' + $own.Count + ' 件')
}
Assert-TestOthers $first $told $software
if ($Part -ceq 'NoName') { Write-Output ('合格 Test-RealSoftware（確かめた部分は NoName で、使った版は ' + $PSVersionTable.PSVersion + '）'); return }
if ($Part -ceq 'Others') { Write-Output ('合格 Test-RealSoftware（確かめた部分は Others で、使った版は ' + $PSVersionTable.PSVersion + '）'); return }

function Get-TestNames($Entry) { return , [string[]]@(@($Entry.Name) + @(if ($Entry.ContainsKey('Others')) { $Entry.Others })) }

function Assert-TestVersion($Entry, $Told, [string[]]$Skip) {
    # (1) から (3)。Entry の版について、知らせたもの（Told）を、NVD の検索の答えと、原文に照らす。
    $label = $Entry.Name + ' ' + $Entry.Version
    $names = Get-TestNames $Entry
    $in = Get-TestTold $Told $Entry.Name $label
    $unsure = Get-TestTold $Told $Entry.Name 'Unsure'
    $answer = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $wrong = [Collections.Generic.List[string]]::new()
    $searches = [Collections.Generic.List[object]]::new()
    foreach ($cpe in (@($Entry.Cpe) + @(if ($Entry.ContainsKey('Later')) { $Entry.Later }))) { $searches.AddRange([object[]](Read-TestSearch $cpe)) }
    foreach ($cve in $searches) {
        if (-not (Test-TestWanted $cve)) { continue }
        [void]$answer.Add([string]$cve['id'])
        # 収集の後に変わった CVE は、比べられない。原文の一覧に無いものは、名前に当たらず、集めなかったもの。
        $id = [string]$cve['id']
        if ($in.Contains($id) -or $Skip -ccontains $id) { continue }
        if (-not $script:cves.ContainsKey($id) -or ([string]$cve['lastModified'] -ceq [string]$script:cves[$id]['lastModified'] -and -not (Get-TestSaid $cve $names $Entry.Version).Finer)) { $wrong.Add($id) }
    }
    Assert-TestNone $wrong ('(1) NVD の検索が「残っている」と答えたものを、すべて知らせる（' + $label + '）。知らせなかったもの')
    $more = 0
    foreach ($id in $in) { if (-not $answer.Contains($id)) { $more++; $said = Get-TestSaid $script:cves[$id] $names $Entry.Version; if ($said.In + $said.Older -eq 0) { $wrong.Add($id) } } }
    Assert-TestNone $wrong ('(2) 検索の答えに無いものは、どれも、原文に、この版に影響があると書いてある（' + $label + '）。書いていないもの')
    $clear = 0
    $parts = @(foreach ($name in $names) { , (Get-TestWords $name).Split(' ') })
    foreach ($id in $script:cves.Keys) {
        if ($in.Contains($id)) { continue }
        # 名前の語が、原文のどこにも無いものは、読まない。古い Java の CVE は、1件に数百の行がある。
        $near = $false
        foreach ($words in $parts) { $near = $true; foreach ($word in $words) { if ($script:raw[$id].IndexOf($word, [StringComparison]::OrdinalIgnoreCase) -lt 0) { $near = $false; break } }; if ($near) { break } }
        if (-not $near) { continue }
        $cve = $script:cves[$id]
        if ($unsure.Contains($id)) { if (-not (Test-TestRecent $cve)) { $wrong.Add($id + '（古いのに知らせた）') }; continue }
        if ($bare.ContainsKey($id) -or $script:others[$Entry.Name].ContainsKey($id) -or -not (Test-TestWanted $cve)) { continue }
        $said = Get-TestSaid $cve $names $Entry.Version
        if ($said.In + $said.Out + $said.Open + $said.Older -eq 0) { continue }
        # このソフトそのものに影響があると書いてあるのに、知らせていない。届け出た組織が、影響なしと名指ししたものと、系列をまとめて
        # 書いただけのものは、除く。同じ系列の新しい版だけに、影響があると書いてあるもの（Behind）も、同じ。
        if (($said.Own -gt 0 -or $said.Behind) -and -not $said.Named -and -not $said.Finer) { $wrong.Add($id + '（影響があると書いてある）') }
        if ((Test-TestRecent $cve)) { $clear++; if ($said.Out -eq 0) { $wrong.Add($id + '（影響が無いと書いていない）') } }
    }
    Assert-TestNone $wrong ('(3) 直近2か月のもので、知らせなかったものは、どれも、この版に影響が無いと書いてある（' + $label + '）。違うもの')
    Write-Output ('確かめた: (1)(2)(3) ' + $label + ': NVD の検索の答え ' + $answer.Count + ' 件をすべて知らせた。ほかに ' + $more + ' 件。確かめられない ' + $unsure.Count + ' 件。直近2か月で、影響が無いので知らせなかったもの ' + $clear + ' 件')
}

# (2) のうち、検索の要らないもの: その版の系列の、直った版が書いてあるものと、影響の始まりより前の版のものを、知らせていない。
foreach ($entry in $versioned) {
    $label = $entry.Name + ' ' + $entry.Version
    $wrong = [Collections.Generic.List[string]]::new()
    foreach ($id in (Get-TestTold $told $entry.Name $label)) { if ((Get-TestSaid $script:cves[$id] (Get-TestNames $entry) $entry.Version).Finer) { $wrong.Add($id) } }
    Assert-TestNone $wrong ('(2) もう直っているもの（' + $label + ' の系列の、直った版が書いてあるもの）と、影響の始まりより前のものを、知らせない。知らせたもの')
}
foreach ($entry in $versioned) {
    $unaffected = [string[]]@($explained + @(if ($entry.ContainsKey('Explained')) { $entry.Explained }))
    Assert-TestVersion $entry $told $unaffected
}

# (6) 版を加え、Except を外す。
$second = Invoke-TestRun 'second' (New-TestSoftware ($versioned + @($added)) ([ordered]@{ 'Docker' = @(); 'Moodle' = @() }))
Assert-CWEqual 0 @($script:asked | Where-Object { $_.Contains('nvd.nist.gov/') }).Count '(6) NVD から取り直さない。'
$grown = Read-TestTold $second.Judgement['Start']
$label = $added.Name + ' ' + $added.Version
$wrong = [Collections.Generic.List[string]]::new()
foreach ($key in $grown.Keys) {
    $name, $place = $key.Split("`t")
    foreach ($id in $grown[$key]) {
        # 知らせるのは、加えた版に影響するものか、外した名前の行があるもの。同じ CVE の、ほかの版の行も、同じ項目に並ぶ。
        $new = ($grown.ContainsKey($added.Name + "`t" + $label) -and $grown[$added.Name + "`t" + $label].Contains($id)) -or ((Get-TestTold $grown 'Docker').Contains($id) -and -not (Get-TestTold $told 'Docker').Contains($id))
        if (-not $new) { $same = Get-TestTold $grown 'Docker'; if ($same.Contains($id)) { foreach ($place in $plain['Docker']) { if ($script:raw[$id] -match ($place -replace ' ', '[ _]')) { $new = $true } } } }
        if (-not $new) { $wrong.Add($id + ' ' + $name) }
    }
}
Assert-TestNone $wrong '(6) 増えた分だけを知らせる。増えていないもの'
Assert-TestVersion $added $grown $explained
$count = $second.Judgement['Start']['Count']
Write-Output ('確かめた: (6) 版を加え、Except を外した。NVD に要求せず、増えた ' + $count + ' 件だけを知らせた')

# (7) Tomcat の版を、分かっているものがすべて直った版（9.0 系の修正版の、いちばん新しいもの）に替える。
$newest = $null
foreach ($id in (Get-TestTold $told 'Apache Tomcat' 'Apache Tomcat 9.0.113')) {
    foreach ($source in $script:cves[$id]['affected']) {
        foreach ($product in $source['affectedData']) {
            foreach ($entry in $product['versions']) {
                foreach ($text in @($entry['lessThanOrEqual'], $entry['lessThan'])) {
                    if ($text -cnotmatch '^9\.0\.([0-9]+)$') { continue }
                    $number = [int]$Matches[1]
                    if ($text -ceq $entry['lessThanOrEqual']) { $number++ }
                    if ($null -eq $newest -or $number -gt $newest) { $newest = $number }
                }
            }
        }
    }
}
$renewed = @{ Name = 'Apache Tomcat'; Version = ('9.0.' + $newest); Cpe = ('a:apache:tomcat:9.0.' + $newest + ':*:*:*:*:*:*:*') }
$third = Invoke-TestRun 'third' (New-TestSoftware (@($renewed) + @($versioned | Where-Object { $_.Name -cne 'Apache Tomcat' })) ([ordered]@{ 'Docker' = @(); 'Moodle' = @() }))
Assert-CWEqual 0 @($script:asked | Where-Object { $_.Contains('nvd.nist.gov/') }).Count '(7) NVD から取り直さない。'
$later = Read-TestTold $third.Judgement['Start']
$before = Get-TestTold $told 'Apache Tomcat'
$before.UnionWith((Get-TestTold $grown 'Apache Tomcat'))
$wrong = [Collections.Generic.List[string]]::new()
foreach ($key in $later.Keys) { foreach ($id in $later[$key]) { if ($before.Contains($id) -or $key -cnotlike 'Apache Tomcat*') { $wrong.Add($id) } } }
Assert-TestNone $wrong '(7) 前の版で知らせたものを、もう一度知らせない。知らせたもの'
$left = 0
foreach ($cve in (Read-TestSearch $renewed.Cpe)) {
    if (-not (Test-TestWanted $cve) -or $explained -ccontains [string]$cve['id']) { continue }
    $left++
    if (-not $before.Contains([string]$cve['id']) -and -not (Get-TestTold $later 'Apache Tomcat').Contains([string]$cve['id'])) { $wrong.Add([string]$cve['id']) }
}
Assert-TestNone $wrong ('(7) ' + $renewed.Version + ' に残っているものは、前か今回に知らせた。知らせていないもの')
$count = (Get-TestTold $later 'Apache Tomcat').Count
Write-Output ('確かめた: (7) Tomcat を ' + $renewed.Version + ' に替えた。前の版で知らせた ' + $before.Count + ' 件を、もう一度知らせない。新しい版に残っているもの ' + $left + ' 件、新しく知らせたもの ' + $count + ' 件')
Assert-TestServers $told $software
if ($OldKev) { Assert-TestKev $told $software } else { Write-Output '確かめていない: (9) 後から KEV に載ったもの（前の KEV の一覧を、-OldKev で渡すと確かめる）' }
Write-Output ('合格 Test-RealSoftware（PowerShell ' + $PSVersionTable.PSVersion + '）')
