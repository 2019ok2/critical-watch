#Requires -Version 5.1
# 収集（docs/design.md 7.1、7.2、8章）を、偽の取得元と固定した時計で、1回ずつ時刻を進めて確かめる
# （R8）。入口から呼ぶ Invoke-CWCollection を、そのまま動かす。確かめるのは、取得元への要求
# （変わっていなければ受け取らない）、調査の記録、判定の記録、利用者に届くもの（保存した
# メッセージ）、続いている問題と終了コード。期待する結果は、設計の11章の「シナリオのテスト」から決める。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'FakeSources.ps1')

$oracleUrl = 'https://www.oracle.com/a/tech/docs/security-alerts/cpuoct2026csaf.json'
$quiet = 'NVD:0,KEV*=304,ALAS*=304,RSS*=304,ORA:cpuoct2026csaf.json*=304,RH*=304'

function Invoke-Run {
    # 日本時間の Day 日の Time に、収集を1回動かす。
    param([Parameter(Mandatory = $true)][int]$Day, [Parameter(Mandatory = $true)][string]$Time, [string]$Source = '', $In = $script:world, [string]$Data = $script:data, [string]$Settings = $script:settingsPath)
    Step-FakeClock $In $Day $Time
    return Invoke-FakeCollection -World $In -Data $Data -SettingsPath $Settings -Source $Source
}

function Get-Site {
    # その回に書いた、取得元の調査の記録。
    param([Parameter(Mandatory = $true)]$Result, [Parameter(Mandatory = $true)][string]$Source, [string]$Data = $script:data)
    foreach ($step in $Result.Steps) {
        if ([string]$step.Kind -ceq $Source) { return (Read-CWJsonFile -Path (Join-Path (Get-CWSiteFolder $Data $Source) ([string]$step.RunId + '.json'))).Value }
    }
    throw ('失敗: この回に、' + $Source + ' の調査の記録がありません: ' + (Get-FakeSteps $Result))
}

function Get-Summary {
    # 収集の結果を「終了コード|判定したか|監視の開始があるか|出来事の数|続いている問題の数|メッセージ」にする。
    param([Parameter(Mandatory = $true)]$Result)
    return ([string]$Result.ExitCode + '|' + $Result.Judged + '|' + $Result.Start + '|' + $Result.Events + '|' + $Result.Problems + '|' + (Get-FakeMessages $Result))
}

function Assert-Log {
    # 進行ログに、Text を含む行があること。
    param([Parameter(Mandatory = $true)]$Result, [Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][string]$Message)
    foreach ($line in $Result.Log) { if ($line.Contains($Text)) { return } }
    throw ('失敗: ' + $Message + [Environment]::NewLine + '  進行ログに無い文: ' + $Text + [Environment]::NewLine + '  進行ログ: ' + [Environment]::NewLine + ($Result.Log -join [Environment]::NewLine))
}

function Set-RedHatItem {
    # 偽の Red Hat のファイルの、Id の項目を置き換える（無ければ加える）。ファイルを作り直したことにする。
    param([Parameter(Mandatory = $true)][string]$Id, [Parameter(Mandatory = $true)][string]$Item, $In = $script:world)
    $index = -1
    for ($i = 0; $i -lt $In.RedHat.Count; $i++) { if ($In.RedHat[$i].Contains('name="' + $Id + '"')) { $index = $i } }
    if ($index -ge 0) { $In.RedHat[$index] = $Item } else { $In.RedHat.Add($Item) }
    Update-FakeSource $In 'RedHat'
}

$data = New-CWTestFolder 'collect'
$settingsPath = Join-Path (New-CWTestFolder 'collect-settings') 'settings.json'
Set-FakeSettings -Path $settingsPath -Software @('nginx')

# ---- 取得元の、初めの中身 ----
$world = New-FakeWorld
$world.RedHat.Add((New-FakeRedHatItem 'CVE-2026-3001' -Severity Critical -Score 9.8 -Packages @('openssl')))
$world.RedHat.Add((New-FakeRedHatItem 'CVE-2026-3002' -Severity Low -Score 3.3 -Fixed @('kernel-0:4.18.0-553.el8_10')))
$world.RedHat.Add((New-FakeRedHatItem 'CVE-2026-3003' -Severity Important -Score 7.5 -Packages @('httpd:2.4/httpd')))
$world.RedHat.Add((New-FakeRedHatItem 'CVE-2026-3004' -Severity Moderate -Score 5.0 -Packages @('curl')))
$world.RedHat.Add((New-FakeRedHatItem 'CVE-2026-3005' -Severity Critical -Score 9.8 -Packages @('kernel') -Product 'Red Hat Enterprise Linux 9'))
$world.Kev.Add((New-FakeKevEntry 'CVE-2026-3002'))
$world.Kev.Add((New-FakeKevEntry 'CVE-2026-3090' -Vendor 'Acme' -Product 'Widget'))
$world.Alas.Add((New-FakeAlasRow 'ALAS2023-2026-3001' -Level Critical -Package 'kernel6.18' -Cves @('CVE-2026-3010')))
$world.Oracle[$oracleUrl] = New-FakeOracleDocument 'cpuoct2026' @(@{ Cve = 'CVE-2026-3020'; Score = 9.8 }, @{ Cve = 'CVE-2026-3021'; Score = 5.0 })
$world.Nvd.Add((New-FakeNvdCve 'CVE-2026-3030' 9.8 -Affected @('F5|NGINX Plus')))
$world.Nvd.Add((New-FakeNvdCve 'CVE-2026-3031' 9.8 -Affected @('Acme|Widget')))
$world.Nvd.Add((New-FakeNvdCve 'CVE-2026-3032' 5.3 -Affected @('F5|NGINX Open Source')))
foreach ($name in @('CISAKEV', 'AmazonLinux2023', 'OracleMySQL', 'RedHat')) { Update-FakeSource $world $name }

# 1. 初めての収集。すべての取得元を受け取り、監視の開始を1通にまとめる。
$r1 = Invoke-Run 8 '10:00'
Assert-CWEqual 'NVD=Complete,CISAKEV=Complete,AmazonLinux2023=Complete,OracleMySQL=Complete,RedHat=Complete,Judgement=0' (Get-FakeSteps $r1) '初めての収集は、使う取得元のすべてを、最後まで読む。'
Assert-CWEqual 'NVD:0,KEV,ALAS,RSS,ORA:cpuoct2026csaf.json,RH' $r1.Requests '取得元への要求は、取得元ごとに1回（Oracle は RSS と文書）。前の値は付けない。'
Assert-CWEqual '0|True|True|0|0|start' (Get-Summary $r1) '初めての収集は、監視の開始の1通だけを保存する。'
Assert-Lines @(
    '監視の開始  初めての収集で 5件（うち KEV 1件）'
    '確かめた範囲: CISA KEV、ALAS、Oracle、Red Hat は全件。NVD は 2026-08-10 以降の変更だけ（nginx）。監視製品は、基本の製品 3、個別に入れたソフト 1'
    '確かめていない範囲: NVD の 2026-08-10 より前の変更（nginx）'
    'RHEL 8: 通知の条件に当たった 2件。行の名前: kernel 1、openssl 1'
    'Amazon Linux 2023: 通知の条件に当たった 1件。行の名前: kernel6.18 1'
    'MySQL: 通知の条件に当たった 1件。行の名前: MySQL Server 1'
    'nginx: NVD と KEV で当たった CVE 2件（通知の条件に当たったのは 1件）。当たった製品名: NGINX Open Source 1、NGINX Plus 1'
    'CVE-2026-3002  RHEL 8・CVSS 3.3・KEV'
    'CVE-2026-3001  RHEL 8・CVSS 9.8'
    'CVE-2026-3020  MySQL・CVSS 9.8'
    'CVE-2026-3030  nginx・CVSS 9.8'
    'ALAS2023-2026-3001  Amazon Linux 2023・Amazon Linux の評価 Critical'
    ('2026-12-08 10:00 の収集 ・ ' + $r1.JudgementId + '_start')
) (Get-FakeMessageLines $r1 '_start') '監視の開始の知らせ。関係の無い CVE（Acme Widget、RHEL 9 だけ）は載らない。'
Assert-CWEqual 'ALAS2023-2026-3001,CVE-2026-3001,CVE-2026-3002,CVE-2026-3003,CVE-2026-3020,CVE-2026-3030' ((Get-CWSortedKeys $r1.Judgement['Changed']) -join ',') '残す記録は、問題の記録と、高い記録（CVE-2026-3003）。'
Assert-CWEqual 'NVD,CISAKEV,AmazonLinux2023,OracleMySQL,RedHat|2026-08-10T01:00:00.000Z|5' ((@($r1.Judgement['Completed'].Keys) -join ',') + '|' + $r1.Judgement['Since']['nginx'] + '|' + @($r1.Judgement['Inputs'].Keys).Count) '判定の記録に、最後まで取れた取得元と、NVD で確かめた範囲の始めが残る。'
$site = Get-Site $r1 'RedHat'
Assert-CWEqual ('Complete|4|5|2026-12-08T00:12:00Z|0|' + $r1.RunId + '|CVE-2026-3001,CVE-2026-3002,CVE-2026-3003,CVE-2026-3004') ([string]$site['Result'] + '|' + $site['Count'] + '|' + $site['Total'] + '|' + $site['Updated'] + '|' + @($site['Cleared']).Count + '|' + $site['Collection'] + '|' + (@($site['Records'].Keys) -join ',')) 'Red Hat の調査の記録は、RHEL 8 に影響ありの CVE のすべてを持つ。'
$site = Get-Site $r1 'NVD'
Assert-CWEqual 'Complete|2|2026-08-10T01:00:00.000Z|2026-12-08T01:00:00.000Z|2026-12-08T01:00:00.000Z|nginx|CVE-2026-3030,CVE-2026-3032' ([string]$site['Result'] + '|' + $site['Count'] + '|' + $site['Start'] + '|' + $site['End'] + '|' + $site['Position'] + '|' + $site['Targets'][0]['Name'] + '|' + (@($site['Records'].Keys) -join ',')) 'NVD の調査の記録は、名前に当たった CVE だけを持ち、続きの位置を持つ。'
Assert-Log $r1 'NVD の調査: 最後まで読めた。過去120日（2026-08-10 から）の変更 3 件のうち、名前に当たった 2 件を記録' 'NVD の調査の結果が、進行ログに出る。'
Assert-Log $r1 'Red Hat の調査: 最後まで読めた。ファイルは 09:12 の時点（48分前）。5 件のうち、監視製品に影響ありの 4 件を記録' 'Red Hat の調査の結果が、進行ログに出る。'
Assert-Log $r1 '判定: 出来事 0 件。監視の開始 5 件（うち KEV 1 件）。残している記録 6 件（変わった記録 6 件）。運用の問題は無い' '判定の結果が、進行ログに出る。'
Assert-CWEqual ('0||6|' + $r1.RunId) ([string]$r1.Run['ExitCode'] + '|' + $r1.Run['Only'] + '|' + @($r1.Run['Steps']).Count + '|' + $r1.Run['RunId']) '収集の記録に、終了コードと、調査と判定の結果が残る。'

# 2. どの取得元も変わっていない。本文を受け取らず、脆弱性の判定も行わない。
$r2 = Invoke-Run 8 '10:30'
Assert-CWEqual $quiet $r2.Requests '前に受け取った応答の値を付けて確かめ、どの取得元からも、本文を受け取らない（NVD は、続きの位置から）。'
Assert-CWEqual 'NVD=Complete,CISAKEV=Same,AmazonLinux2023=Same,OracleMySQL=Same,RedHat=Same,Judgement=0' (Get-FakeSteps $r2) 'どの調査も「変わっていない」。'
Assert-CWEqual '0|False|False|0|0|' (Get-Summary $r2) '脆弱性の判定は行わず、通知は無い。'
$site = Get-Site $r2 'RedHat'
Assert-CWEqual ('Same|' + (Get-Site $r1 'RedHat')['RunId'] + '|' + (Get-Site $r1 'RedHat')['RunId'] + '|False|2026-12-08T00:12:00Z') ([string]$site['Result'] + '|' + $site['Same'] + '|' + $site['Received'] + '|' + (Test-CWKey $site 'Records') + '|' + $site['Updated']) '「変わっていない」の記録は、観測を持たず、観測のある記録を指す。'
Assert-CWEqual ('0|' + (Get-Site $r1 'RedHat')['RunId'] + '|' + (Get-Site $r2 'NVD')['RunId']) ([string]@($r2.Judgement['Changed'].Keys).Count + '|' + $r2.Judgement['Inputs']['RedHat'] + '|' + $r2.Judgement['Inputs']['NVD']) '判定の記録は保存する。使う調査の記録は、観測のある記録のまま。'
Assert-Log $r2 'Red Hat の調査: 変わっていない（前に受け取ったのは 10:00）。ファイルは 09:12 の時点（1時間18分前）' '変わっていないことと、ファイルの時点が、進行ログに出る。'
Assert-Log $r2 '判定: 新しい観測が無く、設定も同じ。脆弱性の判定は行わない。運用の問題は無い' '判定を行わなかったことが、進行ログに出る。'
Assert-CWEqual '2026-12-08T01:00:00.000Z|2026-12-08T01:30:00.000Z' ((Get-Site $r2 'NVD')['Start'] + '|' + (Get-Site $r2 'NVD')['Position']) 'NVD は、続きの位置から取り、位置を進める。'

# 3. Red Hat のファイルが作り直される。RHEL 8 の行は前と同じ（ほかの製品の行だけが変わった）。
Set-RedHatItem 'CVE-2026-3005' (New-FakeRedHatItem 'CVE-2026-3005' -Severity Critical -Score 9.9 -Packages @('kernel') -Product 'Red Hat Enterprise Linux 9')
$world.RedHatUpdated = '2026-12-08T01:42:00'
$r3 = Invoke-Run 8 '11:00'
Assert-CWEqual 'NVD:0,KEV*=304,ALAS*=304,RSS*=304,ORA:cpuoct2026csaf.json*=304,RH*' $r3.Requests 'Red Hat のファイルだけを受け取る。'
Assert-CWEqual 'NVD=Complete,CISAKEV=Same,AmazonLinux2023=Same,OracleMySQL=Same,RedHat=Same,Judgement=0|0|False|False|0|0|' ((Get-FakeSteps $r3) + '|' + (Get-Summary $r3)) '読んだ観測が前と同じなので、「変わっていない」。判定は行わない。'
$site = Get-Site $r3 'RedHat'
Assert-CWEqual ('Same|' + (Get-Site $r1 'RedHat')['RunId'] + '|' + $site['RunId'] + '|False|2026-12-08T01:42:00Z') ([string]$site['Result'] + '|' + $site['Same'] + '|' + $site['Received'] + '|' + (Test-CWKey $site 'Records') + '|' + $site['Updated']) '記録には、今回のファイルの時点と、受け取った回が残る。観測は書かない。'
Assert-Log $r3 'Red Hat の調査: 受け取った。RHEL 8 の内容は、前の記録（10:00）と同じ。ファイルは 10:42 の時点（18分前）' '受け取って、前と同じだったことが、進行ログに出る。'

# 4. Red Hat のファイルに、RHEL 8 の新しい重大な CVE が入る。高として残していた CVE は、7.5 から 9.8 になる。
Set-RedHatItem 'CVE-2026-3003' (New-FakeRedHatItem 'CVE-2026-3003' -Severity Important -Score 9.8 -Packages @('httpd:2.4/httpd'))
Set-RedHatItem 'CVE-2026-3006' (New-FakeRedHatItem 'CVE-2026-3006' -Severity Critical -Score 9.8 -Packages @('glibc') -Published '2026-12-08T02:10:00')
$r4 = Invoke-Run 8 '11:30'
Assert-CWEqual 'NVD:0,KEV*=304,ALAS*=304,RSS*=304,ORA:cpuoct2026csaf.json*=304,RH*' $r4.Requests 'Red Hat のファイルだけを受け取る。ほかの取得元からは、本文を受け取らない。'
Assert-CWEqual 'NVD=Complete,CISAKEV=Same,AmazonLinux2023=Same,OracleMySQL=Same,RedHat=Complete,Judgement=2|0|True|False|2|0|CVE-2026-3003,CVE-2026-3006' ((Get-FakeSteps $r4) + '|' + (Get-Summary $r4)) '2件の出来事が、1通ずつ保存される。'
Assert-Lines @(
    '新規  CVE-2026-3006'
    '新規: 公開日 2026-12-08'
    'RHEL 8: 影響あり。Red Hat の評価 Critical・CVSS 9.8（Red Hat、v3.1）'
    '  Red Hat の記載: Red Hat Enterprise Linux 8（glibc）は影響あり'
    'pkg: a flaw in CVE-2026-3006'
    '[Red Hat](https://access.redhat.com/security/cve/cve-2026-3006)'
    ('2026-12-08 11:30 の収集 ・ ' + $r4.JudgementId + '_CVE-2026-3006')
) (Get-FakeMessageLines $r4 '_CVE-2026-3006') '新しく公開された重大な CVE の通知。'
$lines = Get-FakeMessageLines $r4 '_CVE-2026-3003'
Assert-Lines @(
    'クリティカル化  CVE-2026-3003'
    'クリティカル化: CVSS 7.5 → 9.8（Red Hat、v3.1）'
    'RHEL 8: 影響あり。Red Hat の評価 Important・CVSS 9.8（Red Hat、v3.1）'
    '  Red Hat の記載: Red Hat Enterprise Linux 8（httpd:2.4/httpd）は影響あり。除くときの名前: httpd:2.4'
) @($lines[0], $lines[1], $lines[2], $lines[3]) '高として残していた CVE は、前の値付きのクリティカル化として届く。'
$redHatId = (Get-Site $r4 'RedHat')['RunId']
Assert-CWEqual 'CVE-2026-3003,CVE-2026-3006|CVE-2026-3001,CVE-2026-3002|CVE-2026-3001,CVE-2026-3002' (((Get-CWSortedKeys $r4.Judgement['Changed']) -join ',') + '|' + (@($r4.Judgement['Seen']['RedHat'][$redHatId]) -join ',') + '|' + (@($r4.Judgement['SeenRows']['RedHat'][$redHatId]) -join ',')) '判定の記録には、変わった記録だけを書く。内容が同じ記録は、確かめた回だけを進める。'

# 5. 取得元が、内容が変わったのに、変わっていないと答え続ける。その日は、前の内容で続く。
$world.Kev.Add((New-FakeKevEntry 'CVE-2026-3001' -Vendor 'OpenSSL' -Product 'OpenSSL' -Added '2026-12-08'))
Update-FakeSource $world 'CISAKEV'
$world.Stuck.Add($script:CWKevUrl)
$r5 = Invoke-Run 8 '12:00'
Assert-CWEqual ($quiet + '|0|False|False|0|0|') ($r5.Requests + '|' + (Get-Summary $r5)) '変わっていないと答えた取得元からは、その日は受け取らない。'
# 次の日の最初の収集は、取得元の答えを信じずに、すべてを受け取る。Red Hat のファイルは、その日の朝に作り直されている（中身は同じ）。
$world.RedHatUpdated = '2026-12-09T00:20:00'
Update-FakeSource $world 'RedHat'
$r6 = Invoke-Run 9 '10:00'
Assert-CWEqual 'NVD:0,KEV,ALAS,RSS,ORA:cpuoct2026csaf.json,RH' $r6.Requests 'その日の最初の収集は、前の値を付けずに、すべての取得元を受け取る。'
Assert-CWEqual 'NVD=Complete,CISAKEV=Complete,AmazonLinux2023=Same,OracleMySQL=Same,RedHat=Same,Judgement=1|0|True|False|1|0|CVE-2026-3001' ((Get-FakeSteps $r6) + '|' + (Get-Summary $r6)) '受け取り直した内容の出来事が届く。内容が同じ取得元は、「変わっていない」。'
$lines = Get-FakeMessageLines $r6 '_CVE-2026-3001'
Assert-CWEqual 'KEV 追加  CVE-2026-3001|CISA KEV 掲載 2026-12-08（KEV の記載: OpenSSL OpenSSL）' ($lines[0] + '|' + $lines[3]) 'KEV 追加の通知。'
$world.Stuck.Clear()

# 6. 1つの取得元（CISA KEV）が応答しない。ほかの取得元の出来事は、KEV を待たずに届く。
$world.Down.Add($script:CWKevUrl)
Set-RedHatItem 'CVE-2026-3007' (New-FakeRedHatItem 'CVE-2026-3007' -Severity Critical -Score 9.1 -Packages @('bind'))
$r7 = Invoke-Run 9 '10:30'
Assert-CWEqual 'NVD:0,KEV*=x,ALAS*=304,RSS*=304,ORA:cpuoct2026csaf.json*=304,RH*' $r7.Requests 'KEV の失敗の後も、ほかの取得元の調査は、そのまま進む。'
Assert-CWEqual 'NVD=Complete,CISAKEV=Failed,AmazonLinux2023=Same,OracleMySQL=Same,RedHat=Complete,Judgement=1|2|True|False|1|1|CVE-2026-3007,source-failed-CISAKEV_raised' ((Get-FakeSteps $r7) + '|' + (Get-Summary $r7)) 'Red Hat の出来事と、取得元の失敗の発生が届く。KEV の記録は、条件から外れない。終了コードは 2。'
Assert-Lines @(
    '発生  取得元の失敗: CISA KEV'
    ('2026-12-09 10:30 から。' + $script:CWKevUrl + ': HTTP 503、HTTP 503、HTTP 503')
    'この間、CISA KEV の範囲は確かめていない。0件という意味ではない'
    '次の収集で、もう一度取る'
    ('2026-12-09 10:30 の収集 ・ ' + $r7.JudgementId + '_source-failed-CISAKEV_raised')
) (Get-FakeMessageLines $r7 '_raised') '取得元の失敗の知らせ。'
Assert-CWEqual ('Failed|False|False|' + $script:CWKevUrl + ': HTTP 503、HTTP 503、HTTP 503') ([string](Get-Site $r7 'CISAKEV')['Result'] + '|' + (Test-CWKey (Get-Site $r7 'CISAKEV') 'Digest') + '|' + (Test-CWKey (Get-Site $r7 'CISAKEV') 'Responses') + '|' + (Get-Site $r7 'CISAKEV')['Failure']) '「取得できず」の記録は、付ける値も、比べる値も持たない。'
Assert-CWEqual ((Get-Site $r6 'CISAKEV')['RunId'] + '|' + (Get-Site $r6 'CISAKEV')['RunId']) ($r7.Judgement['Inputs']['CISAKEV'] + '|' + $r7.Judgement['Completed']['CISAKEV']) '判定は、KEV の前の記録を使い続ける。'
Assert-Log $r7 '取得できなかった調査: CISA KEV。次の収集で、もう一度取る。終了コード 2' '取得できなかった調査が、進行ログに出る。'
# 次の収集でも応答しない: 発生の知らせは増えない。前の記録が「取得できず」なので、前の値は付けない。
$r8 = Invoke-Run 9 '11:00'
Assert-CWEqual 'NVD:0,KEV=x,ALAS*=304,RSS*=304,ORA:cpuoct2026csaf.json*=304,RH*=304' $r8.Requests '取得できなかった取得元は、次の収集で、前の値を付けずに取る。'
Assert-CWEqual 'NVD=Complete,CISAKEV=Failed,AmazonLinux2023=Same,OracleMySQL=Same,RedHat=Same,Judgement=0|2|False|False|0|1|' ((Get-FakeSteps $r8) + '|' + (Get-Summary $r8)) '続いている問題は、発生を繰り返さない。終了コードは 2 のまま。'
Assert-Log $r8 '判定: 新しい観測が無く、設定も同じ。脆弱性の判定は行わない。続いている運用の問題 1 件' '続いている問題が、進行ログに出る。'
# 応答が戻る。KEV には、RHEL 8 に影響ありの CVE が、新しく載っている。
$world.Down.Clear()
$world.Kev.Add((New-FakeKevEntry 'CVE-2026-3003' -Vendor 'Apache' -Product 'HTTP Server' -Added '2026-12-09'))
Update-FakeSource $world 'CISAKEV'
$r9 = Invoke-Run 9 '11:30'
Assert-CWEqual 'NVD:0,KEV,ALAS*=304,RSS*=304,ORA:cpuoct2026csaf.json*=304,RH*=304' $r9.Requests '失敗の後の KEV は、変わっていないかを確かめずに、一覧のすべてを受け取る。'
Assert-CWEqual 'NVD=Complete,CISAKEV=Complete,AmazonLinux2023=Same,OracleMySQL=Same,RedHat=Same,Judgement=1|0|True|False|1|0|CVE-2026-3003,source-failed-CISAKEV_resolved' ((Get-FakeSteps $r9) + '|' + (Get-Summary $r9)) 'KEV の新しい掲載と、取得元の失敗の復旧が届く。終了コードは 0 に戻る。'
Assert-Lines @(
    '復旧  取得元の失敗: CISA KEV'
    '2026-12-09 11:30 に取得できた。止まっていた期間は 2026-12-09 10:30〜11:30'
    ('2026-12-09 11:30 の収集 ・ ' + $r9.JudgementId + '_source-failed-CISAKEV_resolved')
) (Get-FakeMessageLines $r9 '_resolved') '取得元の失敗の復旧の知らせ。'

# 7. NVD の変更分に、読めない記録が1件ある。同じ応答に、新しい重大な CVE がある。
$world.Nvd.Add((New-FakeNvdCve 'CVE-2026-3033' 9.8 -Affected @('F5|NGINX Plus') -Published '2026-12-09T02:40:00.000' -Modified '2026-12-09T02:45:00.000'))
$world.Nvd.Add((New-FakeNvdCve 'CVE-2026-3034' 9.8 -Cpes @('cpe:2.3:a:f5:nginx:1.0:*:*:*:*:*:*:*') -Modified '2026-12-09T02:46:00.000'))
$world.Nvd.Add((New-FakeNvdCve 'CVE-2026-3035' 9.8 -Cpes @('cpe:2.3:a:acme:widget:2.0:*:*:*:*:*:*:*') -Modified '2026-12-09T02:47:00.000'))
$world.NvdBroken = @{ Old = '"vulnerable":true,"criteria":"cpe:2.3:a:f5:nginx:1.0'; New = '"vulnerable":"yes","criteria":"cpe:2.3:a:f5:nginx:1.0' }
$r10 = Invoke-Run 9 '12:00'
Assert-CWEqual 'NVD=Partial,CISAKEV=Same,AmazonLinux2023=Same,OracleMySQL=Same,RedHat=Same,Judgement=1|2|True|False|1|1|CVE-2026-3033,source-unread-NVD_raised' ((Get-FakeSteps $r10) + '|' + (Get-Summary $r10)) '新しい重大な CVE は、その回に届く。読めない記録は、問題として1回届く。'
$lines = Get-FakeMessageLines $r10 '_raised'
Assert-CWTrue ($lines[0] -ceq '発生  読めない記録: NVD' -and $lines[1].StartsWith('2026-12-09 12:00 から。読めない記録 1件: CVE-2026-3034（') -and $lines[1].Contains('vulnerable') -and $lines[2] -ceq '読めた記録は判定に使った。読めない記録が重大かどうかは分からない。NVD の原典で確かめる') ('読めない記録の知らせに、ID と理由が載る: ' + ($lines -join ' / '))
$site = Get-Site $r10 'NVD'
Assert-CWEqual 'Partial|1|CVE-2026-3034|2026-12-09T02:30:00.000Z|CVE-2026-3033' ([string]$site['Result'] + '|' + @($site['Unread']).Count + '|' + $site['Unread'][0]['Key'] + '|' + $site['Position'] + '|' + (@($site['Records'].Keys) -join ',')) '読めない記録があった NVD の調査は、続きの位置を進めない。'
Assert-Log $r10 'NVD の調査: 一部を読めず。読めない記録 1 件。' '一部を読めなかったことが、進行ログに出る。'
# 次の回に、その記録が読めるようになる。同じ範囲を取り直し、読めなかった CVE が届く。先に届いた CVE は、重ねて届かない。
$world.NvdBroken = $null
$r11 = Invoke-Run 9 '12:30'
Assert-CWEqual 'NVD=Complete,CISAKEV=Same,AmazonLinux2023=Same,OracleMySQL=Same,RedHat=Same,Judgement=1|0|True|False|1|0|CVE-2026-3034,source-unread-NVD_resolved' ((Get-FakeSteps $r11) + '|' + (Get-Summary $r11)) '読めるようになった CVE と、復旧が届く。'
$site = Get-Site $r11 'NVD'
Assert-CWEqual '2026-12-09T02:30:00.000Z|2026-12-09T03:30:00.000Z|CVE-2026-3033,CVE-2026-3034' ($site['Start'] + '|' + $site['Position'] + '|' + (@($site['Records'].Keys) -join ',')) '同じ範囲を取り直し、最後まで読めたので、続きの位置を進める。'
Assert-CWEqual '2026-12-09 12:30 に、すべての記録を読めた。続いていた期間は 2026-12-09 12:00〜12:30' (Get-FakeMessageLines $r11 '_resolved')[1] '読めない記録の復旧の知らせ。'

# 8. 設定ファイルが通らない（項目の名前の書き間違い）。前に通った設定で、収集を続ける。その間に出た
#    RHEL 8 の新しい重大な CVE は、届く。
$good = [IO.File]::ReadAllText($settingsPath)
[IO.File]::WriteAllText($settingsPath, $good.Replace('"Software"', '"Sofware"'), [Text.UTF8Encoding]::new($false))
$world.RedHatUpdated = '2026-12-09T04:00:00'
Set-RedHatItem 'CVE-2026-3008' (New-FakeRedHatItem 'CVE-2026-3008' -Severity Critical -Score 9.0 -Packages @('sudo'))
$r12 = Invoke-Run 9 '13:30'
Assert-CWEqual 'NVD=Complete,CISAKEV=Same,AmazonLinux2023=Same,OracleMySQL=Same,RedHat=Complete,Judgement=1|2|True|False|1|1|CVE-2026-3008,settings-problem_raised' ((Get-FakeSteps $r12) + '|' + (Get-Summary $r12)) '設定ファイルが通らなくても、前に通った設定で調査と判定が動き、新しい重大な CVE が届く。終了コードは 2。'
Assert-Lines @(
    '発生  設定の問題: 設定ファイル'
    '2026-12-09 13:30 から。設定 に、知らない項目があります: Sofware（書ける項目は Products、Software、ScoreChange）'
    '前に通った設定で、収集を続けている。設定ファイルを直すと、次の収集から効く'
    ('2026-12-09 13:30 の収集 ・ ' + $r12.JudgementId + '_settings-problem_raised')
) (Get-FakeMessageLines $r12 '_raised') '設定の問題の知らせに、場所と理由が載る。'
Assert-CWEqual 'nginx' $r12.Judgement['Settings']['Software'][0]['Name'] '判定の記録には、判定に使った設定（前に通った設定）が残る。'
Assert-Log $r12 '設定: 前に通った設定で、収集を続ける' '前に通った設定で続けることが、進行ログに出る。'
# 同じ間違いのまま: 発生を繰り返さない。
$r13 = Invoke-Run 9 '14:00'
Assert-CWEqual ($quiet + '|2|False|False|0|1|') ($r13.Requests + '|' + (Get-Summary $r13)) '設定の問題は、発生を繰り返さず、続いている問題になる。'
# 別の間違い（, が抜けて、JSON として読めない）: 内容が変わったので、新しい問題として知らせる。始まりは、前の問題から。
[IO.File]::WriteAllText($settingsPath, $good.Replace('],"Software"', ']"Software"'), [Text.UTF8Encoding]::new($false))
$r14 = Invoke-Run 9 '14:30'
Assert-CWEqual '2|False|False|0|1|settings-problem_raised' (Get-Summary $r14) '理由が変わったら、新しい問題として1回知らせる。復旧は知らせない。'
$lines = Get-FakeMessageLines $r14 '_raised'
Assert-Lines @(
    '発生  設定の問題: 設定ファイル'
    '2026-12-09 13:30 から。1行目: 項目 Products の後ろに、「,」か「}」がありません（「"」がある）。'
    '前に通った設定で、収集を続けている。設定ファイルを直すと、次の収集から効く'
    ('2026-12-09 14:30 の収集 ・ ' + $r14.JudgementId + '_settings-problem_raised')
) $lines 'JSON として読めない設定ファイルの知らせに、場所（行）と理由が載る。始まりは、前の問題の始まり。'
# 直す: 復旧が届く。
[IO.File]::WriteAllText($settingsPath, $good, [Text.UTF8Encoding]::new($false))
$r15 = Invoke-Run 9 '15:00'
Assert-CWEqual ($quiet + '|0|False|False|0|0|settings-problem_resolved') ($r15.Requests + '|' + (Get-Summary $r15)) '設定ファイルを直すと、次の収集で復旧が届く。'
Assert-Lines @(
    '復旧  設定の問題: 設定ファイル'
    '2026-12-09 15:00 に、設定ファイルが通った。続いていた期間は 2026-12-09 13:30〜15:00'
    ('2026-12-09 15:00 の収集 ・ ' + $r15.JudgementId + '_settings-problem_resolved')
) (Get-FakeMessageLines $r15 '_resolved') '設定の問題の復旧の知らせ。'

# 9. RHEL 8 の Except に名前を加える。その行だけに関係していた CVE は、条件から外れたとは届かず、通知の対象でなくなる。
Set-FakeSettings -Path $settingsPath -Products @(@{ Name = 'RHEL 8'; Except = @('openssl', 'webkitgtk') }, 'Amazon Linux 2023', 'MySQL') -Software @('nginx')
$r16 = Invoke-Run 9 '15:30'
Assert-CWEqual ($quiet + '|0|True|False|0|0|') ($r16.Requests + '|' + (Get-Summary $r16)) 'どの取得元からも本文を受け取らないが、設定が変わったので、判定は行う。出来事は無い。'
Assert-CWEqual 'openssl,webkitgtk' ($r16.Judgement['Settings']['Products'][0]['Except'] -join ',') 'いつ設定を変えたかは、判定の記録に残る設定の中身から分かる。'
Assert-Log $r16 '設定: RHEL 8 の Except「openssl」で除いた行 1 行（通知の候補の記録の中で）' 'Except で除いた行の数が、進行ログに出る。'
Assert-Log $r16 '設定: RHEL 8 の Except「webkitgtk」に当たる行は無い（通知の候補の記録の中で。名前の書き間違いか、今は行が無いだけ）' 'どの行にも当たらない Except の名前が、進行ログに出る。問題としては知らせない。'
Assert-Log $r16 '設定: 設定の変更で、通知の対象でなくなった記録 1 件。出来事にはしない' '通知の対象でなくなった記録の数が、進行ログに出る。'
# 除いている間に、その CVE のスコアが変わる: 届かない。
Set-RedHatItem 'CVE-2026-3001' (New-FakeRedHatItem 'CVE-2026-3001' -Severity Critical -Score 10.0 -Packages @('openssl'))
$r17 = Invoke-Run 9 '16:00'
Assert-CWEqual 'NVD=Complete,CISAKEV=Same,AmazonLinux2023=Same,OracleMySQL=Same,RedHat=Complete,Judgement=0|0|True|False|0|0|' ((Get-FakeSteps $r17) + '|' + (Get-Summary $r17)) 'Except で除いた行だけの CVE は、値が変わっても届かない。'
# Except から名前を外す。どの取得元も変わっていない。前に書いた Red Hat の調査の記録から、監視の開始として届く。
Set-FakeSettings -Path $settingsPath -Software @('nginx')
$r18 = Invoke-Run 9 '16:30'
Assert-CWEqual ($quiet + '|0|True|True|0|0|start') ($r18.Requests + '|' + (Get-Summary $r18)) 'Except から名前を外した回は、本文を受け取らずに、監視の開始が届く。'
Assert-Lines @(
    '監視の開始  RHEL 8 の Except から openssl、webkitgtk を外した。1件（うち KEV 1件）'
    '確かめた範囲: CISA KEV、ALAS、Oracle、Red Hat は全件。NVD は 2026-08-10 以降の変更だけ（nginx）。監視製品は、基本の製品 3、個別に入れたソフト 1'
    '確かめていない範囲: NVD の 2026-08-10 より前の変更（nginx）'
    'RHEL 8: 通知の条件に当たった 1件。行の名前: openssl 1'
    'CVE-2026-3001  RHEL 8・CVSS 10.0・KEV'
    ('2026-12-09 16:30 の収集 ・ ' + $r18.JudgementId + '_start')
) (Get-FakeMessageLines $r18 '_start') 'Except から外した名前の行の CVE が、今の値で届く。'

# 10. 設定から Software をすべて外す。NVD の調査は「使わない」を1回だけ記録する。
Set-FakeSettings -Path $settingsPath
$r19 = Invoke-Run 9 '17:00'
Assert-CWEqual 'NVD=Unused,CISAKEV=Same,AmazonLinux2023=Same,OracleMySQL=Same,RedHat=Same,Judgement=0|KEV*=304,ALAS*=304,RSS*=304,ORA:cpuoct2026csaf.json*=304,RH*=304|0|True|False|0|0|' ((Get-FakeSteps $r19) + '|' + $r19.Requests + '|' + (Get-Summary $r19)) 'ソフトを外した回は、NVD に要求せず、「使わない」を記録する。条件から外れたとは届かない。'
Assert-CWEqual 'CISAKEV,AmazonLinux2023,OracleMySQL,RedHat|CISAKEV,AmazonLinux2023,OracleMySQL,RedHat|0' ((@($r19.Judgement['Inputs'].Keys) -join ',') + '|' + (@($r19.Judgement['Completed'].Keys) -join ',') + '|' + @($r19.Judgement['Since'].Keys).Count) '判定の記録から、NVD が外れる。'
Assert-Log $r19 '設定: 外れた監視製品: nginx' '外れた監視製品が、進行ログに出る。'
Assert-Log $r19 '設定: 設定の変更で、通知の対象でなくなった記録 3 件。出来事にはしない' 'nginx だけに関係していた記録の数が、進行ログに出る。'
$r20 = Invoke-Run 9 '17:30'
Assert-CWEqual 'CISAKEV=Same,AmazonLinux2023=Same,OracleMySQL=Same,RedHat=Same,Judgement=0|0|False|False|0|0|' ((Get-FakeSteps $r20) + '|' + (Get-Summary $r20)) '「使わない」は、1回だけ記録する。'
# 使っていない間に、NVD に nginx の新しい重大な CVE が出る。
$world.Nvd.Add((New-FakeNvdCve 'CVE-2026-3036' 9.8 -Affected @('F5|NGINX Plus') -Published '2026-12-09T08:40:00.000' -Modified '2026-12-09T08:45:00.000'))
# また加える（書き間違えた名前も1つ）。前の続きの位置を使わず、初めてと同じに120日分を取り、監視の開始が届く。
Set-FakeSettings -Path $settingsPath -Software @('nginx', 'ngnix')
$r21 = Invoke-Run 9 '18:00'
Assert-CWEqual ('NVD=Complete,CISAKEV=Same,AmazonLinux2023=Same,OracleMySQL=Same,RedHat=Same,Judgement=0|' + $quiet + '|0|True|True|0|0|start') ((Get-FakeSteps $r21) + '|' + $r21.Requests + '|' + (Get-Summary $r21)) 'ソフトを加えた回は、NVD の調査が動き、監視の開始が届く。'
$site = Get-Site $r21 'NVD'
Assert-CWEqual '2026-08-11T09:00:00.000Z|2026-12-09T09:00:00.000Z|nginx,ngnix|2026-08-11T09:00:00.000Z' ($site['Start'] + '|' + $site['Position'] + '|' + (@($site['Targets'] | ForEach-Object { $_['Name'] }) -join ',') + '|' + $site['Targets'][1]['Since']) 'また加えたときは、前の続きの位置を使わず、120日分を取る。'
Assert-Lines @(
    '監視の開始  nginx、ngnix の監視を始めた。4件（うち KEV 0件）'
    '確かめた範囲: CISA KEV、ALAS、Oracle、Red Hat は全件。NVD は 2026-08-11 以降の変更だけ（nginx、ngnix）。監視製品は、基本の製品 3、個別に入れたソフト 2'
    '確かめていない範囲: NVD の 2026-08-11 より前の変更（nginx、ngnix）'
    'nginx: NVD と KEV で当たった CVE 5件（通知の条件に当たったのは 4件）。当たった製品名: NGINX Plus 3、NGINX Open Source 1、nginx 1'
    'ngnix: 過去120日に変更された CVE と、KEV に、この名前に当たるものは無かった。名前の書き方が違うかもしれない'
    'CVE-2026-3030  nginx・CVSS 9.8'
    'CVE-2026-3033  nginx・CVSS 9.8'
    'CVE-2026-3034  nginx・CVSS 9.8'
    'CVE-2026-3036  nginx・CVSS 9.8'
    ('2026-12-09 18:00 の収集 ・ ' + $r21.JudgementId + '_start')
) (Get-FakeMessageLines $r21 '_start') '加えたソフトの、既に問題のものが、1通にまとめて届く。当たらない名前は、そのことが分かる。'

# 11. 入口に取得元を1つ渡して起動する（-Source CISAKEV）。KEV の調査と判定だけが動く。
$world.Kev.Add((New-FakeKevEntry 'CVE-2026-3004' -Vendor 'Haxx' -Product 'Curl' -Added '2026-12-09'))
Update-FakeSource $world 'CISAKEV'
$r22 = Invoke-Run 9 '18:30' -Source 'CISAKEV'
Assert-CWEqual 'CISAKEV=Complete,Judgement=1|KEV*|0|True|False|1|0|CVE-2026-3004|CISAKEV' ((Get-FakeSteps $r22) + '|' + $r22.Requests + '|' + (Get-Summary $r22) + '|' + $r22.Run['Only']) 'KEV の調査と判定だけが動く。ほかの取得元への要求は0件。'
$lines = Get-FakeMessageLines $r22 '_CVE-2026-3004'
Assert-Lines @(
    '既公開・今回初検知・KEV 追加  CVE-2026-3004'
    '既公開・今回初検知: 公開日 2026-11-20'
    'RHEL 8: 影響あり。Red Hat の評価 Moderate・CVSS 5.0（Red Hat、v3.1）'
    '  Red Hat の記載: Red Hat Enterprise Linux 8（curl）は影響あり'
    'CISA KEV 掲載 2026-12-09（KEV の記載: Haxx Curl）'
) @($lines[0], $lines[1], $lines[2], $lines[3], $lines[4]) 'KEV に新しく載った CVE に、先に保存した Red Hat の読み取りからの関係が載る。評価が Moderate で残していなかった CVE も届く。'
Assert-CWEqual ('NVD,CISAKEV,AmazonLinux2023,OracleMySQL,RedHat|' + $r21.Judgement['Inputs']['RedHat'] + '|' + $r21.Judgement['Completed']['RedHat']) ((@($r22.Judgement['Inputs'].Keys) -join ',') + '|' + $r22.Judgement['Inputs']['RedHat'] + '|' + $r22.Judgement['Completed']['RedHat']) 'ほかの取得元の記録は、前の判定のまま。条件から外れたことにならない。'

# 12. Red Hat のファイルの時刻が、収集の7時間前。内容は判定に使い、取得元の警告を1回知らせる。
Set-RedHatItem 'CVE-2026-3011' (New-FakeRedHatItem 'CVE-2026-3011' -Severity Critical -Score 9.8 -Packages @('polkit'))
$r23 = Invoke-Run 9 '20:00'
Assert-CWEqual 'NVD=Complete,CISAKEV=Same,AmazonLinux2023=Same,OracleMySQL=Same,RedHat=Complete,Judgement=1|2|True|False|1|1|CVE-2026-3011,source-warning-RedHat_raised' ((Get-FakeSteps $r23) + '|' + (Get-Summary $r23)) '古いファイルの内容も判定に使い、出来事は届く。取得元の警告が届く。'
Assert-Lines @(
    '発生  取得元の警告: Red Hat'
    '2026-12-09 20:00 から。Red Hat のファイルが、6時間を超えて作り直されていない（ファイルの時点 2026-12-09 13:00）。内容は判定に使った。それより後の Red Hat の変更は入っていない'
    ('2026-12-09 20:00 の収集 ・ ' + $r23.JudgementId + '_source-warning-RedHat_raised')
) (Get-FakeMessageLines $r23 '_raised') '取得元の警告に、ファイルの時点が載る。'
Assert-Log $r23 'Red Hat の調査: 最後まで読めた。ファイルは 13:00 の時点（7時間前）。' 'ファイルの時点と古さが、進行ログに出る。'
# 次の収集でも同じファイル: 警告は繰り返さない。
$r24 = Invoke-Run 9 '20:30'
Assert-CWEqual ($quiet + '|2|False|False|0|1|') ($r24.Requests + '|' + (Get-Summary $r24)) '同じファイルが続く間、警告は繰り返さない。'
Assert-Log $r24 'Red Hat の調査: 変わっていない（前に受け取ったのは 20:00）。ファイルは 13:00 の時点（7時間30分前）' '変わっていない回も、ファイルの時点と古さが、進行ログに出る。'
# その次の収集では、新しいファイルになっている（RHEL 8 の内容は同じ）: 復旧が届く。
$world.RedHatUpdated = '2026-12-09T11:40:00'
Update-FakeSource $world 'RedHat'
$r25 = Invoke-Run 9 '21:00'
Assert-CWEqual 'NVD=Complete,CISAKEV=Same,AmazonLinux2023=Same,OracleMySQL=Same,RedHat=Same,Judgement=0|0|False|False|0|0|source-warning-RedHat_resolved' ((Get-FakeSteps $r25) + '|' + (Get-Summary $r25)) '新しいファイルになった回に、復旧が届く。'
Assert-CWEqual '2026-12-09 21:00 に、警告が無くなった。続いていた期間は 2026-12-09 20:00〜21:00' (Get-FakeMessageLines $r25 '_resolved')[1] '取得元の警告の復旧の知らせ。'

# 13. 次の日。Red Hat のファイルが、途中で切れている。同じ回に、Oracle の文書が1つだけ改訂される（RSS は変わっていない）。
$world.RedHatUpdated = '2026-12-10T00:10:00'
Update-FakeSource $world 'RedHat'
$r26 = Invoke-Run 10 '10:00'
Assert-CWEqual 'NVD:0,KEV,ALAS,RSS,ORA:cpuoct2026csaf.json,RH|NVD=Complete,CISAKEV=Same,AmazonLinux2023=Same,OracleMySQL=Same,RedHat=Same,Judgement=0|0|False|False|0|0|' ($r26.Requests + '|' + (Get-FakeSteps $r26) + '|' + (Get-Summary $r26)) 'その日の最初の収集は、すべてを受け取る。内容が同じなら、判定は行わない。'
$world.RedHatCut = $true
Update-FakeSource $world 'RedHat'
$world.Oracle[$oracleUrl] = New-FakeOracleDocument 'cpuoct2026' @(@{ Cve = 'CVE-2026-3020'; Score = 9.8 }, @{ Cve = 'CVE-2026-3021'; Score = 5.0 }, @{ Cve = 'CVE-2026-3022'; Score = 9.9 })
Update-FakeSource $world $oracleUrl
$r27 = Invoke-Run 10 '10:30'
Assert-CWEqual 'NVD:0,KEV*=304,ALAS*=304,RSS*=304,ORA:cpuoct2026csaf.json*,RH*' $r27.Requests 'RSS が変わっていなくても、文書の1つ1つを確かめ、改訂された文書を受け取る。'
Assert-CWEqual 'NVD=Complete,CISAKEV=Same,AmazonLinux2023=Same,OracleMySQL=Complete,RedHat=Failed,Judgement=1|2|True|False|1|1|CVE-2026-3022,source-failed-RedHat_raised' ((Get-FakeSteps $r27) + '|' + (Get-Summary $r27)) 'ほかの取得元の出来事は、Red Hat の調査が「取得できず」で終わった後の判定で届く。'
$lines = Get-FakeMessageLines $r27 '_raised'
Assert-CWTrue ($lines[0] -ceq '発生  取得元の失敗: Red Hat' -and $lines[1].StartsWith('2026-12-10 10:30 から。Red Hat のファイルを、XML として読めません: ') -and $lines[2] -ceq 'この間、Red Hat の範囲は確かめていない。0件という意味ではない' -and $lines[3] -ceq '次の収集で、もう一度取る') ('途中で切れたファイルは、取得元の失敗として届く: ' + ($lines -join ' / '))
Assert-CWEqual ($r26.Judgement['Inputs']['RedHat'] + '|' + $r26.Judgement['Completed']['RedHat'] + '|CVE-2026-3022') ($r27.Judgement['Inputs']['RedHat'] + '|' + $r27.Judgement['Completed']['RedHat'] + '|' + ((Get-CWSortedKeys $r27.Judgement['Changed']) -join ',')) 'Red Hat の記録は、前の判定のまま。条件から外れたことにならない。'
# 次の収集で、ファイルを取れる。RHEL 8 の新しい重大な CVE がある。
$world.RedHatCut = $false
Set-RedHatItem 'CVE-2026-3012' (New-FakeRedHatItem 'CVE-2026-3012' -Severity Critical -Score 9.8 -Packages @('systemd') -Published '2026-12-10T01:40:00')
$r28 = Invoke-Run 10 '11:00'
Assert-CWEqual 'NVD:0,KEV*=304,ALAS*=304,RSS*=304,ORA:cpuoct2026csaf.json*=304,RH|NVD=Complete,CISAKEV=Same,AmazonLinux2023=Same,OracleMySQL=Same,RedHat=Complete,Judgement=1|0|True|False|1|0|CVE-2026-3012,source-failed-RedHat_resolved' ($r28.Requests + '|' + (Get-FakeSteps $r28) + '|' + (Get-Summary $r28)) '次の収集で、Red Hat のファイルを受け取り、新しい重大な CVE と、復旧が届く。'
Assert-CWEqual '新規  CVE-2026-3012' (Get-FakeMessageLines $r28 '_CVE-2026-3012')[0] '止まっていた間に公開された CVE は、新規として届く。'

Write-Output ('合格 Test-Collect（PowerShell ' + $PSVersionTable.PSVersion + '）')
