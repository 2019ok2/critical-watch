#Requires -Version 5.1
# 設定（docs/design.md 7.3）: 人が書いた1つのファイルを、厳しく読む。全体が通ったときだけ使い、
# 通らないときは、場所と理由を返す。書き間違いの扱いの表を、1行ずつ確かめる。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $PSScriptRoot 'SourceRules.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')

$sample = @'
{
  "Products": [
    { "Name": "RHEL 8", "Except": ["webkit2gtk3", "firefox", "thunderbird"] },
    { "Name": "Amazon Linux 2023" },
    { "Name": "MySQL", "Version": "8.4.13" }
  ],
  "Software": [
    { "Name": "nginx", "Except": ["nginx-ui"] },
    { "Name": "Zabbix" }
  ],
  "ScoreChange": {
    "Notify": true,
    "Direction": "Both",
    "MinimumDifference": 0.1,
    "NotifyNewScorer": true
  }
}
'@
$folder = New-CWTestFolder 'Settings'
$script:CWFileNumber = 0
function Read-Text([string]$Text) {
    # 文をファイルに書いて、収集と同じ部品で読む。
    $script:CWFileNumber++
    $path = Join-Path $folder ('settings-' + $script:CWFileNumber + '.json')
    Write-CWNewFile -Path $path -Text $Text
    return (Read-CWSettingsFile -Path $path -WaitMilliseconds 0)
}
function Assert-Refused([string]$Text, [string[]]$Reason, [string]$What) {
    $read = Read-Text $Text
    Assert-CWTrue (-not $read.Ok -and $null -eq $read.Settings) ('通らない: ' + $What)
    foreach ($part in $Reason) { Assert-CWTrue ($read.Reason.Contains($part)) ($What + ' の理由は「' + $part + '」を示す: ' + $read.Reason) }
}

# 1. 設計書の例は通る。
$read = Read-Text $sample
Assert-CWTrue $read.Ok ('設計書の例は通る: ' + $read.Reason)
$settings = $read.Settings
Assert-CWEqual 'RHEL 8|Amazon Linux 2023|MySQL' (@($settings.Products | ForEach-Object { $_.Name }) -join '|') '基本の製品。'
Assert-CWEqual 'RedHat|AmazonLinux2023|OracleMySQL' (@($settings.Products | ForEach-Object { $_.Source }) -join '|') '基本の製品の取得元は、プログラムが持つ。'
Assert-CWEqual 'nginx|Zabbix' (@($settings.Software | ForEach-Object { $_.Name }) -join '|') '個別に入れたソフト。'
Assert-CWEqual 'RHEL 8|Amazon Linux 2023|MySQL|nginx|Zabbix' (@($settings.Targets | ForEach-Object { $_.Name }) -join '|') '監視製品は、その両方。'
Assert-CWEqual 'Product|Product|Product|Software|Software' (@($settings.Targets | ForEach-Object { $_.Kind }) -join '|') '監視製品の種類。'
Assert-CWEqual 'webkit2gtk3|firefox|thunderbird' ($settings.Products[0].Except -join '|') '除く名前は、書かれたまま持つ。'
Assert-CWEqual 0 $settings.Products[1].Except.Length 'Except は省ける。'
Assert-CWEqual 'nginx ui' ($settings.Software[0].ExceptKeys -join '|') 'ソフトの除く名前。'
Assert-CWTrue ($settings.UrgentScore -is [decimal] -and $settings.UrgentScore -eq 9) 'すぐに知らせるスコアの下限を省くと、9.0。'
foreach ($good in @('0', '7.5', '10')) { Assert-CWEqual $good (Read-Text $sample.Replace('  "ScoreChange"', '  "UrgentScore": ' + $good + ', "ScoreChange"')).Settings.UrgentScore.ToString([Globalization.CultureInfo]::InvariantCulture) '書いた下限を使う。' }
foreach ($bad in @('-0.1', '10.1', '8.95')) { Assert-Refused $sample.Replace('  "ScoreChange"', '  "UrgentScore": ' + $bad + ', "ScoreChange"') @('UrgentScore', '0 から 10 までの 0.1 刻み') ('下限が ' + $bad) }
Assert-Refused $sample.Replace('  "ScoreChange"', '  "UrgentScore": "9.0", "ScoreChange"') @('UrgentScore', '数ではありません') '文字列の下限'
Assert-CWTrue ($settings.ScoreChange.Notify -is [bool] -and $settings.ScoreChange.Notify) 'スコアの変化を通知する。'
Assert-CWEqual 'Both' $settings.ScoreChange.Direction '上がる変化も下がる変化も通知する。'
Assert-CWTrue ($settings.ScoreChange.MinimumDifference -is [decimal] -and $settings.ScoreChange.MinimumDifference -eq 0.1) '差の下限は、ちょうど 0.1。'
Assert-CWEqual 'NVD,NVDScore,CISAKEV,AmazonLinux2023,AmazonLinuxVEX,OracleMySQL,RdsMySQL,RedHat' ((Get-CWUsedSources $settings) -join ',') '使う取得元は、監視製品が決める。調査を行う順に並ぶ。'

# 2. 使う取得元: CISA KEV はいつも。NVD は、個別に入れたソフトがあるときだけ。
$only = (Read-Text '{"Products":[{"Name":"RHEL 8"}],"Software":[],"ScoreChange":{"Notify":true,"Direction":"Up","MinimumDifference":10,"NotifyNewScorer":false}}').Settings
Assert-CWEqual 'NVDScore,CISAKEV,RedHat' ((Get-CWUsedSources $only) -join ',') 'RHEL 8 だけなら、NVD のスコア、CISA KEV と Red Hat。'
$listed = (Read-Text '{"Products":[{"Name":"RHEL 8","Servers":["web01"]}],"Software":[],"ScoreChange":{"Notify":true,"Direction":"Up","MinimumDifference":10,"NotifyNewScorer":false}}').Settings
Assert-CWEqual 'NVDScore,CISAKEV,RedHat,RedHatStreams' ((Get-CWUsedSources $listed) -join ',') 'サーバーの一覧で絞るなら、RHEL 8 の部品の期限も使う。'
Assert-CWTrue ($only.ScoreChange.MinimumDifference -eq 10 -and $only.ScoreChange.Direction -ceq 'Up') '範囲の端の値は認める。'
$soft = (Read-Text '{"Products":[],"Software":[{"Name":"Apache Tomcat"}],"ScoreChange":{"Notify":false,"Direction":"Both","MinimumDifference":0.5,"NotifyNewScorer":true}}').Settings
Assert-CWEqual 'NVD,CISAKEV' ((Get-CWUsedSources $soft) -join ',') 'ソフトだけなら、NVD と CISA KEV。'
Assert-CWEqual 'apache tomcat' $soft.Software[0].Key 'ソフトの名前の、そろえた形。'

# 2の2. 通知の範囲（Level）: 製品ごとに選ぶ。省くと、広いほう（重要まで）。書き間違いは通らない。
Assert-CWEqual 'Important|Important|Important|Important|Important' (@($settings.Targets | ForEach-Object { $_.Level }) -join '|') '範囲を省くと、重要まで。'
$levels = Read-Text $sample.Replace('{ "Name": "Amazon Linux 2023" }', '{ "Name": "Amazon Linux 2023", "Level": "Critical" }').Replace('{ "Name": "Zabbix" }', '{ "Name": "Zabbix", "Level": "Critical" }').Replace('"Name": "RHEL 8",', '"Name": "RHEL 8", "Level": "Important",')
Assert-CWTrue $levels.Ok ('範囲は、製品とソフトの両方に書ける: ' + $levels.Reason)
Assert-CWEqual 'Important|Critical|Important|Important|Critical' (@($levels.Settings.Targets | ForEach-Object { $_.Level }) -join '|') '範囲は、製品ごとに持つ。'
$written = Get-CWSettingsText $settings
Assert-CWTrue ((Get-CWSettingsText $levels.Settings) -cne $written) '範囲が違えば、違う設定（次の収集で判定し直す）。'
Assert-CWEqual $written (Get-CWSettingsText (Read-Text $sample.Replace('{ "Name": "Amazon Linux 2023" }', '{ "Name": "Amazon Linux 2023", "Level": "Important" }')).Settings) '省いたときと、重要までと書いたときは、同じ設定。'
$again = ConvertTo-CWSettings (ConvertFrom-CWJson -Text (Get-CWSettingsText $levels.Settings))
Assert-CWEqual 'Critical' $again.Products[1].Level '記録に残した設定からも、範囲を読み直せる。'
foreach ($bad in @('"critical"', '"High"', '"重大"', '""', 'null', '1', '["Critical"]')) {
    Assert-Refused $sample.Replace('{ "Name": "Amazon Linux 2023" }', '{ "Name": "Amazon Linux 2023", "Level": ' + $bad + ' }') @('Products[1].Level', 'Critical（重大だけ）', 'Important（重要まで）') ('範囲の書き間違い ' + $bad)
}

# 3. 名前の書き方: RHEL-8 や rhel 8 は RHEL 8 と同じ。RHEL8 は違う名前。
foreach ($name in @('RHEL-8', 'rhel 8', ' RHEL  8 ')) {
    $read = Read-Text $sample.Replace('"RHEL 8"', '"' + $name + '"')
    Assert-CWTrue ($read.Ok -and $read.Settings.Products[0].Name -ceq 'RHEL 8') ('「' + $name + '」は RHEL 8 と同じ: ' + $read.Reason)
}
Assert-Refused $sample.Replace('"RHEL 8"', '"RHEL8"') @('Products[0].Name', 'RHEL8', 'RHEL 8、Amazon Linux 2023、MySQL') '空白の無い RHEL8'
Assert-Refused $sample.Replace('"RHEL 8"', '"RHEL 9"') @('Products[0].Name', 'RHEL 9') '基本の製品に無い RHEL 9'

# MySQL の版（7.3）: 必ず書く。ほかの製品には書けない。
Assert-CWEqual '||8.4.13||' (@($settings.Targets | ForEach-Object { $_.Versions -join ' ' }) -join '|') '版を書いた製品だけが、版を持つ。'
Assert-Refused $sample.Replace(', "Version": "8.4.13"', '') @('Products[2]', 'Version', '8.4.13') 'MySQL に版が無い'
foreach ($bad in @('"8.4"', '"8.4.x"', '"8.4.13.5"', '8.4', '""', 'null')) { Assert-Refused $sample.Replace('"8.4.13"', $bad) @('Products[2].Version', '版の形ではありません') ('版の書き間違い: ' + $bad) }
Assert-Refused $sample.Replace('{ "Name": "Amazon Linux 2023" }', '{ "Name": "Amazon Linux 2023", "Version": "8.4.13" }') @('Products[1]', 'Version', 'Software に書くソフトだけ') 'ほかの製品に版を書いた'
foreach ($good in @('8.4.13.R5', '8.0.46-RDS.20261202')) { Assert-CWEqual $good (Read-Text $sample.Replace('"8.4.13"', '"' + $good + '"')).Settings.Products[2].Versions[0] ('版の形: ' + $good) }
Assert-CWTrue ((Get-CWSettingsText $settings) -cne (Get-CWSettingsText (Read-Text $sample.Replace('8.4.13', '8.4.14')).Settings)) '版が違えば、違う設定（次の収集で判定し直す）。'

# MySQL の接続部品（Connectors。7.3）: 使っているものの、名前と版。書かなければ、無いもの。
$parts = $sample.Replace('"Version": "8.4.13"', '"Version": "8.4.13", "Connectors": [{ "Name": "connector-j", "Version": ["8.0.33", "9.7.1"] }, { "Name": "Connector/NET", "Version": "8.0.32.1" }]')
Assert-CWEqual 0 @($settings.Products[2].Connectors).Count '接続部品は省ける。'
$read = Read-Text $parts
Assert-CWTrue $read.Ok ('接続部品を書ける: ' + $read.Reason)
Assert-CWEqual 'Connector/J 8.0.33 9.7.1|Connector/NET 8.0.32.1' (@($read.Settings.Products[2].Connectors | ForEach-Object { $_.Name + ' ' + ($_.Versions -join ' ') }) -join '|') '接続部品の、決まった名前と、版の一覧。'
Assert-CWEqual (Get-CWSettingsText $read.Settings) (Get-CWSettingsText (ConvertTo-CWSettings (ConvertFrom-CWJson -Text (Get-CWSettingsText $read.Settings)))) '記録に残した設定からも、接続部品を読み直せる。'
Assert-CWTrue ((Get-CWSettingsText $read.Settings) -cne (Get-CWSettingsText (Read-Text $parts.Replace('9.7.1', '9.7.2')).Settings)) '接続部品の版が違えば、違う設定（次の収集で判定し直す）。'
Assert-CWTrue ((Get-CWSettingsText $settings) -cne (Get-CWSettingsText $read.Settings)) '接続部品を加えれば、違う設定。'
Assert-Refused $parts.Replace('connector-j', 'Connector/JDBC') @('Products[2].Connectors[0].Name', 'Connector/JDBC', 'Connector/J、Connector/Python、Connector/ODBC、Connector/C++、Connector/NET、Connector/Node.js') '知らない接続部品'
Assert-Refused $parts.Replace('Connector/NET', 'Connector/J') @('Products[2].Connectors[1].Name', '重なっています', '[ ]') '同じ接続部品が2回'
Assert-Refused $parts.Replace(', "Version": "8.0.32.1"', '') @('Products[2].Connectors[1]', '項目がありません: Version') '接続部品に版が無い'
foreach ($bad in @('"9.7"', '"9.7.x"', '9.7', '""', 'null', '[]', '["9.7"]', '"8.0.46-RDS.20261202"')) { Assert-Refused $parts.Replace('"8.0.32.1"', $bad) @('Products[2].Connectors[1].Version', '9.7.1') ('接続部品の版の書き間違い: ' + $bad) }
Assert-Refused $sample.Replace('"Version": "8.4.13"', '"Version": "8.4.13", "Connectors": []') @('Products[2].Connectors', '空です') '空の Connectors'
Assert-Refused $sample.Replace('{ "Name": "Amazon Linux 2023" }', '{ "Name": "Amazon Linux 2023", "Connectors": [{ "Name": "Connector/J", "Version": "9.7.1" }] }') @('Products[1]', 'Connectors', 'MySQL だけ') 'ほかの製品に接続部品を書いた'

# 個別に入れたソフトの版（Version。7.3）: 書かなくてもよい。1つか、一覧で書く。
$tomcat = '{"Products":[],"Software":[{"Name":"Apache Tomcat","Version":["9.0.113","10.1.50","9.0.113"]},{"Name":"OpenSSL","Version":"1.1.1w"},{"Name":"Jenkins"}],"ScoreChange":{"Notify":true,"Direction":"Both","MinimumDifference":0.1,"NotifyNewScorer":true}}'
$read = Read-Text $tomcat
Assert-CWTrue $read.Ok ('個別に入れたソフトの版を書ける: ' + $read.Reason)
Assert-CWEqual '9.0.113 10.1.50|1.1.1w|' (@($read.Settings.Software | ForEach-Object { $_.Versions -join ' ' }) -join '|') '版の一覧。同じ版は、1つとして扱う。書かなければ、空。'
Assert-CWEqual (Get-CWSettingsText $read.Settings) (Get-CWSettingsText (ConvertTo-CWSettings (ConvertFrom-CWJson -Text (Get-CWSettingsText $read.Settings)))) '記録に残した設定からも、版を読み直せる。'
Assert-CWTrue ((Get-CWSettingsText $read.Settings) -cne (Get-CWSettingsText (Read-Text $tomcat.Replace('1.1.1w', '3.5.4')).Settings)) '版が違えば、違う設定（次の収集で判定し直す）。'
foreach ($good in @('9.0.113', '10.1.0-M1', '3.0.0-rc2', '3.15.0a7', '4.1.130.Final', '9.9p1', '8u471', '1.8.0_471', '2.528.3', '7.1.2-13', '2.4.7-p3', '8')) { Assert-CWEqual $good (Read-Text $tomcat.Replace('1.1.1w', $good)).Settings.Software[1].Versions[0] ('版の形: ' + $good) }
foreach ($bad in @('"12.3.1+security-01"', '"8-11"', '"最新"', '"9.0.x"', '1.1', '""', 'null', '[]', '["最新"]', '{}')) { Assert-Refused $tomcat.Replace('"1.1.1w"', $bad) @('Software[1].Version', '9.0.113') ('個別に入れたソフトの版の書き間違い: ' + $bad) }
# Java の8は、公開元が書く形（8u471）と比べられる書き方だけを通す。
foreach ($name in @('Java SE', 'OpenJDK', 'Amazon Corretto')) {
    $java = $tomcat.Replace('"OpenSSL"', '"' + $name + '"')
    Assert-CWEqual '1.8.0_472' (Read-Text $java.Replace('1.1.1w', '1.8.0_472')).Settings.Software[1].Versions[0] ($name + ' の版の形')
    foreach ($bad in @('8.472.08.1', '8.0.472', '8')) { Assert-Refused $java.Replace('1.1.1w', $bad) @('Software[1].Version', '8u472') ($name + ' の版の書き間違い: ' + $bad) }
}

# 4. 同じ設定は、同じ文になる。判定の記録に残した中身は、読み直せる。
$text = Get-CWSettingsText $settings
Assert-CWEqual $text (Get-CWSettingsText (Read-Text $sample.Replace('"RHEL 8"', '"rhel-8"')).Settings) '書き方が違っても、同じ設定は同じ文になる。'
Assert-CWTrue ($text -cne (Get-CWSettingsText (Read-Text $sample.Replace('"firefox", ', '')).Settings)) 'Except が違えば、違う文になる。'
$again = ConvertTo-CWSettings (ConvertFrom-CWJson -Text $text)
Assert-CWEqual $text (Get-CWSettingsText $again) '記録に残した設定の中身を、読み直せる。'
Assert-CWEqual 'RedHat' $again.Products[0].Source '読み直した設定も、取得元を持つ。'

# 5. ファイルが無い。JSON として読めない。場所は、行の番号で示す。
$read = Read-CWSettingsFile -Path (Join-Path $folder 'none.json') -WaitMilliseconds 0
Assert-CWTrue (-not $read.Ok -and $read.Reason.Contains('設定ファイルがありません')) ('ファイルが無ければ通らない: ' + $read.Reason)
$read = Read-CWSettingsFile -Path (Join-Path $folder 'no-folder\settings.json') -WaitMilliseconds 0
Assert-CWTrue (-not $read.Ok -and $read.Reason.Contains('設定ファイルがありません')) ('フォルダーが無くても、同じ理由: ' + $read.Reason)
Assert-Refused '' @('ファイルが空です') '空のファイル'
Assert-Refused $sample.Replace('{ "Name": "Amazon Linux 2023" },', '{ "Name": "Amazon Linux 2023" }') @('5行目', '「,」か「]」がありません') '「,」の抜け'
Assert-Refused $sample.Replace('"Name": "Zabbix" }', '"Name": "Zabbix }') @('9行目', '閉じていません') '閉じていない「"」'
Assert-Refused $sample.Replace('{ "Name": "Zabbix" }', '{ "Name": "Zabbix" },') @('10行目', '最後の値の後ろには「,」を書きません') '一覧の最後の余分な「,」'
Assert-Refused $sample.Replace('"NotifyNewScorer": true', '"NotifyNewScorer": true,') @('16行目', '最後の項目の後ろには「,」を書きません') '項目の最後の余分な「,」'
Assert-Refused $sample.Replace('  "Software": [', "  // 個別に入れたソフト`n" + '  "Software": [') @('7行目', 'コメントは書けません') 'コメント'
Assert-Refused $sample.Replace('"Direction": "Both"', "'Direction': 'Both'") @('13行目', '「"」で始まっていません') '「''」で囲んだ名前'
Assert-Refused $sample.Replace('"Direction": "Both"', '"Direction": ''Both''') @('13行目', '「"」で囲みます') '「''」で囲んだ値'
Assert-Refused $sample.Replace('"Notify": true,', '"Notify": true, "Notify": false,') @('12行目', '同じ項目が2回あります: Notify') '同じ項目が2回'
Assert-Refused ($sample + '}') @('17行目', '余分な文字') '設定の後ろの余分な文字'
Assert-Refused $sample.Substring(0, $sample.Length - 2) @('「{」が、「}」で閉じていません') '閉じていない「{」'
Assert-Refused '[]' @('設定 が', '項目の集まりではありません') 'いちばん外が一覧'

# 6. 知らない項目、無い項目、型の違い。理由に、項目の名前を書く。
Assert-Refused $sample.Replace('"Products"', '"Product"') @('知らない項目があります: Product') '知らない項目 Product'
Assert-Refused $sample.Replace('"Products"', '"products"') @('知らない項目があります: products') '小文字の products（名前は大文字と小文字を区別する）'
Assert-Refused $sample.Replace('"Name": "nginx", "Except"', '"Name": "nginx", "Exept"') @('Software[0]', '知らない項目があります: Exept') '知らない項目 Exept'
Assert-Refused $sample.Replace('{ "Name": "Zabbix" }', '{ "Except": ["x"] }') @('Software[1]', '項目がありません: Name') 'Name の無いソフト'
Assert-Refused $sample.Replace('"Software": [', '"Sources": ["NVD"], "Software": [') @('知らない項目があります: Sources') '前の形の項目 Sources'
Assert-Refused '{"Products":[{"Name":"RHEL 8"}],"ScoreChange":{"Notify":true,"Direction":"Both","MinimumDifference":0.1,"NotifyNewScorer":true}}' @('項目がありません: Software') 'Software が無い'
Assert-Refused '{"Products":[{"Name":"RHEL 8"}],"Software":[]}' @('項目がありません: ScoreChange') 'ScoreChange が無い'
Assert-Refused $sample.Replace('{ "Name": "Zabbix" }', '"Zabbix"') @('Software[1]', '項目の集まりではありません') '文字列で書いたソフト'
Assert-Refused $sample.Replace('"Except": ["nginx-ui"]', '"Except": "nginx-ui"') @('Software[0].Except', '一覧ではありません') '一覧でない Except'
Assert-Refused $sample.Replace('"Except": ["nginx-ui"]', '"Except": [1]') @('Software[0].Except[0]', '文字列ではありません') '文字列でない Except の名前'
Assert-Refused $sample.Replace('"Name": "Zabbix"', '"Name": null') @('Software[1].Name', '文字列ではありません') 'null の名前'
Assert-Refused $sample.Replace('"Notify": true', '"Notify": "true"') @('ScoreChange.Notify', 'true か false ではありません') '文字列の true'
Assert-Refused $sample.Replace('"NotifyNewScorer": true', '"NotifyNewScorer": 1') @('ScoreChange.NotifyNewScorer', 'true か false ではありません') '数の 1'
Assert-Refused $sample.Replace('"Both"', '"both"') @('ScoreChange.Direction', 'Both か Up ではありません') '小文字の both'
Assert-Refused $sample.Replace('"MinimumDifference": 0.1', '"MinimumDifference": "0.1"') @('ScoreChange.MinimumDifference', '数ではありません') '文字列の数'
foreach ($bad in @('0', '0.05', '10.5', '0.15', '-1')) { Assert-Refused $sample.Replace('"MinimumDifference": 0.1', '"MinimumDifference": ' + $bad) @('ScoreChange.MinimumDifference', '0.1 から 10 までの 0.1 刻み') ('差の下限 ' + $bad) }
Assert-Refused $sample.Replace('"NotifyNewScorer": true', '"NotifyNewScorer": true, "Extra": 1') @('ScoreChange', '知らない項目があります: Extra') 'ScoreChange の知らない項目'

# 7. 同じ名前が2回。どちらも空。英数字の無い名前。
Assert-Refused $sample.Replace('{ "Name": "Amazon Linux 2023" }', '{ "Name": "rhel-8" }') @('Products[1].Name', '重なっています') '同じ基本の製品が2回'
Assert-Refused $sample.Replace('{ "Name": "Zabbix" }', '{ "Name": "NGINX" }') @('Software[1].Name', '重なっています: NGINX') '同じソフトが2回'
Assert-Refused $sample.Replace('{ "Name": "Zabbix" }', '{ "Name": "MySQL" }') @('Software[1].Name', '重なっています: MySQL') '基本の製品と同じ名前のソフト'
Assert-Refused '{"Products":[],"Software":[],"ScoreChange":{"Notify":true,"Direction":"Both","MinimumDifference":0.1,"NotifyNewScorer":true}}' @('どちらも空です') 'Products と Software がどちらも空'
Assert-Refused $sample.Replace('"Name": "Zabbix"', '"Name": "＊＊"') @('Software[1].Name', '英数字が1つもありません') '英数字の無いソフトの名前'
Assert-Refused $sample.Replace('"nginx-ui"', '" - "') @('Software[0].Except[0]', '英数字が1つもありません') '英数字の無い Except の名前'
$read = Read-Text $sample.Replace('["nginx-ui"]', '["nginx-ui", "NGINX UI", "njs"]')
Assert-CWTrue ($read.Ok -and ($read.Settings.Software[0].ExceptKeys -join '|') -ceq 'nginx ui|njs') ('Except に同じ名前を2回書いても、1つとして扱う: ' + $read.Reason)

# 8. BOM は、あっても無くてもよい。文字列の中の「\」の書き方。日本語の名前の一部。
$read = Read-Text ([string][char]0xFEFF + $sample)
Assert-CWTrue $read.Ok ('BOM があっても通る: ' + $read.Reason)
$read = Read-Text $sample.Replace('"Zabbix"', '"Zabbix\u0020Server"')
Assert-CWTrue ($read.Ok -and $read.Settings.Software[1].Name -ceq 'Zabbix Server') ('「\u」の書き方を読める: ' + $read.Reason)
Assert-Refused $sample.Replace('"Zabbix"', '"C:\Zabbix"') @('9行目', '使えない「\Z」') '「\」をそのまま書いた名前'

# 9. ほかのプログラムが開いたままでも読める（読み書きを妨げない開き方）。
$held = Join-Path $folder 'held.json'
Write-CWNewFile -Path $held -Text $sample
$stream = [IO.File]::Open($held, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::ReadWrite)
try { $read = Read-CWSettingsFile -Path $held -WaitMilliseconds 0 } finally { $stream.Dispose() }
Assert-CWTrue $read.Ok ('エディターが開いたままでも読める: ' + $read.Reason)

# 10. 見本は通る。
$samplePath = Join-Path $script:CWRepositoryRoot 'config\settings.sample.json'
$read = Read-CWSettingsFile -Path $samplePath -WaitMilliseconds 0
Assert-CWTrue $read.Ok ('見本 config\settings.sample.json は通る: ' + $read.Reason)
Assert-CWEqual (Join-Path $script:CWRepositoryRoot 'config\settings.json') $script:CWSettingsPath '設定ファイルの既定の場所。'
# 人が動かす入口でも、同じように通る。別のプロセスで動かす。同じプロセスでは、このテストが読み込んだ部品が
# 見えて、入口の読み込みの抜けが分からない。
$shown = @(& $script:CWEngine -NoProfile -File (Join-Path $script:CWRepositoryRoot 'Test-Settings.ps1') -SettingsPath $samplePath) -join [Environment]::NewLine
Assert-CWEqual 0 $LASTEXITCODE ('入口の Test-Settings.ps1 でも、見本は通る: ' + $shown)
foreach ($target in $read.Settings.Targets) { Assert-CWTrue ($shown.Contains($target.Name)) ('入口は、監視製品の名前を出す: ' + $target.Name) }
Assert-CWTrue ($shown.Contains('接続部品は書いていないので、知らせない')) ('入口は、接続部品を知らせないことを出す: ' + $shown)
$partsPath = Join-Path $folder 'parts.json'
Write-CWNewFile -Path $partsPath -Text $parts
$shown = @(& $script:CWEngine -NoProfile -File (Join-Path $script:CWRepositoryRoot 'Test-Settings.ps1') -SettingsPath $partsPath) -join [Environment]::NewLine
Assert-CWTrue ($shown.Contains('接続部品: Connector/J 8.0.33、9.7.1、Connector/NET 8.0.32.1')) ('入口は、接続部品の名前と版を出す: ' + $shown)

Assert-CWEqual '' ((Get-CWRuleViolations -Path (Join-Path $script:CWRepositoryRoot 'src\Settings.ps1')) -join [Environment]::NewLine) '設定の部品は、ソースの規則を守る。'

Write-Output ('合格 Test-Settings（PowerShell ' + $PSVersionTable.PSVersion + '）')
