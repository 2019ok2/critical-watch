#Requires -Version 5.1
# 設定ファイル（config/settings.json）を読む部品（src/Settings.ps1）が、正しい設定だけを通し、
# 書き間違いを見つけるかを確かめるテストです。
#
# 設定ファイルは、人が手で書きます。書き間違いに誰も気づかないと、監視しているつもりの製品が監視されず、
# 脆弱性を見逃します。そのため、この部品は、全体が正しいときだけ設定を使います。1か所でも間違いがあれば、
# 場所と理由を返します。
# このテストは、設計書 7.3 の「書き間違いの扱い」の表のうち、設定ファイルを読むときに分かるものを、
# 1行ずつ確かめます。
#
# 確かめ方: 正しい設定の例（下の $sample）を、1か所ずつ書き換えて読ませます。
# - 正しい書き方に変えたもの: 通ることと、書いたとおりに読めることを見ます。
# - 間違った書き方に変えたもの: 通らないことと、理由の文に、場所や直し方が書いてあることを見ます。
#
# 1つでも違えば、その場でエラーとして止まります。最後まで進めば「合格」と表示します。取得元にはつながないので、
# いつ動かしてもかまいません。
# 動かし方: powershell.exe -NoProfile -File tests\Test-Settings.ps1
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.3 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# 名前の書き間違いなどを、見過ごさずにエラーにします。
Set-StrictMode -Version 2.0
# テストで共通に使う道具と、書き方の規則を調べるプログラムを読み込みます。
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $PSScriptRoot 'SourceRules.ps1')
# このシステムの部品（src フォルダーのファイル）を、すべて読み込みます。
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')

# 正しい設定の例です。「@'」と「'@」の間は、改行も含めて、書いてあるとおりの文になります。
# 下の確かめで「5行目」のように言うときは、「{」だけの行を1行目と数えます。5行目は、MySQL の行です。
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
# テスト用のフォルダーを1つ作ります。設定を読ませるたびに、この中に、番号を付けた新しいファイルを作ります。
$folder = New-CWTestFolder 'Settings'
$script:CWFileNumber = 0
function Read-Text([string]$Text) {
    # 渡した文を設定ファイルとして保存し、収集が使うのと同じ部品（Read-CWSettingsFile）で読みます。
    # 返す値: その部品の答えの表。通ったか（Ok）、読んだ設定（Settings）、通らなかった理由（Reason）が入っている
    $script:CWFileNumber++
    $path = Join-Path $folder ('settings-' + $script:CWFileNumber + '.json')
    Write-CWNewFile -Path $path -Text $Text
    return (Read-CWSettingsFile -Path $path -WaitMilliseconds 0)
}
function Assert-Refused([string]$Text, [string[]]$Reason, [string]$What) {
    # 設定が通らないことと、その理由の文を確かめます。
    #
    # 受け取る値
    #   Text: 設定ファイルの文。どこかを、わざと間違えたもの
    #   Reason: 理由の文に入っているはずの言葉。1つでも入っていなければ、失敗とする
    #   What: 何を間違えたか。テストが失敗したときに出す文に使う
    $read = Read-Text $Text
    Assert-CWTrue (-not $read.Ok -and $null -eq $read.Settings) ('通らない: ' + $What)
    foreach ($part in $Reason) { Assert-CWTrue ($read.Reason.Contains($part)) ($What + ' の理由は「' + $part + '」を示す: ' + $read.Reason) }
}

# 1. 正しい設定の例は、通ります。
# 読んだ結果が、書いたとおりかも見ます。まず、製品の名前です。基本の製品（Products）と、
# 個別に入れたソフト（Software）を合わせたものが、監視製品（Targets）です。
# どの取得元で調べるか（RedHat など）は、設定に書きません。プログラムが、製品の名前から決めます。
# いくつもの値は、「|」でつないで、1つの文にして比べます。
$read = Read-Text $sample
Assert-CWTrue $read.Ok ('設計書の例は通る: ' + $read.Reason)
$settings = $read.Settings
Assert-CWEqual 'RHEL 8|Amazon Linux 2023|MySQL' (@($settings.Products | ForEach-Object { $_.Name }) -join '|') '基本の製品。'
Assert-CWEqual 'RedHat|AmazonLinux2023|OracleMySQL' (@($settings.Products | ForEach-Object { $_.Source }) -join '|') '基本の製品の取得元は、プログラムが持つ。'
Assert-CWEqual 'nginx|Zabbix' (@($settings.Software | ForEach-Object { $_.Name }) -join '|') '個別に入れたソフト。'
Assert-CWEqual 'RHEL 8|Amazon Linux 2023|MySQL|nginx|Zabbix' (@($settings.Targets | ForEach-Object { $_.Name }) -join '|') '監視製品は、その両方。'
Assert-CWEqual 'Product|Product|Product|Software|Software' (@($settings.Targets | ForEach-Object { $_.Kind }) -join '|') '監視製品の種類。'
# 知らせから除くものの名前（Except）は、書いたとおりの形と、比べるためにそろえた形（ExceptKeys）
# の両方を持ちます。「nginx-ui」をそろえると、「nginx ui」です。書かなければ、空の一覧になります。
Assert-CWEqual 'webkit2gtk3|firefox|thunderbird' ($settings.Products[0].Except -join '|') '除く名前は、書かれたまま持つ。'
Assert-CWEqual 0 $settings.Products[1].Except.Length 'Except は省ける。'
Assert-CWEqual 'nginx ui' ($settings.Software[0].ExceptKeys -join '|') 'ソフトの除く名前。'
# すぐに知らせるスコアの下限（UrgentScore）です。書かなければ 9.0 です。書けるのは、0 から 10 までの、
# 0.1 刻みの数だけです。「"9.0"」のように「"」で囲むと、数ではなく文字になるので、通りません。
Assert-CWTrue ($settings.UrgentScore -is [decimal] -and $settings.UrgentScore -eq 9) 'すぐに知らせるスコアの下限を省くと、9.0。'
foreach ($good in @('0', '7.5', '10')) { Assert-CWEqual $good (Read-Text $sample.Replace('  "ScoreChange"', '  "UrgentScore": ' + $good + ', "ScoreChange"')).Settings.UrgentScore.ToString([Globalization.CultureInfo]::InvariantCulture) '書いた下限を使う。' }
foreach ($bad in @('-0.1', '10.1', '8.95')) { Assert-Refused $sample.Replace('  "ScoreChange"', '  "UrgentScore": ' + $bad + ', "ScoreChange"') @('UrgentScore', '0 から 10 までの 0.1 刻み') ('下限が ' + $bad) }
Assert-Refused $sample.Replace('  "ScoreChange"', '  "UrgentScore": "9.0", "ScoreChange"') @('UrgentScore', '数ではありません') '文字列の下限'
# スコアが変わったときの知らせ方（ScoreChange）です。差の下限は、ちょうど 0.1 として読みます。
# コンピューターのふつうの小数では、0.1 がわずかにずれるので、ずれない種類（decimal）になっているかも見ます。
Assert-CWTrue ($settings.ScoreChange.Notify -is [bool] -and $settings.ScoreChange.Notify) 'スコアの変化を通知する。'
Assert-CWEqual 'Both' $settings.ScoreChange.Direction '上がる変化も下がる変化も通知する。'
Assert-CWTrue ($settings.ScoreChange.MinimumDifference -is [decimal] -and $settings.ScoreChange.MinimumDifference -eq 0.1) '差の下限は、ちょうど 0.1。'
# この設定で調べる取得元です。監視製品によって決まり、調べる順に並びます。
Assert-CWEqual 'NVD,NVDScore,CISAKEV,AmazonLinux2023,AmazonLinuxVEX,OracleMySQL,RdsMySQL,RedHat' ((Get-CWUsedSources $settings) -join ',') '使う取得元は、監視製品が決める。調査を行う順に並ぶ。'

# 2. 監視製品が違えば、調べる取得元も変わります。
# 悪用が確認された脆弱性の一覧（CISAKEV）は、いつも使います。NVD の脆弱性（NVD）を使うのは、
# 個別に入れたソフトがあるときだけです。NVD に載っているスコア（NVDScore）を使うのは、
# 基本の製品があるときだけです。
# 初めは、RHEL 8 だけを監視する設定です。次に、RHEL 8 にサーバーの名前（Servers）を書きます。このときは、
# RHEL 8 の部品のサポートの期限（RedHatStreams）も調べます。
$only = (Read-Text '{"Products":[{"Name":"RHEL 8"}],"Software":[],"ScoreChange":{"Notify":true,"Direction":"Up","MinimumDifference":10,"NotifyNewScorer":false}}').Settings
Assert-CWEqual 'NVDScore,CISAKEV,RedHat' ((Get-CWUsedSources $only) -join ',') 'RHEL 8 だけなら、NVD のスコア、CISA KEV と Red Hat。'
$listed = (Read-Text '{"Products":[{"Name":"RHEL 8","Servers":["web01"]}],"Software":[],"ScoreChange":{"Notify":true,"Direction":"Up","MinimumDifference":10,"NotifyNewScorer":false}}').Settings
Assert-CWEqual 'NVDScore,CISAKEV,RedHat,RedHatStreams' ((Get-CWUsedSources $listed) -join ',') 'サーバーの一覧で絞るなら、RHEL 8 の部品の期限も使う。'
# 差の下限の 10 は、書ける範囲の端の値です。端の値も、通ります。
Assert-CWTrue ($only.ScoreChange.MinimumDifference -eq 10 -and $only.ScoreChange.Direction -ceq 'Up') '範囲の端の値は認める。'
# 個別に入れたソフトだけを監視する設定です。ソフトの名前は、比べるためにそろえた形（Key）も持ちます。
$soft = (Read-Text '{"Products":[],"Software":[{"Name":"Apache Tomcat"}],"ScoreChange":{"Notify":false,"Direction":"Both","MinimumDifference":0.5,"NotifyNewScorer":true}}').Settings
Assert-CWEqual 'NVD,CISAKEV' ((Get-CWUsedSources $soft) -join ',') 'ソフトだけなら、NVD と CISA KEV。'
Assert-CWEqual 'apache tomcat' $soft.Software[0].Key 'ソフトの名前の、そろえた形。'

# 2の2. 通知の範囲（Level）は、製品ごとに選べます。
# 書かなければ、広いほうの Important（重要まで）です。例では、Amazon Linux 2023 と Zabbix に Critical
# （重大だけ）を、RHEL 8 に Important を書きます。基本の製品にも、個別に入れたソフトにも書けます。
Assert-CWEqual 'Important|Important|Important|Important|Important' (@($settings.Targets | ForEach-Object { $_.Level }) -join '|') '範囲を省くと、重要まで。'
$levels = Read-Text $sample.Replace('{ "Name": "Amazon Linux 2023" }', '{ "Name": "Amazon Linux 2023", "Level": "Critical" }').Replace('{ "Name": "Zabbix" }', '{ "Name": "Zabbix", "Level": "Critical" }').Replace('"Name": "RHEL 8",', '"Name": "RHEL 8", "Level": "Important",')
Assert-CWTrue $levels.Ok ('範囲は、製品とソフトの両方に書ける: ' + $levels.Reason)
Assert-CWEqual 'Important|Critical|Important|Important|Critical' (@($levels.Settings.Targets | ForEach-Object { $_.Level }) -join '|') '範囲は、製品ごとに持つ。'
# 設定を1つの文にしたもの（Get-CWSettingsText が返すもの）で、同じ設定かどうかを比べます。収集は、
# 前の回とこの文が違えば、設定が変わったと分かり、判定し直します。
# 範囲が違えば、文も違います。「書かない」と「Important と書く」は、意味が同じなので、文も同じです。
$written = Get-CWSettingsText $settings
Assert-CWTrue ((Get-CWSettingsText $levels.Settings) -cne $written) '範囲が違えば、違う設定（次の収集で判定し直す）。'
Assert-CWEqual $written (Get-CWSettingsText (Read-Text $sample.Replace('{ "Name": "Amazon Linux 2023" }', '{ "Name": "Amazon Linux 2023", "Level": "Important" }')).Settings) '省いたときと、重要までと書いたときは、同じ設定。'
# 判定の記録には、設定の中身を、この文と同じ形で残します。後の収集が読み直しても、
# 範囲がもとのままであることを見ます。
$again = ConvertTo-CWSettings (ConvertFrom-CWJson -Text (Get-CWSettingsText $levels.Settings))
Assert-CWEqual 'Critical' $again.Products[1].Level '記録に残した設定からも、範囲を読み直せる。'
# 範囲の書き間違いは、通りません。小文字の「critical」、書けない言葉、日本語、空の文、値なし（null）、数、
# 一覧の、7つを試します。理由の文には、場所（Products の2つ目。番号は 0 から数えるので Products[1]）と、
# 書ける値が出ます。
foreach ($bad in @('"critical"', '"High"', '"重大"', '""', 'null', '1', '["Critical"]')) {
    Assert-Refused $sample.Replace('{ "Name": "Amazon Linux 2023" }', '{ "Name": "Amazon Linux 2023", "Level": ' + $bad + ' }') @('Products[1].Level', 'Critical（重大だけ）', 'Important（重要まで）') ('範囲の書き間違い ' + $bad)
}

# 3. 製品の名前は、書き方が少し違っても、同じ名前として読みます。
# 英字の大文字と小文字、記号、余分な空白の違いは、無視します。「RHEL-8」「rhel 8」「 RHEL  8 」は、
# どれも「RHEL 8」です。
# 「RHEL8」は、空白が無いので、違う名前です。「RHEL 9」は、基本の製品にありません。どちらも通らず、理由の文に、
# 書ける名前が出ます。
foreach ($name in @('RHEL-8', 'rhel 8', ' RHEL  8 ')) {
    $read = Read-Text $sample.Replace('"RHEL 8"', '"' + $name + '"')
    Assert-CWTrue ($read.Ok -and $read.Settings.Products[0].Name -ceq 'RHEL 8') ('「' + $name + '」は RHEL 8 と同じ: ' + $read.Reason)
}
Assert-Refused $sample.Replace('"RHEL 8"', '"RHEL8"') @('Products[0].Name', 'RHEL8', 'RHEL 8、Amazon Linux 2023、MySQL') '空白の無い RHEL8'
Assert-Refused $sample.Replace('"RHEL 8"', '"RHEL 9"') @('Products[0].Name', 'RHEL 9') '基本の製品に無い RHEL 9'

# MySQL には、使っている版（Version）を必ず書きます。ほかの基本の製品には、書けません。
# 1つ目の確かめは、監視製品5つの版を「|」でつないだものです。版を持つのは、3つ目の MySQL だけです。
Assert-CWEqual '||8.4.13||' (@($settings.Targets | ForEach-Object { $_.Versions -join ' ' }) -join '|') '版を書いた製品だけが、版を持つ。'
Assert-Refused $sample.Replace(', "Version": "8.4.13"', '') @('Products[2]', 'Version', '8.4.13') 'MySQL に版が無い'
# 版の書き間違いは、通りません。「8.4」は数が足りず、「8.4.x」は数でない所があり、「8.4.13.5」は数が多すぎます。
# 「"」で囲んでいない 8.4、空の文、値なし（null）も試します。
foreach ($bad in @('"8.4"', '"8.4.x"', '"8.4.13.5"', '8.4', '""', 'null')) { Assert-Refused $sample.Replace('"8.4.13"', $bad) @('Products[2].Version', '版の形ではありません') ('版の書き間違い: ' + $bad) }
Assert-Refused $sample.Replace('{ "Name": "Amazon Linux 2023" }', '{ "Name": "Amazon Linux 2023", "Version": "8.4.13" }') @('Products[1]', 'Version', 'Software に書くソフトだけ') 'ほかの製品に版を書いた'
# RDS の修正版（8.4.13.R5）と、延長サポートの版（8.0.46-RDS.20261202）は、そのまま書けます。版を変えると、
# 違う設定になります。
foreach ($good in @('8.4.13.R5', '8.0.46-RDS.20261202')) { Assert-CWEqual $good (Read-Text $sample.Replace('"8.4.13"', '"' + $good + '"')).Settings.Products[2].Versions[0] ('版の形: ' + $good) }
Assert-CWTrue ((Get-CWSettingsText $settings) -cne (Get-CWSettingsText (Read-Text $sample.Replace('8.4.13', '8.4.14')).Settings)) '版が違えば、違う設定（次の収集で判定し直す）。'

# MySQL の接続部品（Connectors）には、使っているものの名前と版を書きます。書かなければ、
# 使っていないものとします。
# 例では、2つの部品を書きます。1つ目には、版を2つ並べます。名前は「connector-j」と書きますが、読んだ結果では、
# 決まった名前の「Connector/J」になります。
$parts = $sample.Replace('"Version": "8.4.13"', '"Version": "8.4.13", "Connectors": [{ "Name": "connector-j", "Version": ["8.0.33", "9.7.1"] }, { "Name": "Connector/NET", "Version": "8.0.32.1" }]')
Assert-CWEqual 0 @($settings.Products[2].Connectors).Count '接続部品は省ける。'
$read = Read-Text $parts
Assert-CWTrue $read.Ok ('接続部品を書ける: ' + $read.Reason)
Assert-CWEqual 'Connector/J 8.0.33 9.7.1|Connector/NET 8.0.32.1' (@($read.Settings.Products[2].Connectors | ForEach-Object { $_.Name + ' ' + ($_.Versions -join ' ') }) -join '|') '接続部品の、決まった名前と、版の一覧。'
# 判定の記録に残す形から読み直しても、同じ設定です。接続部品の版を変えたり、接続部品を加えたりすると、
# 違う設定になります。
Assert-CWEqual (Get-CWSettingsText $read.Settings) (Get-CWSettingsText (ConvertTo-CWSettings (ConvertFrom-CWJson -Text (Get-CWSettingsText $read.Settings)))) '記録に残した設定からも、接続部品を読み直せる。'
Assert-CWTrue ((Get-CWSettingsText $read.Settings) -cne (Get-CWSettingsText (Read-Text $parts.Replace('9.7.1', '9.7.2')).Settings)) '接続部品の版が違えば、違う設定（次の収集で判定し直す）。'
Assert-CWTrue ((Get-CWSettingsText $settings) -cne (Get-CWSettingsText $read.Settings)) '接続部品を加えれば、違う設定。'
# 接続部品の書き間違いは、通りません。順に、次のものを試します。
# - 書けない名前（Connector/JDBC）
# - 同じ部品が2回
# - 版が無い
# - 版の形が違う
# - 空の一覧
# - MySQL でない製品に書いたもの
Assert-Refused $parts.Replace('connector-j', 'Connector/JDBC') @('Products[2].Connectors[0].Name', 'Connector/JDBC', 'Connector/J、Connector/Python、Connector/ODBC、Connector/C++、Connector/NET、Connector/Node.js') '知らない接続部品'
Assert-Refused $parts.Replace('Connector/NET', 'Connector/J') @('Products[2].Connectors[1].Name', '重なっています', '[ ]') '同じ接続部品が2回'
Assert-Refused $parts.Replace(', "Version": "8.0.32.1"', '') @('Products[2].Connectors[1]', '項目がありません: Version') '接続部品に版が無い'
foreach ($bad in @('"9.7"', '"9.7.x"', '9.7', '""', 'null', '[]', '["9.7"]', '"8.0.46-RDS.20261202"')) { Assert-Refused $parts.Replace('"8.0.32.1"', $bad) @('Products[2].Connectors[1].Version', '9.7.1') ('接続部品の版の書き間違い: ' + $bad) }
Assert-Refused $sample.Replace('"Version": "8.4.13"', '"Version": "8.4.13", "Connectors": []') @('Products[2].Connectors', '空です') '空の Connectors'
Assert-Refused $sample.Replace('{ "Name": "Amazon Linux 2023" }', '{ "Name": "Amazon Linux 2023", "Connectors": [{ "Name": "Connector/J", "Version": "9.7.1" }] }') @('Products[1]', 'Connectors', 'MySQL だけ') 'ほかの製品に接続部品を書いた'

# 個別に入れたソフトの版（Version）は、分からなければ、書かなくてもかまいません。版は、1つでも、「[ ]」
# で囲んだ一覧でも書けます。
# 例の Apache Tomcat には、9.0.113 を2回書いてあります。同じ版は、1つとして扱います。
$tomcat = '{"Products":[],"Software":[{"Name":"Apache Tomcat","Version":["9.0.113","10.1.50","9.0.113"]},{"Name":"OpenSSL","Version":"1.1.1w"},{"Name":"Jenkins"}],"ScoreChange":{"Notify":true,"Direction":"Both","MinimumDifference":0.1,"NotifyNewScorer":true}}'
$read = Read-Text $tomcat
Assert-CWTrue $read.Ok ('個別に入れたソフトの版を書ける: ' + $read.Reason)
Assert-CWEqual '9.0.113 10.1.50|1.1.1w|' (@($read.Settings.Software | ForEach-Object { $_.Versions -join ' ' }) -join '|') '版の一覧。同じ版は、1つとして扱う。書かなければ、空。'
Assert-CWEqual (Get-CWSettingsText $read.Settings) (Get-CWSettingsText (ConvertTo-CWSettings (ConvertFrom-CWJson -Text (Get-CWSettingsText $read.Settings)))) '記録に残した設定からも、版を読み直せる。'
Assert-CWTrue ((Get-CWSettingsText $read.Settings) -cne (Get-CWSettingsText (Read-Text $tomcat.Replace('1.1.1w', '3.5.4')).Settings)) '版が違えば、違う設定（次の収集で判定し直す）。'
# 版の書き方は、ソフトによって違います。「9.9p1」や「8u471」など、12個の版が通ることを見ます。
foreach ($good in @('9.0.113', '10.1.0-M1', '3.0.0-rc2', '3.15.0a7', '4.1.130.Final', '9.9p1', '8u471', '1.8.0_471', '2.528.3', '7.1.2-13', '2.4.7-p3', '8')) { Assert-CWEqual $good (Read-Text $tomcat.Replace('1.1.1w', $good)).Settings.Software[1].Versions[0] ('版の形: ' + $good) }
# 1つの版として読めない書き方は、通りません。「8-11」（範囲）、「最新」、「9.0.x」、「"」
# で囲んでいない 1.1 などです。
# 「12.3.1+security-01」も、通りません。数の後に付いた字（+security-01）の、新しさの順が分からないためです。
# 数だけ（12.3.1）を書きます（設計書 7.3）。
foreach ($bad in @('"12.3.1+security-01"', '"8-11"', '"最新"', '"9.0.x"', '1.1', '""', 'null', '[]', '["最新"]', '{}')) { Assert-Refused $tomcat.Replace('"1.1.1w"', $bad) @('Software[1].Version', '9.0.113') ('個別に入れたソフトの版の書き間違い: ' + $bad) }
# Java の8は、「8u472」か「1.8.0_472」の形で書きます。公開元が「8u471」のように書くためです。「8.472.08.1」
# 「8.0.472」「8」は、通りません。数のまま比べると、どれも「影響なし」になり、見逃すためです（設計書 7.3）。
foreach ($name in @('Java SE', 'OpenJDK', 'Amazon Corretto')) {
    $java = $tomcat.Replace('"OpenSSL"', '"' + $name + '"')
    Assert-CWEqual '1.8.0_472' (Read-Text $java.Replace('1.1.1w', '1.8.0_472')).Settings.Software[1].Versions[0] ($name + ' の版の形')
    foreach ($bad in @('8.472.08.1', '8.0.472', '8')) { Assert-Refused $java.Replace('1.1.1w', $bad) @('Software[1].Version', '8u472') ($name + ' の版の書き間違い: ' + $bad) }
}

# 4. 同じ設定は、書き方が違っても、同じ文になります。
# 「rhel-8」と書いても、「RHEL 8」と書いても同じです。除く名前（Except）が違えば、違う文になります。
# 判定の記録に残した中身は、読み直して使えます。取得元は書いてありませんが、読み直すときに付きます。
$text = Get-CWSettingsText $settings
Assert-CWEqual $text (Get-CWSettingsText (Read-Text $sample.Replace('"RHEL 8"', '"rhel-8"')).Settings) '書き方が違っても、同じ設定は同じ文になる。'
Assert-CWTrue ($text -cne (Get-CWSettingsText (Read-Text $sample.Replace('"firefox", ', '')).Settings)) 'Except が違えば、違う文になる。'
$again = ConvertTo-CWSettings (ConvertFrom-CWJson -Text $text)
Assert-CWEqual $text (Get-CWSettingsText $again) '記録に残した設定の中身を、読み直せる。'
Assert-CWEqual 'RedHat' $again.Products[0].Source '読み直した設定も、取得元を持つ。'

# 5. 設定ファイルが無いときと、JSON（設定ファイルの書き方）の決まりに合わないときは、通りません。
# ファイルが無いときの理由は、入れるはずのフォルダーが無くても、同じです。
$read = Read-CWSettingsFile -Path (Join-Path $folder 'none.json') -WaitMilliseconds 0
Assert-CWTrue (-not $read.Ok -and $read.Reason.Contains('設定ファイルがありません')) ('ファイルが無ければ通らない: ' + $read.Reason)
$read = Read-CWSettingsFile -Path (Join-Path $folder 'no-folder\settings.json') -WaitMilliseconds 0
Assert-CWTrue (-not $read.Ok -and $read.Reason.Contains('設定ファイルがありません')) ('フォルダーが無くても、同じ理由: ' + $read.Reason)
# JSON の書き間違いを、1つずつ試します。書き間違いの場所は、行の番号で示します。
# 「,」の抜けは、4行目の終わりで起きますが、次の行を読んだときに分かるので、「5行目」と出ます。余分な「,」も、
# その次の行の番号になります。
Assert-Refused '' @('ファイルが空です') '空のファイル'
Assert-Refused $sample.Replace('{ "Name": "Amazon Linux 2023" },', '{ "Name": "Amazon Linux 2023" }') @('5行目', '「,」か「]」がありません') '「,」の抜け'
Assert-Refused $sample.Replace('"Name": "Zabbix" }', '"Name": "Zabbix }') @('9行目', '閉じていません') '閉じていない「"」'
Assert-Refused $sample.Replace('{ "Name": "Zabbix" }', '{ "Name": "Zabbix" },') @('10行目', '最後の値の後ろには「,」を書きません') '一覧の最後の余分な「,」'
Assert-Refused $sample.Replace('"NotifyNewScorer": true', '"NotifyNewScorer": true,') @('16行目', '最後の項目の後ろには「,」を書きません') '項目の最後の余分な「,」'
# JSON には、コメントを書けません。名前と文字を囲むのは「"」だけで、「'」では囲めません。
Assert-Refused $sample.Replace('  "Software": [', "  // 個別に入れたソフト`n" + '  "Software": [') @('7行目', 'コメントは書けません') 'コメント'
Assert-Refused $sample.Replace('"Direction": "Both"', "'Direction': 'Both'") @('13行目', '「"」で始まっていません') '「''」で囲んだ名前'
Assert-Refused $sample.Replace('"Direction": "Both"', '"Direction": ''Both''') @('13行目', '「"」で囲みます') '「''」で囲んだ値'
# 同じ項目が2回あるときは、どちらを使えばよいか分からないので、通りません。設定の後ろに余分な文字があるとき、
# 「}」で閉じていないとき、全体が「{ }」ではなく「[ ]」のときも、通りません。
Assert-Refused $sample.Replace('"Notify": true,', '"Notify": true, "Notify": false,') @('12行目', '同じ項目が2回あります: Notify') '同じ項目が2回'
Assert-Refused ($sample + '}') @('17行目', '余分な文字') '設定の後ろの余分な文字'
Assert-Refused $sample.Substring(0, $sample.Length - 2) @('「{」が、「}」で閉じていません') '閉じていない「{」'
Assert-Refused '[]' @('設定 が', '項目の集まりではありません') 'いちばん外が一覧'

# 6. 項目の間違いは、通りません。理由の文には、項目の名前が出ます。
# 初めは、知らない名前の項目です。見過ごすと、書き間違いに気づけません。たとえば「Except」を「Exept」
# と書き間違えると、除いたつもりのものが届き続けます。項目の名前は、大文字と小文字も区別します。
Assert-Refused $sample.Replace('"Products"', '"Product"') @('知らない項目があります: Product') '知らない項目 Product'
Assert-Refused $sample.Replace('"Products"', '"products"') @('知らない項目があります: products') '小文字の products（名前は大文字と小文字を区別する）'
Assert-Refused $sample.Replace('"Name": "nginx", "Except"', '"Name": "nginx", "Exept"') @('Software[0]', '知らない項目があります: Exept') '知らない項目 Exept'
# 必ず要る項目が無いものと、もう使っていない項目（Sources）があるものです。
Assert-Refused $sample.Replace('{ "Name": "Zabbix" }', '{ "Except": ["x"] }') @('Software[1]', '項目がありません: Name') 'Name の無いソフト'
Assert-Refused $sample.Replace('"Software": [', '"Sources": ["NVD"], "Software": [') @('知らない項目があります: Sources') '前の形の項目 Sources'
Assert-Refused '{"Products":[{"Name":"RHEL 8"}],"ScoreChange":{"Notify":true,"Direction":"Both","MinimumDifference":0.1,"NotifyNewScorer":true}}' @('項目がありません: Software') 'Software が無い'
Assert-Refused '{"Products":[{"Name":"RHEL 8"}],"Software":[]}' @('項目がありません: ScoreChange') 'ScoreChange が無い'
# 値の種類が違うものです。「{ }」で囲む所に文字を書いた、一覧にする所を一覧にしなかった、
# 文字を書く所に数や値なし（null）を書いた、などです。「"」で囲んだ "true" や "0.1" は、「はい」や数ではなく、
# ただの文字です。「Both」を「both」と書いたものも、通りません。
Assert-Refused $sample.Replace('{ "Name": "Zabbix" }', '"Zabbix"') @('Software[1]', '項目の集まりではありません') '文字列で書いたソフト'
Assert-Refused $sample.Replace('"Except": ["nginx-ui"]', '"Except": "nginx-ui"') @('Software[0].Except', '一覧ではありません') '一覧でない Except'
Assert-Refused $sample.Replace('"Except": ["nginx-ui"]', '"Except": [1]') @('Software[0].Except[0]', '文字列ではありません') '文字列でない Except の名前'
Assert-Refused $sample.Replace('"Name": "Zabbix"', '"Name": null') @('Software[1].Name', '文字列ではありません') 'null の名前'
Assert-Refused $sample.Replace('"Notify": true', '"Notify": "true"') @('ScoreChange.Notify', 'true か false ではありません') '文字列の true'
Assert-Refused $sample.Replace('"NotifyNewScorer": true', '"NotifyNewScorer": 1') @('ScoreChange.NotifyNewScorer', 'true か false ではありません') '数の 1'
Assert-Refused $sample.Replace('"Both"', '"both"') @('ScoreChange.Direction', 'Both か Up ではありません') '小文字の both'
Assert-Refused $sample.Replace('"MinimumDifference": 0.1', '"MinimumDifference": "0.1"') @('ScoreChange.MinimumDifference', '数ではありません') '文字列の数'
# 差の下限（MinimumDifference）に書けるのは、0.1 から 10 までの、0.1 刻みの数です。範囲の外の数と、
# 刻みに合わない数は、通りません。ScoreChange の中に、知らない項目（Extra）があるときも、通りません。
foreach ($bad in @('0', '0.05', '10.5', '0.15', '-1')) { Assert-Refused $sample.Replace('"MinimumDifference": 0.1', '"MinimumDifference": ' + $bad) @('ScoreChange.MinimumDifference', '0.1 から 10 までの 0.1 刻み') ('差の下限 ' + $bad) }
Assert-Refused $sample.Replace('"NotifyNewScorer": true', '"NotifyNewScorer": true, "Extra": 1') @('ScoreChange', '知らない項目があります: Extra') 'ScoreChange の知らない項目'

# 7. 同じ名前が2回あるもの、監視製品が1つも無いもの、英数字の無い名前は、通りません。
# 「rhel-8」と「RHEL 8」のように、書き方が違っても、そろえた名前が同じなら、同じ名前です。
# Products に書いた製品の名前を、Software にもう一度書いたときも、止まります。
# 英数字の無い名前が通らないのは、名前を英数字だけで比べるので、どの製品にも当たらないためです。
Assert-Refused $sample.Replace('{ "Name": "Amazon Linux 2023" }', '{ "Name": "rhel-8" }') @('Products[1].Name', '重なっています') '同じ基本の製品が2回'
Assert-Refused $sample.Replace('{ "Name": "Zabbix" }', '{ "Name": "NGINX" }') @('Software[1].Name', '重なっています: NGINX') '同じソフトが2回'
Assert-Refused $sample.Replace('{ "Name": "Zabbix" }', '{ "Name": "MySQL" }') @('Software[1].Name', '重なっています: MySQL') '基本の製品と同じ名前のソフト'
Assert-Refused '{"Products":[],"Software":[],"ScoreChange":{"Notify":true,"Direction":"Both","MinimumDifference":0.1,"NotifyNewScorer":true}}' @('どちらも空です') 'Products と Software がどちらも空'
Assert-Refused $sample.Replace('"Name": "Zabbix"', '"Name": "＊＊"') @('Software[1].Name', '英数字が1つもありません') '英数字の無いソフトの名前'
Assert-Refused $sample.Replace('"nginx-ui"', '" - "') @('Software[0].Except[0]', '英数字が1つもありません') '英数字の無い Except の名前'
# 除く名前（Except）では、同じ名前を2回書いても、止めません。1つとして扱います。
$read = Read-Text $sample.Replace('["nginx-ui"]', '["nginx-ui", "NGINX UI", "njs"]')
Assert-CWTrue ($read.Ok -and ($read.Settings.Software[0].ExceptKeys -join '|') -ceq 'nginx ui|njs') ('Except に同じ名前を2回書いても、1つとして扱う: ' + $read.Reason)

# 8. ファイルの初めに、BOM（UTF-8 の印）があっても、無くても、通ります。
# 「\」は、JSON では、後ろの文字と合わせて1つの文字を表す記号です。「\u0020」は、
# 空白として読みます。「C:\Zabbix」は、通りません。「\Z」という組み合わせが、JSON に無いためです。
# 「\」そのものは、「\\」と書きます。
$read = Read-Text ([string][char]0xFEFF + $sample)
Assert-CWTrue $read.Ok ('BOM があっても通る: ' + $read.Reason)
$read = Read-Text $sample.Replace('"Zabbix"', '"Zabbix\u0020Server"')
Assert-CWTrue ($read.Ok -and $read.Settings.Software[1].Name -ceq 'Zabbix Server') ('「\u」の書き方を読める: ' + $read.Reason)
Assert-Refused $sample.Replace('"Zabbix"', '"C:\Zabbix"') @('9行目', '使えない「\Z」') '「\」をそのまま書いた名前'

# 9. ほかのソフトが設定ファイルを開いていても、読めます（設計書 4.2）。
# エディターで開いたまま、収集が始まることがあるためです。設定を読む部品は、ほかのソフトの読み書きを
# 妨げない開き方をします。
# ここでは、ほかのソフトにも読み書きを許す形で、先にファイルを開いておき、その間に読みます。
$held = Join-Path $folder 'held.json'
Write-CWNewFile -Path $held -Text $sample
$stream = [IO.File]::Open($held, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::ReadWrite)
try { $read = Read-CWSettingsFile -Path $held -WaitMilliseconds 0 } finally { $stream.Dispose() }
Assert-CWTrue $read.Ok ('エディターが開いたままでも読める: ' + $read.Reason)

# 10. 見本の設定ファイル（config\settings.sample.json）は、そのまま通ります。
# 初めて使う人は、これを写して、設定ファイルを作るためです。設定ファイルの場所は、指定が無ければ
# config\settings.json です。
$samplePath = Join-Path $script:CWRepositoryRoot 'config\settings.sample.json'
$read = Read-CWSettingsFile -Path $samplePath -WaitMilliseconds 0
Assert-CWTrue $read.Ok ('見本 config\settings.sample.json は通る: ' + $read.Reason)
Assert-CWEqual (Join-Path $script:CWRepositoryRoot 'config\settings.json') $script:CWSettingsPath '設定ファイルの既定の場所。'
# 人が設定を確かめるために動かす Test-Settings.ps1（いちばん上のフォルダー）でも、見本が通ることを見ます。
# 終了コードは 0（通った）で、監視製品の名前が、すべて画面に出ます。
# Test-Settings.ps1 は、別のプログラムとして動かします。このテストの中で動かすと、ここで読み込んだ部品が
# 使えてしまい、Test-Settings.ps1 が部品を読み込み忘れていても、気づけないためです。
$shown = @(& $script:CWEngine -NoProfile -File (Join-Path $script:CWRepositoryRoot 'Test-Settings.ps1') -SettingsPath $samplePath) -join [Environment]::NewLine
Assert-CWEqual 0 $LASTEXITCODE ('入口の Test-Settings.ps1 でも、見本は通る: ' + $shown)
foreach ($target in $read.Settings.Targets) { Assert-CWTrue ($shown.Contains($target.Name)) ('入口は、監視製品の名前を出す: ' + $target.Name) }
# 接続部品を書いていなければ、知らせないことが画面に出ます。書いていれば、その名前と版が出ます。
Assert-CWTrue ($shown.Contains('接続部品は書いていないので、知らせない')) ('入口は、接続部品を知らせないことを出す: ' + $shown)
$partsPath = Join-Path $folder 'parts.json'
Write-CWNewFile -Path $partsPath -Text $parts
$shown = @(& $script:CWEngine -NoProfile -File (Join-Path $script:CWRepositoryRoot 'Test-Settings.ps1') -SettingsPath $partsPath) -join [Environment]::NewLine
Assert-CWTrue ($shown.Contains('接続部品: Connector/J 8.0.33、9.7.1、Connector/NET 8.0.32.1')) ('入口は、接続部品の名前と版を出す: ' + $shown)

# 最後に、設定を読む部品の書き方を調べます。規則 R1（ファイルは新しく作るだけで、扱うのは src\Store.ps1 だけ）
# と、規則 R4（失敗を隠さない）に、反する所が無いことを見ます（設計書 11章）。
Assert-CWEqual '' ((Get-CWRuleViolations -Path (Join-Path $script:CWRepositoryRoot 'src\Settings.ps1')) -join [Environment]::NewLine) '設定の部品は、ソースの規則を守る。'

Write-Output ('合格 Test-Settings（PowerShell ' + $PSVersionTable.PSVersion + '）')
