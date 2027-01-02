#Requires -Version 5.1
# 設定ファイル（config\settings.json）が、正しく書けているかを確かめるファイルです。
#
# 設定を書き換えた後に、人が手で動かします。次の収集を待たずに、書き間違いに気づくためです。このフォルダーで、
# 次のように入力します。
# 例: powershell -NoProfile -File .\Test-Settings.ps1
#
# 動かすと、設定が「通った」（正しく読めて、収集で使える）か、「通らない」かを画面に出します。
# - 通らないときは、間違っている場所（何行目か、どの項目か）と、その理由を出します。
# - 通ったときは、何を見張り、どの取得元を使うかを出します。思ったとおりの設定になっているかを、ここで見ます。
# することは、これだけです。設定ファイルは変えません。記録も書かず、取得元にもつなぎません。
# 設定は、収集と同じ部品（src\Settings.ps1）で読みます。ここで通ったのに収集で通らない、
# ということが無いようにするためです。
# tests フォルダーにも、同じ名前のファイルがあります。そちらは、設定を読む部品が正しく動くかを確かめる
# テストで、別のものです。
#
# 終わるときに、結果を番号で返します（終了コード）。
#   0: 設定が通った。
#   2: 設定が通らない。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.3 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。
param(
    # 設定ファイルの場所。指定しなければ、config フォルダーの settings.json を確かめます。
    [string]$SettingsPath = (Join-Path $PSScriptRoot 'config\settings.json')
)
# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# 名前の書き間違いなどを、見過ごさずにエラーにします。
Set-StrictMode -Version 2.0
# このシステムの部品（src フォルダーのファイル）を、すべて読み込みます。
. (Join-Path $PSScriptRoot 'src\Load.ps1')

# 設定ファイルを読みます。どのファイルを確かめたかが分かるように、その場所も出します。
$read = Read-CWSettingsFile -Path ([IO.Path]::GetFullPath($SettingsPath))
Write-Host ('設定ファイル: ' + $read.Path)
# 通らなかったときは、場所と理由を出します。このまま収集が動くとどうなるかも伝えて、終了コード 2 で終わります。
if (-not $read.Ok) {
    Write-Host ('通らない: ' + $read.Reason)
    Write-Host 'このままでは、収集は、前に通った設定で続き、設定の問題として知らせる。'
    exit 2
}
# 通ったときは、見張る製品とソフトを、1つずつ1行で出します。
# 初めに、種類、名前、通知の範囲（重大だけか、重要までか）を書きます。設定に書いてあれば、版、除く名前、
# サーバーの名前を続けます。
# 例: 基本の製品: MySQL（通知の範囲: 重要まで）（版: 8.4.13）
Write-Host '通った。'
foreach ($target in $read.Settings.Targets) {
    $kind = '個別に入れたソフト'
    if ($target.Kind -ceq 'Product') { $kind = '基本の製品' }
    $line = $kind + ': ' + $target.Name + '（通知の範囲: ' + $script:CWSettingsLevels[$target.Level] + '）'
    if ($target.Versions.Length -gt 0) { $line += '（版: ' + ($target.Versions -join '、') + '）' }
    if (@($target.Except).Count -gt 0) { $line += '（除く名前: ' + (@($target.Except) -join '、') + '）' }
    if (@($target.Servers).Count -gt 0) { $line += '（サーバーの一覧で絞る: ' + (@($target.Servers) -join '、') + '）' }
    Write-Host $line
    # 個別に入れたソフトに版を書いていないと、古い脆弱性が残っていても、届かないことがあります。
    # そのことに気づけるように、どの範囲を知らせるかを伝えます。
    if ($target.Kind -ceq 'Software' -and $target.Versions.Length -eq 0) { Write-Host '  版を書いていないので、直近2か月に変更されたものと、KEV に載っているものだけを知らせる。版が分かれば、Version に書く' }
    # MySQL では、接続部品（アプリケーションが MySQL につなぐための部品）も出します。設定に書いていない
    # 接続部品の脆弱性は知らせないので、書き忘れに気づけるようにするためです。
    if ($target.Source -ceq 'OracleMySQL') {
        $parts = Format-CWConnectors $target.Connectors
        if ($parts) { Write-Host ('  接続部品: ' + $parts) } else { Write-Host '  接続部品は書いていないので、知らせない。使っていれば、Connectors に、名前と版を書く' }
    }
}
# 最後に、製品によらない値を出します。すぐに知らせるスコアの下限と、この設定で使う取得元です。
Write-Host ('すぐに知らせるスコアの下限: ' + $read.Settings.UrgentScore.ToString('0.0', [Globalization.CultureInfo]::InvariantCulture))
# 取得元の名前を、プログラムの中で使う名前から、人が読む名前に直すための表です。
$labels = @{ NVD = 'NVD'; NVDScore = 'NVD のスコア'; CISAKEV = 'CISA KEV'; AmazonLinux2023 = 'ALAS'; AmazonLinuxVEX = 'Amazon Linux の VEX'; OracleMySQL = 'Oracle の MySQL'; RdsMySQL = 'RDS の修正版'; RedHat = 'Red Hat'; RedHatStreams = 'RHEL 8 の部品の期限' }
Write-Host ('使う取得元: ' + ((Get-CWUsedSources $read.Settings | ForEach-Object { $labels[$_] }) -join '、'))
exit 0
