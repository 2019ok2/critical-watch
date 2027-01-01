#Requires -Version 5.1
# 設定ファイルを読んで、結果を出すだけの入口（docs/design.md 7.3）。設定を書いた後、次の収集を
# 待たずに確かめるために使う。通るかどうかと、通らないときの場所と理由を出す。記録は書かず、
# 取得元にも要求しない。読み方は、収集と同じ部品（src\Settings.ps1）を使う。
# 終了コード: 0 は通った、2 は通らない。
param(
    # 設定ファイル。既定は、クローンの中の config\settings.json。
    [string]$SettingsPath = (Join-Path $PSScriptRoot 'config\settings.json')
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'src\Load.ps1')

$read = Read-CWSettingsFile -Path ([IO.Path]::GetFullPath($SettingsPath))
Write-Host ('設定ファイル: ' + $read.Path)
if (-not $read.Ok) {
    Write-Host ('通らない: ' + $read.Reason)
    Write-Host 'このままでは、収集は、前に通った設定で続き、設定の問題として知らせる。'
    exit 2
}
Write-Host '通った。'
foreach ($target in $read.Settings.Targets) {
    $kind = '個別に入れたソフト'
    if ($target.Kind -ceq 'Product') { $kind = '基本の製品' }
    $line = $kind + ': ' + $target.Name + '（通知の範囲: ' + $script:CWSettingsLevels[$target.Level] + '）'
    if ($target.Versions.Length -gt 0) { $line += '（版: ' + ($target.Versions -join '、') + '）' }
    if (@($target.Except).Count -gt 0) { $line += '（除く名前: ' + (@($target.Except) -join '、') + '）' }
    if (@($target.Servers).Count -gt 0) { $line += '（サーバーの一覧で絞る: ' + (@($target.Servers) -join '、') + '）' }
    Write-Host $line
    if ($target.Kind -ceq 'Software' -and $target.Versions.Length -eq 0) { Write-Host '  版を書いていないので、直近2か月に変更されたものと、KEV に載っているものだけを知らせる。版が分かれば、Version に書く' }
    if ($target.Source -ceq 'OracleMySQL') {
        $parts = Format-CWConnectors $target.Connectors
        if ($parts) { Write-Host ('  接続部品: ' + $parts) } else { Write-Host '  接続部品は書いていないので、知らせない。使っていれば、Connectors に、名前と版を書く' }
    }
}
Write-Host ('すぐに知らせるスコアの下限: ' + $read.Settings.UrgentScore.ToString('0.0', [Globalization.CultureInfo]::InvariantCulture))
$labels = @{ NVD = 'NVD'; NVDScore = 'NVD のスコア'; CISAKEV = 'CISA KEV'; AmazonLinux2023 = 'ALAS'; AmazonLinuxVEX = 'Amazon Linux の VEX'; OracleMySQL = 'Oracle の MySQL'; RdsMySQL = 'RDS の修正版'; RedHat = 'Red Hat'; RedHatStreams = 'RHEL 8 の部品の期限' }
Write-Host ('使う取得元: ' + ((Get-CWUsedSources $read.Settings | ForEach-Object { $labels[$_] }) -join '、'))
exit 0
