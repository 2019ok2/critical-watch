#Requires -Version 5.1
# 収集の入口（docs/design.md 8章）。1回の収集をする。設定ファイルを読み、取得元ごとの調査と、判定を
# 順に行い、調査の記録、判定の記録、収集の記録を、新しいファイルとして保存する。
# 人が登録したタスク（README）か、人が手で動かす。前の収集がまだ動いていれば、何もせずに終わる（4.1）。
# Set-CriticalWatchTeams.ps1 で Webhook の URL を保存してあれば、メッセージを Teams に送る。
# 終了コード（9章）: 0 は成功、2 は運用の問題が続いているか、Teams に送れなかった、1 は判定に要る記録を読めないか、記録を
# 保存できないか、前の収集がまだ動いている。
param(
    # データのフォルダー。既定は、クローンの中の records\（7.2）。
    [string]$DataDirectory = (Join-Path $PSScriptRoot 'records'),
    # 設定ファイル。既定は、クローンの中の config\settings.json（7.3）。
    [string]$SettingsPath = (Join-Path $PSScriptRoot 'config\settings.json'),
    # サーバーの一覧のフォルダー。設定に Servers を書いた製品があるときだけ読む（7.4）。
    [string]$ListDirectory = (Join-Path $PSScriptRoot 'output\サーバーの一覧'),
    # 渡すと、その取得元の調査と、判定だけを行う（8章）。
    [ValidateSet('', 'NVD', 'NVDScore', 'CISAKEV', 'AmazonLinux2023', 'AmazonLinuxVEX', 'OracleMySQL', 'RdsMySQL', 'RedHat', 'RedHatStreams')][string]$Source = ''
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'src\Load.ps1')

$folder = [IO.Path]::GetFullPath($DataDirectory)
try { $result = Invoke-CWCollection -DataDirectory $folder -SettingsPath ([IO.Path]::GetFullPath($SettingsPath)) -ListDirectory ([IO.Path]::GetFullPath($ListDirectory)) -Source $Source -SecretDirectory (Get-CWSecretFolder) -Echo }
catch {
    # 理由は、進行ログ（logs\<実行ID>.log）にも残っている（前の収集が動いていたときを除く）。
    [Console]::Error.WriteLine('収集を終えられませんでした: ' + $_.Exception.Message)
    exit 1
}
Write-Host ('出来事 ' + $result.Events + ' 件、保存したメッセージ ' + $result.Messages + ' 通、続いている運用の問題 ' + $result.Problems + ' 件。')
if ($null -eq $result.Teams) { Write-Host 'Teams には送っていません（使える Webhook の URL が、このアカウントに保存されていません）。' }
else { Write-Host ('Teams に送ったメッセージ ' + $result.Teams.Sent + ' 通、残り ' + $result.Teams.Unsent + ' 通。') }
Write-Host ('収集の記録: ' + $result.Path)
exit $result.ExitCode
