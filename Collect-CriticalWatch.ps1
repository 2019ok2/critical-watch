#Requires -Version 5.1
# 収集の入口（docs/design.md 8章）。1回の収集をする。設定ファイルを読み、取得元ごとの調査と、判定を
# 順に行い、調査の記録、判定の記録、収集の記録を、新しいファイルとして保存する。
# タスクの登録を作るまでは、人が手で動かす。同時に2つ動かさない（8章）。
# メッセージは判定の記録に保存するだけで、Teams にはまだ送らない。
# 終了コード（9章）: 0 は成功、2 は運用の問題が続いている、1 は判定に要る記録を読めないか、記録を
# 保存できない。
param(
    # データのフォルダー。既定は、クローンの中の records\（7.2）。
    [string]$DataDirectory = (Join-Path $PSScriptRoot 'records'),
    # 設定ファイル。既定は、クローンの中の config\settings.json（7.3）。
    [string]$SettingsPath = (Join-Path $PSScriptRoot 'config\settings.json'),
    # 渡すと、その取得元の調査と、判定だけを行う（8章）。
    [ValidateSet('', 'NVD', 'CISAKEV', 'AmazonLinux2023', 'OracleMySQL', 'RedHat')][string]$Source = ''
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'src\Load.ps1')

$folder = [IO.Path]::GetFullPath($DataDirectory)
try { $result = Invoke-CWCollection -DataDirectory $folder -SettingsPath ([IO.Path]::GetFullPath($SettingsPath)) -Source $Source -Echo }
catch {
    # 理由は、進行ログ（logs\<実行ID>.log）にも残っている。
    [Console]::Error.WriteLine('収集を終えられませんでした: ' + $_.Exception.Message)
    exit 1
}
Write-Host ('出来事 ' + $result.Events + ' 件、保存したメッセージ ' + $result.Messages + ' 通、続いている運用の問題 ' + $result.Problems + ' 件。')
Write-Host ('収集の記録: ' + $result.Path)
exit $result.ExitCode
