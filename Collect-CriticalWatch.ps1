#Requires -Version 5.1
# 収集の入口（docs/design.md 8章）。1回の収集をして、収集の記録を新しいファイルとして保存する。
# タスクの登録を作るまでは、人が手で動かす。同時に2つ動かさない（8章）。
# メッセージは収集の記録に保存するだけで、Teams にはまだ送らない。
# 終了コード（9章）: 0 は成功、2 は運用の問題がある、1 は取得を始められないか記録を保存できない。
param(
    # データのフォルダー。既定は、クローンの中の records\（7.2）。
    [string]$DataDirectory = (Join-Path $PSScriptRoot 'records')
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'src\Store.ps1')
. (Join-Path $PSScriptRoot 'src\Settings.ps1')
. (Join-Path $PSScriptRoot 'src\Judge.ps1')
. (Join-Path $PSScriptRoot 'src\Messages.ps1')
. (Join-Path $PSScriptRoot 'src\Observations.ps1')
. (Join-Path $PSScriptRoot 'src\Csaf.ps1')
foreach ($file in (Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'src\sources') -Filter '*.ps1' -File | Sort-Object Name)) { . $file.FullName }
. (Join-Path $PSScriptRoot 'src\Http.ps1')
. (Join-Path $PSScriptRoot 'src\Collect.ps1')

$folder = [IO.Path]::GetFullPath($DataDirectory)
try { $result = Invoke-CWCollection -DataDirectory $folder -Echo }
catch {
    # 理由は、進行ログ（logs\<実行ID>.log）にも残っている。
    [Console]::Error.WriteLine('収集を終えられませんでした: ' + $_.Exception.Message)
    exit 1
}
Write-Host ('出来事 ' + $result.Events + ' 件、保存したメッセージ ' + $result.Messages + ' 通、続いている運用の問題 ' + $result.Problems + ' 件。')
Write-Host ('収集の記録: ' + $result.Path)
exit $result.ExitCode
