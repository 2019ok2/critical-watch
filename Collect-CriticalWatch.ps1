#Requires -Version 5.1
# 脆弱性の情報を集める「収集」を、1回動かすためのファイルです。このシステムの中心になる入口です。
#
# 1回の収集では、次のことを順に行います。
# 1. 設定ファイル（config\settings.json）を読み、どの製品を見張るかを決めます。
# 2. 取得元（Red Hat、AWS、Oracle、NVD、CISA）ごとに、新しい情報を受け取って読みます。これを「調査」と呼びます。
# 3. 前回までの結果と比べて、知らせるものを決めます。これを「判定」と呼びます。
# 4. 調査と判定の結果は、それぞれが終わったときに、records フォルダーに新しいファイルとして残します。
# 5. 知らせを Teams に送ります。Set-CriticalWatchTeams.ps1 で送り先の URL を保存してあるときだけです。
# 6. 最後に、この回の収集の結果も、同じフォルダーに残します。
#
# ふだんは、人が Windows の「タスク スケジューラ」に登録したタスクが、決まった時刻に動かします（README）。
# 人が手で動かすこともできます。
# 前の収集がまだ動いていれば、何もせずに終わります。2つが同時に判定すると、同じ知らせが
# 2回作られてしまうためです（設計書 4.1）。
#
# 終わるときに、結果を番号で返します（終了コード。設計書 9章）。
#   0: 成功。
#   2: 収集は終わったが、運用の問題（取得元につながらない、など）が続いているか、Teams に送れなかった。
#   1: 収集を終えられなかった。判定に要る記録を読めない、記録を保存できない、前の収集がまだ動いている、など。
#
# 「設計書」は docs/design.md です。くわしい流れは、その 8章にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。
param(
    # 記録を保存するフォルダー。指定しなければ、このファイルと同じ場所にある records フォルダーを
    # 使います（設計書 7.2）。
    [string]$DataDirectory = (Join-Path $PSScriptRoot 'records'),
    # 設定ファイルの場所。指定しなければ、config フォルダーの settings.json を使います（設計書 7.3）。
    [string]$SettingsPath = (Join-Path $PSScriptRoot 'config\settings.json'),
    # サーバーの一覧（サーバーに入っているものを書き出したファイル）を置くフォルダー。
    # 設定に Servers を書いた製品があるときだけ読みます（設計書 7.4）。
    [string]$ListDirectory = (Join-Path $PSScriptRoot 'output\サーバーの一覧'),
    # 取得元の名前を1つ書くと、その取得元だけを調査します。判定には、ほかの取得元の、前に保存した結果も
    # 使います。Teams への送信は、ふだんと同じです。ただし、定期報告は作りません（設計書 8章）。
    # ふだんは書きません。書かなければ、設定に書いた製品に要る取得元を、すべて調査します。
    # 次の行の ValidateSet は、書いてよい名前の一覧です。ほかの名前を書くと、何も始めずにエラーになります。
    [ValidateSet('', 'NVD', 'NVDScore', 'CISAKEV', 'AmazonLinux2023', 'AmazonLinuxVEX', 'OracleMySQL', 'RdsMySQL', 'RedHat', 'RedHatStreams')][string]$Source = ''
)
# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# 名前の書き間違いなどを、見過ごさずにエラーにします。
Set-StrictMode -Version 2.0
# このシステムの部品（src フォルダーのファイル）を、すべて読み込みます。
. (Join-Path $PSScriptRoot 'src\Load.ps1')

# 収集を1回動かします。実際の仕事は、src\Collect.ps1 の Invoke-CWCollection が行います。
$folder = [IO.Path]::GetFullPath($DataDirectory)
try { $result = Invoke-CWCollection -DataDirectory $folder -SettingsPath ([IO.Path]::GetFullPath($SettingsPath)) -ListDirectory ([IO.Path]::GetFullPath($ListDirectory)) -Source $Source -SecretDirectory (Get-CWSecretFolder) -Echo }
catch {
    # 収集を終えられなかったときは、理由を画面に出して、終了コード 1 で終わります。
    # 同じ理由は、進行ログ（records\logs\<実行ID>.log）にも残っています。ただし、進行ログを作る前に止まったとき
    # （前の収集がまだ動いているとき、など）は、残りません。
    [Console]::Error.WriteLine('収集を終えられませんでした: ' + $_.Exception.Message)
    exit 1
}
# 最後まで終えたときは、結果の件数を画面に出します。
Write-Host ('出来事 ' + $result.Events + ' 件、保存したメッセージ ' + $result.Messages + ' 通、続いている運用の問題 ' + $result.Problems + ' 件。')
if ($null -eq $result.Teams) { Write-Host 'Teams には送っていません（使える Webhook の URL が、このアカウントに保存されていません）。' }
else { Write-Host ('Teams に送ったメッセージ ' + $result.Teams.Sent + ' 通、残り ' + $result.Teams.Unsent + ' 通。') }
Write-Host ('収集の記録: ' + $result.Path)
# 結果の番号（終了コード）を返して終わります。
exit $result.ExitCode
