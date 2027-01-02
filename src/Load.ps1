# このシステムの部品（src フォルダーのファイル）を、すべて読み込むファイルです。
#
# 人が動かすファイル（Collect-CriticalWatch.ps1 など）とテストが、初めにこのファイルを読み込みます。すると、
# 部品に書いてある仕事のまとまり（関数）を、すべて使えるようになります。
# 部品は、ここに書いた順に読み込みます。順番を書く場所は、ここだけです。人が動かすファイルのそれぞれに書くと、
# 部品を加えたときに、どれかで書き忘れるためです。
#
# 部品ごとの仕事は、docs/code-guide.md の「ファイルの地図」にあります。記号と用語の読み方も、そこにあります。

# このファイルがある場所（src フォルダー）です。
$script:CWSourceFolder = $PSScriptRoot
# ファイルを読み書きする部品です。ほかの部品が使います。Windows PowerShell 5.1 で動いているかも、この部品が、
# 読み込まれたときに確かめます。
. (Join-Path $script:CWSourceFolder 'Store.ps1')
# 製品の名前と版を比べる部品、設定を読む部品、知らせるかどうかを決める部品です。
. (Join-Path $script:CWSourceFolder 'Names.ps1')
. (Join-Path $script:CWSourceFolder 'MySqlVersion.ps1')
. (Join-Path $script:CWSourceFolder 'SoftwareVersion.ps1')
. (Join-Path $script:CWSourceFolder 'Settings.ps1')
. (Join-Path $script:CWSourceFolder 'Judge.ps1')
# サーバーの一覧を扱う部品です。パッケージの版を比べる、kernel の部品を調べる、一覧を読む、の3つです。
. (Join-Path $script:CWSourceFolder 'RpmVersion.ps1')
. (Join-Path $script:CWSourceFolder 'KernelParts.ps1')
. (Join-Path $script:CWSourceFolder 'InstalledList.ps1')
# 知らせの文を作る部品、CVSS 4.0 のスコアを計算する部品、受け取った情報を共通の形にそろえる部品です。
. (Join-Path $script:CWSourceFolder 'Messages.ps1')
. (Join-Path $script:CWSourceFolder 'Cvss4.ps1')
. (Join-Path $script:CWSourceFolder 'Observations.ps1')
# 取得元ごとに、受け取った中身のどこを読むかを決める部品です。sources フォルダーにあるファイルを、
# すべて読み込みます。ファイルを加えても、ここに名前を書き足す必要はありません。
foreach ($file in (Get-ChildItem -LiteralPath (Join-Path $script:CWSourceFolder 'sources') -Filter '*.ps1' -File | Sort-Object Name)) { . $file.FullName }
# インターネットから情報を受け取る部品と、どの取得元の調査にも共通の手順です。
. (Join-Path $script:CWSourceFolder 'Http.ps1')
. (Join-Path $script:CWSourceFolder 'Investigate.ps1')
# 取得元ごとに、いつ、何を受け取り、どう記録するかを決める部品です。investigations フォルダーにあるファイルを、
# すべて読み込みます。
foreach ($file in (Get-ChildItem -LiteralPath (Join-Path $script:CWSourceFolder 'investigations') -Filter '*.ps1' -File | Sort-Object Name)) { . $file.FullName }
# Teams の URL を守る部品、Teams に送る部品、収集の進行役です。
. (Join-Path $script:CWSourceFolder 'Secrets.ps1')
. (Join-Path $script:CWSourceFolder 'Teams.ps1')
. (Join-Path $script:CWSourceFolder 'Collect.ps1')
# 監視の部品です。収集の予定を読む、監視をする、Windows 通知を出す、の3つです。
. (Join-Path $script:CWSourceFolder 'Schedule.ps1')
. (Join-Path $script:CWSourceFolder 'Monitor.ps1')
. (Join-Path $script:CWSourceFolder 'WindowsNotification.ps1')
