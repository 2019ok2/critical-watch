#Requires -Version 5.1
# 1つのファイルを、開いたままにするプログラムです。テストの中で、エディター、バックアップ、
# ウイルス対策ソフトの代わりをします。
#
# どのような開き方をするかを受け取って、ファイルを開きます。開けたかどうかを、別のファイルに書いて知らせます。
# その後、閉じるように言われるか、決めた時間が過ぎるまで、開いたままにします。
# tests/Assert.ps1 の Start-CWHolder が動かします。人が直接動かすことはありません。
#
# 受け取る値
#   Path: 開いたままにするファイル
#   Access: 何のために開くか。Read は読む、Write は書く、ReadWrite は両方
#   Share: 開いている間、ほかのソフトに何を許すか。None は何も許さない、Read は読むことだけ、
#     ReadWrite は読むことと書くこと
#   Result: 結果を書くファイル。開けたら「opened」、開けなければ「failed 32」のように、
#     Windows のエラーの番号を付けて書く
#   Release: このファイルができたら、閉じて終わる
#   HoldMilliseconds: 開いたままにする時間。1000 で1秒。指定が無ければ60秒
#
# なぜこのようなプログラムを動かして試すかは、tests/Assert.ps1 の初めに書いてあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。
param(
    [Parameter(Mandatory = $true)][string]$Path,
    [Parameter(Mandatory = $true)][ValidateSet('Read', 'Write', 'ReadWrite')][string]$Access,
    [Parameter(Mandatory = $true)][string]$Share,
    [Parameter(Mandatory = $true)][string]$Result,
    [Parameter(Mandatory = $true)][string]$Release,
    [int]$HoldMilliseconds = 60000
)

# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# ファイルを開きます。ほかのソフトが使っていて開けないときなどは、エラーの番号を Result のファイルに書いて
# 終わります。開けないことも、テストで確かめたい結果の1つなので、ここでは失敗として扱いません。
try { $handle = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]$Access, [IO.FileShare]$Share) }
catch [IO.IOException] {
    [IO.File]::WriteAllText($Result, ('failed ' + ($_.Exception.HResult -band 0xFFFF)))
    exit 0
}
# 開けたことを知らせ、閉じるように言われるか、決めた時間が過ぎるまで待ちます。
[IO.File]::WriteAllText($Result, 'opened')
$deadline = [DateTime]::UtcNow.AddMilliseconds($HoldMilliseconds)
while ([DateTime]::UtcNow -lt $deadline -and -not [IO.File]::Exists($Release)) { Start-Sleep -Milliseconds 20 }
# ファイルを閉じます。
$handle.Dispose()
