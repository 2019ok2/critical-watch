#Requires -Version 5.1
# フォルダーに新しくできたファイルを、すぐに開くプログラムです。テストの中で、ウイルス対策ソフトや、
# ファイルの検索や同期のソフトの代わりをします。このようなソフトは、新しいファイルができると、
# すぐに開いて中を調べます。
#
# ファイルを1つ見つけるたびに、読むために開き、決めた時間（指定が無ければ0.2秒）だけ開いたままにします。その間、
# ほかのソフトは、そのファイルを読み書きできます。消すことと、名前を変えることはできません。
# tests/Assert.ps1 の Start-CWGrabber が動かします。人が直接動かすことはありません。
#
# 受け取る値
#   Root: 見張るフォルダー。その中のフォルダーも見張る
#   Stop: このファイルができたら、見張るのをやめて終わる
#   Count: 終わるときに、開いたファイルの数を書くファイル
#   Ready: 見張る用意ができたことを知らせるために、作るファイル
#   HoldMilliseconds: 1つのファイルを開いたままにする時間。1000 で1秒。指定が無ければ0.2秒
#
# なぜこのようなプログラムを動かして試すかは、tests/Assert.ps1 の初めに書いてあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。
param(
    [Parameter(Mandatory = $true)][string]$Root,
    [Parameter(Mandatory = $true)][string]$Stop,
    [Parameter(Mandatory = $true)][string]$Count,
    [Parameter(Mandatory = $true)][string]$Ready,
    [int]$HoldMilliseconds = 200
)

# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# フォルダーを見張る道具を用意します。ファイルができたときと、大きさや更新時刻が変わったときに、
# 知らせてもらいます。
$watcher = New-Object IO.FileSystemWatcher $Root
$watcher.IncludeSubdirectories = $true
$watcher.NotifyFilter = [IO.NotifyFilters]'FileName, LastWrite, Size'
$watcher.InternalBufferSize = 65536
# 用意ができたことを、ファイルを作って知らせます。
[IO.File]::WriteAllText($Ready, 'ready')
# Stop のファイルができるまで、見張りをくり返します。1回につき0.2秒まで待ち、何も起きなければ、
# もう一度待ちます。
$opened = 0
while (-not [IO.File]::Exists($Stop)) {
    $change = $watcher.WaitForChanged([IO.WatcherChangeTypes]'Created, Changed', 200)
    if ($change.TimedOut) { continue }
    $path = Join-Path $Root $change.Name
    # フォルダーの中にファイルができると、フォルダーが変わったという知らせも来ます。開くのはファイルだけなので、
    # フォルダーはとばします。
    if ([IO.Directory]::Exists($path)) { continue }
    # 見つけたファイルを開きます。0.1秒の間に開けなければ、あきらめて次へ進みます。
    $handle = $null
    $deadline = [DateTime]::UtcNow.AddMilliseconds(100)
    while ($null -eq $handle -and [DateTime]::UtcNow -lt $deadline) {
        # ファイルを作ったプログラムが、まだ書いている途中かもしれません。ウイルス対策ソフトも、少しの間、
        # くり返し開こうとします。それと同じように、0.005秒待って、もう一度試します。
        try { $handle = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite) }
        catch [IO.IOException] { Start-Sleep -Milliseconds 5 }
    }
    # 開けたら、数に1を足し、決めた時間だけ開いたままにしてから、閉じます。
    if ($null -ne $handle) {
        $opened++
        Start-Sleep -Milliseconds $HoldMilliseconds
        $handle.Dispose()
    }
}
# 終わる前に、開いたファイルの数を書きます。
[IO.File]::WriteAllText($Count, [string]$opened)
