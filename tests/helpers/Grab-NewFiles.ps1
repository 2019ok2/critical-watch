#Requires -Version 5.1
# ウイルス対策ソフト、索引作成、同期ソフトのように、Root の下に現れた新しいファイルを
# すぐに開くプログラム。読み取りで開き、読み書きは共有するが削除は共有せず、各ファイルを
# HoldMilliseconds の間開いておく。見張りを始めたら Ready を書き、Stop ができるまで動き、
# 開いたファイルの数を Count に書く。
param(
    [Parameter(Mandatory = $true)][string]$Root,
    [Parameter(Mandatory = $true)][string]$Stop,
    [Parameter(Mandatory = $true)][string]$Count,
    [Parameter(Mandatory = $true)][string]$Ready,
    [int]$HoldMilliseconds = 200
)
$ErrorActionPreference = 'Stop'
$watcher = New-Object IO.FileSystemWatcher $Root
$watcher.IncludeSubdirectories = $true
$watcher.NotifyFilter = [IO.NotifyFilters]'FileName, LastWrite, Size'
$watcher.InternalBufferSize = 65536
[IO.File]::WriteAllText($Ready, 'ready')
$opened = 0
while (-not [IO.File]::Exists($Stop)) {
    $change = $watcher.WaitForChanged([IO.WatcherChangeTypes]'Created, Changed', 200)
    if ($change.TimedOut) { continue }
    $path = Join-Path $Root $change.Name
    # 中にファイルができると、フォルダーの更新も知らされる。開くのはファイルだけ。
    if ([IO.Directory]::Exists($path)) { continue }
    $handle = $null
    $deadline = [DateTime]::UtcNow.AddMilliseconds(100)
    while ($null -eq $handle -and [DateTime]::UtcNow -lt $deadline) {
        # 書き手がまだファイルを開いているかもしれない。ウイルス対策ソフトは少しの間、開き直し続ける。
        try { $handle = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite) }
        catch [IO.IOException] { Start-Sleep -Milliseconds 5 }
    }
    if ($null -ne $handle) {
        $opened++
        Start-Sleep -Milliseconds $HoldMilliseconds
        $handle.Dispose()
    }
}
[IO.File]::WriteAllText($Count, [string]$opened)
