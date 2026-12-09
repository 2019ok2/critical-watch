#Requires -Version 5.1
# A program that opens every new file under Root soon after it appears, as a virus scanner,
# an indexer or a sync client does. It reads, shares reading and writing but not deleting,
# and keeps each file open for HoldMilliseconds. Writes Ready once it is watching, runs until
# Stop exists, then writes to Count how many files it opened.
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
    $handle = $null
    $deadline = [DateTime]::UtcNow.AddMilliseconds(100)
    while ($null -eq $handle -and [DateTime]::UtcNow -lt $deadline) {
        # The writer may still have the file open; a scanner keeps trying for a moment.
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
