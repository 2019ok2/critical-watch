#Requires -Version 5.1
# Another program that holds a file open: an editor, a backup or a virus scanner. Opens Path
# with the given access and sharing, writes the outcome to Result ("opened" or "failed
# <Windows error code>"), then keeps the file open until Release exists or HoldMilliseconds
# pass.
param(
    [Parameter(Mandatory = $true)][string]$Path,
    [Parameter(Mandatory = $true)][ValidateSet('Read', 'Write', 'ReadWrite')][string]$Access,
    [Parameter(Mandatory = $true)][string]$Share,
    [Parameter(Mandatory = $true)][string]$Result,
    [Parameter(Mandatory = $true)][string]$Release,
    [int]$HoldMilliseconds = 60000
)
$ErrorActionPreference = 'Stop'
try { $handle = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]$Access, [IO.FileShare]$Share) }
catch [IO.IOException] {
    [IO.File]::WriteAllText($Result, ('failed ' + ($_.Exception.HResult -band 0xFFFF)))
    exit 0
}
[IO.File]::WriteAllText($Result, 'opened')
$deadline = [DateTime]::UtcNow.AddMilliseconds($HoldMilliseconds)
while ([DateTime]::UtcNow -lt $deadline -and -not [IO.File]::Exists($Release)) { Start-Sleep -Milliseconds 20 }
$handle.Dispose()
