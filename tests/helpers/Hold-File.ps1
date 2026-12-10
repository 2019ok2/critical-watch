#Requires -Version 5.1
# エディター、バックアップ、ウイルス対策ソフトのように、ファイルを開き続ける別のプログラム。
# 指定したアクセスと共有で Path を開き、結果を Result に書く（"opened" か "failed <Windows の
# エラーコード>"）。その後、Release ができるか HoldMilliseconds が過ぎるまで、ファイルを開いておく。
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
