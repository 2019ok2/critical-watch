# エクスプローラーの「すべて展開」と同じ部品で広げて、印の付いたファイルを数える。
param([string]$Name, [string]$To = $Name)
$ErrorActionPreference = 'Stop'
$zip = Join-Path $env:RUNNER_TEMP ('zip\' + $Name + '.zip')
$folder = 'C:\p\' + $To
[void](New-Item -ItemType Directory -Force -Path $folder)
$shell = New-Object -ComObject Shell.Application
$shell.NameSpace($folder).CopyHere($shell.NameSpace($zip).Items(), 0x14)
$last = -1
while ($true) {
    Start-Sleep -Seconds 3
    $count = @(Get-ChildItem -LiteralPath $folder -Recurse -File).Count
    if ($count -gt 0 -and $count -eq $last) { break }
    $last = $count
}
$files = @(Get-ChildItem -LiteralPath $folder -Recurse -File)
$marked = @($files | Where-Object { Get-Item -LiteralPath $_.FullName -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue })
Write-Host ($Name + ' を ' + $folder + ' に広げた: ' + $files.Count + ' 個。印の付いたもの ' + $marked.Count + ' 個')
if ($marked.Count -gt 0) { Get-Content -LiteralPath $marked[0].FullName -Stream 'Zone.Identifier' | Out-Host }
exit 0
