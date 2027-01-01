param([string]$OldKev)
$ErrorActionPreference = 'Stop'
$found = @(Get-ChildItem -Path (Join-Path $env:TEMP 'CriticalWatchTests\*-real-alas-vex-*\data\sites\AmazonLinuxVEX\*.json') -File)
if ($found.Count -ne 1) { throw ('記録が ' + $found.Count + ' 個') }
Write-Output ('確かめた: 記録が届いた ' + $found[0].FullName)
if ($OldKev) { Write-Output ('確かめた: 前の応答 ' + (Get-Item $OldKev).Length + ' バイト') }
Write-Output '合格 Probe-Use'
