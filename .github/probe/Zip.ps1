# ブラウザーで取った ZIP と同じ印（Zone.Identifier）を付けて、エクスプローラーと同じ部品で広げ、スクリプトが動くかを見る。
$ErrorActionPreference = 'Continue'
$work = Join-Path $env:RUNNER_TEMP 'zip'
[void](New-Item -ItemType Directory -Path $work)
$zip = Join-Path $work 'critical-watch-rebuild.zip'
Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/2019ok2/critical-watch/archive/refs/heads/rebuild.zip' -OutFile $zip
Set-Content -LiteralPath $zip -Stream 'Zone.Identifier' -Value "[ZoneTransfer]`r`nZoneId=3"
function Expand-LikeExplorer([string]$Zip, [string]$To) {
    [void](New-Item -ItemType Directory -Path $To)
    $shell = New-Object -ComObject Shell.Application
    $items = $shell.NameSpace($Zip).Items()
    $shell.NameSpace($To).CopyHere($items, 0x14)
    $last = -1
    while ($true) {
        Start-Sleep -Seconds 3
        $count = @(Get-ChildItem -LiteralPath $To -Recurse -File).Count
        if ($count -gt 0 -and $count -eq $last) { break }
        $last = $count
    }
    Write-Host ("広げた: $To に $count 個。上の階層: " + ((Get-ChildItem -LiteralPath $To).Name -join '、'))
}
function Show-Mark([string]$Folder) {
    $files = @(Get-ChildItem -LiteralPath $Folder -Recurse -File -Filter '*.ps1')
    $marked = @($files | Where-Object { Get-Item -LiteralPath $_.FullName -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue }).Count
    Write-Host ("印の付いた .ps1: $marked / " + $files.Count)
}
function Invoke-Entry([string]$Title, [string]$Folder) {
    Write-Host "--- $Title"
    Push-Location -LiteralPath $Folder
    & powershell.exe -NoProfile -File .\Test-Settings.ps1 2>&1 | ForEach-Object { [string]$_ } | Out-Host
    Write-Host ('終了コード ' + $LASTEXITCODE)
    Pop-Location
}
& powershell.exe -NoProfile -Command 'Get-ExecutionPolicy -List | Format-Table -AutoSize | Out-String'
Expand-LikeExplorer $zip 'C:\probe1'
Show-Mark 'C:\probe1'
& powershell.exe -NoProfile -Command 'Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy Restricted -Force'
Invoke-Entry '実行の制限が Restricted（Windows の初めの状態）' 'C:\probe1\critical-watch-rebuild'
& powershell.exe -NoProfile -Command 'Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned -Force; Get-ExecutionPolicy'
Invoke-Entry 'RemoteSigned。「許可する」を付けずに広げたもの' 'C:\probe1\critical-watch-rebuild'
Unblock-File -LiteralPath $zip
Expand-LikeExplorer $zip 'C:\probe2'
Show-Mark 'C:\probe2'
Invoke-Entry 'RemoteSigned。「許可する」を付けてから広げたもの' 'C:\probe2\critical-watch-rebuild'
Write-Host '--- 違うフォルダーで動かしたとき'
Push-Location -LiteralPath 'C:\probe2'
& powershell.exe -NoProfile -File .\Test-Settings.ps1 2>&1 | ForEach-Object { [string]$_ } | Out-Host
Write-Host ('終了コード ' + $LASTEXITCODE)
Pop-Location
exit 0
