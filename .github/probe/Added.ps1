# 点検の後に README へ足した文が、本当に出るかを見る（版の書き方、-Remove の後の -Test、保存していないときの -Test）。
$ErrorActionPreference = 'Continue'
$sample = Get-Content config\settings.sample.json -Raw -Encoding UTF8
$score = '"ScoreChange": { "Notify": true, "Direction": "Both", "MinimumDifference": 0.1, "NotifyNewScorer": true }'
foreach ($version in '"12.3.1+security-01"', '"10.4.2-lts"', '9.0', '"12.3.1"', '"9.9p1"', '"2.4.7-p3"') {
    [IO.File]::WriteAllText((Join-Path $PWD 'config\settings.json'), '{ "Products": [], "Software": [ { "Name": "Grafana", "Version": ' + $version + ' } ], ' + $score + ' }')
    $text = & powershell.exe -NoProfile -File .\Test-Settings.ps1 2>&1 | Out-String
    Write-Host ('版 ' + $version + ' -> ' + $LASTEXITCODE + ' ' + (($text -split "`r?`n" | Where-Object { $_ }) -join ' / '))
}
Remove-Item config\settings.json
foreach ($step in @(@('-Test'), @('-Remove'), @('-Test'))) {
    $text = cmd /c ('powershell.exe -NoProfile -File .\Set-CriticalWatchTeams.ps1 ' + $step[0] + ' 2>&1') | Out-String
    Write-Host ($step[0] + ' -> ' + $LASTEXITCODE + ' ' + $text.Trim())
}
exit 0
