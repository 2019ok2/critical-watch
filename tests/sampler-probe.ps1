# 試し用。30秒ごとに、様子を check-run に書く。
for ($i = 0; $i -lt 90; $i++) {
  Start-Sleep 30
  $os = Get-CimInstance Win32_OperatingSystem
  $text = @('{0:HH:mm:ss} free {1:N0} MB, commit free {2:N0} MB' -f (Get-Date), ($os.FreePhysicalMemory/1KB), ($os.FreeVirtualMemory/1KB))
  $text += (Get-Process | Sort-Object WS -Descending | Select-Object -First 8 | ForEach-Object { '{0}:{1}MB:{2}s' -f $_.Name, [int]($_.WS/1MB), [int]$_.CPU }) -join ' '
  $log = "$env:RUNNER_TEMP\test.log"
  if (Test-Path $log) { $text += @('', ('test.log {0:HH:mm:ss}' -f (Get-Item $log).LastWriteTime)) + @(Get-Content $log -Tail 6 -Encoding utf8) }
  foreach ($w in (Get-ChildItem "$env:RUNNER_TEMP\cw\CriticalWatchTests\*-real-installed-*\wsl\wsl.log" -ErrorAction SilentlyContinue)) { $text += @('', ('wsl.log {0:HH:mm:ss}' -f $w.LastWriteTime)) + @(Get-Content $w -Tail 3 -Encoding utf8) }
  $text += @('', 'processes') + @(Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'wsl|powershell|tee|bash' } | ForEach-Object { $c = [string]$_.CommandLine; '{0} {1} {2} {3}' -f $_.ProcessId, $_.ParentProcessId, $_.Name, $c.Substring(0, [Math]::Min(140, $c.Length)) })
  $body = @{ name = 'look-real'; head_sha = $env:GITHUB_SHA; status = 'completed'; conclusion = 'neutral'; output = @{ title = (Get-Date -Format 'HH:mm:ss'); summary = ($text -join "`n") } } | ConvertTo-Json -Depth 5
  $body | Set-Content "$env:RUNNER_TEMP\body.json" -Encoding utf8
  gh api -X POST "repos/$env:GITHUB_REPOSITORY/check-runs" --input "$env:RUNNER_TEMP\body.json" --jq .id
}
