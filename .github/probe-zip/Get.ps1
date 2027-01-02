# 同じ ZIP を3つの名前で置く。never のほかには、ブラウザーで取ったときの印を付ける。
$ErrorActionPreference = 'Stop'
$work = Join-Path $env:RUNNER_TEMP 'zip'
[void](New-Item -ItemType Directory -Path $work)
Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/2019ok2/critical-watch/archive/refs/heads/rebuild.zip' -OutFile (Join-Path $work 'never.zip')
foreach ($name in @('blocked', 'fresh')) {
    Copy-Item -LiteralPath (Join-Path $work 'never.zip') -Destination (Join-Path $work ($name + '.zip'))
    Set-Content -LiteralPath (Join-Path $work ($name + '.zip')) -Stream 'Zone.Identifier' -Value "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=https://codeload.github.com/"
}
exit 0
