$root = Join-Path $env:TEMP 'CriticalWatchTests\20270102-000000-real-alas-vex-probe\data\sites\AmazonLinuxVEX'
[void][IO.Directory]::CreateDirectory($root)
[IO.File]::WriteAllText((Join-Path $root '20270101T000000000Z.json'), '{}')
Write-Output ('確かめた: 記録を作った。文化 ' + (Get-Culture).Name + '、時刻の地域 ' + (Get-TimeZone).Id + '、今 ' + (Get-Date))
Write-Output '確かめていない: 途中で切れたもの'
Write-Output '合格 Probe-Make'
