#Requires -Version 5.1
# 観測の共通の部品（docs/design.md 7.1）: 観測の形と、深刻度の語、CVSS の版の読み方。
# 形の違う応答は例外を投げる。失敗は、狙った項目で起きたかまで確かめ、ほかの項目が無い
# ことで合格にならないようにする。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'SourceTests.ps1')

$observation = New-CWObservation
Assert-CWEqual 'Published,Description,Url,Scores,Ratings,KevAdded,Rejected,Rows' (@($observation.Keys) -join ',') '観測の項目。'
Assert-CWTrue ($null -ne $observation.Scores -and $null -ne $observation.Ratings -and $null -ne $observation.Rows) '新しい観測の一覧は空で、記載なし（$null）ではない。'
Assert-CWEqual 'Critical|Important|Moderate|Medium|Low|High|Severe' ((@('critical', 'IMPORTANT', ' Moderate ', 'medium', 'Low', 'high', 'Severe') | ForEach-Object { ConvertTo-CWLevel $_ }) -join '|') '深刻度の語を、判定が知っている形にする。知らない語はそのまま。'
Assert-CWEqual '3.1|3.0|4.0|3|2.0' ((@((Get-CWCvssVersion -Vector 'CVSS:3.1/AV:N' -Default '3'), (Get-CWCvssVersion -Vector 'CVSS:3.0/AV:N' -Default '3'), (Get-CWCvssVersion -Vector 'CVSS:4.0/AV:N' -Default '3'), (Get-CWCvssVersion -Vector $null -Default '3'), (Get-CWCvssVersion -Vector 'AV:N/AC:L' -Default '2.0'))) -join '|') 'CVSS の版は、ベクトルの先頭から読む。無ければ既定の版。'
Assert-ReadFails { ConvertTo-CWScore 10.1 'x' } 'x: CVSS の基本スコアではありません: 10.1' '10 を超えるスコアは失敗にする。'
Assert-CWEqual '9.8' ([string](ConvertTo-CWScore '9.8' 'x')) '文字列のスコアも読む。'

# 判定は、記載の無い評価とスコア（Ratings と Scores が $null）を、その取得元の前の記載から保つ。
# 記載のあった行は、置き換える（5.2）。
$full = New-CWObservation
$full.Ratings = @([ordered]@{ Rater = 'Red Hat'; Level = 'Critical' })
$full.Scores = @([ordered]@{ Scorer = 'Red Hat'; Version = '3.1'; Score = [decimal]'9.8' })
$full.Rows = @([ordered]@{ Name = 'Red Hat Enterprise Linux 8'; Item = 'openssl'; Scope = 'openssl'; Status = 'UnderInvestigation' })
$before = Invoke-TestJudge -Reads ([ordered]@{ RedHat = [ordered]@{ 'CVE-2026-0050' = $full } }) -RunId $day1
Assert-CWEqual 'RHEL 8,Amazon Linux 2023,MySQL,nginx,Apache HTTP Server|1|0|CVE-2026-0050' (Get-StartText $before.Start) '初めての回は、問題の記録を、監視の開始にまとめる。'
$rowsOnly = New-CWObservation
$rowsOnly.Scores = $null
$rowsOnly.Ratings = $null
$rowsOnly.Rows = @([ordered]@{ Name = 'Red Hat Enterprise Linux 8'; Item = 'openssl'; Scope = 'openssl-1.1.1k-14.el8_10'; Status = 'Affected' })
$next = Invoke-TestJudge -Previous (Copy-State $before.State) -Reads ([ordered]@{ RedHat = [ordered]@{ 'CVE-2026-0050' = $rowsOnly } }) -RunId $day2
$product = (Get-Judged $next.State 'CVE-2026-0050').Products['RHEL 8']
Assert-CWEqual 'True|Critical|9.8|Affected|openssl-1.1.1k-14.el8_10|Changed CVE-2026-0050 Confirmed' ([string]$product.Critical + '|' + $product.Rating + '|' + (Format-CWScoreValue $product.MaxScore) + '|' + $product.Value + '|' + $product.Rows[0].Scope + '|' + (Get-EventText $next.Events)) '行だけの観測は、前の評価とスコアを保ち、行は置き換える。'

Confirm-SourceRules 'src\Observations.ps1'

Write-Output ('合格 Test-Observations（PowerShell ' + $PSVersionTable.PSVersion + '）')
