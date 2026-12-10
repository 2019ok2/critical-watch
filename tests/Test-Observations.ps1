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

# 判定は、記載の無い評価（Ratings が $null）も、その取得元の前の記載から保つ（5.2）。
$full = New-CWObservation
$full.Ratings = @([ordered]@{ Rater = 'Red Hat'; Level = 'Critical' })
$full.Scores = @([ordered]@{ Scorer = 'Red Hat'; Version = '3.1'; Score = [decimal]'9.8' })
$full.Rows = @([ordered]@{ Name = 'Red Hat Enterprise Linux 9'; Scope = 'openssl'; Status = 'Affected' })
$before = Invoke-CWJudge -Previous (New-CWJudgeState) -Observed (New-Observed 'RedHat' ([ordered]@{ 'CVE-2026-0050' = $full })) -Settings $settings -RunId $day1
$rowsOnly = New-CWObservation
$rowsOnly.Scores = $null
$rowsOnly.Ratings = $null
$rowsOnly.Rows = @([ordered]@{ Name = 'Red Hat Enterprise Linux 9'; Scope = 'openssl'; Status = 'NotAffected' })
$next = Invoke-CWJudge -Previous (ConvertFrom-CWJson -Text (ConvertTo-CWJson $before.State)) -Observed (New-Observed 'RedHat' ([ordered]@{ 'CVE-2026-0050' = $rowsOnly })) -Settings $settings -RunId $day2
$judged = Get-CWRecordJudgment -Sources $next.State.Records['CVE-2026-0050']['Sources'] -Settings $settings
Assert-CWEqual 'True|Critical|9.8|NotAffected|Changed CVE-2026-0050 Corrected' ([string]$judged.Critical + '|' + $judged.Ratings['Red Hat'] + '|' + (Format-CWScoreValue $judged.MaxScore) + '|' + $judged.Relations['RHEL'].Value + '|' + (Get-EventText $next.Events)) '行だけの観測は、前の評価とスコアを保ち、行は置き換える。'


Confirm-SourceRules 'src\Observations.ps1'
Confirm-SourceRules 'src\Csaf.ps1'

Write-Output ('合格 Test-Observations（PowerShell ' + $PSVersionTable.PSVersion + '）')
