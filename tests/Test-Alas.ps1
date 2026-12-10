#Requires -Version 5.1
# ALAS（docs/design.md 5.1、7.1）: 勧告の一覧（HTML）が、勧告の記録と CVE の記録になる。
# 形の違う一覧は例外を投げる。失敗は、狙った箇所で起きたかまで確かめ、ほかの箇所が違う
# ことで合格にならないようにする。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'SourceTests.ps1')

# 保存した実データと同じ形の HTML。行は、新しい勧告が上。
function New-Row([string]$Id, [string]$Released, [string]$Level, [string]$Package, [string[]]$Cves) {
    $links = [Collections.Generic.List[string]]::new()
    foreach ($cve in $Cves) { $links.Add("<a style='display:inline; white-space: nowrap;' href='https://explore.alas.aws.amazon.com/$cve.html'>$cve</a>") }
    return @"
<tr id='$Id'>
  <td style='white-space: nowrap; text-align: center;'>$Released</td>
  <td style='white-space: nowrap; text-align: center;'>$Released</td>
  <td style='white-space: nowrap;'>
    <a id='$Id-link' href='AL2023/$Id.html'>$Id</a>
  </td>
  <td style='white-space: nowrap;'>$Level</td>
  <td>
    <span style='display:inline; white-space: nowrap;'>$Package</span>
  </td>
  <td>
    $($links.ToArray() -join "`n    ")
  </td>
</tr>
"@
}
function New-Page([string[]]$Rows) {
    return @"
<!doctype html>
<html>
<head><title>Amazon Linux 2023 Security Advisories</title></head>
<body>
<table id='ALAStable' class='tablesorter' width='100%'>
<thead>
<tr><th>Date Released</th><th>Date Updated</th><th>ALAS</th><th>Severity</th><th>Package</th><th>CVE(s)</th></tr>
</thead>
<tbody>
$($Rows -join "`n")
</tbody>
</table>
</body>
<meta name="timestamp" content="2026-12-09 16:06:48">
</html>

"@
}
$kernel = New-Row 'ALAS2023-2026-3538' '2026-11-27' 'Critical' 'kernel6.18' @('CVE-2026-0080', 'CVE-2026-0081', 'CVE-2026-0082')
$nvidia = New-Row 'ALAS2023NVIDIA-2026-329' '2026-11-12' 'Medium' 'libnvjpeg-13-4' @('CVE-2026-0083')
$older = New-Row 'ALAS2023-2026-3101' '2026-09-17' 'Important' 'kernel' @('CVE-2026-0080')
$empty = New-Row 'ALAS2023-2023-005' '2023-03-22' 'Low' 'ca-certificates' @()

# 1. 勧告の記録と CVE の記録。
$list = ConvertFrom-CWAlasList -Text (New-Page @($kernel, $nvidia, $older, $empty))
Assert-CWEqual '4|ALAS2023-2026-3538,ALAS2023NVIDIA-2026-329,ALAS2023-2026-3101,ALAS2023-2023-005,CVE-2026-0080,CVE-2026-0081,CVE-2026-0082,CVE-2026-0083' ([string]$list.Advisories + '|' + (@($list.Records.Keys) -join ',')) '勧告ごとと、勧告に載っている CVE ごとに、記録を作る。'
$advisory = $list.Records['ALAS2023-2026-3538']
Assert-CWEqual 'Amazon Linux Critical|2026-11-27|https://alas.aws.amazon.com/AL2023/ALAS2023-2026-3538.html|kernel6.18: CVE-2026-0080, CVE-2026-0081, CVE-2026-0082|Amazon Linux 2023 kernel6.18 [] Affected' ($advisory.Ratings[0].Rater + ' ' + $advisory.Ratings[0].Level + '|' + $advisory.Published + '|' + $advisory.Url + '|' + $advisory.Description + '|' + (Get-RowText $advisory)) '勧告の記録: 深刻度、公開日、リンク、パッケージと CVE、行。'
Assert-CWEqual 'ca-certificates' $list.Records['ALAS2023-2023-005'].Description 'CVE の無い勧告も、勧告の記録になる。'
$cve = $list.Records['CVE-2026-0080']
Assert-CWEqual '0|0|https://alas.aws.amazon.com/AL2023/ALAS2023-2026-3538.html|Amazon Linux 2023 kernel6.18 [ALAS2023-2026-3538] Affected|Amazon Linux 2023 kernel [ALAS2023-2026-3101] Affected' ([string]@($cve.Ratings).Count + '|' + @($cve.Scores).Count + '|' + $cve.Url + '|' + (Get-RowText $cve)) 'CVE の記録: 深刻度を持たず、勧告ごとの行だけを持つ。リンクはいちばん新しい勧告。'

# 2. 判定: Critical の勧告は、勧告として重大。勧告に載っているだけの CVE は重大ではない（5.1）。
$judged = Get-CWRecordJudgment -Settings $settings -Sources ([ordered]@{ AmazonLinux2023 = [ordered]@{ Content = $advisory; RowsChecked = $day1 } })
Assert-CWEqual 'True|Rating Amazon Linux Critical|Affected' ([string]$judged.Critical + '|' + $judged.Basis[0].Kind + ' ' + $judged.Basis[0].Rater + ' ' + $judged.Basis[0].Level + '|' + $judged.Relations['Amazon Linux'].Value) 'Critical の勧告は重大で、Amazon Linux に関係する。'
$judged = Get-CWRecordJudgment -Settings $settings -Sources ([ordered]@{ AmazonLinux2023 = [ordered]@{ Content = $cve; RowsChecked = $day1 } })
Assert-CWEqual 'False|False|Affected' ([string]$judged.Critical + '|' + $judged.High + '|' + $judged.Relations['Amazon Linux'].Value) 'Critical の勧告に載っている CVE は、それだけでは重大でも高でもない。Amazon Linux との関係は示す。'
$first = Invoke-CWJudge -Previous (New-CWJudgeState) -Observed (New-Observed 'AmazonLinux2023' $list.Records) -Settings $settings -RunId $day1
Assert-CWEqual 'ALAS2023-2026-3538|ALAS2023-2026-3101,ALAS2023-2026-3538' ((@($first.Start.Items | ForEach-Object { $_.Key }) -join ',') + '|' + ((Get-CWSortedKeys $first.State.Records) -join ',')) '監視の開始は Critical の勧告の1件。残す記録は、重大な勧告と、高い（Important の）勧告だけ。'
$raised = ConvertFrom-CWAlasList -Text (New-Page @($kernel, $nvidia, (New-Row 'ALAS2023-2026-3101' '2026-09-17' 'Critical' 'kernel' @('CVE-2026-0080')), $empty))
$next = Invoke-CWJudge -Previous (ConvertFrom-CWJson -Text (ConvertTo-CWJson $first.State)) -Observed (New-Observed 'AmazonLinux2023' $raised.Records) -Settings $settings -RunId $day2
Assert-CWEqual 'Became ALAS2023-2026-3101 Critical' (Get-EventText $next.Events) 'Important の勧告が Critical になったら、勧告として1件のクリティカル化。'
Assert-CWEqual ($script:CWReasonLabels['Critical'] + '  ALAS2023-2026-3101') (Get-Headlines $next.Events) 'Teams のメッセージの見出しは、勧告の ID を示す。'
# NVD で重大な CVE に、ALAS が Amazon Linux との関係を添える。
$scored = New-CWObservation
$scored.Scores = @([ordered]@{ Scorer = 'NVD'; Version = '3.1'; Score = [decimal]'9.8' })
$scored.Rows = $null
$judged = Get-CWRecordJudgment -Settings $settings -Sources ([ordered]@{ NVD = [ordered]@{ Content = $scored; RowsChecked = $null }; AmazonLinux2023 = [ordered]@{ Content = $cve; RowsChecked = $day1 } })
Assert-CWEqual 'True|Affected|ALAS2023-2026-3538,ALAS2023-2026-3101' ([string]$judged.Critical + '|' + $judged.Relations['Amazon Linux'].Value + '|' + (@($judged.Relations['Amazon Linux'].Rows | ForEach-Object { $_.Scope }) -join ',')) 'NVD で重大な CVE に、修正した勧告を根拠として、Amazon Linux との関係が付く。'

# 3. 形の違う一覧。
$page = New-Page @($kernel, $nvidia)
Assert-ReadFails { ConvertFrom-CWAlasList -Text $page.Substring(0, $page.Length - 40) } 'ALAS の一覧が </html> で終わっていません。途中で切れています。' '途中で切れた一覧は失敗にする。'
Assert-ReadFails { ConvertFrom-CWAlasList -Text '<html><body>Service Unavailable</body></html>' } 'ALAS の一覧に、勧告の表（ALAStable）が 0 つあります。' '表の無いページは失敗にする。'
Assert-ReadFails { ConvertFrom-CWAlasList -Text (New-Page @()) } 'ALAS の一覧に、勧告の行が1つもありません。' '行の無い表は失敗にする。'
Assert-ReadFails { ConvertFrom-CWAlasList -Text ($page.Replace('<tbody>', '<tbody><tr><td>x</td>')) } 'ALAS の一覧に、閉じていない行があります。' '閉じていない行は失敗にする。'
Assert-ReadFails { ConvertFrom-CWAlasList -Text ($page.Replace("<td style='white-space: nowrap;'>Critical</td>", '')) } 'ALAS の一覧の ALAS2023-2026-3538: 行の欄が6つではありません。' '欄の足りない行は失敗にする。'
Assert-ReadFails { ConvertFrom-CWAlasList -Text ($page.Replace('>Critical<', '>Severe<')) } 'ALAS の一覧の ALAS2023-2026-3538: 知らない深刻度です: Severe' '知らない深刻度は失敗にする。Critical に当たる新しい語かもしれない。'
Assert-ReadFails { ConvertFrom-CWAlasList -Text ($page.Replace('>2026-11-27<', '>Nov 27, 2026<')) } 'ALAS の一覧の ALAS2023-2026-3538: 公開日が yyyy-MM-dd の形ではありません: Nov 27, 2026' '形の違う公開日は失敗にする。'
Assert-ReadFails { ConvertFrom-CWAlasList -Text ($page.Replace("<tr id='ALAS2023-2026-3538'>", "<tr id='ALAS2023-2026-3539'>")) } 'ALAS の一覧の ALAS2023-2026-3538: 行の id が勧告の ID と違います。' '行の id が違えば失敗にする。'
Assert-ReadFails { ConvertFrom-CWAlasList -Text ($page.Replace("href='AL2023/ALAS2023-2026-3538.html'", "href='https://example.com/ALAS2023-2026-3538.html'")) } 'ALAS の一覧の ALAS2023-2026-3538: リンクが、その勧告のページではありません。' 'ほかのサイトへのリンクは失敗にする。'
Assert-ReadFails { ConvertFrom-CWAlasList -Text (New-Page @((New-Row 'RHSA-2026:0001' '2026-11-27' 'Critical' 'kernel' @()))) } 'ALAS の一覧に、勧告の ID の形でない行があります: RHSA-2026:0001' '勧告の ID の形でない行は失敗にする。'
Assert-ReadFails { ConvertFrom-CWAlasList -Text (New-Page @($kernel, $kernel)) } 'ALAS の一覧の ALAS2023-2026-3538: 同じ勧告が2回あります。' '同じ勧告が2回あれば失敗にする。'
Assert-ReadFails { ConvertFrom-CWAlasList -Text ($page.Replace('>CVE-2026-0081<', '>pending<')) } 'ALAS の一覧の ALAS2023-2026-3538: CVE の欄に、CVE の ID でない語があります: pending' 'CVE の欄の、CVE の ID でない語は失敗にする。'

Confirm-SourceRules 'src\sources\Alas.ps1'

Write-Output ('合格 Test-Alas（PowerShell ' + $PSVersionTable.PSVersion + '）')
