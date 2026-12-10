#Requires -Version 5.1
# Red Hat の CVE の一覧（docs/design.md 7.1）: 一覧のページが、判定が読む観測になる。
# 形の違う応答は例外を投げる。失敗は、狙った項目で起きたかまで確かめ、ほかの項目が無い
# ことで合格にならないようにする。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'SourceTests.ps1')

Assert-CWEqual 'https://access.redhat.com/hydra/rest/securitydata/cve.json?severity=critical&per_page=1000&page=3&isCompressed=false' (Get-CWRedHatListUrl -Filter 'severity=critical' -Page 3) '保存した応答を取ったときと同じ URL になる。'

# 4. Red Hat: JSON の文字列に入った一覧、ページの終わり、1件のページ。
$list = @(
    [ordered]@{ CVE = 'CVE-2026-0020'; severity = 'critical'; public_date = '2026-12-07T12:35:36Z'; bugzilla_description = 'pkg: a flaw'; cvss_score = $null; cvss3_scoring_vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'; cvss3_score = '9.8'; affected_packages = @(); package_state = $null }
    [ordered]@{ CVE = 'CVE-2026-0021'; severity = 'important'; public_date = '2026-12-06T00:00:00Z'; bugzilla_description = 'pkg: another'; cvss_score = '9.3'; cvss3_scoring_vector = $null; cvss3_score = $null; affected_packages = @(); package_state = $null }
)
$encoded = ConvertTo-CWJson (ConvertTo-CWJson $list)
Assert-CWTrue ($encoded.StartsWith('"[')) 'テストは、Red Hat と同じく、一覧を JSON の文字列で渡す。'
$result = ConvertFrom-CWRedHatListPage -Text $encoded
$first = $result.Records['CVE-2026-0020']
$second = $result.Records['CVE-2026-0021']
Assert-CWEqual 'False|Red Hat Critical|Red Hat 3.1 9.8|Red Hat Important|Red Hat 2.0 9.3|pkg: a flaw|True' ([string]$result.End + '|' + $first.Ratings[0].Rater + ' ' + $first.Ratings[0].Level + '|' + (Get-ScoreText $first) + '|' + $second.Ratings[0].Rater + ' ' + $second.Ratings[0].Level + '|' + (Get-ScoreText $second) + '|' + $first.Description + '|' + ($null -eq $first.Rows)) '深刻度とスコアは一覧から読む。一覧は製品について何も記載していない。'
Assert-CWEqual 'True|0' ([string](ConvertFrom-CWRedHatListPage -Text '"[]"').End + '|' + @((ConvertFrom-CWRedHatListPage -Text '"[]"').Records.Keys).Count) '空の一覧でページが終わる。'
Assert-CWEqual 'False|CVE-2026-0020' ([string](ConvertFrom-CWRedHatListPage -Text (ConvertTo-CWJson (ConvertTo-CWJson @($list[0])))).End + '|' + (@((ConvertFrom-CWRedHatListPage -Text (ConvertTo-CWJson (ConvertTo-CWJson @($list[0])))).Records.Keys) -join ',')) '1件のページは、1件の一覧になる。'
Assert-CWEqual 2 @((ConvertFrom-CWRedHatListPage -Text (ConvertTo-CWJson $list)).Records.Keys).Count '文字列に入っていない一覧も読める。'
Assert-ReadFails { ConvertFrom-CWRedHatListPage -Text 'null' } 'Red Hat の CVE 一覧が null です。' 'null でページは終わらない。'
Assert-ReadFails { ConvertFrom-CWRedHatListPage -Text '"null"' } 'Red Hat の CVE 一覧が null です。' '文字列に入った null でも、ページは終わらない。'
Assert-ReadFails { ConvertFrom-CWRedHatListPage -Text '"{}"' } 'JSON の一覧ではありません: Red Hat の CVE 一覧' 'オブジェクトは一覧ではない。'

# 4a. 一覧は、Red Hat が前に CVE について記載した行（CVE ごとの照会、7.1）を消さない。
# 記録は RHEL と関係したままで、何も知らせない。
$queried = New-CWObservation
$queried.Ratings = @([ordered]@{ Rater = 'Red Hat'; Level = 'Critical' })
$queried.Scores = @([ordered]@{ Scorer = 'Red Hat'; Version = '3.1'; Score = [decimal]'9.8' })
$queried.Rows = @([ordered]@{ Name = 'Red Hat Enterprise Linux 9'; Scope = 'openssl'; Status = 'Affected' })
$observed = [ordered]@{}
foreach ($source in @('NVD', 'AmazonLinux2023', 'OracleMySQL', 'CISAKEV')) { $observed[$source] = [ordered]@{ Complete = $true; Records = [ordered]@{} } }
$observed['RedHat'] = [ordered]@{ Complete = $true; Records = [ordered]@{ 'CVE-2026-0020' = $queried } }
$before = Invoke-CWJudge -Previous (New-CWJudgeState) -Observed $observed -Settings $settings -RunId $day1
$observed['RedHat'] = [ordered]@{ Complete = $true; Records = (ConvertFrom-CWRedHatListPage -Text (ConvertTo-CWJson (ConvertTo-CWJson @($list[0])))).Records }
$next = Invoke-CWJudge -Previous (ConvertFrom-CWJson -Text (ConvertTo-CWJson $before.State)) -Observed $observed -Settings $settings -RunId $day2
$judged = Get-CWRecordJudgment -Sources $next.State.Records['CVE-2026-0020']['Sources'] -Settings $settings
Assert-CWEqual ('0|Affected|' + $day1 + '|Red Hat 3.1 9.8') ([string]@($next.Events).Count + '|' + $judged.Relations['RHEL'].Value + '|' + $judged.Relations['RHEL'].Checked + '|' + (Get-ScoreText $next.State.Records['CVE-2026-0020']['Sources']['RedHat']['Content'])) '一覧は、記載された行とその日を保ち、自分のスコアを加える。'

Confirm-SourceRules 'src\sources\RedHatList.ps1'

Write-Output ('合格 Test-RedHatList（PowerShell ' + $PSVersionTable.PSVersion + '）')
