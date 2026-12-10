#Requires -Version 5.1
# CISA KEV（docs/design.md 7.1）: カタログが、判定が読む観測になる。
# 形の違う応答は例外を投げる。失敗は、狙った項目で起きたかまで確かめ、ほかの項目が無い
# ことで合格にならないようにする。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'SourceTests.ps1')

# 3. CISA KEV: 追加された日、説明文、行としての製品。
$kev = ConvertTo-CWJson ([ordered]@{ catalogVersion = '2026.12.08'; count = 2; vulnerabilities = @(
            [ordered]@{ cveID = 'CVE-2026-0010'; vendorProject = 'Red Hat'; product = 'Enterprise Linux'; dateAdded = '2026-12-08'; shortDescription = 'A KEV flaw.' }
            [ordered]@{ cveID = 'CVE-2026-0011'; vendorProject = 'Microsoft'; product = 'Windows'; dateAdded = '2026-12-01'; shortDescription = 'Another.' }
        ) })
$listed = ConvertFrom-CWKevCatalog -Text $kev
$entry = $listed['CVE-2026-0010']
Assert-CWEqual '2026-12-08|A KEV flaw.|Red Hat Enterprise Linux Affected' ($entry.KevAdded + '|' + $entry.Description + '|' + $entry.Rows[0].Name + ' ' + $entry.Rows[0].Status) 'KEV の項目。'
$judged = Get-CWRecordJudgment -Settings $settings -Sources ([ordered]@{ CISAKEV = [ordered]@{ Content = $entry } })
Assert-CWTrue ($judged.Critical -and $judged.Relations['RHEL'].Value -ceq 'Affected') 'KEV で重大になり、その製品で関係する。'
Assert-ReadFails { ConvertFrom-CWKevCatalog -Text ($kev.Replace('"count":2', '"count":3')) } 'CISA KEV のカタログは 3 件と書いているのに、2 件あります。' '欠けたカタログは失敗にする。'
Assert-ReadFails { ConvertFrom-CWKevCatalog -Text ($kev.Replace('"count":2,', '')) } 'CISA KEV のカタログ: count がありません。' '件数の無いカタログは失敗にする。'
foreach ($field in @('cveID', 'dateAdded', 'vendorProject', 'product', 'shortDescription')) {
    $value = ConvertFrom-CWJson -Text $kev
    [void]$value['vulnerabilities'][0].Remove($field)
    $expected = 'CISA KEV の CVE-2026-0010: ' + $field + ' がありません。'
    if ($field -ceq 'cveID') { $expected = 'CISA KEV の項目: cveID がありません。' }
    Assert-ReadFails { ConvertFrom-CWKevCatalog -Text (ConvertTo-CWJson $value) } $expected ('必須の項目が無い KEV の項目は失敗する: ' + $field)
    $value['vulnerabilities'][0][$field] = $null
    Assert-ReadFails { ConvertFrom-CWKevCatalog -Text (ConvertTo-CWJson $value) } ($expected.Replace(' がありません。', ' が null です。')) ('null の項目がある KEV の項目は失敗する: ' + $field)
}

# 3a. 一覧の無いカタログは失敗にするので、前の掲載が保たれ、何も終わらない。明示した空の
# カタログは読み、KEV だけで知っていた記録が終わる。
function New-KevObserved([string]$Text) {
    # 収集が判定に渡すもの: ほかの取得元は何も無く読めたとし、KEV は読めたか、読み取りが
    # 例外を投げたら失敗とする。
    $observed = [ordered]@{}
    foreach ($source in @('NVD', 'RedHat', 'AmazonLinux2023', 'OracleMySQL')) { $observed[$source] = [ordered]@{ Complete = $true; Records = [ordered]@{} } }
    try { $observed['CISAKEV'] = [ordered]@{ Complete = $true; Records = (ConvertFrom-CWKevCatalog -Text $Text) } }
    catch { $observed['CISAKEV'] = [ordered]@{ Complete = $false; Records = [ordered]@{} } }
    return $observed
}
$one = ConvertTo-CWJson ([ordered]@{ count = 1; vulnerabilities = @([ordered]@{ cveID = 'CVE-2026-0030'; vendorProject = 'Microsoft'; product = 'Windows'; dateAdded = '2026-12-01'; shortDescription = 'Listed.' }) })
$first = Invoke-CWJudge -Previous (New-CWJudgeState) -Observed (New-KevObserved $one) -Settings $settings -RunId '20261208T010000000Z'
$state = ConvertFrom-CWJson -Text (ConvertTo-CWJson $first.State)
Assert-CWEqual 'CVE-2026-0030' (@($first.Start.Items | ForEach-Object { $_.Key }) -join ',') '壊れたカタログの前は、KEV だけで重大な記録がある。'
foreach ($broken in @(@('{"count":0}', 'がありません。'), @('{"count":0,"vulnerabilities":null}', 'が null です。'))) {
    Assert-ReadFails { ConvertFrom-CWKevCatalog -Text $broken[0] } ('CISA KEV のカタログ: vulnerabilities ' + $broken[1]) ('一覧の無いカタログは、一覧が原因で失敗する: ' + $broken[0])
    $next = Invoke-CWJudge -Previous $state -Observed (New-KevObserved $broken[0]) -Settings $settings -RunId '20261209T010000000Z'
    Assert-CWEqual 0 @($next.Events).Count ('カタログに一覧が無くても、何も終わらない: ' + $broken[0])
    Assert-CWTrue ($null -eq (New-CWRunToast -Events @($next.Events) -Start $next.Start)) ('記録についての Teams のメッセージも Windows 通知も無い: ' + $broken[0])
    $judged = Get-CWRecordJudgment -Sources $next.State.Records['CVE-2026-0030']['Sources'] -Settings $settings
    Assert-CWEqual ('2026-12-01|True|20261208T010000000Z') ([string]$judged.KevAdded + '|' + $judged.Critical + '|' + $next.State.Records['CVE-2026-0030']['Sources']['CISAKEV']['LastChecked']) ('前の掲載が、読んだ日のまま保たれる: ' + $broken[0])
}
$empty = '{"count":0,"vulnerabilities":[]}'
Assert-CWEqual 0 @((ConvertFrom-CWKevCatalog -Text $empty).Keys).Count '明示した空のカタログは読める。'
$next = Invoke-CWJudge -Previous $state -Observed (New-KevObserved $empty) -Settings $settings -RunId '20261209T010000000Z'
Assert-CWEqual 'Ended CVE-2026-0030' (@($next.Events | ForEach-Object { [string]$_.Kind + ' ' + $_.Key }) -join ',') '明示した空のカタログは、KEV だけが載せていたものを終える。'
Assert-CWEqual ($script:CWReasonLabels['Ended'] + '  CVE-2026-0030') (Get-Headlines $next.Events) 'Teams のメッセージは、終わったことを示す。'
$toast = New-CWRunToast -Events @($next.Events) -Start $next.Start
Assert-CWTrue ($toast.Title.Contains(' 1') -and $toast.Lines[0].StartsWith('CVE-2026-0030 ' + $script:CWReasonLabels['Ended'])) 'Windows 通知も、そう示す。'

Confirm-SourceRules 'src\sources\CisaKev.ps1'

Write-Output ('合格 Test-CisaKev（PowerShell ' + $PSVersionTable.PSVersion + '）')
