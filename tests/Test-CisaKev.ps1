#Requires -Version 5.1
# CISA KEV（docs/design.md 5.1、7.1）: カタログが、判定が読む観測になる。
# 形の違う項目は、読めない記録になる。カタログそのものの形が違えば、例外を投げる。どちらも、
# 狙った項目で起きたかまで確かめ、ほかの項目が無いことで合格にならないようにする。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'SourceTests.ps1')

# 1. 追加された日、説明文、行としての製品。行の名前は、開発元の名前と製品名をつないだもの。
# 除くときの名前は、製品名。
$kev = ConvertTo-CWJson ([ordered]@{ catalogVersion = '2026.12.08'; count = 2; vulnerabilities = @(
            [ordered]@{ cveID = 'CVE-2026-0010'; vendorProject = 'F5'; product = 'NGINX Plus'; dateAdded = '2026-12-08'; shortDescription = 'A KEV flaw.' }
            [ordered]@{ cveID = 'CVE-2026-0011'; vendorProject = 'Microsoft'; product = 'Windows'; dateAdded = '2026-12-01'; shortDescription = 'Another.' }
        ) })
$listed = (ConvertFrom-CWKevCatalog -Text $kev).Records
$entry = $listed['CVE-2026-0010']
Assert-CWEqual '2026-12-08|A KEV flaw.|F5 NGINX Plus <NGINX Plus> [] Affected' ($entry.KevAdded + '|' + $entry.Description + '|' + (Get-RowText $entry)) 'KEV の項目。'
# 個別に入れたソフト（nginx）は、KEV が書いた開発元と製品名が名前に当たれば、関係ありで、悪用の確認あり（5.1）。
$judged = Get-JudgedContent 'CISAKEV' $entry
Assert-CWEqual 'True|False|nginx|Affected|2026-12-08|F5 NGINX Plus' ([string]$judged.Problem + '|' + $judged.Critical + '|' + ($judged.Related -join ',') + '|' + $judged.Products['nginx'].Value + '|' + $judged.KevAdded + '|' + $judged.KevName) 'KEV の製品名が、個別に入れたソフトの名前に当たれば、問題になる。重大ではない。'
# どの監視製品の行も無い KEV の項目は、通知の条件に当たらない。KEV の行は、基本の製品の根拠にしない。
$judged = Get-JudgedContent 'CISAKEV' $listed['CVE-2026-0011']
Assert-CWEqual 'False|False|0|2026-12-01' ([string]$judged.Problem + '|' + $judged.High + '|' + @($judged.Related).Count + '|' + $judged.KevAdded) '監視製品のどれとも関係の無い KEV の項目は、問題でも高でもない。'
$redhat = ConvertFrom-CWKevCatalog -Text ($kev.Replace('"vendorProject":"F5","product":"NGINX Plus"', '"vendorProject":"Red Hat","product":"Enterprise Linux"'))
$judged = Get-JudgedContent 'CISAKEV' $redhat.Records['CVE-2026-0010']
Assert-CWEqual 'False|0' ([string]$judged.Problem + '|' + @($judged.Related).Count) 'KEV が Red Hat の名前を書いていても、RHEL 8 との関係は、Red Hat のファイルの行だけで決める。'

# 2. 形の違うカタログと項目。
Assert-Unread { ConvertFrom-CWKevCatalog -Text ($kev.Replace('"count":2', '"count":3')) } $null 'CISA KEV のカタログは 3 件と書いているのに、2 件あります。' '件数の合わないカタログは、どの CVE のものか分からない読めない記録が1件あるとする。'
Assert-CWEqual 2 @((ConvertFrom-CWKevCatalog -Text ($kev.Replace('"count":2', '"count":3'))).Records.Keys).Count '件数が合わなくても、載っている項目は読む。'
Assert-ReadFails { ConvertFrom-CWKevCatalog -Text ($kev.Replace('"count":2,', '')) } 'CISA KEV のカタログ: count がありません。' '件数の無いカタログは失敗にする。'
foreach ($field in @('cveID', 'dateAdded', 'vendorProject', 'product', 'shortDescription')) {
    $value = ConvertFrom-CWJson -Text $kev
    [void]$value['vulnerabilities'][0].Remove($field)
    $expected = 'CISA KEV の CVE-2026-0010: ' + $field + ' がありません。'
    if ($field -ceq 'cveID') { $expected = 'CISA KEV の項目: cveID がありません。' }
    $key = 'CVE-2026-0010'
    if ($field -ceq 'cveID') { $key = $null }
    Assert-Unread { ConvertFrom-CWKevCatalog -Text (ConvertTo-CWJson $value) } $key $expected ('必須の項目が無い KEV の項目は、読めない記録になる: ' + $field)
    Assert-CWEqual 'CVE-2026-0011' (@((ConvertFrom-CWKevCatalog -Text (ConvertTo-CWJson $value)).Records.Keys) -join ',') ('読めない項目があっても、ほかの項目は読む: ' + $field)
    $value['vulnerabilities'][0][$field] = $null
    Assert-Unread { ConvertFrom-CWKevCatalog -Text (ConvertTo-CWJson $value) } $key ($expected.Replace(' がありません。', ' が null です。')) ('null の項目がある KEV の項目は、読めない記録になる: ' + $field)
}

# 3. 一覧の無いカタログは失敗にするので、前の掲載が保たれ、何も終わらない。明示した空の
# カタログは読み、KEV だけで知っていた記録が終わる。
$kevSettings = New-TestSettings -Products @() -Software @('Zabbix')
function Invoke-KevJudge {
    # 収集と同じに: 読めたカタログは、その回の調査の記録として判定に渡す。読み取りが例外を
    # 投げたら、その回の CISA KEV は取得できず。読めない記録は、そのまま渡す。
    param($Previous = (New-CWJudgeState), [Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][string]$RunId)
    try { $read = ConvertFrom-CWKevCatalog -Text $Text }
    catch { return Invoke-TestJudge -Previous $Previous -Settings $kevSettings -RunId $RunId -Failed @('CISAKEV') }
    return Invoke-TestJudge -Previous $Previous -Settings $kevSettings -RunId $RunId -Reads ([ordered]@{ CISAKEV = (New-Read -Id $RunId -Records $read.Records -Unread $read.Unread) })
}
function Get-KevKept($Judged) {
    # 前から載っていた CVE の、掲載日、問題か、観測を読んだ回。
    $now = Get-Judged $Judged.State 'CVE-2026-0030' $kevSettings
    return ([string]$now.KevAdded + '|' + $now.Problem + '|' + $Judged.State.Records['CVE-2026-0030']['Sources']['CISAKEV']['LastChecked'])
}
$one = ConvertTo-CWJson ([ordered]@{ count = 1; vulnerabilities = @([ordered]@{ cveID = 'CVE-2026-0030'; vendorProject = 'Zabbix'; product = 'Frontend'; dateAdded = '2026-12-01'; shortDescription = 'Listed.' }) })
$first = Invoke-KevJudge -Text $one -RunId $day1
$state = Copy-State $first.State
Assert-CWEqual 'Zabbix|1|1|CVE-2026-0030' (Get-StartText $first.Start) '壊れたカタログの前は、KEV に載った Zabbix の記録が1件ある。'
foreach ($broken in @(@('{"count":0}', 'がありません。'), @('{"count":0,"vulnerabilities":null}', 'が null です。'))) {
    Assert-ReadFails { ConvertFrom-CWKevCatalog -Text $broken[0] } ('CISA KEV のカタログ: vulnerabilities ' + $broken[1]) ('一覧の無いカタログは、一覧が原因で失敗する: ' + $broken[0])
    $next = Invoke-KevJudge -Previous $state -Text $broken[0] -RunId $day2
    Assert-CWEqual 0 @($next.Events).Count ('カタログに一覧が無くても、何も終わらない: ' + $broken[0])
    Assert-CWTrue ($null -eq (New-CWRunToast -Events @($next.Events) -Start $next.Start)) ('記録についての Windows 通知も無い: ' + $broken[0])
    Assert-CWEqual ('2026-12-01|True|' + $day1) (Get-KevKept $next) ('前の掲載が、読んだ回のまま保たれる: ' + $broken[0])
}
# 読めない記録があるカタログ: 載っている項目は使うが、載っていないことからは何も決めない。
# 読めなかった項目が、前から載っていた CVE のものかもしれないため。
$partial = '{"count":2,"vulnerabilities":[{"cveID":"CVE-2026-0031","vendorProject":"Zabbix","product":"Server","dateAdded":"2026-12-09","shortDescription":"New."},{"vendorProject":"Zabbix","product":"Frontend","dateAdded":"2026-12-01","shortDescription":"Listed."}]}'
Assert-Unread { ConvertFrom-CWKevCatalog -Text $partial } $null 'CISA KEV の項目: cveID がありません。' 'ID の無い項目は、ID を読めない記録になる。'
$next = Invoke-KevJudge -Previous $state -Text $partial -RunId $day2
Assert-CWEqual 'Became CVE-2026-0031 FirstSeen+Kev' (Get-EventText $next.Events) '読めない記録があっても、新しく載った CVE は届く。前から載っていた CVE は、終わらない。'
Assert-CWEqual ('2026-12-01|True|' + $day1) (Get-KevKept $next) '前の掲載が、読んだ回のまま保たれる（読めない記録があった回）。'
$empty = '{"count":0,"vulnerabilities":[]}'
Assert-CWEqual 0 @((ConvertFrom-CWKevCatalog -Text $empty).Records.Keys).Count '明示した空のカタログは読める。'
$next = Invoke-KevJudge -Previous $state -Text $empty -RunId $day2
Assert-CWEqual 'Ended CVE-2026-0030 Ended+Corrected' (Get-EventText $next.Events) '明示した空のカタログは、KEV だけが載せていたものを終える。'
Assert-CWEqual ($script:CWReasonLabels['Ended'] + '・' + $script:CWReasonLabels['Corrected'] + '  CVE-2026-0030') (Get-Headlines $next.Events) 'Teams のメッセージは、終わったことを示す。'
$lines = Get-CardLines (New-CWEventMessage -Event $next.Events[0] -Zone $tokyo)
Assert-CWEqual ($script:CWReasonLabels['Ended'] + ': CISA KEV の掲載が終わった。関係ありの監視製品が無くなった') $lines[1] '何が終わったかを、1行で示す。'
$toast = New-CWRunToast -Events @($next.Events) -Start $next.Start
Assert-CWTrue ($toast.Title.Contains(' 1件') -and $toast.Lines[0].StartsWith('CVE-2026-0030 ' + $script:CWReasonLabels['Ended'])) 'Windows 通知も、そう示す。'

Confirm-SourceRules 'src\sources\CisaKev.ps1'

Write-Output ('合格 Test-CisaKev（PowerShell ' + $PSVersionTable.PSVersion + '）')
