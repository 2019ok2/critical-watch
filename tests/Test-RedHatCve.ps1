#Requires -Version 5.1
# Red Hat への照会（docs/design.md 7.1）: 1つの CVE の応答が、判定が読む観測になる。
# 形の違う応答は例外を投げる。失敗は、狙った項目で起きたかまで確かめ、ほかの項目が無い
# ことで合格にならないようにする。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'SourceTests.ps1')

Assert-CWEqual 'https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2026-0060.json' (Get-CWRedHatCveUrl -Cve 'CVE-2026-0060') '照会の URL。'
Assert-ReadFails { Get-CWRedHatCveUrl -Cve '../cve' } 'CVE の ID ではありません: ../cve' 'CVE の ID でないものは、URL にしない。'

# 1. 実際の応答と同じ形: 修正版の行と、パッケージの状態の行。
function New-Record {
    return [ordered]@{
        threat_severity = 'Important'; public_date = '2026-12-01T08:00:00Z'
        bugzilla = [ordered]@{ description = 'openssh: a race condition'; id = '2294604'; url = 'https://bugzilla.redhat.com/show_bug.cgi?id=2294604' }
        cvss3 = [ordered]@{ cvss3_base_score = '8.1'; cvss3_scoring_vector = 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H'; status = 'verified' }
        affected_release = @(
            [ordered]@{ product_name = 'Red Hat Enterprise Linux 9'; release_date = '2026-12-03T00:00:00Z'; advisory = 'RHSA-2026:4312'; cpe = 'cpe:/a:redhat:enterprise_linux:9'; package = 'openssh-0:8.7p1-38.el9_4.1' }
            [ordered]@{ product_name = 'Red Hat Enterprise Linux 9'; release_date = '2026-12-03T00:00:00Z'; advisory = 'RHSA-2026:4312'; cpe = 'cpe:/o:redhat:enterprise_linux:9'; package = 'openssh-0:8.7p1-38.el9_4.1' }
            [ordered]@{ product_name = 'Red Hat OpenShift Container Platform 4.14'; release_date = '2026-12-04T00:00:00Z'; advisory = 'RHSA-2026:4479'; cpe = 'cpe:/a:redhat:openshift:4.14::el9' }
        )
        package_state = @(
            [ordered]@{ product_name = 'Red Hat Enterprise Linux 8'; fix_state = 'Not affected'; package_name = 'openssh'; cpe = 'cpe:/o:redhat:enterprise_linux:8' }
            [ordered]@{ product_name = 'Red Hat Enterprise Linux 7'; fix_state = 'Out of support scope'; package_name = 'openssh'; cpe = 'cpe:/o:redhat:rhel_els:7' }
            [ordered]@{ product_name = 'Red Hat Enterprise Linux 10'; fix_state = 'Under investigation'; package_name = 'openssh'; cpe = 'cpe:/o:redhat:enterprise_linux:10' }
            [ordered]@{ product_name = 'Red Hat Ceph Storage 5'; fix_state = 'Will not fix'; package_name = 'openssh'; cpe = 'cpe:/a:redhat:ceph_storage:5' }
        )
        name = 'CVE-2026-0060'; csaw = $false
    }
}
function Read-Record([scriptblock]$Change) {
    $record = New-Record
    & $Change $record
    return ConvertFrom-CWRedHatCve -Text (ConvertTo-CWJson $record) -Cve 'CVE-2026-0060'
}
$read = Read-Record { param($r) }
Assert-CWEqual 'Red Hat Important|Red Hat 3.1 8.1|2026-12-01T08:00:00Z|openssh: a race condition' ($read.Ratings[0].Rater + ' ' + $read.Ratings[0].Level + '|' + (Get-ScoreText $read) + '|' + $read.Published + '|' + $read.Description) '評価、スコア、公開日、説明文。'
Assert-CWEqual 'Red Hat Enterprise Linux 9 [openssh-0:8.7p1-38.el9_4.1、RHSA-2026:4312] Affected|Red Hat OpenShift Container Platform 4.14 [RHSA-2026:4479] Affected|Red Hat Enterprise Linux 8 [openssh] NotAffected|Red Hat Enterprise Linux 7 [openssh、Out of support scope] Affected|Red Hat Enterprise Linux 10 [openssh] UnderInvestigation|Red Hat Ceph Storage 5 [openssh、Will not fix] Affected' (Get-RowText $read) '修正版の行は影響あり。同じ行は1回。状態の語を関係に当て、関係の語そのものでない語は範囲に残す。'
$judged = Get-CWRecordJudgment -Settings $settings -Sources ([ordered]@{ RedHat = [ordered]@{ Content = $read; RowsChecked = $day1 } })
Assert-CWEqual 'False|True|Affected' ([string]$judged.Critical + '|' + $judged.High + '|' + $judged.Relations['RHEL'].Value) 'Important は高。RHEL は、修正版の行で関係あり。'

# 2. 状態の語（7.1 の表）。知らない語はそのまま残し、判定が調査中として扱って警告にする。
foreach ($case in @(@('Affected', 'Affected', 'pkg'), @('Fix deferred', 'Affected', 'pkg、Fix deferred'), @('New', 'UnderInvestigation', 'pkg、New'), @('Not affected', 'NotAffected', 'pkg'), @('Unsupported', 'Unsupported', 'pkg'))) {
    $read = Read-Record { param($r) $r.Remove('affected_release'); $r.package_state = @([ordered]@{ product_name = 'Red Hat Enterprise Linux 9'; fix_state = $case[0]; package_name = 'pkg' }) }
    Assert-CWEqual ('Red Hat Enterprise Linux 9 [' + $case[2] + '] ' + $case[1]) (Get-RowText $read) ('状態の語: ' + $case[0])
}
$judged = Get-CWRecordJudgment -Settings $settings -Sources ([ordered]@{ RedHat = [ordered]@{ Content = $read; RowsChecked = $day1 } })
Assert-CWEqual 'UnderInvestigation|Unsupported' ($judged.Relations['RHEL'].Value + '|' + $judged.Unknown[0].Status) '知らない語は、影響なしにせず、調査中として扱い、警告にする。'

# 3. 省かれた項目と、形の違う応答。
$read = Read-Record { param($r) $r.Remove('affected_release'); $r.Remove('package_state'); $r.Remove('cvss3'); $r.Remove('threat_severity'); $r.Remove('bugzilla'); $r.cvss = [ordered]@{ cvss_base_score = '9.3' } }
Assert-CWTrue ($null -ne $read.Rows -and @($read.Rows).Count -eq 0 -and @($read.Ratings).Count -eq 0) '行の無い応答は、行が無いという事実（記載なしではない）。'
Assert-CWEqual 'Red Hat 2.0 9.3' (Get-ScoreText $read) 'CVSS v2 のスコア。'
$read = Read-Record { param($r) $r.cvss3.Remove('cvss3_scoring_vector') }
Assert-CWEqual 'Red Hat 3 8.1' (Get-ScoreText $read) 'ベクトルが無ければ、版は 3。'
$where = 'Red Hat の CVE-2026-0060'
Assert-ReadFails { Read-Record { param($r) $r.name = 'CVE-2026-0061' } } ($where + ': 照会した CVE と違う記録が返りました: CVE-2026-0061') '別の CVE の記録は失敗にする。'
Assert-ReadFails { Read-Record { param($r) $r.Remove('name') } } ($where + ': name がありません。') 'name の無い応答は失敗にする。'
Assert-ReadFails { ConvertFrom-CWRedHatCve -Text '"{\"message\":\"Not Found\"}"' -Cve 'CVE-2026-0060' } ('JSON のオブジェクトではありません: ' + $where) '記録なしの応答の本文は、記録として読まない。'
Assert-ReadFails { Read-Record { param($r) $r.package_state[0].Remove('fix_state') } } ($where + ': package_state の項目: fix_state がありません。') '状態の無い行は失敗にする。影響ありの行かもしれない。'
Assert-ReadFails { Read-Record { param($r) $r.package_state[0].fix_state = '' } } ($where + ': package_state の項目: fix_state が空です。') '状態が空の行は失敗にする。'
Assert-ReadFails { Read-Record { param($r) $r.affected_release[0].Remove('product_name') } } ($where + ': affected_release の項目: product_name がありません。') '製品名の無い修正版の行は失敗にする。'
Assert-ReadFails { Read-Record { param($r) $r.package_state = 'none' } } ('JSON の一覧ではありません: ' + $where + ': package_state') '一覧でない package_state は失敗にする。'
Assert-ReadFails { Read-Record { param($r) $r.cvss3.cvss3_base_score = 'high' } } ($where + ': cvss3_base_score: CVSS の基本スコアではありません: high') '数でないスコアは失敗にする。'

# 4. 照会で得た観測は、一覧の観測を置き換える。月曜に調査中、火曜に影響ありなら、影響の確定。
$investigating = Read-Record { param($r) $r.threat_severity = 'Critical'; $r.Remove('affected_release'); $r.package_state = @([ordered]@{ product_name = 'Red Hat Enterprise Linux 9'; fix_state = 'Under investigation'; package_name = 'openssh' }) }
$first = Invoke-CWJudge -Previous (New-CWJudgeState) -Observed (New-Observed 'RedHat' ([ordered]@{ 'CVE-2026-0060' = $investigating })) -Settings $settings -RunId $day1
$confirmed = Read-Record { param($r) $r.threat_severity = 'Critical' }
$next = Invoke-CWJudge -Previous (ConvertFrom-CWJson -Text (ConvertTo-CWJson $first.State)) -Observed (New-Observed 'RedHat' ([ordered]@{ 'CVE-2026-0060' = $confirmed })) -Settings $settings -RunId $day2
Assert-CWEqual 'Changed CVE-2026-0060 Confirmed' (Get-EventText $next.Events) '調査中の後に修正版が出たら、影響の確定として知らせる。'

Confirm-SourceRules 'src\sources\RedHatCve.ps1'

Write-Output ('合格 Test-RedHatCve（PowerShell ' + $PSVersionTable.PSVersion + '）')
