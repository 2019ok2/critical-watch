#Requires -Version 5.1
# 判定（docs/design.md 5.1〜5.5）: 監視製品ごとの関係と重大、各回が確定する出来事、監視の開始。
# 収集と同じように回を続け、回と回の間に、状態を JSON で保存して読み直す。期待する結果は、
# 設計の 5.1〜5.5 と、11章の「シナリオのテスト」の表から決める。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'JudgeTests.ps1')

$rhelOnly = New-TestSettings -Products @('RHEL 8')
$three = New-TestSettings
$mixed = New-TestSettings -Products @('RHEL 8') -Software @('nginx')

# 1. 重大と問題（5.1、11章）。初めての収集は、監視の開始を知らせる。その後に取得した、RHEL 8 に
# 影響ありの6件: 9.0・Important、Critical のみ、KEV のみ（評価は Low）、3つすべて、8.9・Important、
# 9.8・Moderate。はじめの4件だけが問題になる。
$begin = Invoke-TestJudge -Settings $rhelOnly -RunId (Get-Day 1)
Assert-CWEqual 'RHEL 8|0|0|' (Get-StartText $begin.Start) '初めての収集は、0件でも、監視の開始を知らせる。'
Assert-CWEqual 'True|CISAKEV,RedHat' ([string]$begin.Start.First + '|' + ($begin.Start.Sources -join ',')) '初めての収集と、監視を始めた取得元が分かる。'
Assert-CWEqual 0 @($begin.Events).Count '初めての収集に、出来事は無い。'
$six = [ordered]@{
    'CVE-2026-1001' = New-RedHat -Score 9.0 -Rating Important
    'CVE-2026-1002' = New-RedHat -Rating Critical
    'CVE-2026-1003' = New-RedHat -Score 3.3 -Rating Low
    'CVE-2026-1004' = New-RedHat -Score 9.8 -Rating Critical
    'CVE-2026-1005' = New-RedHat -Score 8.9 -Rating Important
    'CVE-2026-1006' = New-RedHat -Score 9.8 -Rating Moderate
}
$kev = [ordered]@{ 'CVE-2026-1003' = New-Kev; 'CVE-2026-1004' = New-Kev }
$run = Invoke-Next $begin 2 -With $rhelOnly -Reads @{ RedHat = $six; CISAKEV = $kev }
Assert-CWEqual 'Became CVE-2026-1004 FirstSeen+Kev,Became CVE-2026-1003 FirstSeen+Kev,Became CVE-2026-1001 FirstSeen,Became CVE-2026-1002 FirstSeen' (Get-EventText $run.Events) '6件のうち、はじめの4件が届く。KEV に載ったものが先で、次にスコアの高い順。'
Assert-CWEqual 'なし' (Get-StartText $run.Start) '2回目からは、監視の開始を知らせない。'
Assert-CWEqual 'CVE-2026-1001,CVE-2026-1002,CVE-2026-1003,CVE-2026-1004,CVE-2026-1005,CVE-2026-1006' (Get-Keys $run.State.Records) '問題の4件と、高い2件を、記録に残す。'
Assert-CWEqual ((Get-Day 2) + '_CVE-2026-1004') $run.Events[0].Id '出来事の ID は、判定の実行ID と CVE。'
$judged = Get-Judged $run.State 'CVE-2026-1005' $rhelOnly
Assert-CWEqual 'False|True|False' ([string]$judged.Problem + '|' + $judged.High + '|' + $judged.Critical) '8.9・Important は、問題ではなく、高。'
$judged = Get-Judged $run.State 'CVE-2026-1006' $rhelOnly
Assert-CWEqual 'False|True|False|Moderate|Red Hat' ([string]$judged.Problem + '|' + $judged.High + '|' + $judged.Critical + '|' + $judged.Products['RHEL 8'].Rating + '|' + $judged.Products['RHEL 8'].Rater) '9.8 でも、Red Hat の評価が Moderate なら、重大ではない。高として残す。'
$judged = Get-Judged $run.State 'CVE-2026-1003' $rhelOnly
Assert-CWEqual 'True|False|2026-12-05|Linux Kernel' ([string]$judged.Problem + '|' + $judged.Critical + '|' + $judged.KevAdded + '|' + $judged.KevName) '評価が Low でも、KEV に載っていれば、問題（悪用の確認）。'
# 同じ調査の記録を、もう一度使う回は、何も変えない。
$again = Invoke-Next $run 3 -With $rhelOnly -Reads @{ RedHat = (New-Read -Id (Get-Day 2) -Records $six); CISAKEV = (New-Read -Id (Get-Day 2) -Records $kev) }
Assert-CWEqual '0|0|なし' ([string]@($again.Events).Count + '|' + @($again.Touched).Count + '|' + (Get-StartText $again.Start)) '同じ調査の記録をもう一度使っても、出来事は無く、記録も変わらない。'
# 9.8・Moderate が、後で Important になる: クリティカル化。Red Hat のファイルに無かった記録は、そのまま。
$later = Invoke-Next $run 3 -With $rhelOnly -Reads @{ RedHat = [ordered]@{ 'CVE-2026-1006' = New-RedHat -Score 9.8 -Rating Important } }
Assert-CWEqual 'Became CVE-2026-1006 Critical' (Get-EventText $later.Events) '評価が Important になった回に、クリティカル化として届く。ファイルに無かった記録は、条件から外れない。'
$before = $later.Events[0].Reasons[0].Before
Assert-CWEqual '9.8|Moderate|False' ((Get-Number $before.Scores[0].Score) + '|' + $before.Ratings['Red Hat'] + '|' + $before.Critical) 'クリティカル化に、前の値が付く。'
Assert-CWEqual 'CVE-2026-1006' ($later.Touched -join ',') '変わった記録だけを、書き直す。'
# 評価が変わる前に KEV に載れば、その回に、悪用の確認として届く。
$listed = [ordered]@{ 'CVE-2026-1003' = New-Kev; 'CVE-2026-1004' = New-Kev; 'CVE-2026-1006' = New-Kev -Added '2026-12-09' }
$later = Invoke-Next $run 3 -With $rhelOnly -Reads @{ CISAKEV = $listed }
Assert-CWEqual 'Became CVE-2026-1006 Kev' (Get-EventText $later.Events) '高い記録が KEV に載った回に、届く。'
Assert-CWEqual '2026-12-09|Linux Kernel' ($later.Events[0].Reasons[0].Added + '|' + $later.Events[0].Reasons[0].Listed) 'KEV 追加に、掲載日と、KEV が書いた開発元と製品名が付く。'
# 公開日が、その取得元の前回の取得より後なら、新規。
$fresh = Invoke-Next $run 3 -With $rhelOnly -Reads @{ RedHat = [ordered]@{ 'CVE-2026-1007' = New-RedHat -Score 9.8 -Rating Critical -Published '2026-12-09T05:00:00Z' } }
Assert-CWEqual 'Became CVE-2026-1007 New|2026-12-09T05:00:00Z' ((Get-EventText $fresh.Events) + '|' + $fresh.Events[0].Reasons[0].Published) '前回の取得より後に公開された CVE は、新規。'

# 2. 重大は、その製品の取得元が、その製品について付けた値だけで決まる（5.1、11章）。Red Hat が
# RHEL 8 について 5.0・Moderate とした CVE は、NVD が 9.8 でも、届かず、記録にも残らない。
$begin = Invoke-TestJudge -Settings $mixed -RunId (Get-Day 1)
Assert-CWEqual 'RHEL 8,nginx|0|0|' (Get-StartText $begin.Start) '基本の製品と、個別に入れたソフトの監視を始める。'
$reads = @{
    RedHat = [ordered]@{ 'CVE-2026-1010' = New-RedHat -Score 5.0 -Rating Moderate }
    NVD    = [ordered]@{ 'CVE-2026-1010' = New-Nvd -Score 9.8 -Names @('OpenSSL OpenSSL') }
}
$run = Invoke-Next $begin 2 -With $mixed -Reads $reads
Assert-CWEqual '0|0' ([string]@($run.Events).Count + '|' + $run.State.Records.Count) 'NVD が 9.8 でも、Red Hat が RHEL 8 について 5.0・Moderate なら、届かず、残さない。'
$judged = Get-JudgedSources -Contents ([ordered]@{ RedHat = $reads.RedHat['CVE-2026-1010']; NVD = $reads.NVD['CVE-2026-1010'] }) -With $mixed
Assert-CWEqual 'Affected|False|False|5.0|None' ($judged.Products['RHEL 8'].Value + '|' + $judged.Products['RHEL 8'].Critical + '|' + $judged.High + '|' + (Get-Number $judged.Products['RHEL 8'].MaxScore) + '|' + $judged.Products['nginx'].Value) 'RHEL 8 は関係ありだが、スコアは Red Hat の 5.0。NVD の値は使わない。'
# 逆に、NVD が 5.0 でも、Red Hat が RHEL 8 について Critical なら、問題。
$judged = Get-JudgedSources -Contents ([ordered]@{ RedHat = (New-RedHat -Rating Critical); NVD = (New-Nvd -Score 5.0 -Names @('OpenSSL OpenSSL')) }) -With $mixed
Assert-CWEqual 'True|True' ([string]$judged.Problem + '|' + $judged.Critical) 'Red Hat が RHEL 8 について Critical なら、NVD の値によらず、問題。'
# 行に付いた評価は、その製品の評価として使う。影響なしの行の評価は使わない。
$judged = Get-JudgedSources -Contents ([ordered]@{ RedHat = (New-RedHat -Rating Important -Rows @((New-Row $rhel 'tomcat' -Level Critical))) }) -With $rhelOnly
Assert-CWEqual 'True|Critical' ([string]$judged.Critical + '|' + $judged.Products['RHEL 8'].Rating) '行の評価が Critical なら、CVE の評価が Important でも、RHEL 8 では重大。'
$judged = Get-JudgedSources -Contents ([ordered]@{ RedHat = (New-RedHat -Rating Important -Rows @((New-Row $rhel 'tomcat' -Status NotAffected -Level Critical), (New-Row $rhel 'openssl'))) }) -With $rhelOnly
Assert-CWEqual 'False|Important|Affected' ([string]$judged.Critical + '|' + $judged.Products['RHEL 8'].Rating + '|' + $judged.Products['RHEL 8'].Value) '影響なしの行だけに付いた Critical は、使わない。'
# あるパッケージが影響なしでも、別のパッケージが影響ありなら、関係あり。影響なしの行だけなら、関係なし。
$judged = Get-JudgedSources -Contents ([ordered]@{ RedHat = (New-RedHat -Rating Critical -Rows @((New-Row $rhel 'openssl' -Status NotAffected))); CISAKEV = (New-Kev) }) -With $rhelOnly
Assert-CWEqual 'False|False|NotAffected|0' ([string]$judged.Problem + '|' + $judged.High + '|' + $judged.Products['RHEL 8'].Value + '|' + @($judged.Related).Count) '影響なしの行しか無ければ、Critical で KEV に載っていても、関係ありにならない。'

# 3. 悪用の確認は、KEV が書いた開発元で分けない（5.1）。RHEL 8 に影響ありの2件が KEV に載る。
# 開発元は、Linux と Apple。Apple の1件の RHEL 8 の行は、webkit2gtk3 だけ。もう1件は、KEV に
# 載っていないが、重大で、行は webkit2gtk3 だけ。
$begin = Invoke-TestJudge -Settings $rhelOnly -RunId (Get-Day 1)
$webkit = [ordered]@{
    'CVE-2026-1020' = New-RedHat -Score 7.8 -Rating Important -Items @('kernel')
    'CVE-2026-1021' = New-RedHat -Score 8.8 -Rating Important -Items @('webkit2gtk3')
    'CVE-2026-1022' = New-RedHat -Score 9.8 -Rating Critical -Items @('webkit2gtk3')
}
$kev = [ordered]@{ 'CVE-2026-1020' = New-Kev; 'CVE-2026-1021' = New-Kev -Vendor 'Apple' -Product 'Multiple Products' }
$run = Invoke-Next $begin 2 -With $rhelOnly -Reads @{ RedHat = $webkit; CISAKEV = $kev }
Assert-CWEqual 'Became CVE-2026-1021 FirstSeen+Kev,Became CVE-2026-1020 FirstSeen+Kev,Became CVE-2026-1022 FirstSeen' (Get-EventText $run.Events) 'KEV が書いた開発元が Apple でも、RHEL 8 に影響ありなら届く。'
Assert-CWEqual 'Apple Multiple Products' $run.Events[0].Now.KevName 'KEV が書いた開発元と製品名が分かる。'
# Except に webkit2gtk3 を加える: その行だけに関係していた2件は、出来事にならず、対象でなくなる。
$without = New-TestSettings -Products @(@{ Name = 'RHEL 8'; Except = @('webkit2gtk3') })
$excepted = Invoke-Next $run 3 -With $without
Assert-CWEqual '0|なし|2|2' ([string]@($excepted.Events).Count + '|' + (Get-StartText $excepted.Start) + '|' + $excepted.Dropped + '|' + $excepted.Excluded['RHEL 8']['webkit2gtk3']) 'Except に名前を加えても、条件から外れたとは届かない。外れた件数と、除いた行の数が分かる。'
$judged = Get-Judged $excepted.State 'CVE-2026-1021' $without
Assert-CWEqual 'False|None|2026-12-05' ([string]$judged.Problem + '|' + $judged.Products['RHEL 8'].Value + '|' + $judged.KevAdded) '除いた行だけの CVE は、KEV に載っていても、関係ありにならない。'
$quiet = Invoke-Next $excepted 4 -With $without -Reads @{ RedHat = $webkit; CISAKEV = $kev }
Assert-CWEqual '0|なし|0' ([string]@($quiet.Events).Count + '|' + (Get-StartText $quiet.Start) + '|' + $quiet.Dropped) '除いた後に、同じ内容を受け取り直しても、何も届かない。外れた件数は、変えた回だけに出る。'
# Except から外す: 監視の開始として、1通にまとめて届く。
$back = Invoke-Next $quiet 5 -With $rhelOnly
Assert-CWEqual '|2|1|CVE-2026-1021,CVE-2026-1022' (Get-StartText $back.Start) 'Except から名前を外すと、その行の CVE が、監視の開始として届く。KEV に載ったものが先。'
Assert-CWEqual '0|False|RHEL 8|webkit2gtk3' ([string]@($back.Events).Count + '|' + $back.Start.First + '|' + $back.Start.Excepts[0].Product + '|' + ($back.Start.Excepts[0].Names -join ',')) '外した名前が分かる。出来事にはしない。'
Assert-CWEqual 'RHEL 8: 2/2 [webkit2gtk3 2] +0' (Get-BreakdownText $back.Start) '監視の開始に、行の名前ごとの件数が載る。'
$after = Invoke-Next $back 6 -With $rhelOnly
Assert-CWEqual '0|なし' ([string]@($after.Events).Count + '|' + (Get-StartText $after.Start)) '監視の開始は、1回だけ。'
# はじめから除いていた行の CVE は、記録に残っていない。Except から外した回に、前に書いた Red Hat の
# 調査の記録から、監視の開始として届く。
$begin = Invoke-TestJudge -Settings $without -RunId (Get-Day 1)
$run = Invoke-Next $begin 2 -With $without -Reads @{ RedHat = $webkit }
Assert-CWEqual '0|CVE-2026-1020|2' ([string]@($run.Events).Count + '|' + (Get-Keys $run.State.Records) + '|' + $run.Excluded['RHEL 8']['webkit2gtk3']) '除いた行だけの CVE は、重大でも、届かず、残さない。'
$back = Invoke-Next $run 3 -With $rhelOnly -Reads @{ RedHat = (New-Read -Id (Get-Day 2) -Records $webkit) }
Assert-CWEqual '|1|0|CVE-2026-1022' (Get-StartText $back.Start) '前の調査の記録にある、除いていた行の重大な CVE が、監視の開始として届く。'
Assert-CWEqual 0 @($back.Events).Count 'その回に、出来事は無い。'

# 4. 監視製品のどれにも関係が無い CVE は、9.8 で KEV に載っていても、届かず、残さない（11章）。
$begin = Invoke-TestJudge -Settings $mixed -RunId (Get-Day 1)
$run = Invoke-Next $begin 2 -With $mixed -Reads @{ NVD = [ordered]@{ 'CVE-2026-1025' = New-Nvd -Score 9.8 -Names @('Acme Widget') }; CISAKEV = [ordered]@{ 'CVE-2026-1025' = New-Kev -Vendor 'Acme' -Product 'Widget' } }
Assert-CWEqual '0|0' ([string]@($run.Events).Count + '|' + $run.State.Records.Count) '関係の無い CVE は、届かず、残さない。'

# 5. 9.8 → 5.0 → 9.8（11章）と、高い記録のクリティカル化。
$begin = Invoke-TestJudge -Settings $rhelOnly -RunId (Get-Day 1)
$run = Invoke-Next $begin 2 -With $rhelOnly -Reads @{ RedHat = [ordered]@{ 'CVE-2026-1030' = New-RedHat -Score 9.8 -Rating Important; 'CVE-2026-1031' = New-RedHat -Score 7.5 -Rating Important } }
Assert-CWEqual 'Became CVE-2026-1030 FirstSeen|CVE-2026-1030,CVE-2026-1031' ((Get-EventText $run.Events) + '|' + (Get-Keys $run.State.Records)) '9.8 は届く。7.5 は、高い記録として残すだけ。'
$run = Invoke-Next $run 3 -With $rhelOnly -Reads @{ RedHat = [ordered]@{ 'CVE-2026-1030' = New-RedHat -Score 5.0 -Rating Important; 'CVE-2026-1031' = New-RedHat -Score 9.8 -Rating Important } }
Assert-CWEqual 'Became CVE-2026-1031 Critical,Ended CVE-2026-1030 Ended' (Get-EventText $run.Events) '5.0 になった CVE は条件から外れ、7.5 から 9.8 になった CVE はクリティカル化。'
Assert-CWEqual '7.5|9.8' ((Get-Number $run.Events[0].Reasons[0].Before.Scores[0].Score) + '|' + (Get-Number $run.Events[1].Reasons[0].Before.Scores[0].Score)) 'どちらにも、前の値が付く。'
Assert-CWTrue (Test-CWKey $run.State.Records 'CVE-2026-1030') '条件から外れた記録も、追い続ける。'
$run = Invoke-Next $run 4 -With $rhelOnly -Reads @{ RedHat = [ordered]@{ 'CVE-2026-1030' = New-RedHat -Score 9.8 -Rating Important } }
Assert-CWEqual 'Became CVE-2026-1030 Critical|5.0' ((Get-EventText $run.Events) + '|' + (Get-Number $run.Events[0].Reasons[0].Before.Scores[0].Score)) 'もう一度 9.8 になれば、前の値（5.0）付きのクリティカル化。'
# 取得に失敗した回と、同じ内容を受け取り直した回は、何も届かない。
$run = Invoke-Next $run 5 -With $rhelOnly -Failed @('RedHat', 'CISAKEV')
Assert-CWEqual ('0|なし|' + (Get-Day 4) + '|' + (Get-Day 4)) ([string]@($run.Events).Count + '|' + (Get-StartText $run.Start) + '|' + $run.State.Completed['RedHat'] + '|' + $run.State.Completed['CISAKEV']) '取得に失敗しても、条件から外れない。最後まで取れた回は、前のまま。'
$run = Invoke-Next $run 6 -With $rhelOnly -Reads @{ RedHat = [ordered]@{ 'CVE-2026-1030' = New-RedHat -Score 9.8 -Rating Important }; CISAKEV = [ordered]@{} }
Assert-CWEqual '0|なし' ([string]@($run.Events).Count + '|' + (Get-StartText $run.Start)) '失敗の後に、同じ内容を受け取っても、出来事も、監視の開始も無い。'

# 6. 製品が増える（5.3、11章）。MySQL で重大な CVE が、後で、RHEL 8 にも影響ありと分かる
# （Red Hat のスコアは 5.0）。高として残していた CVE が、「7.5・MySQL」から「9.8・MySQL と RHEL 8」になる。
$begin = Invoke-TestJudge -Settings $three -RunId (Get-Day 1)
Assert-CWEqual 'RHEL 8,Amazon Linux 2023,MySQL|0|0|' (Get-StartText $begin.Start) '基本の製品3つの監視を始める。'
$run = Invoke-Next $begin 2 -With $three -Reads @{ OracleMySQL = [ordered]@{ 'CVE-2026-1040' = New-Oracle -Score 9.8; 'CVE-2026-1041' = New-Oracle -Score 7.5 } }
Assert-CWEqual 'Became CVE-2026-1040 FirstSeen' (Get-EventText $run.Events) 'MySQL で重大な CVE が届く。'
$run = Invoke-Next $run 3 -With $three -Reads @{
    RedHat      = [ordered]@{ 'CVE-2026-1040' = New-RedHat -Score 5.0 -Rating Moderate -Items @('mysql:8.0'); 'CVE-2026-1041' = New-RedHat -Score 5.0 -Rating Moderate -Items @('mysql:8.0') }
    OracleMySQL = [ordered]@{ 'CVE-2026-1040' = New-Oracle -Score 9.8; 'CVE-2026-1041' = New-Oracle -Score 9.8 }
}
Assert-CWEqual 'Changed CVE-2026-1040 Target,Became CVE-2026-1041 Critical+Target' (Get-EventText $run.Events) '「対象製品に RHEL 8 が加わった」が1回届く。高い記録は、クリティカル化と、対象に該当の、1件の出来事になる。'
$now = $run.Events[0].Now
Assert-CWEqual 'RHEL 8|RHEL 8,MySQL|5.0|9.8|Moderate' (($run.Events[0].Reasons[0].Products -join ',') + '|' + ($now.Related -join ',') + '|' + (Get-Number $now.Products['RHEL 8'].MaxScore) + '|' + (Get-Number $now.Products['MySQL'].MaxScore) + '|' + $now.Products['RHEL 8'].Rating) 'RHEL 8 の行には、Red Hat の値（5.0）が出る。'
Assert-CWEqual '7.5' (Get-Number $run.Events[1].Reasons[0].Before.Scores[0].Score) 'クリティカル化に、前の値（7.5）が付く。'
# 次の回に Red Hat を取得できず、その次に同じ内容で取得できる: 関係ありは保たれ、出来事は無い。
$run = Invoke-Next $run 4 -With $three -Failed @('RedHat')
Assert-CWEqual '0|RHEL 8,MySQL' ([string]@($run.Events).Count + '|' + ((Get-Judged $run.State 'CVE-2026-1040' $three).Related -join ',')) 'Red Hat を取得できなくても、関係ありは保たれる。'
$run = Invoke-Next $run 5 -With $three -Reads @{ RedHat = [ordered]@{ 'CVE-2026-1040' = New-RedHat -Score 5.0 -Rating Moderate -Items @('mysql:8.0'); 'CVE-2026-1041' = New-RedHat -Score 5.0 -Rating Moderate -Items @('mysql:8.0') } }
Assert-CWEqual '0|なし' ([string]@($run.Events).Count + '|' + (Get-StartText $run.Start)) '同じ内容で取得できた回に、「対象製品に RHEL 8 が加わった」は、重ねて届かない。'

# 7. 調査中から影響の確定へ（5.3、6章、11章）。確認済みは、未確認に戻る。
$begin = Invoke-TestJudge -Settings $rhelOnly -RunId (Get-Day 1)
$run = Invoke-Next $begin 2 -With $rhelOnly -Reads @{ RedHat = [ordered]@{ 'CVE-2026-1050' = New-RedHat -Rating Critical -Status UnderInvestigation } }
Assert-CWEqual 'Became CVE-2026-1050 FirstSeen|UnderInvestigation' ((Get-EventText $run.Events) + '|' + $run.Events[0].Now.Products['RHEL 8'].Value) '調査中でも、関係ありとして届く。'
$done = @{ 'CVE-2026-1050' = 'Done' }
$run = Invoke-Next $run 3 -With $rhelOnly -Reviews $done -Reads @{ RedHat = [ordered]@{ 'CVE-2026-1050' = New-RedHat -Rating Critical } }
Assert-CWEqual 'Changed CVE-2026-1050 Confirmed|RHEL 8|Done' ((Get-EventText $run.Events) + '|' + ($run.Events[0].Reasons[0].Products -join ',') + '|' + $run.Events[0].ReviewWas) '影響が確定した回に1回届き、確認済みは未確認に戻る。'
$run = Invoke-Next $run 4 -With $rhelOnly -Reviews $done -Reads @{ RedHat = [ordered]@{ 'CVE-2026-1050' = New-RedHat -Rating Critical -Items @('openssl', 'openssl-libs') } }
Assert-CWEqual 0 @($run.Events).Count '同じ製品の別のパッケージで影響が確定しても、重ねて知らせない。'
# 確認済みの CVE が KEV に載る: KEV 追加として届き、未確認に戻る。
$run = Invoke-Next $run 5 -With $rhelOnly -Reviews $done -Reads @{ CISAKEV = [ordered]@{ 'CVE-2026-1050' = New-Kev -Vendor 'OpenSSL' -Product 'OpenSSL' -Added '2026-12-12' } }
Assert-CWEqual 'Changed CVE-2026-1050 Kev|Done|2026-12-12' ((Get-EventText $run.Events) + '|' + $run.Events[0].ReviewWas + '|' + $run.Events[0].Now.KevAdded) '確認済みの CVE が KEV に載ると、KEV 追加として届き、未確認に戻る。'
# CVSS が重大のまま、KEV の掲載が終わる: 出来事は無く、記録に残る。
$run = Invoke-Next $run 6 -With $rhelOnly -Reviews $done -Reads @{ CISAKEV = [ordered]@{} }
Assert-CWEqual '0|True|False' ([string]@($run.Events).Count + '|' + (Get-Judged $run.State 'CVE-2026-1050' $rhelOnly).Problem + '|' + (Test-CWKey $run.State.Records['CVE-2026-1050']['Sources'] 'CISAKEV')) '重大のまま KEV の掲載が終わっても、出来事は無い。'
# Red Hat が、その製品の行をすべて影響なしにする: 製品との関係の訂正。確認済みは、そのまま。
$run = Invoke-Next $run 7 -With $rhelOnly -Reviews $done -Reads @{ RedHat = (New-Read -Id (Get-Day 7) -Records ([ordered]@{}) -Cleared @('CVE-2026-1050')) }
Assert-CWEqual 'Ended CVE-2026-1050 Ended+Corrected|RHEL 8|True|NotAffected' ((Get-EventText $run.Events) + '|' + ($run.Events[0].Reasons[1].Products -join ',') + '|' + ($null -eq $run.Events[0].ReviewWas) + '|' + $run.Events[0].Now.Products['RHEL 8'].Value) '行がすべて影響なしになれば、条件から外れる。確認状態は変えない。'

# 8. スコアの変化の範囲（5.4）。基準値は、出来事が最後に確定したときの値。
function Get-ScoreRuns {
    # RHEL 8 の CVE の Red Hat の観測を、Steps の順に変えたとき、回ごとに確定する出来事と変化。
    param([Parameter(Mandatory = $true)]$With, [Parameter(Mandatory = $true)][object[]]$Steps)
    $run = Invoke-TestJudge -Settings $With -RunId (Get-Day 1)
    $texts = [Collections.Generic.List[string]]::new()
    $day = 1
    foreach ($step in $Steps) {
        $day++
        $run = Invoke-Next $run $day -With $With -Reads @{ RedHat = [ordered]@{ 'CVE-2026-1060' = $step } }
        $text = Get-EventText $run.Events
        $changes = Get-ChangeText $run.Events
        if ($changes) { $text += ' [' + $changes + ']' }
        if (-not $text) { $text = 'なし' }
        $texts.Add($text)
    }
    return ($texts.ToArray() -join ' / ')
}
$became = 'Became CVE-2026-1060 FirstSeen'
$changed = 'Changed CVE-2026-1060 Score'
Assert-CWEqual ($became + ' / ' + $changed + ' [RHEL 8: Red Hat 3.1 9.1→9.3] / なし') (Get-ScoreRuns $rhelOnly @((New-RedHat -Score 9.1 -Rating Critical), (New-RedHat -Score 9.3 -Rating Critical), (New-RedHat -Score 9.3 -Rating Critical))) '既定では、少しでも変われば届く。同じ値の回には届かない。'
$wide = New-TestSettings -Products @('RHEL 8') -ScoreChange @{ MinimumDifference = 0.5 }
Assert-CWEqual ($became + ' / なし / ' + $changed + ' [RHEL 8: Red Hat 3.1 9.1→9.6]') (Get-ScoreRuns $wide @((New-RedHat -Score 9.1 -Rating Critical), (New-RedHat -Score 9.3 -Rating Critical), (New-RedHat -Score 9.6 -Rating Critical))) '差の下限に届かない変化は、基準値を変えない。積み重なって届いた回に、基準値からの変化として届く。'
$upOnly = New-TestSettings -Products @('RHEL 8') -ScoreChange @{ Direction = 'Up' }
Assert-CWEqual ($became + ' / なし / ' + $changed + ' [RHEL 8: Red Hat 3.1 9.5→9.6]') (Get-ScoreRuns $upOnly @((New-RedHat -Score 9.5 -Rating Critical), (New-RedHat -Score 9.1 -Rating Critical), (New-RedHat -Score 9.6 -Rating Critical))) '「上がったときだけ」では、下がった回には届かない。'
$silent = New-TestSettings -Products @('RHEL 8') -ScoreChange @{ Notify = $false }
Assert-CWEqual ($became + ' / なし') (Get-ScoreRuns $silent @((New-RedHat -Score 9.1 -Rating Critical), (New-RedHat -Score 9.9 -Rating Critical))) 'スコアの変化を通知しない設定では、届かない。'
# 公開元の深刻度は、段階の上下で判断する。
Assert-CWEqual ($became + ' / ' + $changed + ' [RHEL 8: Red Hat Critical→Important]') (Get-ScoreRuns $rhelOnly @((New-RedHat -Score 9.5 -Rating Critical), (New-RedHat -Score 9.5 -Rating Important))) '重大のまま、評価が下がれば、スコアの変化として届く。'
Assert-CWEqual ($became + ' / なし') (Get-ScoreRuns $upOnly @((New-RedHat -Score 9.5 -Rating Critical), (New-RedHat -Score 9.5 -Rating Important))) '「上がったときだけ」では、評価が下がっても届かない。'
# 採点の追加と、採点の取り下げ。記載の無かった回は、前の値を保つ。
$two = New-RedHat -Score 9.1 -Rating Critical
$two.Scores = @((New-Score 'Red Hat' '3.1' 9.1), (New-Score 'Red Hat' '4.0' 9.2))
Assert-CWEqual ($became + ' / ' + $changed + ' [RHEL 8: Red Hat 4.0 なし→9.2]') (Get-ScoreRuns $rhelOnly @((New-RedHat -Score 9.1 -Rating Critical), $two)) '採点が加われば届く。'
$noNew = New-TestSettings -Products @('RHEL 8') -ScoreChange @{ NotifyNewScorer = $false }
Assert-CWEqual ($became + ' / なし') (Get-ScoreRuns $noNew @((New-RedHat -Score 9.1 -Rating Critical), $two)) '採点の追加を通知しない設定では、届かない。'
$withdrawn = New-RedHat -Rating Critical
$unstated = New-RedHat -Rating Critical
$unstated.Scores = $null
Assert-CWEqual ($became + ' / ' + $changed + ' [RHEL 8: Red Hat 3.1 9.1→なし]') (Get-ScoreRuns $rhelOnly @((New-RedHat -Score 9.1 -Rating Critical), $withdrawn)) '採点の取り下げは、下がったものとして届く。'
Assert-CWEqual ($became + ' / なし') (Get-ScoreRuns $upOnly @((New-RedHat -Score 9.1 -Rating Critical), $withdrawn)) '「上がったときだけ」では、採点の取り下げは届かない。'
Assert-CWEqual ($became + ' / なし') (Get-ScoreRuns $rhelOnly @((New-RedHat -Score 9.1 -Rating Critical), $unstated)) 'スコアの記載が無かった回は、前の値を保つ。'

# 9. NVD の取り下げ（5.3）。NVD の根拠だけに適用する。
$begin = Invoke-TestJudge -Settings $mixed -RunId (Get-Day 1)
$nvd = [ordered]@{ 'CVE-2026-1070' = New-Nvd -Score 9.8 -Names @('F5 NGINX') -Published '2026-12-08T12:00:00'; 'CVE-2026-1071' = New-Nvd -Score 9.8 -Names @('F5 NGINX') }
$kev = [ordered]@{ 'CVE-2026-1071' = New-Kev -Vendor 'F5' -Product 'NGINX' }
$run = Invoke-Next $begin 2 -With $mixed -Reads @{ NVD = $nvd; CISAKEV = $kev }
Assert-CWEqual 'Became CVE-2026-1071 FirstSeen+Kev,Became CVE-2026-1070 New' (Get-EventText $run.Events) 'nginx の重大な CVE が届く。オフセットの無い公開日は、UTC として比べる。'
$rejected = New-Obs -Scorer 'NVD' -Rejected -Description 'Rejected reason: not a security issue.'
$run = Invoke-Next $run 3 -With $mixed -Reads @{ NVD = [ordered]@{ 'CVE-2026-1070' = $rejected; 'CVE-2026-1071' = $rejected } }
Assert-CWEqual 'Changed CVE-2026-1071 Score,Ended CVE-2026-1070 Ended+Corrected' (Get-EventText $run.Events) 'NVD が取り下げた CVE は、NVD だけが根拠なら、条件から外れる。KEV の根拠が残れば、通知の対象を保つ。'
Assert-CWEqual 'nginx: NVD 3.1 9.8→なし|True|nginx|CISAKEV' ((Get-ChangeText $run.Events) + '|' + $run.Events[0].Now.Problem + '|' + ($run.Events[0].Now.Related -join ',') + '|' + ($run.Events[0].Now.Products['nginx'].Sources -join ',')) '残った方は、NVD の採点が無くなったことが分かる。根拠は KEV。'

# 10. Red Hat のファイルで、値が下がる、行がすべて影響なしになる、ファイルから消える（5.3、11章）。
$begin = Invoke-TestJudge -Settings $rhelOnly -RunId (Get-Day 1)
$criticals = [ordered]@{ 'CVE-2026-1080' = New-RedHat -Score 9.8 -Rating Critical; 'CVE-2026-1081' = New-RedHat -Score 9.8 -Rating Critical; 'CVE-2026-1082' = New-RedHat -Score 9.8 -Rating Critical }
$run = Invoke-Next $begin 2 -With $rhelOnly -Reads @{ RedHat = $criticals }
Assert-CWEqual 3 @($run.Events).Count '重大な3件が届く。'
$lower = [ordered]@{ 'CVE-2026-1080' = New-RedHat -Score 6.5 -Rating Moderate }
# 読めない記録があった調査では、記録に無いことからは、何も決めない。
$partial = Invoke-Next $run 3 -With $rhelOnly -Reads @{ RedHat = (New-Read -Id (Get-Day 3) -Records $lower -Cleared @('CVE-2026-1081') -Unread @((New-CWUnread 'CVE-2026-1099' '読めない'))) }
Assert-CWEqual 'Ended CVE-2026-1080 Ended' (Get-EventText $partial.Events) '読めない記録があった回は、影響なしだけの一覧を使わない。読めた記録の格下げは使う。'
$next = Invoke-Next $run 3 -With $rhelOnly -Reads @{ RedHat = (New-Read -Id (Get-Day 3) -Records $lower -Cleared @('CVE-2026-1081')) }
Assert-CWEqual 'Ended CVE-2026-1080 Ended,Ended CVE-2026-1081 Ended+Corrected' (Get-EventText $next.Events) '値が下がった CVE と、行がすべて影響なしになった CVE が、条件から外れる。ファイルから消えた CVE は、外れない。'
Assert-CWEqual '9.8|Critical|True|True' ((Get-Number $next.Events[0].Reasons[0].Before.Scores[0].Score) + '|' + $next.Events[0].Reasons[0].Before.Ratings['Red Hat'] + '|' + (Get-Judged $next.State 'CVE-2026-1082' $rhelOnly).Problem + '|' + $next.State.Records['CVE-2026-1081']['Sources']['RedHat']['Cleared']) '条件から外れた出来事に、前の値が付く。消えた CVE は、最後に根拠を得た値を保つ。'
# 影響なしになった CVE が、もう一度、影響ありになる。
$next = Invoke-Next $next 4 -With $rhelOnly -Reads @{ RedHat = [ordered]@{ 'CVE-2026-1081' = New-RedHat -Score 9.8 -Rating Critical } }
Assert-CWEqual 'Became CVE-2026-1081 Critical+Target' (Get-EventText $next.Events) 'もう一度、影響ありになれば、問題になった出来事として届く。'

# 11. 監視製品を加える、外す（5.5、11章）。
$begin = Invoke-TestJudge -Settings $rhelOnly -RunId (Get-Day 1)
$run = Invoke-Next $begin 2 -With $rhelOnly -Reads @{ RedHat = [ordered]@{ 'CVE-2026-1090' = New-RedHat -Score 9.8 -Rating Critical -Items @('kernel') } }
$withMysql = New-TestSettings -Products @('RHEL 8', 'MySQL')
$oracle = [ordered]@{ 'CVE-2026-1091' = New-Oracle -Score 9.8; 'CVE-2026-1092' = New-Oracle -Score 7.5; 'CVE-2026-1093' = New-Oracle -Score 9.1 -Names @('MySQL Server', 'MySQL Cluster') }
$added = Invoke-Next $run 3 -With $withMysql -Reads @{ OracleMySQL = $oracle; CISAKEV = [ordered]@{ 'CVE-2026-1090' = New-Kev } }
Assert-CWEqual 'MySQL|2|0|CVE-2026-1091,CVE-2026-1093' (Get-StartText $added.Start) '加えた製品で、既に問題のものが、監視の開始の1通にまとまる。高い記録は数えない。'
Assert-CWEqual 'False|OracleMySQL|MySQL: 2/2 [MySQL Server 2, MySQL Cluster 1] +0' ([string]$added.Start.First + '|' + ($added.Start.Sources -join ',') + '|' + (Get-BreakdownText $added.Start)) '監視の開始に、始めた取得元と、行の名前ごとの件数が載る。'
Assert-CWEqual 'Changed CVE-2026-1090 Kev' (Get-EventText $added.Events) '同じ回に、前から監視している製品の CVE が KEV に載れば、1件の通知として、別に届く。'
Assert-CWEqual 'CVE-2026-1090,CVE-2026-1091,CVE-2026-1092,CVE-2026-1093' (Get-Keys $added.State.Records) '加えた製品の、問題の記録と高い記録を残す。'
# 外す: 条件から外れたとは届かない。その製品だけに関係していた案件は、対象でなくなる。
$removed = Invoke-Next $added 4 -With $rhelOnly
Assert-CWEqual '0|なし|2|False' ([string]@($removed.Events).Count + '|' + (Get-StartText $removed.Start) + '|' + $removed.Dropped + '|' + (Test-CWKey $removed.State.Completed 'OracleMySQL')) '製品を外しても、条件から外れたとは届かない。外れた件数が分かる。'
Assert-CWEqual 'False|0' ([string](Get-Judged $removed.State 'CVE-2026-1091' $rhelOnly).Problem + '|' + @((Get-Judged $removed.State 'CVE-2026-1091' $rhelOnly).Related).Count) '外した製品だけに関係していた案件は、通知の対象でない。'
# どの監視製品も使わなくなった取得元は、また使い始めたときに、もう一度監視を始める。
$again = Invoke-Next $removed 5 -With $withMysql -Reads @{ OracleMySQL = $oracle }
Assert-CWEqual 'MySQL|2|0|CVE-2026-1091,CVE-2026-1093' (Get-StartText $again.Start) 'また加えたときは、もう一度、監視の開始が届く。'
Assert-CWEqual 0 @($again.Events).Count 'その回に、出来事は無い。'

# 12. 個別に入れたソフトを加える（5.5、11章）。NVD で当たった数と、当たった製品名が分かる。
$begin = Invoke-TestJudge -Settings $rhelOnly -RunId (Get-Day 1)
$nvd = [ordered]@{
    'CVE-2026-1100' = New-Nvd -Score 9.8 -Names @('F5 NGINX Plus')
    'CVE-2026-1101' = New-Obs -Score 9.8 -Scorer 'NVD' -Rows @((New-Row 'cpe:2.3:a:nginxui:nginx_ui:*:*:*:*:*:*:*:*' 'nginx_ui' -Scope '2.0.0 より前'))
    'CVE-2026-1102' = New-Nvd -Score 5.3 -Names @('F5 NGINX Open Source')
    'CVE-2026-1103' = New-Nvd -Score 9.8 -Names @('Acme Widget')
    'CVE-2026-1104' = New-Obs -Score 9.1 -Scorer 'NVD' -Rows $null -Description 'A flaw in the NGINX ingress controller.'
}
$added = Invoke-Next $begin 2 -With $mixed -Reads @{ NVD = $nvd }
Assert-CWEqual 'nginx|3|0|CVE-2026-1100,CVE-2026-1101,CVE-2026-1104' (Get-StartText $added.Start) '加えたソフトで、既に問題のものが、監視の開始として届く。'
Assert-CWEqual ('nginx: 4/3 [NGINX Open Source 1, NGINX Plus 1, nginx_ui 1, ' + $script:CWDescriptionRowName + ' 1] +0|NVD') ((Get-BreakdownText $added.Start) + '|' + ($added.Start.Sources -join ',')) 'NVD で当たった CVE の数（問題でないものを含む）と、当たった製品名が分かる。'
Assert-CWEqual 'CVE-2026-1100,CVE-2026-1101,CVE-2026-1104' (Get-Keys $added.State.Records) '問題の記録だけを残す。5.3 の CVE と、名前に当たらない CVE は残さない。'
# 名前の似た別の製品は、Except に書いて除ける。
$noUi = New-TestSettings -Products @('RHEL 8') -Software @(@{ Name = 'nginx'; Except = @('nginx-ui') })
$added = Invoke-Next $begin 2 -With $noUi -Reads @{ NVD = $nvd }
Assert-CWEqual 'nginx|2|0|CVE-2026-1100,CVE-2026-1104|1' ((Get-StartText $added.Start) + '|' + $added.Excluded['nginx']['nginx ui']) 'Except に書いた名前の製品は、除かれる。'
Assert-CWEqual ('nginx: 3/2 [NGINX Open Source 1, NGINX Plus 1, ' + $script:CWDescriptionRowName + ' 1] +0') (Get-BreakdownText $added.Start) '内訳からも、除かれる。'
# 取得元に無い名前（書き間違い）は、0件と分かる。
$typo = New-TestSettings -Products @('RHEL 8') -Software @('ngnix')
$added = Invoke-Next $begin 2 -With $typo -Reads @{ NVD = $nvd }
Assert-CWEqual 'ngnix|0|0||ngnix: 0/0 [] +0' ((Get-StartText $added.Start) + '|' + (Get-BreakdownText $added.Start)) '当たるものが無い名前は、0件として、監視の開始に載る。'
# ソフトを加えた回に NVD を取得できない: KEV で監視を始め、NVD を取れた回に、もう一度始める。
$added = Invoke-Next $begin 2 -With $mixed -Failed @('NVD') -Reads @{ CISAKEV = [ordered]@{ 'CVE-2026-1105' = New-Kev -Vendor 'F5' -Product 'NGINX Plus' } }
Assert-CWEqual 'nginx|1|1|CVE-2026-1105|False' ((Get-StartText $added.Start) + '|' + (Test-CWKey $added.State.Since 'nginx')) 'NVD を取得できなくても、KEV に載った CVE は、監視の開始として届く。'
$added = Invoke-Next $added 3 -With $mixed -Reads @{ NVD = $nvd }
Assert-CWEqual 'nginx|3|0|CVE-2026-1100,CVE-2026-1101,CVE-2026-1104|NVD|2026-08-10T01:00:00.000Z' ((Get-StartText $added.Start) + '|' + ($added.Start.Sources -join ',') + '|' + $added.State.Since['nginx']) 'NVD を初めて最後まで取れた回に、もう一度、監視の開始が届く。先に届いた KEV の1件は、重ねない。'

# 13. 取得元の失敗と、初めて最後まで取れた回（5.3、5.5、11章）。
# 月曜に KEV に2件載る。1件は、前の Red Hat の読み取りに、RHEL 8 に影響ありとしてある。もう1件は、
# Red Hat のファイルに無い。月曜は Red Hat を取得できず、火曜に、2件目が RHEL 8 に影響ありと分かる。
$begin = Invoke-TestJudge -Settings $rhelOnly -RunId (Get-Day 1)
$redhat = [ordered]@{ 'CVE-2026-1110' = New-RedHat -Score 7.8 -Rating Important -Items @('kernel') }
$run = Invoke-Next $begin 2 -With $rhelOnly -Reads @{ RedHat = $redhat }
$kev = [ordered]@{ 'CVE-2026-1110' = New-Kev; 'CVE-2026-1111' = New-Kev -Added '2026-12-10' }
$monday = Invoke-Next $run 3 -With $rhelOnly -Failed @('RedHat') -Reads @{ CISAKEV = $kev }
Assert-CWEqual 'Became CVE-2026-1110 Kev|CVE-2026-1110' ((Get-EventText $monday.Events) + '|' + (Get-Keys $monday.State.Records)) 'Red Hat を取得できない日も、前の読み取りに影響ありとある CVE は、KEV 追加として届く。Red Hat のファイルに無い CVE は、届かず、残さない。'
$tuesday = Invoke-Next $monday 4 -With $rhelOnly -Reads @{ RedHat = [ordered]@{ 'CVE-2026-1111' = New-RedHat -Score 5.5 -Rating Moderate -Items @('kernel') }; CISAKEV = (New-Read -Id (Get-Day 3) -Records $kev) }
Assert-CWEqual 'Became CVE-2026-1111 FirstSeen+Kev|2026-12-10' ((Get-EventText $tuesday.Events) + '|' + $tuesday.Events[0].Reasons[1].Added) 'Red Hat を取得できた回に、2件目が、KEV の掲載日付きで届く。'
$wednesday = Invoke-Next $tuesday 5 -With $rhelOnly -Reads @{ CISAKEV = (New-Read -Id (Get-Day 3) -Records $kev) }
Assert-CWEqual '0|0' ([string]@($wednesday.Events).Count + '|' + @($wednesday.Touched).Count) '変化の無い回は、何も届かない。'
# 初めての収集で、どの取得元も取得できない: まだ何も監視していない。監視の開始は知らせない。
$none = Invoke-TestJudge -Settings $rhelOnly -RunId (Get-Day 1) -Failed @('RedHat', 'CISAKEV')
Assert-CWEqual 'なし|0' ((Get-StartText $none.Start) + '|' + $none.State.Completed.Count) 'どの取得元も最後まで取れなかった回は、監視の開始を知らせない。'
$first = Invoke-Next $none 2 -With $rhelOnly -Reads @{ RedHat = $redhat }
Assert-CWEqual 'RHEL 8|0|0||True' ((Get-StartText $first.Start) + '|' + $first.Start.First) '初めて最後まで取れた回が、初めての収集になる。'
# 初めての収集で Red Hat だけ取得できない: 監視の開始が2通になる。
$kevOnly = Invoke-TestJudge -Settings $rhelOnly -RunId (Get-Day 1) -Failed @('RedHat') -Reads @{ CISAKEV = $kev }
Assert-CWEqual 'RHEL 8|0|0||True|CISAKEV' ((Get-StartText $kevOnly.Start) + '|' + $kevOnly.Start.First + '|' + ($kevOnly.Start.Sources -join ',')) 'Red Hat を取得できなくても、取れた取得元で監視を始める。'
$both = Invoke-Next $kevOnly 2 -With $rhelOnly -Reads @{
    RedHat  = [ordered]@{ 'CVE-2026-1110' = New-RedHat -Score 7.8 -Rating Important -Items @('kernel'); 'CVE-2026-1112' = New-RedHat -Score 9.8 -Rating Critical }
    CISAKEV = (New-Read -Id (Get-Day 1) -Records $kev)
}
Assert-CWEqual 'RHEL 8|2|1|CVE-2026-1110,CVE-2026-1112|False|RedHat' ((Get-StartText $both.Start) + '|' + $both.Start.First + '|' + ($both.Start.Sources -join ',')) 'Red Hat を初めて最後まで取れた回に、2通目の監視の開始が届く。'
Assert-CWEqual 0 @($both.Events).Count '監視を始めた回に、その範囲で初めて確かめた内容は、出来事にしない。'

# 14. 判定の知らない状態名（5.2、11章）。元の値を残し、調査中として扱い、警告にする。
$begin = Invoke-TestJudge -Settings $rhelOnly -RunId (Get-Day 1)
$run = Invoke-Next $begin 2 -With $rhelOnly -Reads @{ RedHat = [ordered]@{ 'CVE-2026-1120' = New-RedHat -Rating Critical -Status 'Fix deferred' } }
$warning = $run.Warnings[0]
Assert-CWEqual 'Became CVE-2026-1120 FirstSeen|UnderInvestigation|Fix deferred' ((Get-EventText $run.Events) + '|' + $run.Events[0].Now.Products['RHEL 8'].Value + '|' + $run.Events[0].Now.Products['RHEL 8'].Rows[0].Status) '知らない状態名の行は、影響なしにせず、調査中として扱う。元の値を残す。'
Assert-CWEqual '1|CVE-2026-1120|RedHat|RHEL 8|Red Hat Enterprise Linux 8|Fix deferred' ([string]@($run.Warnings).Count + '|' + $warning.Key + '|' + $warning.Source + '|' + $warning.Product + '|' + $warning.Row + '|' + $warning.Status) '知らない状態名は、警告として分かる。'

# 15. KEV の掲載の終わり（5.3）。KEV だけが条件だった CVE は、条件から外れる。
$begin = Invoke-TestJudge -Settings $rhelOnly -RunId (Get-Day 1)
$run = Invoke-Next $begin 2 -With $rhelOnly -Reads @{ RedHat = [ordered]@{ 'CVE-2026-1125' = New-RedHat -Score 3.3 -Rating Low }; CISAKEV = [ordered]@{ 'CVE-2026-1125' = New-Kev } }
Assert-CWEqual 'Became CVE-2026-1125 FirstSeen+Kev' (Get-EventText $run.Events) 'KEV だけが条件の CVE が届く。'
$partial = Invoke-Next $run 3 -With $rhelOnly -Reads @{ CISAKEV = (New-Read -Id (Get-Day 3) -Records ([ordered]@{}) -Unread @((New-CWUnread $null '読めない'))) }
Assert-CWEqual 0 @($partial.Events).Count '読めない記録があった KEV の一覧に載っていなくても、掲載の終わりにはしない。'
$ended = Invoke-Next $run 3 -With $rhelOnly -Reads @{ CISAKEV = [ordered]@{} }
Assert-CWEqual 'Ended CVE-2026-1125 Ended|2026-12-05|RHEL 8' ((Get-EventText $ended.Events) + '|' + $ended.Events[0].Reasons[0].Before.KevAdded + '|' + ($ended.Events[0].Now.Related -join ',')) '最後まで読めた一覧に載っていなければ、掲載の終わり。RHEL 8 との関係は変わらない。'

# 16. Red Hat の評価が Critical、Moderate、Low の3件（11章）。届くのは Critical の1件だけ。後で、Low の
# 1件が KEV に載ると、Red Hat の調査を変えずに、その回に届く。
$begin = Invoke-TestJudge -Settings $rhelOnly -RunId (Get-Day 1)
$levels = [ordered]@{ 'CVE-2026-1130' = New-RedHat -Score 9.8 -Rating Critical; 'CVE-2026-1131' = New-RedHat -Score 5.5 -Rating Moderate; 'CVE-2026-1132' = New-RedHat -Score 3.3 -Rating Low }
$run = Invoke-Next $begin 2 -With $rhelOnly -Reads @{ RedHat = $levels }
Assert-CWEqual 'Became CVE-2026-1130 FirstSeen|CVE-2026-1130' ((Get-EventText $run.Events) + '|' + (Get-Keys $run.State.Records)) 'Critical の1件だけが届き、残る。'
$run = Invoke-Next $run 3 -With $rhelOnly -Reads @{ RedHat = (New-Read -Id (Get-Day 2) -Records $levels); CISAKEV = [ordered]@{ 'CVE-2026-1132' = New-Kev -Added '2026-12-10' } }
Assert-CWEqual 'Became CVE-2026-1132 FirstSeen+Kev|CVE-2026-1130,CVE-2026-1132' ((Get-EventText $run.Events) + '|' + (Get-Keys $run.State.Records)) 'Low の1件が KEV に載ると、前に書いた Red Hat の調査の記録から、その回に届く。'
Assert-CWEqual (Get-Day 2) $run.State.Records['CVE-2026-1132']['Sources']['RedHat']['LastChecked'] 'Red Hat の観測は、それを読んだ調査の実行ID を持つ。'

Confirm-SourceRules 'src\Judge.ps1'

Write-Output ('合格 Test-Judge（PowerShell ' + $PSVersionTable.PSVersion + '）')
