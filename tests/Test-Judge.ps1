#Requires -Version 5.1
# 判定（docs/design.md 5.1〜5.5）: 何が重大か、記録が監視製品とどう関係するか、各回が確定する
# 出来事と監視の開始。収集と同じように回を続け、回と回の間に、状態を JSON で保存して読み直す。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $PSScriptRoot 'SourceRules.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Store.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Settings.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Judge.ps1')

$defaultData = ConvertTo-CWSettingsData (Read-CWSettings -DataDirectory (New-CWTestFolder 'judge-settings')).Settings
$rhelCpe = 'cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*'

function New-TestSettings {
    # 既定の設定を、Change（設定のデータを受け取るスクリプトブロック）で変えたもの。
    param([scriptblock]$Change = {})
    $data = ConvertFrom-CWJson -Text (ConvertTo-CWJson $script:defaultData)
    & $Change $data
    return ConvertTo-CWSettings -Value (ConvertFrom-CWJson -Text (ConvertTo-CWJson $data)) -Label '試す設定'
}
$settings = New-TestSettings

function Get-Without {
    # Drop が選んだ項目を除いた項目。パイプラインは使わない。Windows PowerShell 5.1 では、
    # その出力がオブジェクトに包まれ、JSON に書けなくなるため。
    param([object[]]$Items, [scriptblock]$Drop)
    $kept = [Collections.Generic.List[object]]::new()
    foreach ($item in $Items) { if (-not (& $Drop $item)) { $kept.Add($item) } }
    return , $kept.ToArray()
}

function Get-RunId([int]$Day) { return ('202612{0:00}T010000000Z' -f $Day) }

function New-Obs {
    param(
        $Score, [string]$Scorer = 'NVD', [string]$Version = '3.1', [string]$Rating, [string]$Rater = 'Red Hat',
        [string]$Kev, [object[]]$Rows = @(), [string]$Published = '2026-11-01T00:00:00', [switch]$Rejected
    )
    $scores = @()
    if ($null -ne $Score) { $scores = @([ordered]@{ Scorer = $Scorer; Version = $Version; Score = [decimal]$Score }) }
    $ratings = @()
    if ($Rating) { $ratings = @([ordered]@{ Rater = $Rater; Level = $Rating }) }
    $kevAdded = $null
    if ($Kev) { $kevAdded = $Kev }
    return [ordered]@{
        Published = $Published; Description = 'An example flaw.'; Url = $null; Scores = $scores; Ratings = $ratings
        KevAdded = $kevAdded; Rejected = [bool]$Rejected; Rows = $Rows
    }
}

function New-Row([string]$Name, [string]$Status) { return [ordered]@{ Name = $Name; Status = $Status } }

function New-Observed {
    # すべての取得元を最後まで読み、Records（取得元 -> キー -> 観測）を返したとする。
    # ただし、Failed の取得元は失敗したとする。
    param([hashtable]$Records = @{}, [string[]]$Failed = @())
    $observed = [ordered]@{}
    foreach ($source in @('NVD', 'RedHat', 'AmazonLinux2023', 'OracleMySQL', 'CISAKEV')) {
        $map = [ordered]@{}
        if ($Records.ContainsKey($source)) { foreach ($key in $Records[$source].Keys) { $map[$key] = $Records[$source][$key] } }
        $observed[$source] = [ordered]@{ Complete = ($Failed -notcontains $source); Records = $map }
    }
    return $observed
}

function Invoke-Step {
    # 1回の収集。その後、収集と同じように、状態を保存して読み直す。
    param($State, $Observed, [int]$Day, $With = $script:settings, [hashtable]$Reviews = @{})
    $result = Invoke-CWJudge -Previous $State -Observed $Observed -Settings $With -RunId (Get-RunId $Day) -Reviews $Reviews
    [void](ConvertTo-CWJson ([ordered]@{ Events = $result.Events; Start = $result.Start; Warnings = $result.Warnings }))
    $result.State = ConvertFrom-CWJson -Text (ConvertTo-CWJson $result.State)
    return $result
}

function Get-Reasons($Event) { return ((@($Event.Reasons) | ForEach-Object { $_.Name }) -join ',') }

# どの取得元も1回読み、何も見つからなかった状態。
$ready = (Invoke-Step (New-CWJudgeState) (New-Observed) 6).State

# 1. 新しい重大な CVE は、新規として1回だけ知らせ、二度と知らせない。
$a = Invoke-Step $ready (New-Observed @{ NVD = @{ 'CVE-2026-0001' = (New-Obs 9.8 -Published '2026-12-06T12:00:00') } }) 7
Assert-CWEqual 1 @($a.Events).Count '新しい重大な CVE は、出来事を1つ作る。'
Assert-CWEqual 'Became' $a.Events[0].Kind '問題になった。'
Assert-CWEqual 'New' (Get-Reasons $a.Events[0]) 'NVD を前回読んだ後に公開された: 新規。'
Assert-CWEqual ((Get-RunId 7) + '_CVE-2026-0001') $a.Events[0].Id '出来事の ID は、実行ID と CVE。'
Assert-CWTrue ($null -eq $a.Start) '何も始めない回には、監視の開始が無い。'
$b = Invoke-Step $a.State (New-Observed @{ NVD = @{ 'CVE-2026-0001' = (New-Obs 9.8 -Published '2026-12-06T12:00:00') } }) 8
Assert-CWEqual 0 @($b.Events).Count '同じ値がもう一度来ても、出来事は作らない。'

# 2. 前回読んだ時より前に公開されたもの: 初めて見たものとして扱う。
$a = Invoke-Step $ready (New-Observed @{ NVD = @{ 'CVE-2026-0002' = (New-Obs 9.1 -Published '2026-10-01T00:00:00') } }) 7
Assert-CWEqual 'FirstSeen' (Get-Reasons $a.Events[0]) 'NVD を前回読んだ時より前に公開された: 初めて見たもの。'

# 3. 監視製品の高い記録は残し、重大になったときに、前の値付きで知らせる。
$high = New-Obs 7.5 -Rows @((New-Row $rhelCpe 'Affected'))
$a = Invoke-Step $ready (New-Observed @{ NVD = @{ 'CVE-2026-0003' = $high } }) 7
Assert-CWEqual 0 @($a.Events).Count '高だけでは知らせない。'
Assert-CWTrue ($a.State.Records.ContainsKey('CVE-2026-0003')) '監視製品の高い記録は残す。'
$b = Invoke-Step $a.State (New-Observed @{ NVD = @{ 'CVE-2026-0003' = (New-Obs 9.8 -Rows @((New-Row $rhelCpe 'Affected'))) } }) 8
Assert-CWEqual 'Critical' (Get-Reasons $b.Events[0]) 'クリティカルになり、製品は変わらなかった。'
Assert-CWEqual '7.5' $b.Events[0].Reasons[0].Before.Scores[0].Score '前のスコアを、出来事に添えて保つ。'

# 4. どの監視製品にも当たらない高い記録は残さない。重大になったときは、初めて知るものになる。
$a = Invoke-Step $ready (New-Observed @{ NVD = @{ 'CVE-2026-0004' = (New-Obs 7.5) } }) 7
Assert-CWTrue (-not $a.State.Records.ContainsKey('CVE-2026-0004')) 'どの監視製品にも当たらない高い記録は残さない。'
$b = Invoke-Step $a.State (New-Observed @{ NVD = @{ 'CVE-2026-0004' = (New-Obs 9.8) } }) 8
Assert-CWEqual 'FirstSeen' (Get-Reasons $b.Events[0]) '残した記録が無いので、初めて見たものになる。'

# 5. 失敗した取得元は、前の記載を保つ。出来事は出ず、最後に確かめた時刻もそのまま。
$a = Invoke-Step $ready (New-Observed @{ NVD = @{ 'CVE-2026-0005' = (New-Obs 9.8) } }) 7
$b = Invoke-Step $a.State (New-Observed @{ NVD = @{ 'CVE-2026-0005' = (New-Obs 5.0) } } -Failed @('NVD')) 8
Assert-CWEqual 0 @($b.Events).Count '失敗した取得元は、何も変えない。'
Assert-CWEqual (Get-RunId 7) $b.State.Records['CVE-2026-0005']['Sources']['NVD']['LastChecked'] '最後に確かめた回は、取得元を読んだ回のまま。'

# 6. Red Hat の一覧から消えた CVE は、照会で値が分かるまで問題のまま。
$redHat = New-Obs -Rating 'Critical' -Rows @((New-Row 'Red Hat Enterprise Linux 9' 'Affected'))
$a = Invoke-Step $ready (New-Observed @{ RedHat = @{ 'CVE-2026-0006' = $redHat } }) 7
$b = Invoke-Step $a.State (New-Observed) 8
Assert-CWEqual 0 @($b.Events).Count 'Red Hat の一覧から消えても、終わりではない。'
$c = Invoke-Step $b.State (New-Observed @{ RedHat = @{ 'CVE-2026-0006' = (New-Obs -Rating 'Moderate' -Rows @((New-Row 'Red Hat Enterprise Linux 9' 'Affected'))) } }) 9
Assert-CWEqual 'Ended' $c.Events[0].Kind '照会した値で終わる。'
Assert-CWEqual 'Ended' (Get-Reasons $c.Events[0]) '製品との関係は変わらなかった。'

# 7. CISA KEV: 一覧全体を返す取得元。掲載が終わっても、ほかに重大にするものが無いときだけ
# 終わる。新しく載ったときは、スコアが変わらなくても知らせる。
$a = Invoke-Step $ready (New-Observed @{ NVD = @{ 'CVE-2026-0071' = (New-Obs 9.8) }; CISAKEV = @{ 'CVE-2026-0071' = (New-Obs -Kev '2026-12-01'); 'CVE-2026-0072' = (New-Obs -Kev '2026-12-01') } }) 7
$b = Invoke-Step $a.State (New-Observed) 8
Assert-CWEqual 1 @($b.Events).Count 'KEV だけが重大にしていた記録だけが終わる。'
Assert-CWEqual 'CVE-2026-0072' $b.Events[0].Key 'KEV だけの記録が終わる。'
Assert-CWTrue (-not $b.State.Records['CVE-2026-0071']['Sources'].ContainsKey('CISAKEV')) '載らなくなった記録の、KEV の観測が終わる。'
$c = Invoke-Step $b.State (New-Observed @{ CISAKEV = @{ 'CVE-2026-0071' = (New-Obs -Kev '2026-12-09') } }) 9
Assert-CWEqual 'Changed' $c.Events[0].Kind 'KEV に載ると、問題の中身が変わる。'
Assert-CWEqual 'Kev' (Get-Reasons $c.Events[0]) '理由は KEV への掲載。'

# 8. 行: 影響ありの行が1つあれば足りる。影響なしと言う行だけのときに NotAffected になる。
$both = Get-CWRecordJudgment -Settings $settings -Sources ([ordered]@{ RedHat = [ordered]@{ Content = (New-Obs -Rating 'Critical' -Rows @((New-Row 'Red Hat Enterprise Linux 9' 'NotAffected'), (New-Row 'Red Hat Enterprise Linux 9' 'Affected'))) } })
Assert-CWEqual 'Affected' $both.Relations['RHEL'].Value '影響ありのパッケージが1つあれば、RHEL は関係ありになる。'
$none = Get-CWRecordJudgment -Settings $settings -Sources ([ordered]@{ RedHat = [ordered]@{ Content = (New-Obs -Rating 'Critical' -Rows @((New-Row 'Red Hat Enterprise Linux 9' 'NotAffected'))) } })
Assert-CWEqual 'NotAffected' $none.Relations['RHEL'].Value '影響なしの行だけのときに、影響なしになる。'
Assert-CWEqual 'None' $none.Relations['MySQL'].Value '行の無い製品には、根拠が無い。'

# 9. 調査中の後に影響あり: もう1回知らせ、確認状態が戻る。
$a = Invoke-Step $ready (New-Observed @{ RedHat = @{ 'CVE-2026-0009' = (New-Obs -Rating 'Critical' -Rows @((New-Row 'Red Hat Enterprise Linux 9' 'UnderInvestigation'))) } }) 7
Assert-CWEqual 'UnderInvestigation' $a.Events[0].Now.Relations['RHEL'].Value '調査中は関係ありとし、知らせる。'
$b = Invoke-Step $a.State (New-Observed @{ RedHat = @{ 'CVE-2026-0009' = (New-Obs -Rating 'Critical' -Rows @((New-Row 'Red Hat Enterprise Linux 9' 'Affected'))) } }) 8 -Reviews @{ 'CVE-2026-0009' = 'Done' }
Assert-CWEqual 'Confirmed' (Get-Reasons $b.Events[0]) '影響が確認された。'
Assert-CWEqual 'Done' $b.Events[0].ReviewWas '確認済みが未確認に戻る。'
Assert-CWEqual (Get-RunId 8) $b.Events[0].Now.Relations['RHEL'].Checked '関係は、根拠を最後に読んだ時を示す。'
$c = Invoke-Step $b.State (New-Observed @{ CISAKEV = @{ 'CVE-2026-0009' = (New-Obs -Kev '2026-12-09') } } -Failed @('RedHat')) 9
Assert-CWEqual 'Affected|20261208T010000000Z' ($c.Events[0].Now.Relations['RHEL'].Value + '|' + $c.Events[0].Now.Relations['RHEL'].Checked) '読み取りに失敗しても、関係と、それを読んだ時を保つ。'
$a = Invoke-Step $ready (New-Observed @{ RedHat = @{ 'CVE-2026-0091' = (New-Obs -Rating 'Critical' -Rows @((New-Row 'Red Hat Enterprise Linux 9' 'Affected'), (New-Row 'Red Hat Enterprise Linux 8' 'UnderInvestigation'))) } }) 7
$b = Invoke-Step $a.State (New-Observed @{ RedHat = @{ 'CVE-2026-0091' = (New-Obs -Rating 'Critical' -Rows @((New-Row 'Red Hat Enterprise Linux 9' 'Affected'), (New-Row 'Red Hat Enterprise Linux 8' 'Affected'))) } }) 8
Assert-CWEqual 0 @($b.Events).Count '別のパッケージで既に影響あり: 新しく知らせることは無い。'

# 10. 9.8、5.0、9.8: 終わり、その後、前の値付きでもう一度重大になる。
$a = Invoke-Step $ready (New-Observed @{ NVD = @{ 'CVE-2026-0010' = (New-Obs 9.8) } }) 7
$b = Invoke-Step $a.State (New-Observed @{ NVD = @{ 'CVE-2026-0010' = (New-Obs 5.0) } }) 8
Assert-CWEqual 'Ended' (Get-Reasons $b.Events[0]) '5.0 に下がると終わる。'
$c = Invoke-Step $b.State (New-Observed @{ NVD = @{ 'CVE-2026-0010' = (New-Obs 9.8) } }) 9
Assert-CWEqual 'Critical' (Get-Reasons $c.Events[0]) '9.8 に戻ると、もう一度クリティカルになる。'
Assert-CWTrue ([decimal]$c.Events[0].Reasons[0].Before.Scores[0].Score -eq 5) '前の 5.0 が付く（JSON からは 5 と読めることがある）。'

# 11. 残していた記録が「5.0・製品なし」から「9.8・RHEL」になる: 出来事は1つで、理由は両方。
$c = Invoke-Step $b.State (New-Observed @{ NVD = @{ 'CVE-2026-0010' = (New-Obs 9.8 -Rows @((New-Row $rhelCpe 'Affected'))) } }) 9
Assert-CWEqual 1 @($c.Events).Count '出来事は1つ。'
Assert-CWEqual 'Critical,Target' (Get-Reasons $c.Events[0]) 'クリティカルと製品が、1つの出来事に載る。'
Assert-CWEqual 'RHEL' ($c.Events[0].Reasons[1].Products -join ',') 'RHEL が加わった。'

# 12. スコアの変化は、基準値から、設定の範囲で測る。
$half = New-TestSettings { param($d) $d['ScoreChange']['MinimumDifference'] = 0.5 }
$a = Invoke-Step $ready (New-Observed @{ NVD = @{ 'CVE-2026-0012' = (New-Obs 9.1) } }) 7 -With $half
$b = Invoke-Step $a.State (New-Observed @{ NVD = @{ 'CVE-2026-0012' = (New-Obs 9.3) } }) 8 -With $half
Assert-CWEqual 0 @($b.Events).Count '範囲に届かない変化は知らせない。'
$c = Invoke-Step $b.State (New-Observed @{ NVD = @{ 'CVE-2026-0012' = (New-Obs 9.6) } }) 9 -With $half
Assert-CWEqual 'Score' (Get-Reasons $c.Events[0]) '小さな変化は、基準値から積み重なる。'
Assert-CWEqual '9.1>9.6' ('{0}>{1}' -f $c.Events[0].Reasons[0].Changes[0].Before, $c.Events[0].Reasons[0].Changes[0].After) '基準値から新しい値へ。'
$up = New-TestSettings { param($d) $d['ScoreChange']['Direction'] = 'Up' }
$a = Invoke-Step $ready (New-Observed @{ NVD = @{ 'CVE-2026-0121' = (New-Obs 9.8) } }) 7 -With $up
$b = Invoke-Step $a.State (New-Observed @{ NVD = @{ 'CVE-2026-0121' = (New-Obs 9.2) } }) 8 -With $up
Assert-CWEqual 0 @($b.Events).Count '上がるときだけ: 下がったスコアは知らせない。'
$scored = @{ NVD = @{ 'CVE-2026-0122' = (New-Obs 9.8) }; RedHat = @{ 'CVE-2026-0122' = (New-Obs 8.1 -Scorer 'Red Hat') } }
$a = Invoke-Step $ready (New-Observed @{ NVD = @{ 'CVE-2026-0122' = (New-Obs 9.8) } }) 7
$b = Invoke-Step $a.State (New-Observed $scored) 8
Assert-CWEqual 'Score' (Get-Reasons $b.Events[0]) '新しい採点者を知らせる。'
$quiet = New-TestSettings { param($d) $d['ScoreChange']['NotifyNewScorer'] = $false }
$b = Invoke-Step $a.State (New-Observed $scored) 8 -With $quiet
Assert-CWEqual 0 @($b.Events).Count '設定がそう決めていれば、新しい採点者を知らせない。'
$off = New-TestSettings { param($d) $d['ScoreChange']['Notify'] = $false }
$b = Invoke-Step $a.State (New-Observed @{ NVD = @{ 'CVE-2026-0122' = (New-Obs 9.0) } }) 8 -With $off
Assert-CWEqual 0 @($b.Events).Count '設定で切っていれば、スコアの変化は知らせない。'

# 13. 判定の知らない行の状態: 調査中として扱い、警告を出す。
$a = Invoke-Step $ready (New-Observed @{ RedHat = @{ 'CVE-2026-0013' = (New-Obs -Rating 'Critical' -Rows @((New-Row 'Red Hat Enterprise Linux 9' 'Will not fix'))) } }) 7
Assert-CWEqual 'UnderInvestigation' $a.Events[0].Now.Relations['RHEL'].Value '知らない状態は、影響なしにならない。'
Assert-CWEqual 'Will not fix' $a.Warnings[0].Status '知らない状態は、そのままの語で警告になる。'

# 14. 最初の回: すべての問題が監視の開始になる。KEV を先に、次にスコアの順。
$first = New-Observed @{
    NVD     = @{ 'CVE-2026-0141' = (New-Obs 9.1); 'CVE-2026-0142' = (New-Obs 9.9); 'CVE-2026-0143' = (New-Obs 8.0) }
    CISAKEV = @{ 'CVE-2026-0144' = (New-Obs -Kev '2026-12-01') }
}
$a = Invoke-Step (New-CWJudgeState) $first 6
Assert-CWEqual 0 @($a.Events).Count '最初の回は、出来事を1件ずつは知らせない。'
Assert-CWEqual 'True|3|1' ('{0}|{1}|{2}' -f $a.Start.First, $a.Start.Count, $a.Start.KevCount) '監視の開始は、3件の問題を数え、そのうち1件が KEV。'
Assert-CWEqual 'CVE-2026-0144,CVE-2026-0142,CVE-2026-0141' ((@($a.Start.Items) | ForEach-Object { $_.Key }) -join ',') 'KEV を先に、次にスコアの高い順。'
$failedFirst = Invoke-Step (New-CWJudgeState) (New-Observed -Failed @('NVD', 'RedHat', 'AmazonLinux2023', 'OracleMySQL', 'CISAKEV')) 6
Assert-CWTrue ($null -eq $failedFirst.Start) '最後まで読んだものが無い: 監視はまだ始まっていない。'

# 15. 製品を加える: その製品で既に問題のものは、出来事ではなく監視の開始になる。
$noMySql = New-TestSettings { param($d) $d['Targets'] = Get-Without $d['Targets'] { param($t) $t['Name'] -ceq 'MySQL' } }
$mysqlRow = New-Obs -Rating 'Critical' -Rater 'Oracle' -Rows @((New-Row 'MySQL Server' 'Affected'))
$a = Invoke-Step $ready (New-Observed @{ OracleMySQL = @{ 'CVE-2026-0015' = $mysqlRow } }) 7 -With $noMySql
$b = Invoke-Step $a.State (New-Observed @{ OracleMySQL = @{ 'CVE-2026-0015' = $mysqlRow } }) 8
Assert-CWEqual 0 @($b.Events).Count '製品を加えても、出来事は作らない。'
Assert-CWEqual 'MySQL' ($b.Start.Products -join ',') '監視の開始は、製品の名前を示す。'
Assert-CWEqual 'CVE-2026-0015' ((@($b.Start.Items) | ForEach-Object { $_.Key }) -join ',') '監視の開始は、その製品に関係する問題を並べる。'

# 16. 取得元を加える: その取得元だけが示すものは監視の開始。前から監視している取得元が
# 同じ回に見つけた CVE は、出来事になる。
$noKev = New-TestSettings { param($d) $d['Sources'] = Get-Without $d['Sources'] { param($t) $t -ceq 'CISAKEV' } }
$a = Invoke-Step $ready (New-Observed) 7 -With $noKev
$b = Invoke-Step $a.State (New-Observed @{
        CISAKEV = @{ 'CVE-2026-0161' = (New-Obs -Kev '2026-12-01'); 'CVE-2026-0162' = (New-Obs -Kev '2026-12-01') }
        NVD     = @{ 'CVE-2026-0162' = (New-Obs 9.8) }
    }) 8
Assert-CWEqual 'CISAKEV' ($b.Start.Sources -join ',') '監視の開始は、取得元の名前を示す。'
Assert-CWEqual 'CVE-2026-0161' ((@($b.Start.Items) | ForEach-Object { $_.Key }) -join ',') '監視の開始は、新しい取得元だけが示すものを並べる。'
Assert-CWEqual 'CVE-2026-0162' ((@($b.Events) | ForEach-Object { $_.Key }) -join ',') 'NVD がもう1つの CVE を見つけた: 出来事になる。'

# 17. NVD が CVE を却下する: NVD の根拠は終わり、ほかの取得元の根拠は残る。
$a = Invoke-Step $ready (New-Observed @{ NVD = @{ 'CVE-2026-0017' = (New-Obs 9.8) } }) 7
$b = Invoke-Step $a.State (New-Observed @{ NVD = @{ 'CVE-2026-0017' = (New-Obs 9.8 -Rejected) } }) 8
Assert-CWEqual 'Ended' (Get-Reasons $b.Events[0]) 'NVD が却下し、ほかに根拠が無い: 終わる。'

# 18. 関係の訂正と、19. 重大なままでの、影響なしの初めての記載。
$a = Invoke-Step $ready (New-Observed @{ RedHat = @{ 'CVE-2026-0018' = (New-Obs -Rating 'Critical' -Rows @((New-Row 'Red Hat Enterprise Linux 9' 'Affected'))) } }) 7
$b = Invoke-Step $a.State (New-Observed @{ RedHat = @{ 'CVE-2026-0018' = (New-Obs -Rating 'Critical' -Rows @((New-Row 'Red Hat Enterprise Linux 9' 'NotAffected'))) } }) 8
Assert-CWEqual 'Corrected' (Get-Reasons $b.Events[0]) 'RHEL が影響なしに訂正された。'
$a = Invoke-Step $ready (New-Observed @{ NVD = @{ 'CVE-2026-0019' = (New-Obs 9.8) } }) 7
$b = Invoke-Step $a.State (New-Observed @{ RedHat = @{ 'CVE-2026-0019' = (New-Obs -Rows @((New-Row 'Red Hat Enterprise Linux 9' 'NotAffected'))) } }) 8
Assert-CWEqual 'NotAffectedStated' (Get-Reasons $b.Events[0]) 'Red Hat が、RHEL は影響なしと初めて記載した。'

# 20. 重大の条件は、それぞれ1つだけで問題になる。3つすべてなら、根拠が3つの1つの出来事になる。
# 8.9 だけ、High だけのものは知らせない。
$a = Invoke-Step $ready (New-Observed @{
        NVD     = @{ 'CVE-2026-0201' = (New-Obs 9.0); 'CVE-2026-0204' = (New-Obs 9.8); 'CVE-2026-0205' = (New-Obs 8.9) }
        RedHat  = @{ 'CVE-2026-0202' = (New-Obs -Rating 'Critical'); 'CVE-2026-0204' = (New-Obs -Rating 'Critical'); 'CVE-2026-0205' = (New-Obs -Rating 'Important') }
        CISAKEV = @{ 'CVE-2026-0203' = (New-Obs -Kev '2026-12-01'); 'CVE-2026-0204' = (New-Obs -Kev '2026-12-01') }
    }) 7
Assert-CWEqual 'CVE-2026-0204,CVE-2026-0203,CVE-2026-0201,CVE-2026-0202' ((@($a.Events) | ForEach-Object { $_.Key }) -join ',') '問題は4件で、KEV を先に、次にスコアの順。8.9 と High だけのものは入らない。'
Assert-CWEqual 'Score,Rating,Kev' ((@($a.Events[0].Now.Basis) | ForEach-Object { $_.Kind }) -join ',') '条件が3つでも、出来事は1つ。'

# 21. 使わなくなった取得元は、何も変えない。
$a = Invoke-Step $ready (New-Observed @{ NVD = @{ 'CVE-2026-0021' = (New-Obs 9.8) }; RedHat = @{ 'CVE-2026-0021' = (New-Obs -Rating 'Critical') } }) 7
$noRedHat = New-TestSettings { param($d) $d['Sources'] = Get-Without $d['Sources'] { param($t) $t -ceq 'RedHat' } }
$b = Invoke-Step $a.State (New-Observed @{ NVD = @{ 'CVE-2026-0021' = (New-Obs 9.8) } }) 8 -With $noRedHat
Assert-CWEqual 0 @($b.Events).Count '取得元を外しても、出来事は作らない。'

# 22. 判定の前に外す記録は、判定しても残さない記録だけ。スコア、深刻度、KEV の境目ごとに、
# 「重大か高になり得る」が、判定の「重大か高」と一致する。
$cases = [ordered]@{
    'スコア 6.9' = (New-Obs 6.9); 'スコア 7.0' = (New-Obs 7.0); 'スコア 8.9' = (New-Obs 8.9); 'スコア 9.0' = (New-Obs 9.0)
    '深刻度 Low' = (New-Obs -Rating 'Low'); '深刻度 Moderate' = (New-Obs -Rating 'Moderate'); '深刻度 Medium' = (New-Obs -Rating 'Medium')
    '深刻度 High' = (New-Obs -Rating 'High'); '深刻度 Important' = (New-Obs -Rating 'Important'); '深刻度 Critical' = (New-Obs -Rating 'Critical')
    '知らない深刻度' = (New-Obs -Rating 'Severe'); 'KEV' = (New-Obs -Kev '2026-12-01'); '行だけ' = (New-Obs -Rows @((New-Row $rhelCpe 'Affected')))
}
foreach ($name in $cases.Keys) {
    $sources = (ConvertFrom-CWJson -Text (ConvertTo-CWJson ([ordered]@{ NVD = [ordered]@{ Content = $cases[$name]; FirstSeen = (Get-RunId 7); LastChecked = (Get-RunId 7); RowsChecked = (Get-RunId 7) } })))
    $judged = Get-CWRecordJudgment -Sources $sources -Settings $settings
    Assert-CWEqual ($judged.Critical -or $judged.High) (Test-CWMayBeKept $sources) ('重大か高になり得るかが、判定と一致する: ' + $name)
}
$rows = @((New-Row $rhelCpe 'Affected'))
$a = Invoke-Step $ready (New-Observed @{ NVD = @{
            'CVE-2026-0221' = (New-Obs 6.9 -Rows $rows); 'CVE-2026-0222' = (New-Obs 7.0 -Rows $rows); 'CVE-2026-0223' = (New-Obs -Rating 'Moderate' -Rows $rows)
            'CVE-2026-0224' = (New-Obs -Rating 'Important' -Rows $rows); 'CVE-2026-0225' = (New-Obs -Rows $rows)
        } }) 7
Assert-CWEqual 'CVE-2026-0222,CVE-2026-0224' ((Get-CWSortedKeys $a.State.Records) -join ',') '監視製品の記録のうち、7.0 以上か Important のものだけを残す。'
Assert-CWEqual 0 @($a.Events).Count '高だけの記録では、出来事を作らない。'
# 残さなかった記録が後で重大になれば、初めて知るものとして、そのときの行と一緒に知らせる。
$b = Invoke-Step $a.State (New-Observed @{ NVD = @{ 'CVE-2026-0225' = (New-Obs 9.8 -Rows $rows) } }) 8
Assert-CWEqual 'CVE-2026-0225' ((@($b.Events) | ForEach-Object { $_.Key }) -join ',') '残さなかった記録も、重大になれば知らせる。'
Assert-CWEqual 'Affected' $b.Events[0].Now.Relations['RHEL'].Value '知らせるときに、製品との関係が付く。'

Assert-CWEqual '' ((Get-CWRuleViolations -Path (Join-Path $script:CWRepositoryRoot 'src\Judge.ps1')) -join [Environment]::NewLine) '判定の部品は、ソースの規則を守る。'

Write-Output ('合格 Test-Judge（PowerShell ' + $PSVersionTable.PSVersion + '）')
