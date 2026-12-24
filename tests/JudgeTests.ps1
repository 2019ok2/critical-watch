# 判定と文面のテストが共通に使う補助。取得元の観測を直に作り、収集と同じように回を続けて、
# 判定を動かす。回と回の間に、状態を JSON で保存して読み直す。
. (Join-Path $PSScriptRoot 'SourceTests.ps1')

$rhel = 'Red Hat Enterprise Linux 8'
$invariant = [Globalization.CultureInfo]::InvariantCulture

function Get-Day([int]$Number) { return ('202612{0:00}T010000000Z' -f (7 + $Number)) }

function New-Row {
    param([Parameter(Mandatory = $true)][string]$Name, [string]$Item, [string]$Status = 'Affected', [string]$Level, [string]$Scope)
    $row = [ordered]@{ Name = $Name; Item = $null; Scope = $null; Status = $Status }
    if ($Item) { $row.Item = $Item }
    if ($Scope) { $row.Scope = $Scope }
    if ($Level) { $row.Level = $Level }
    return $row
}

function New-Score([string]$Scorer, [string]$Version, $Score) { return [ordered]@{ Scorer = $Scorer; Version = $Version; Score = [decimal]$Score } }

function New-Obs {
    # 1つの取得元の観測（src/Observations.ps1 の形）。
    param(
        $Score, [string]$Scorer = 'Red Hat', [string]$Version = '3.1', [string]$Rating, [string]$Rater = 'Red Hat',
        [string]$Kev, [AllowEmptyCollection()][object[]]$Rows = @(), [string]$Published = '2026-11-01T00:00:00Z',
        [string]$Description = 'An example flaw.', [switch]$Rejected
    )
    $observation = New-CWObservation
    if ($Published) { $observation.Published = $Published }
    if ($Description) { $observation.Description = $Description }
    if ($null -ne $Score) { $observation.Scores = @((New-Score $Scorer $Version $Score)) }
    if ($Rating) { $observation.Ratings = @([ordered]@{ Rater = $Rater; Level = $Rating }) }
    if ($Kev) { $observation.KevAdded = $Kev }
    $observation.Rejected = [bool]$Rejected
    $observation.Rows = $Rows
    return $observation
}

function New-RedHat {
    # Red Hat のファイルの、RHEL 8 の行だけを持つ観測。Items は、行のパッケージ名。
    param($Score, [string]$Rating, [string[]]$Items = @('openssl'), [string]$Status = 'Affected', [object[]]$Rows, [string]$Published = '2026-11-01T00:00:00Z')
    if ($null -eq $Rows) {
        $list = [Collections.Generic.List[object]]::new()
        foreach ($item in $Items) { $list.Add((New-Row $rhel $item $Status)) }
        $Rows = $list.ToArray()
    }
    return New-Obs -Score $Score -Rating $Rating -Rows $Rows -Published $Published
}

function New-Kev {
    # CISA KEV の観測。行の名前は、開発元の名前と製品名をつないだもの。
    param([string]$Vendor = 'Linux', [string]$Product = 'Kernel', [string]$Added = '2026-12-05')
    return New-Obs -Kev $Added -Rows @((New-Row ($Vendor + ' ' + $Product) $Product)) -Published '' -Description 'Listed.'
}

function New-Nvd {
    # NVD の観測。Names は、届け出た組織が書いた「開発元 製品名」。除くときの名前は、製品名。
    param($Score, [string[]]$Names = @(), [string]$Published = '2026-11-01T00:00:00Z', [string]$Description = 'An example flaw.')
    $rows = [Collections.Generic.List[object]]::new()
    foreach ($name in $Names) { $rows.Add((New-Row $name ($name.Substring($name.IndexOf(' ') + 1)))) }
    return New-Obs -Score $Score -Scorer 'NVD' -Rows $rows.ToArray() -Published $Published -Description $Description
}

function New-Oracle {
    # Oracle の文書の観測。Names は、MySQL の製品名。
    param($Score, [string[]]$Names = @('MySQL Server'), [string]$Published = '2026-11-01T00:00:00Z')
    $rows = [Collections.Generic.List[object]]::new()
    foreach ($name in $Names) { $rows.Add((New-Row $name $name)) }
    return New-Obs -Score $Score -Scorer 'Oracle' -Rows $rows.ToArray() -Published $Published
}

function Invoke-Next {
    # 前の回の結果の状態を、保存して読み直した形にして、次の回の判定を動かす。回は、Day（何回目の日か）か、
    # RunId（実行ID）で決める。
    param(
        [Parameter(Mandatory = $true)]$Result, [int]$Day, [Parameter(Mandatory = $true)]$With,
        [Collections.IDictionary]$Reads = @{}, [string[]]$Failed = @(), [Collections.IDictionary]$Reviews = @{}, [string]$RunId
    )
    if (-not $RunId) { $RunId = Get-Day $Day }
    return Invoke-TestJudge -Previous (Copy-State $Result.State) -Reads $Reads -Settings $With -RunId $RunId -Failed $Failed -Reviews $Reviews
}

function Get-Number($Value) {
    if ($null -eq $Value) { return 'なし' }
    return ([decimal]$Value).ToString('0.0', $script:invariant)
}

function Get-Keys($Map) { return ((Get-CWSortedKeys $Map) -join ',') }

function Get-ChangeText {
    # 出来事に載った、スコアと評価の変化を「採点元 版 前→今」「評価元 前→今」にして、, でつなぐ。
    param([AllowEmptyCollection()][object[]]$Events = @())
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($event in $Events) {
        foreach ($reason in $event.Reasons) {
            if ($reason.Name -cne 'Score') { continue }
            foreach ($change in $reason.Changes) {
                if ($change.Contains('Scorer')) { $parts.Add([string]$change.Product + ': ' + $change.Scorer + ' ' + $change.Version + ' ' + (Get-Number $change.Before) + '→' + (Get-Number $change.After)) }
                else {
                    $before = 'なし'; $after = 'なし'
                    if ($change.Before) { $before = [string]$change.Before }
                    if ($change.After) { $after = [string]$change.After }
                    $parts.Add([string]$change.Product + ': ' + $change.Rater + ' ' + $before + '→' + $after)
                }
            }
        }
    }
    return ($parts.ToArray() -join ',')
}

function Get-JudgedSources {
    # 取得元ごとの観測（取得元 -> 観測）だけがあるときの判定。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Contents, [Parameter(Mandatory = $true)]$With)
    $sources = [ordered]@{}
    foreach ($source in $Contents.Keys) { $sources[[string]$source] = [ordered]@{ Content = $Contents[$source]; FirstSeen = $day1; LastChecked = $day1; RowsChecked = $day1 } }
    return Get-CWRecordJudgment -Sources $sources -Scope (Get-CWScope $With)
}

function Get-BreakdownText {
    # 監視の開始の内訳を「製品: 当たった数/問題の数 [名前 数, …] +残り」にして、| でつなぐ。
    param($Start)
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($entry in $Start.Breakdown) {
        $names = @($entry.Names | ForEach-Object { [string]$_.Name + ' ' + $_.Count }) -join ', '
        $parts.Add([string]$entry.Product + ': ' + $entry.Matched + '/' + $entry.Problems + ' [' + $names + '] +' + $entry.More)
    }
    return ($parts.ToArray() -join '|')
}
