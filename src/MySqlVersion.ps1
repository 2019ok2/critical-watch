# MySQL の版の比べ方（docs/design.md 7.1）: 設定に書いた版を、Oracle が書いた影響の範囲と、AWS の
# ページにある RDS で直った版の、両方と比べる。何も読まず、何も保存しない。
# 版は、8.4.13（ふつうの版）、8.4.13.R5（RDS の修正版）、8.0.46-RDS.20261202（延長サポートの版）の3つの形。

$script:CWMySqlVersionPattern = [regex]::new('^([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,4})(?:\.R([0-9]{1,4})|-RDS\.([0-9]{8}))?$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# Oracle の行の名前にある、版の範囲。古い文書は、製品名のすぐ後に、部品の名前を括弧で書く
# （MySQL Server(Server: Optimizer) Version 8.0.29 and prior）。2026-12-31 の文書では、この2つの形だけだった。
$script:CWMySqlRangePattern = [regex]::new('^MySQL Server(?:\(.+\))? Version ([0-9]{1,4}(?:\.[0-9]{1,4})+)(?: *- *([0-9]{1,4}(?:\.[0-9]{1,4})+)|( and prior))?$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)

function ConvertTo-CWMySqlVersion {
    # 版の文を、比べられる形にする。@{ Text; Numbers = 始めの3つの数; Extra = R の番号か日付（無ければ 0） }。
    # 知っている形でなければ $null。
    param([AllowEmptyString()][string]$Text)
    $match = $script:CWMySqlVersionPattern.Match($Text)
    if (-not $match.Success) { return $null }
    $extra = 0
    foreach ($group in @(4, 5)) { if ($match.Groups[$group].Success) { $extra = [int]$match.Groups[$group].Value } }
    return [ordered]@{ Text = $Text; Numbers = [int[]]@($match.Groups[1].Value, $match.Groups[2].Value, $match.Groups[3].Value); Extra = $extra }
}

function Compare-CWMySqlNumbers {
    # 数を前から比べる。負、0、正を返す。短いほうにある分だけを比べるので、26.10 は、26.10 系のどの版とも同じになる。
    param([Parameter(Mandatory = $true)][int[]]$Left, [Parameter(Mandatory = $true)][int[]]$Right)
    for ($i = 0; $i -lt [Math]::Min($Left.Length, $Right.Length); $i++) { if ($Left[$i] -ne $Right[$i]) { return $Left[$i] - $Right[$i] } }
    return 0
}

function ConvertTo-CWMySqlRange {
    # Oracle の行の名前にある範囲。@{ From; To = 数の並び（無ければ $null）; Prior = 「and prior」か }。読めなければ $null。
    param([AllowEmptyString()][string]$Name)
    $match = $script:CWMySqlRangePattern.Match($Name)
    if (-not $match.Success) { return $null }
    $to = $null
    if ($match.Groups[2].Success) { $to = [int[]]$match.Groups[2].Value.Split('.') }
    return [ordered]@{ From = [int[]]$match.Groups[1].Value.Split('.'); To = $to; Prior = $match.Groups[3].Success }
}

function Test-CWMySqlRange {
    # 版（Numbers）が、範囲に入るか。OwnSeries: 同じ CVE に、この版と同じ系列の行があるか。あれば、ほかの系列の
    # 「and prior」には入らない。
    param([AllowNull()]$Range, [Parameter(Mandatory = $true)][int[]]$Numbers, [bool]$OwnSeries)
    # 読めない範囲は、入るものとする。見逃さないため。
    if ($null -eq $Range) { return $true }
    if ($Range.Prior) {
        if ($OwnSeries -and (Compare-CWMySqlNumbers $Range.From[0..1] $Numbers[0..1]) -ne 0) { return $false }
        return (Compare-CWMySqlNumbers $Numbers $Range.From) -le 0
    }
    if ($null -eq $Range.To) { return (Compare-CWMySqlNumbers $Numbers $Range.From) -eq 0 }
    return (Compare-CWMySqlNumbers $Numbers $Range.From) -ge 0 -and (Compare-CWMySqlNumbers $Numbers $Range.To) -le 0
}

function Select-CWMySqlRows {
    # 1つの CVE の MySQL の行のうち、版に関係するもの。サーバー本体の行は、範囲に版が入るものだけを残す。接続部品の
    # 行は、版が分からないので、すべて残す。Fixed は、その CVE が RDS で直った版。始めの3つの数が同じで、
    # 設定の版までに直っていれば、本体の行は残さない。
    # Oracle は、サポートの終わった系列（8.0 は 2026年4月まで）を、勧告に書かない。その系列の行が1つも無い CVE は、AWS が、
    # 同じ系列の、設定の版より後の版で直していれば、設定の版に残っているので、本体の行をすべて残す。
    # Versions が2つのとき（版を変えた回の、前の版と新しい版）は、どちらにも関係する CVE の行だけを残す。
    # 返すもの: @{ Rows = 残す行; Done = 設定の版で、もう直っているので、本体の行を残さなかったか }。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Rows, [Parameter(Mandatory = $true)][string[]]$Versions, [AllowEmptyCollection()][object[]]$Fixed = @())
    $kept = [Collections.Generic.HashSet[int]]::new()
    $ranges = @{}
    for ($i = 0; $i -lt $Rows.Length; $i++) { if ([string]$Rows[$i]['Item'] -ceq 'MySQL Server') { $ranges[$i] = ConvertTo-CWMySqlRange ([string]$Rows[$i]['Name']) } }
    $all = $true
    $updated = $false
    foreach ($text in $Versions) {
        $version = ConvertTo-CWMySqlVersion $text
        $done = $false
        $later = $false
        foreach ($name in $Fixed) {
            $fix = ConvertTo-CWMySqlVersion ([string]$name)
            if ($null -eq $fix -or (Compare-CWMySqlNumbers $fix.Numbers[0..1] $version.Numbers[0..1]) -ne 0) { continue }
            $order = Compare-CWMySqlNumbers $fix.Numbers $version.Numbers
            if ($order -gt 0 -or ($order -eq 0 -and $fix.Extra -gt $version.Extra)) { $later = $true } elseif ($order -eq 0) { $done = $true }
        }
        if ($done -and $ranges.Count -gt 0) { $updated = $true }
        $own = $false
        foreach ($range in $ranges.Values) { if ($null -ne $range -and (Compare-CWMySqlNumbers $range.From[0..1] $version.Numbers[0..1]) -eq 0) { $own = $true } }
        $found = $false
        if (-not $done) { foreach ($i in $ranges.Keys) { if (($later -and -not $own) -or (Test-CWMySqlRange -Range $ranges[$i] -Numbers $version.Numbers -OwnSeries $own)) { [void]$kept.Add($i); $found = $true } } }
        if (-not $found) { $all = $false }
    }
    $list = [Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $Rows.Length; $i++) { if (-not $ranges.ContainsKey($i) -or ($all -and $kept.Contains($i))) { $list.Add($Rows[$i]) } }
    return [ordered]@{ Rows = $list.ToArray(); Done = $updated }
}

function Get-CWMySqlFixVersions {
    # RDS で直った版（Fixed）のうち、設定の版と同じ系列で、それより新しいもの。新しい順。延長サポートの版も数える。
    # その版が出るのは、ふつうのサポートが終わる系列だけで、直した版は、ほかに無いため。
    # Versions が2つのときは、どちらから見ても当たるもの。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Fixed, [Parameter(Mandatory = $true)][string[]]$Versions)
    $items = [Collections.Generic.List[object]]::new()
    foreach ($name in $Fixed) {
        $fix = ConvertTo-CWMySqlVersion ([string]$name)
        if ($null -eq $fix) { continue }
        $good = $true
        foreach ($text in $Versions) {
            $version = ConvertTo-CWMySqlVersion $text
            if ((Compare-CWMySqlNumbers $fix.Numbers[0..1] $version.Numbers[0..1]) -ne 0) { $good = $false }
            $order = Compare-CWMySqlNumbers $fix.Numbers $version.Numbers
            if ($order -lt 0 -or ($order -eq 0 -and $fix.Extra -le $version.Extra)) { $good = $false }
        }
        if ($good) { $items.Add([pscustomobject]@{ Text = $fix.Text; Third = $fix.Numbers[2]; Extra = $fix.Extra }) }
    }
    return , [string[]]@($items | Sort-Object -Property Third, Extra -Descending | ForEach-Object { $_.Text })
}
