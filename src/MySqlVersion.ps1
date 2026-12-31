# MySQL の版の比べ方（docs/design.md 7.1）: 設定に書いた版を、Oracle が書いた影響の範囲と、AWS の
# ページにある RDS で直った版の、両方と比べる。接続部品（Connector/J など）の版は、Oracle の範囲とだけ比べる。
# 何も読まず、何も保存しない。src/Names.ps1（名前のそろえ方）が要る。
# 版は、8.4.13（ふつうの版）、8.4.13.R5（RDS の修正版）、8.0.46-RDS.20261202（延長サポートの版）の3つの形。接続部品の版は、
# 9.7.1 か 8.0.32.1 の形。

$script:CWMySqlVersionPattern = [regex]::new('^([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,4})(?:\.R([0-9]{1,4})|-RDS\.([0-9]{8}))?$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# Oracle の行の名前にある、版の範囲。古い文書は、製品名のすぐ後に、部品の名前を括弧で書く
# （MySQL Server(Server: Optimizer) Version 8.0.29 and prior）。接続部品の行は、括弧の中の、最後の「_」より後が、部品の
# 名前（MySQL Connectors(MySQL Connectors_Connector/J) Version 9.7.0-9.7.1）。2026-12-31 の文書では、この形だけだった。
$script:CWMySqlRangePattern = [regex]::new('^MySQL (?:Server|Connectors)(?:\((.+)\))? Version ([0-9]{1,4}(?:\.[0-9]{1,4})+)(?: *- *([0-9]{1,4}(?:\.[0-9]{1,4})+)|( and prior))?$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)

# 設定に書ける接続部品（7.3）と、その版の形。
$script:CWMySqlConnectors = @('Connector/J', 'Connector/Python', 'Connector/ODBC', 'Connector/C++', 'Connector/NET', 'Connector/Node.js')
$script:CWMySqlConnectorVersion = [regex]::new('^[0-9]{1,4}(?:\.[0-9]{1,4}){2,3}$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)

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
    # Oracle の行の名前にある範囲。@{ Part = 接続部品の、そろえた名前（書いていなければ、空）; From; To = 数の並び（無ければ
    # $null）; Prior = 「and prior」か }。読めなければ $null。
    param([AllowEmptyString()][string]$Name)
    $match = $script:CWMySqlRangePattern.Match($Name)
    if (-not $match.Success) { return $null }
    $to = $null
    if ($match.Groups[3].Success) { $to = [int[]]$match.Groups[3].Value.Split('.') }
    return [ordered]@{ Part = (ConvertTo-CWNameWords $match.Groups[1].Value.Split('_')[-1]); From = [int[]]$match.Groups[2].Value.Split('.'); To = $to; Prior = $match.Groups[4].Success }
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

function Get-CWMySqlMatch {
    # 1つの版（Numbers）と、行の範囲（Ranges = 行の番号 -> ConvertTo-CWMySqlRange の結果）の関係。
    # 返すもの: @{ Own = 同じ系列の行があるか; In = 範囲に版が入る行の番号; Later = 版より新しい版から始まる行があるか }。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Ranges, [Parameter(Mandatory = $true)][int[]]$Numbers)
    $own = $false
    foreach ($range in $Ranges.Values) { if ($null -ne $range -and (Compare-CWMySqlNumbers $range.From[0..1] $Numbers[0..1]) -eq 0) { $own = $true } }
    $in = [Collections.Generic.List[int]]::new()
    $later = $false
    foreach ($i in $Ranges.Keys) {
        if (Test-CWMySqlRange -Range $Ranges[$i] -Numbers $Numbers -OwnSeries $own) { $in.Add($i) }
        elseif ((Compare-CWMySqlNumbers $Numbers $Ranges[$i].From) -lt 0) { $later = $true }
    }
    return @{ Own = $own; In = $in.ToArray(); Later = $later }
}

function Get-CWMySqlServerState {
    # サーバー本体の1つの版（Text）の状態。Ranges は、影響なしでない本体の行。Fixed、Series、Read は、Select-CWMySqlRows と同じ。
    # 返すもの: @{ State = In（影響あり）、Unsure（影響するかは確かめられない）、None; Rows = 根拠の行の番号; Done = この版で、
    # もう直っているか }。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Ranges, [Parameter(Mandatory = $true)][string]$Text, [AllowEmptyCollection()][object[]]$Fixed, [AllowEmptyCollection()][object[]]$Series, [bool]$Read)
    $none = @{ State = 'None'; Rows = [int[]]@(); Done = $false }
    if ($Ranges.Count -eq 0) { return $none }
    $version = ConvertTo-CWMySqlVersion $Text
    $later = $false
    foreach ($name in $Fixed) {
        $fix = ConvertTo-CWMySqlVersion ([string]$name)
        if ($null -eq $fix -or (Compare-CWMySqlNumbers $fix.Numbers[0..1] $version.Numbers[0..1]) -ne 0) { continue }
        $order = Compare-CWMySqlNumbers $fix.Numbers $version.Numbers
        if ($order -gt 0 -or ($order -eq 0 -and $fix.Extra -gt $version.Extra)) { $later = $true } elseif ($order -eq 0) { $none.Done = $true }
    }
    if ($none.Done) { return $none }
    $match = Get-CWMySqlMatch -Ranges $Ranges -Numbers $version.Numbers
    if ($match.In.Length -gt 0) { return @{ State = 'In'; Rows = $match.In; Done = $false } }
    if ($match.Own) { return $none }
    # Oracle が、この系列を書いていない。AWS が、同じ系列の、後の版で直していれば、この版には残っている。
    if ($later) { return @{ State = 'In'; Rows = [int[]]@($Ranges.Keys); Done = $false } }
    # AWS も、まだ直していない。この CVE を載せた勧告が、ほかの CVE でこの系列を書いていれば、影響が無い。この系列より新しい
    # 系列を書いていなければ、この系列が出る前の勧告で、これも影響が無い。
    if (-not $Read) { return $none }
    $newer = $false
    foreach ($name in $Series) {
        $order = Compare-CWMySqlNumbers ([int[]]([string]$name).Split('.')) $version.Numbers[0..1]
        if ($order -eq 0) { return $none }
        if ($order -gt 0) { $newer = $true }
    }
    if (-not $newer) { return $none }
    return @{ State = 'Unsure'; Rows = [int[]]@($Ranges.Keys); Done = $false }
}

function Get-CWMySqlConnectorState {
    # 接続部品（Key = そろえた名前）の1つの版（Text）の状態。Ranges は、影響なしでない接続部品の行。返すものは、上と同じ。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Ranges, [Parameter(Mandatory = $true)][string]$Key, [Parameter(Mandatory = $true)][string]$Text)
    $known = [string[]]@($script:CWMySqlConnectors | ForEach-Object { ConvertTo-CWNameWords $_ })
    # 部品の名前が無い行と、知らない名前の行は、どの部品にも当たるものとする。見逃さないため。
    $own = @{}
    foreach ($i in $Ranges.Keys) { if ($null -eq $Ranges[$i] -or -not $Ranges[$i].Part -or $Ranges[$i].Part -ceq $Key -or $known -cnotcontains $Ranges[$i].Part) { $own[$i] = $Ranges[$i] } }
    $match = Get-CWMySqlMatch -Ranges $own -Numbers ([int[]]$Text.Split('.'))
    if ($match.In.Length -gt 0) { return @{ State = 'In'; Rows = $match.In; Done = $false } }
    # Oracle は、そのとき支援している版だけを書く。書いてあるのが新しい版だけなら、この版に影響するかは分からない。
    if ($match.Later -and -not $match.Own) { return @{ State = 'Unsure'; Rows = [int[]]@($own.Keys); Done = $false } }
    return @{ State = 'None'; Rows = [int[]]@(); Done = $false }
}

function Select-CWMySqlRows {
    # 1つの CVE の MySQL の行のうち、設定に書いた版に関係するもの（7.1）。
    # Versions は、サーバー本体の版。Connectors は、使っている接続部品 @{ Name; Key; Versions } の一覧。版は @{ Text; Also } の形で、
    # Also（入れ替える前の版）があれば、そのどれかと状態が同じときだけ、関係ありとする（版を変えた回の、前からの範囲。5.5）。
    # Fixed は、その CVE が RDS で直った版。Series は、その CVE を載せた勧告にある、サーバー本体の系列。Read は、AWS のページを
    # 読めているか。読めていない間は、「確かめられない」とは決めない。
    # 返すもの: @{ Rows = 関係する行; Done = 設定の版で、もう直っているので、本体の行を残さなかったか }。接続部品の行と、影響するかを
    # 確かめられない行は写しで、Label（知らせに書く名前と版）を持つ。確かめられない行は、Unsure も持つ。
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Rows, [Parameter(Mandatory = $true)][object[]]$Versions, [AllowEmptyCollection()][object[]]$Connectors = @(),
        [AllowEmptyCollection()][object[]]$Fixed = @(), [AllowEmptyCollection()][object[]]$Series = @(), [bool]$Read = $true
    )
    $servers = @{}
    $parts = @{}
    $list = [Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $Rows.Length; $i++) {
        # 影響なしの行は、本体の分だけを、そのまま残す。
        $server = [string]$Rows[$i]['Item'] -ceq 'MySQL Server'
        if ([string]$Rows[$i]['Status'] -ceq 'NotAffected') { if ($server) { $list.Add($Rows[$i]) }; continue }
        if ($server) { $servers[$i] = ConvertTo-CWMySqlRange ([string]$Rows[$i]['Name']) } else { $parts[$i] = ConvertTo-CWMySqlRange ([string]$Rows[$i]['Name']) }
    }
    $add = {
        param($State, [string]$Label, [bool]$Always)
        foreach ($i in ($State.Rows | Sort-Object)) {
            if ($State.State -ceq 'In' -and -not $Always) { $list.Add($Rows[$i]); continue }
            $copy = [ordered]@{}
            foreach ($name in $Rows[$i].Keys) { $copy[[string]$name] = $Rows[$i][$name] }
            $copy['Label'] = $Label
            if ($State.State -ceq 'Unsure') { $copy['Unsure'] = $true }
            $list.Add($copy)
        }
    }
    $updated = $false
    foreach ($version in $Versions) {
        $state = Get-CWMySqlServerState -Ranges $servers -Text ([string]$version.Text) -Fixed $Fixed -Series $Series -Read $Read
        if ($state.Done) { $updated = $true }
        $same = @($version.Also).Count -eq 0
        foreach ($text in $version.Also) {
            $was = Get-CWMySqlServerState -Ranges $servers -Text ([string]$text) -Fixed $Fixed -Series $Series -Read $Read
            if ($was.Done) { $updated = $true }
            if ($was.State -ceq $state.State) { $same = $true }
        }
        if ($same) { & $add $state ('MySQL Server ' + ((ConvertTo-CWMySqlVersion ([string]$version.Text)).Numbers[0..1] -join '.') + ' 系') $false }
    }
    foreach ($part in $Connectors) {
        foreach ($version in $part.Versions) {
            $state = Get-CWMySqlConnectorState -Ranges $parts -Key ([string]$part.Key) -Text ([string]$version.Text)
            $same = @($version.Also).Count -eq 0
            foreach ($text in $version.Also) { if ((Get-CWMySqlConnectorState -Ranges $parts -Key ([string]$part.Key) -Text ([string]$text)).State -ceq $state.State) { $same = $true } }
            if ($same) { & $add $state ([string]$part.Name + ' ' + [string]$version.Text) $true }
        }
    }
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
