# 設定（docs/design.md 7.3）: 何を監視し、どう通知するか。1つのファイル（config\settings.json）に、
# 人が書く。このシステムは、読むだけで、書かない。
# 人が書くのは、名前、通知の範囲（Level）、MySQL と個別に入れたソフトの版（Version）、MySQL の接続部品（Connectors）、サーバーの名前（Servers）、すぐに知らせるスコアの下限（UrgentScore）と、スコアの変化の通知だけ。使う取得元と、製品名への当て方は、プログラムが持つ
# （下の表と、src/Names.ps1）。
# ファイルは、全体が通ったときだけ使う。1か所でも通らなければ、そのファイルは使わない。
# 通る項目だけを使うことも、既定の値に切り替えることもしない。通らなかったときは、場所と理由を
# 返す。前に通った設定で続けるかどうかは、呼び出し側（収集）が決める（8章）。
# JSON は、この部品が自分で読む。2つの PowerShell は、書き間違い（同じ項目が2回ある、余分な
# 「,」、コメントなど）の受け方が違い、黙って通すものがあるため。場所は、行の番号で示す。
# src/Store.ps1（ファイルの読み取り）、src/Names.ps1、src/MySqlVersion.ps1 と src/SoftwareVersion.ps1（版の形）が要る。

$script:CWSettingsPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'config\settings.json'
# 基本の製品（7.3 の表）: 設定に書ける名前と、その製品の行を持つ取得元。NeedsVersion: 版を必ず書く製品。Servers: サーバーの一覧（7.4）で絞れるか。
$script:CWBasicProducts = @(
    [ordered]@{ Name = 'RHEL 8'; Source = 'RedHat'; Servers = $true }
    [ordered]@{ Name = 'Amazon Linux 2023'; Source = 'AmazonLinux2023'; Servers = $true }
    [ordered]@{ Name = 'MySQL'; Source = 'OracleMySQL'; NeedsVersion = $true; Servers = $false }
)
# 判定が使う取得元を、調査を行う順に並べたもの（8章）。CISA KEV は、いつも使う。NVD は、個別に入れたソフトが、NVD のスコア（NVDScore）は、基本の製品があるときだけ。
$script:CWSourceOrder = @('NVD', 'NVDScore', 'CISAKEV', 'AmazonLinux2023', 'AmazonLinuxVEX', 'OracleMySQL', 'RedHat')
# 上の順に、重大か重要かの判定に使わない取得元を加えたもの。調査だけが使う。RDS の修正版（修正版の有無だけに使う）は、Oracle の MySQL を使うときに、
# RHEL 8 の部品の期限（定期報告だけに使う）は、RHEL 8 に Servers を書いたときに使う。
$script:CWInvestigationOrder = @('NVD', 'NVDScore', 'CISAKEV', 'AmazonLinux2023', 'AmazonLinuxVEX', 'OracleMySQL', 'RdsMySQL', 'RedHat', 'RedHatStreams')
# 基本の製品の取得元に、もう1つ加わる取得元。修正版の出た勧告（ALAS）と、修正版のまだ無い脆弱性（VEX）、Oracle の勧告と、RDS の修正版。
$script:CWCompanionSources = @{ AmazonLinuxVEX = 'AmazonLinux2023'; RdsMySQL = 'OracleMySQL' }
# 通知の範囲（5.1）: Critical は、重大と悪用の確認だけ。Important は、それに加えて、重要も。省いたときは、
# 知らせが多いほうにする（7.3）。
$script:CWSettingsLevels = [ordered]@{ Critical = '重大だけ'; Important = '重要まで' }
# すぐに知らせるスコアの下限を、省いたときの値（5.1）。
$script:CWDefaultUrgentScore = [decimal]9.0
$script:CWSettingsInvariant = [Globalization.CultureInfo]::InvariantCulture
$script:CWSettingsNumber = [regex]::new('\G-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?', [Text.RegularExpressions.RegexOptions]::CultureInvariant)

function Get-CWSettingsPlace {
    # Text の Index 文字目がある行を、「3行目」のように示す。
    param([Parameter(Mandatory = $true)]$State, [int]$Index = -1)
    if ($Index -lt 0) { $Index = $State.Index }
    $line = 1
    $limit = [Math]::Min($Index, $State.Text.Length)
    for ($i = 0; $i -lt $limit; $i++) { if ($State.Text[$i] -eq "`n") { $line++ } }
    return ([string]$line + '行目')
}

function Skip-CWSettingsSpace {
    param([Parameter(Mandatory = $true)]$State)
    while ($State.Index -lt $State.Text.Length -and " `t`r`n".IndexOf($State.Text[$State.Index]) -ge 0) { $State.Index++ }
}

function Assert-CWSettingsNoComment {
    # 今の場所が「/」なら、コメントとして断る。JSON には、コメントが無い。
    param([Parameter(Mandatory = $true)]$State)
    if ($State.Index -lt $State.Text.Length -and $State.Text[$State.Index] -eq '/') { throw ((Get-CWSettingsPlace $State) + ': コメントは書けません（JSON には、コメントがありません）。') }
}

function Read-CWSettingsString {
    # " で始まる文字列。閉じの " の次まで進む。
    param([Parameter(Mandatory = $true)]$State)
    $start = $State.Index
    $text = $State.Text
    $builder = [Text.StringBuilder]::new()
    $State.Index++
    while ($true) {
        if ($State.Index -ge $text.Length -or $text[$State.Index] -eq "`n" -or $text[$State.Index] -eq "`r") { throw ((Get-CWSettingsPlace $State $start) + ': 文字列が、「"」で閉じていません。') }
        $char = $text[$State.Index]
        $State.Index++
        if ($char -eq '"') { return $builder.ToString() }
        if ($char -ne '\') { [void]$builder.Append($char); continue }
        if ($State.Index -ge $text.Length) { throw ((Get-CWSettingsPlace $State $start) + ': 文字列が、「"」で閉じていません。') }
        $escape = $text[$State.Index]
        $State.Index++
        switch -CaseSensitive ([string]$escape) {
            '"' { [void]$builder.Append('"') }
            '\' { [void]$builder.Append('\') }
            '/' { [void]$builder.Append('/') }
            'b' { [void]$builder.Append([char]8) }
            'f' { [void]$builder.Append([char]12) }
            'n' { [void]$builder.Append("`n") }
            'r' { [void]$builder.Append("`r") }
            't' { [void]$builder.Append("`t") }
            'u' {
                $hex = ''
                if ($State.Index + 4 -le $text.Length) { $hex = $text.Substring($State.Index, 4) }
                if ($hex -cnotmatch '^[0-9A-Fa-f]{4}$') { throw ((Get-CWSettingsPlace $State) + ': 文字列の中の「\u」の後ろが、4桁の16進数ではありません。') }
                [void]$builder.Append([char][Convert]::ToInt32($hex, 16))
                $State.Index += 4
            }
            default { throw ((Get-CWSettingsPlace $State) + ': 文字列の中に、使えない「\' + $escape + '」があります。「\」そのものは「\\」と書きます。') }
        }
    }
}

function Read-CWSettingsValue {
    # JSON の値を1つ読む。オブジェクトは、項目の名前の大文字と小文字を区別する、並びを保つ辞書に、
    # 一覧は配列にする。
    param([Parameter(Mandatory = $true)]$State)
    Skip-CWSettingsSpace $State
    $text = $State.Text
    if ($State.Index -ge $text.Length) { throw ((Get-CWSettingsPlace $State) + ': 値が要るところで、ファイルが終わっています。') }
    $char = $text[$State.Index]
    if ($char -eq '{') {
        $start = $State.Index
        $State.Index++
        $map = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
        Skip-CWSettingsSpace $State
        if ($State.Index -lt $text.Length -and $text[$State.Index] -eq '}') { $State.Index++; return , $map }
        while ($true) {
            Skip-CWSettingsSpace $State
            Assert-CWSettingsNoComment $State
            if ($State.Index -ge $text.Length) { throw ((Get-CWSettingsPlace $State $start) + ': 「{」が、「}」で閉じていません。') }
            if ($text[$State.Index] -eq '}') { throw ((Get-CWSettingsPlace $State) + ': 「,」の後ろに、項目がありません。最後の項目の後ろには「,」を書きません。') }
            if ($text[$State.Index] -ne '"') { throw ((Get-CWSettingsPlace $State) + ': 項目の名前が、「"」で始まっていません（「' + $text[$State.Index] + '」がある）。') }
            $place = Get-CWSettingsPlace $State
            $name = Read-CWSettingsString $State
            if ($map.Contains($name)) { throw ($place + ': 同じ項目が2回あります: ' + $name) }
            Skip-CWSettingsSpace $State
            if ($State.Index -ge $text.Length -or $text[$State.Index] -ne ':') { throw ((Get-CWSettingsPlace $State) + ': 項目の名前 ' + $name + ' の後ろに、「:」がありません。') }
            $State.Index++
            $map[$name] = Read-CWSettingsValue $State
            Skip-CWSettingsSpace $State
            Assert-CWSettingsNoComment $State
            if ($State.Index -ge $text.Length) { throw ((Get-CWSettingsPlace $State $start) + ': 「{」が、「}」で閉じていません。') }
            if ($text[$State.Index] -eq ',') { $State.Index++; continue }
            if ($text[$State.Index] -eq '}') { $State.Index++; return , $map }
            throw ((Get-CWSettingsPlace $State) + ': 項目 ' + $name + ' の後ろに、「,」か「}」がありません（「' + $text[$State.Index] + '」がある）。')
        }
    }
    if ($char -eq '[') {
        $start = $State.Index
        $State.Index++
        $items = [Collections.Generic.List[object]]::new()
        Skip-CWSettingsSpace $State
        if ($State.Index -lt $text.Length -and $text[$State.Index] -eq ']') { $State.Index++; return , $items.ToArray() }
        while ($true) {
            Skip-CWSettingsSpace $State
            if ($State.Index -ge $text.Length) { throw ((Get-CWSettingsPlace $State $start) + ': 「[」が、「]」で閉じていません。') }
            if ($text[$State.Index] -eq ']') { throw ((Get-CWSettingsPlace $State) + ': 「,」の後ろに、値がありません。最後の値の後ろには「,」を書きません。') }
            $items.Add((Read-CWSettingsValue $State))
            Skip-CWSettingsSpace $State
            Assert-CWSettingsNoComment $State
            if ($State.Index -ge $text.Length) { throw ((Get-CWSettingsPlace $State $start) + ': 「[」が、「]」で閉じていません。') }
            if ($text[$State.Index] -eq ',') { $State.Index++; continue }
            if ($text[$State.Index] -eq ']') { $State.Index++; return , $items.ToArray() }
            throw ((Get-CWSettingsPlace $State) + ': 値の後ろに、「,」か「]」がありません（「' + $text[$State.Index] + '」がある）。')
        }
    }
    if ($char -eq '"') { return (Read-CWSettingsString $State) }
    foreach ($word in @(@('true', $true), @('false', $false), @('null', $null))) {
        if ([string]::CompareOrdinal($text, $State.Index, $word[0], 0, $word[0].Length) -eq 0) { $State.Index += $word[0].Length; return $word[1] }
    }
    $number = $script:CWSettingsNumber.Match($text, $State.Index)
    if ($number.Success -and $number.Length -gt 0) {
        $State.Index += $number.Length
        if ($number.Groups[2].Success -or $number.Groups[3].Success) { return [decimal]::Parse($number.Value, [Globalization.NumberStyles]::Float, $script:CWSettingsInvariant) }
        $whole = [long]::Parse($number.Value, $script:CWSettingsInvariant)
        if ($whole -ge [int]::MinValue -and $whole -le [int]::MaxValue) { return [int]$whole }
        return $whole
    }
    Assert-CWSettingsNoComment $State
    if ($char -eq "'") { throw ((Get-CWSettingsPlace $State) + ': 文字列は、「''」ではなく「"」で囲みます。') }
    throw ((Get-CWSettingsPlace $State) + ': 値が要るところに、「' + $char + '」があります。')
}

function ConvertFrom-CWSettingsJson {
    # 設定ファイルの文を、JSON として厳しく読む。読めなければ、行の番号と理由を示して例外を投げる。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $state = [pscustomobject]@{ Text = $Text.TrimStart([char]0xFEFF); Index = 0 }
    Skip-CWSettingsSpace $state
    if ($state.Index -ge $state.Text.Length) { throw 'ファイルが空です。' }
    $value = Read-CWSettingsValue $state
    Skip-CWSettingsSpace $state
    Assert-CWSettingsNoComment $state
    if ($state.Index -lt $state.Text.Length) { throw ((Get-CWSettingsPlace $state) + ': 設定の後ろに、余分な文字があります（「' + $state.Text[$state.Index] + '」）。') }
    return , $value
}

function Assert-CWSettingsObject {
    # 決めた名前だけを持つ JSON のオブジェクト。名前は大文字と小文字を区別する。Optional の名前は、
    # 無くてもよい。
    param($Value, [Parameter(Mandatory = $true)][string[]]$Names, [string[]]$Optional = @(), [Parameter(Mandatory = $true)][string]$Where)
    if ($Value -isnot [Collections.IDictionary]) { throw ($Where + ' が、「{ }」で囲んだ項目の集まりではありません。') }
    $keys = [Collections.Generic.List[string]]::new()
    foreach ($key in $Value.Keys) { $keys.Add([string]$key) }
    foreach ($key in $keys) { if ($Names -cnotcontains $key -and $Optional -cnotcontains $key) { throw ($Where + ' に、知らない項目があります: ' + $key + '（書ける項目は ' + (($Names + $Optional) -join '、') + '）') } }
    foreach ($name in $Names) { if (-not $keys.Contains($name)) { throw ($Where + ' に、項目がありません: ' + $name) } }
}

function ConvertTo-CWSettingsList {
    param($Value, [Parameter(Mandatory = $true)][string]$Where)
    if ($null -eq $Value -or $Value -is [string] -or $Value -is [Collections.IDictionary] -or $Value -isnot [Collections.IEnumerable]) { throw ($Where + ' が、「[ ]」で囲んだ一覧ではありません。') }
    $items = [Collections.Generic.List[object]]::new()
    foreach ($item in $Value) { $items.Add($item) }
    return , $items.ToArray()
}

function ConvertTo-CWSettingsName {
    # 名前: 空でない文字列で、英数字を1つ以上含む。前後の空白は除く。
    param($Value, [Parameter(Mandatory = $true)][string]$Where)
    if ($Value -isnot [string]) { throw ($Where + ' が、文字列ではありません。') }
    $name = $Value.Trim()
    if ((ConvertTo-CWNameWords $name).Length -eq 0) { throw ($Where + ' に、英数字が1つもありません: 「' + $Value + '」') }
    return $name
}

function ConvertTo-CWSettingsFlag {
    param($Value, [Parameter(Mandatory = $true)][string]$Where)
    if ($Value -isnot [bool]) { throw ($Where + ' が、true か false ではありません。') }
    return $Value
}

function ConvertTo-CWSettingsExcept {
    # 除く名前の一覧。無ければ、空の一覧。書かれた名前（Names）と、そろえた名前（Keys）。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Item, [Parameter(Mandatory = $true)][string]$Where)
    $names = [Collections.Generic.List[string]]::new()
    $keys = [Collections.Generic.List[string]]::new()
    # 辞書の型は、読み方によって違う（設定ファイルや判定の記録から読んだものと、部品が作ったもの）。
    if (@($Item.Keys) -ccontains 'Except') {
        $list = ConvertTo-CWSettingsList $Item['Except'] ($Where + '.Except')
        for ($i = 0; $i -lt $list.Length; $i++) {
            $name = ConvertTo-CWSettingsName $list[$i] ($Where + '.Except[' + $i + ']')
            $key = ConvertTo-CWNameWords $name
            # 同じ名前を2回書いても、害は無い。1つとして扱う。
            if ($keys.Contains($key)) { continue }
            $names.Add($name)
            $keys.Add($key)
        }
    }
    return [ordered]@{ Names = $names.ToArray(); Keys = $keys.ToArray() }
}

function ConvertTo-CWSettingsLevel {
    # 通知の範囲。無ければ、広いほう。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Item, [Parameter(Mandatory = $true)][string]$Where)
    if (@($Item.Keys) -cnotcontains 'Level') { return 'Important' }
    $level = $Item['Level']
    if ($level -isnot [string] -or @($script:CWSettingsLevels.Keys) -cnotcontains $level) { throw ($Where + '.Level が、Critical（重大だけ）でも Important（重要まで）でもありません: ' + [string]$level) }
    return $level
}

function ConvertTo-CWSettingsStep {
    # From から To までの、0.1 刻みの数。読み方によって、数の型が違う。decimal にすれば 0.1 がずれない。
    param([AllowNull()]$Value, [Parameter(Mandatory = $true)][decimal]$From, [Parameter(Mandatory = $true)][decimal]$To, [Parameter(Mandatory = $true)][string]$Where)
    if (-not ($Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal])) { throw ($Where + ' が、数ではありません。') }
    $number = [decimal]$Value
    if ($number -lt $From -or $number -gt $To -or $number * 10 -ne [decimal]::Truncate($number * 10)) { throw ($Where + ' が、' + $From.ToString($script:CWSettingsInvariant) + ' から ' + $To.ToString($script:CWSettingsInvariant) + ' までの 0.1 刻みの数ではありません。') }
    return $number
}

function ConvertTo-CWSettingsVersion {
    # 基本の製品の、使っている版の一覧。Basic は、上の表の製品。書けるのは、版を書く製品の、1つの版だけ。版を書かない製品では、空。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Item, [Parameter(Mandatory = $true)]$Basic, [Parameter(Mandatory = $true)][string]$Where)
    $written = @($Item.Keys) -ccontains 'Version'
    if (-not $Basic['NeedsVersion']) {
        if ($written) { throw ($Where + ' に、Version は書けません（書けるのは、MySQL と、Software に書くソフトだけ）。') }
        return , [string[]]@()
    }
    if (-not $written) { throw ($Where + ' に、項目がありません: Version（使っている RDS for MySQL の版。例: "8.4.13"）') }
    $version = $Item['Version']
    if ($version -isnot [string] -or $null -eq (ConvertTo-CWMySqlVersion $version)) { throw ($Where + '.Version が、版の形ではありません: ' + [string]$version + '（"8.4.13"、"8.4.13.R5"、"8.0.46-RDS.20261202" のように書く）') }
    return , [string[]]@($version)
}

function ConvertTo-CWSettingsVersionList {
    # 版の文字列か、版の一覧を、版の一覧（同じものは1回）にする。Pattern は、版の形。Hint は、理由に書く、書き方。
    param([AllowNull()]$Value, [Parameter(Mandatory = $true)][regex]$Pattern, [Parameter(Mandatory = $true)][string]$Hint, [Parameter(Mandatory = $true)][string]$Where)
    $items = [object[]]@()
    if ($Value -is [string]) { $items = [object[]]@($Value) }
    elseif ($null -ne $Value -and $Value -is [Collections.IEnumerable] -and $Value -isnot [Collections.IDictionary]) { $items = [object[]]@($Value) }
    if ($items.Length -eq 0) { throw ($Where + ' が、版ではありません（' + $Hint + '）') }
    $versions = [Collections.Generic.List[string]]::new()
    foreach ($item in $items) {
        if ($item -isnot [string] -or -not $Pattern.IsMatch($item)) { throw ($Where + ' が、版の形ではありません: ' + [string]$item + '（' + $Hint + '）') }
        if (-not $versions.Contains($item)) { $versions.Add($item) }
    }
    return , $versions.ToArray()
}

function ConvertTo-CWSettingsConnectors {
    # 使っている MySQL の接続部品（7.3）。@{ Name = 決まった名前; Key = そろえた名前; Versions = 版の一覧 } の一覧。書いていなければ空で、
    # 無いものとして、知らせない。Basic は、上の表の製品。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Item, [Parameter(Mandatory = $true)]$Basic, [Parameter(Mandatory = $true)][string]$Where)
    $found = [Collections.Generic.List[object]]::new()
    if (@($Item.Keys) -cnotcontains 'Connectors') { return , $found.ToArray() }
    if (-not $Basic['NeedsVersion']) { throw ($Where + ' に、Connectors は書けません（書けるのは MySQL だけ）。') }
    $list = ConvertTo-CWSettingsList $Item['Connectors'] ($Where + '.Connectors')
    if ($list.Length -eq 0) { throw ($Where + '.Connectors が、空です。使っている接続部品が無いときは、Connectors の項目を消します。') }
    for ($i = 0; $i -lt $list.Length; $i++) {
        $place = $Where + '.Connectors[' + $i + ']'
        Assert-CWSettingsObject $list[$i] @('Name', 'Version') -Where $place
        $written = ConvertTo-CWSettingsName $list[$i]['Name'] ($place + '.Name')
        $key = ConvertTo-CWNameWords $written
        $name = $null
        foreach ($known in $script:CWMySqlConnectors) { if ((ConvertTo-CWNameWords $known) -ceq $key) { $name = $known } }
        if ($null -eq $name) { throw ($place + '.Name が、書ける名前ではありません: ' + $written + '（書ける名前は ' + ($script:CWMySqlConnectors -join '、') + '）') }
        foreach ($other in $found) { if ($other.Key -ceq $key) { throw ($place + '.Name が、重なっています: ' + $name + '（版が2つ以上あるときは、1つの Version に「[ ]」で並べる）') } }
        $found.Add([pscustomobject]@{ Name = $name; Key = $key; Versions = (ConvertTo-CWSettingsVersionList $list[$i]['Version'] $script:CWMySqlConnectorVersion '"9.7.1" か ["8.0.33", "9.7.1"] のように書く' ($place + '.Version')) })
    }
    return , $found.ToArray()
}

function Format-CWConnectors {
    # 接続部品の一覧の、画面とログに書く文。「Connector/J 8.0.33、9.7.1、Connector/NET 9.7.0」。無ければ空。
    param([AllowNull()]$Connectors)
    return (@(foreach ($part in $Connectors) { [string]$part.Name + ' ' + ($part.Versions -join '、') }) -join '、')
}

function ConvertTo-CWSettingsServers {
    # サーバーの名前の一覧（7.3）。無ければ、空の一覧（絞らない）。名前は、一覧のファイルの名前になるので、
    # ホスト名に使う文字だけを通す。Allowed は、一覧で絞れる製品か。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Item, [Parameter(Mandatory = $true)][string]$Where, [Parameter(Mandatory = $true)][bool]$Allowed)
    $names = [Collections.Generic.List[string]]::new()
    if (@($Item.Keys) -cnotcontains 'Servers') { return , $names.ToArray() }
    if (-not $Allowed) { throw ($Where + '.Servers は、この製品には書けません（書けるのは、RPM の記録で分かる RHEL 8 と Amazon Linux 2023 だけ）。') }
    $list = ConvertTo-CWSettingsList $Item['Servers'] ($Where + '.Servers')
    if ($list.Length -eq 0) { throw ($Where + '.Servers が、空です。絞らないときは、Servers の項目を消します。') }
    for ($i = 0; $i -lt $list.Length; $i++) {
        $place = $Where + '.Servers[' + $i + ']'
        $name = ConvertTo-CWSettingsName $list[$i] $place
        if ($name -cnotmatch '^[A-Za-z0-9._-]+$') { throw ($place + ' に、サーバーの名前に使えない文字があります: ' + $name + '（一覧のファイルの名前から .txt を除いて書く）') }
        # Windows のファイルの名前は、大文字と小文字を区別しない。同じ名前は、1つとして扱う。
        if ($names -notcontains $name) { $names.Add($name) }
    }
    return , $names.ToArray()
}

function ConvertTo-CWSettings {
    # 読んだ設定（ConvertFrom-CWSettingsJson の結果か、判定の記録に残した設定の中身）を確かめ、
    # 使う形にして返す。最初に見つけた問題で、項目の場所と理由を示して例外を投げる。
    # 返すもの: Products（基本の製品）、Software（個別に入れたソフト）、Targets（その両方。監視
    # 製品）、UrgentScore（すぐに知らせるスコアの下限）、ScoreChange。監視製品は @{ Name; Key = そろえた名前; Kind = Product か Software;
    # Source = 基本の製品の取得元; Versions = 使っている版の一覧（MySQL では1つ。個別に入れたソフトで書いていないときと、ほかの
    # 製品では、空）; Connectors = 使っている MySQL の接続部品（ConvertTo-CWSettingsConnectors の形。ほかの製品では空）; Level = 通知の範囲; Except = 書かれた除く名前; ExceptKeys = そろえた
    # 除く名前; Servers = 一覧で絞るときの、サーバーの名前（絞らなければ空） }。
    param([AllowNull()]$Value)
    Assert-CWSettingsObject $Value @('Products', 'Software', 'ScoreChange') -Optional @('UrgentScore') -Where '設定'
    $urgent = $script:CWDefaultUrgentScore
    if (@($Value.Keys) -ccontains 'UrgentScore') { $urgent = ConvertTo-CWSettingsStep $Value['UrgentScore'] 0 10 'UrgentScore' }
    $taken = [Collections.Generic.List[string]]::new()
    $products = [Collections.Generic.List[object]]::new()
    $allowed = ($script:CWBasicProducts | ForEach-Object { $_.Name }) -join '、'
    $list = ConvertTo-CWSettingsList $Value['Products'] 'Products'
    for ($i = 0; $i -lt $list.Length; $i++) {
        $where = 'Products[' + $i + ']'
        Assert-CWSettingsObject $list[$i] @('Name') -Optional @('Level', 'Except', 'Version', 'Connectors', 'Servers') -Where $where
        $name = ConvertTo-CWSettingsName $list[$i]['Name'] ($where + '.Name')
        $key = ConvertTo-CWNameWords $name
        $basic = $null
        foreach ($entry in $script:CWBasicProducts) { if ((ConvertTo-CWNameWords $entry.Name) -ceq $key) { $basic = $entry } }
        if ($null -eq $basic) { throw ($where + '.Name が、書ける名前ではありません: ' + $name + '（書ける名前は ' + $allowed + '。ほかのソフトは Software に書く）') }
        if ($taken.Contains($key)) { throw ($where + '.Name が、重なっています: ' + $name) }
        $taken.Add($key)
        $except = ConvertTo-CWSettingsExcept $list[$i] $where
        $products.Add([pscustomobject]@{ Name = $basic.Name; Key = $key; Kind = 'Product'; Source = $basic.Source; Versions = (ConvertTo-CWSettingsVersion $list[$i] $basic $where); Connectors = (ConvertTo-CWSettingsConnectors $list[$i] $basic $where); Level = (ConvertTo-CWSettingsLevel $list[$i] $where); Except = $except.Names; ExceptKeys = $except.Keys; Servers = (ConvertTo-CWSettingsServers $list[$i] $where $basic.Servers) })
    }
    $software = [Collections.Generic.List[object]]::new()
    $list = ConvertTo-CWSettingsList $Value['Software'] 'Software'
    for ($i = 0; $i -lt $list.Length; $i++) {
        $where = 'Software[' + $i + ']'
        Assert-CWSettingsObject $list[$i] @('Name') -Optional @('Level', 'Except', 'Version') -Where $where
        $name = ConvertTo-CWSettingsName $list[$i]['Name'] ($where + '.Name')
        $key = ConvertTo-CWNameWords $name
        if ($taken.Contains($key)) { throw ($where + '.Name が、重なっています: ' + $name) }
        $taken.Add($key)
        $except = ConvertTo-CWSettingsExcept $list[$i] $where
        $versions = [string[]]@()
        if (@($list[$i].Keys) -ccontains 'Version') { $versions = ConvertTo-CWSettingsVersionList $list[$i]['Version'] $script:CWSoftwareVersionPattern '"9.0.113" か ["9.0.113", "10.1.50"] のように書く。「.」で区切った数の後に、読めない字（+security-01、-lts など）が付く版は、数だけを書く。分からなければ、Version の項目を消す' ($where + '.Version') }
        # 公開元は、Java の8を 8u471 のように書く。8.0.472 や 8.472.08.1 を数のまま比べると、どれも「影響なし」になり、見逃す（7.3）。
        if ((Get-CWNamePhrases $key) -ccontains 'java se') {
            foreach ($text in $versions) { if ($text -cmatch '^[2-8](?:\.|$)') { throw ($where + '.Version の Java の版が、比べられない形です: ' + $text + '（java -version が示す 1.8.0_472 か、8u472 の形で書く）') } }
        }
        $software.Add([pscustomobject]@{ Name = $name; Key = $key; Kind = 'Software'; Source = $null; Versions = $versions; Connectors = @(); Level = (ConvertTo-CWSettingsLevel $list[$i] $where); Except = $except.Names; ExceptKeys = $except.Keys; Servers = @() })
    }
    if ($products.Count + $software.Count -eq 0) { throw 'Products と Software が、どちらも空です。監視するものを、1つ以上書きます。' }
    $change = $Value['ScoreChange']
    Assert-CWSettingsObject $change @('Notify', 'Direction', 'MinimumDifference', 'NotifyNewScorer') -Where 'ScoreChange'
    $notify = ConvertTo-CWSettingsFlag $change['Notify'] 'ScoreChange.Notify'
    if ($change['Direction'] -isnot [string] -or @('Both', 'Up') -cnotcontains $change['Direction']) { throw 'ScoreChange.Direction が、Both か Up ではありません。' }
    $difference = ConvertTo-CWSettingsStep $change['MinimumDifference'] 0.1 10 'ScoreChange.MinimumDifference'
    $newScorer = ConvertTo-CWSettingsFlag $change['NotifyNewScorer'] 'ScoreChange.NotifyNewScorer'
    return [pscustomobject]@{
        Products    = $products.ToArray()
        Software    = $software.ToArray()
        Targets     = ($products.ToArray() + $software.ToArray())
        UrgentScore = $urgent
        ScoreChange = [pscustomobject]@{ Notify = $notify; Direction = [string]$change['Direction']; MinimumDifference = $difference; NotifyNewScorer = $newScorer }
    }
}

function ConvertTo-CWSettingsData {
    # 辞書と一覧にした設定。判定の記録に残し、画面に送る形。ConvertTo-CWSettings で読み直せる。
    param([Parameter(Mandatory = $true)]$Settings)
    $data = [ordered]@{ Products = @(); Software = @() }
    foreach ($part in @('Products', 'Software')) {
        $items = [Collections.Generic.List[object]]::new()
        foreach ($item in $Settings.$part) {
            $entry = [ordered]@{ Name = $item.Name; Level = $item.Level; Except = @($item.Except) }
            if ($item.Versions.Length -gt 0) { $entry['Version'] = $item.Versions; if ($part -ceq 'Products') { $entry['Version'] = $item.Versions[0] } }
            if (@($item.Connectors).Count -gt 0) { $entry['Connectors'] = @(foreach ($connector in $item.Connectors) { [ordered]@{ Name = $connector.Name; Version = @($connector.Versions) } }) }
            if (@($item.Servers).Count -gt 0) { $entry['Servers'] = @($item.Servers) }
            $items.Add($entry)
        }
        $data[$part] = $items.ToArray()
    }
    $data['UrgentScore'] = $Settings.UrgentScore
    $change = $Settings.ScoreChange
    $data['ScoreChange'] = [ordered]@{ Notify = $change.Notify; Direction = $change.Direction; MinimumDifference = $change.MinimumDifference; NotifyNewScorer = $change.NotifyNewScorer }
    return $data
}

function Get-CWSettingsText {
    # 設定の中身を、1つの文にしたもの。2つの設定が同じかを比べるのに使う（8章）。
    param([Parameter(Mandatory = $true)]$Settings)
    return ConvertTo-CWJson (ConvertTo-CWSettingsData $Settings)
}

function Get-CWUsedSources {
    # 設定が使う取得元を、調査を行う順に並べたもの（7.3、8章）。
    param([Parameter(Mandatory = $true)]$Settings)
    $used = [Collections.Generic.List[string]]::new()
    foreach ($source in $script:CWInvestigationOrder) {
        $use = $source -ceq 'CISAKEV'
        if ($source -ceq 'NVD') { $use = @($Settings.Software).Count -gt 0 }
        if ($source -ceq 'NVDScore') { $use = @($Settings.Products).Count -gt 0 }
        foreach ($product in $Settings.Products) {
            if ($product.Source -ceq $source -or $product.Source -ceq $script:CWCompanionSources[$source]) { $use = $true }
            # 何が入っているかが分からなければ、知らせるものを選べない（7.1）。
            if ($source -ceq 'RedHatStreams' -and $product.Source -ceq 'RedHat' -and @($product.Servers).Count -gt 0) { $use = $true }
        }
        if ($use) { $used.Add($source) }
    }
    return , $used.ToArray()
}

function Read-CWSettingsFile {
    # 設定ファイルを読む。@{ Ok; Settings; Reason; Path }。通らなければ、Ok は $false で、Reason に
    # 場所と理由が入る。例外は投げない。読むときは、他のプログラムの読み書きを妨げない（4.2）。
    param([string]$Path = $script:CWSettingsPath, [ValidateRange(0, 600000)][int]$WaitMilliseconds = 60000)
    $result = [pscustomobject]@{ Ok = $false; Settings = $null; Reason = $null; Path = $Path }
    try { $text = Read-CWText -Path $Path -WaitMilliseconds $WaitMilliseconds }
    catch [IO.FileNotFoundException] { $result.Reason = '設定ファイルがありません（見本の config\settings.sample.json を写して作る）'; return $result }
    catch [IO.DirectoryNotFoundException] { $result.Reason = '設定ファイルがありません（見本の config\settings.sample.json を写して作る）'; return $result }
    catch [IO.IOException] { $result.Reason = '設定ファイルを読めません（' + $_.Exception.Message + '）'; return $result }
    catch [UnauthorizedAccessException] { $result.Reason = '設定ファイルを読めません（' + $_.Exception.Message + '）'; return $result }
    try { $result.Settings = ConvertTo-CWSettings (ConvertFrom-CWSettingsJson -Text $text) }
    catch { $result.Reason = $_.Exception.Message; return $result }
    $result.Ok = $true
    return $result
}
