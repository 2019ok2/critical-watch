# MySQL の版を比べて、使っている版に関係する脆弱性を選ぶ部品です。
#
# 設定に書いた版（例: 8.4.13.R5）を、次の2つと比べます。
# - Oracle の勧告に書いてある、影響を受ける版の範囲。例: 「Version 8.4.0-8.4.12」
# - AWS のページに書いてある、RDS で直った版。例: 「8.4.13.R5」
# 接続部品（アプリケーションから MySQL につなぐための部品。Connector/J など）の版は、Oracle の範囲とだけ
# 比べます。接続部品は、RDS には入らず、アプリケーションのサーバーに入れるものだからです。
# 比べ方を間違えると、影響のある脆弱性を見逃すか、関係の無いものを知らせることになります。
#
# 入口は、終わりにある2つの関数です。どちらも、判定（src\Judge.ps1）が呼びます。
# - Select-CWMySqlRows: Oracle の勧告の行（製品と版の範囲を書いた1件）から、使っている版に関係する行を選ぶ
# - Get-CWMySqlFixVersions: RDS で直った版から、更新先になる版を選ぶ
# そのほかの関数は、この2つのための部品です。版と範囲を読む2つ（ConvertTo- で始まるもの）は、
# ほかのファイルも使います。
# どの関数も、受け取った値だけで答えを出します。ファイルを読むことも、残すこともしません。名前のそろえ方には、
# src\Names.ps1 を使います。
#
# 版の書き方
# - 8.4.13: ふつうの版。始めの2つの数（8.4）を、「系列」と呼びます。
# - 8.4.13.R5: AWS が、8.4.13 に修正を加えて出した版（RDS の修正版）。
# - 8.0.46-RDS.20261202: 延長サポートの版。ふつうのサポートが終わった系列に、AWS が出します。
#   終わりの8けたは日付です。
# - 9.7.1 か 8.0.32.1: 接続部品の版。
#
# 新しさの決まり
# - 数を、前から順に、大きさで比べます。「8.4.9」より「8.4.13」が新しい版です。
# - 始めの3つの数が同じなら、R の後の数や日付で比べます。「8.4.13」より「8.4.13.R5」が新しく、
#   それより「8.4.14」が新しい版です。
# - 延長サポートの版も同じです。始めの3つの数が同じなら、日付の後のものが新しい版です。「8.0.46-RDS.20260908」
#   より「8.0.46-RDS.20261202」が新しい版です。
# - Oracle の範囲とは、始めの3つの数だけで比べます。Oracle の書く版には、R の後の数や日付が無いためです。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.1 の「MySQL の版の比べ方」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# サーバー本体の版を読むための、文字の並びの型（正規表現）です。当たる例: 「8.4.13」、「8.4.13.R5」、
# 「8.0.46-RDS.20261202」。当たらない例: 「8.4」（数が足りない）
$script:CWMySqlVersionPattern = [regex]::new('^([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,4})(?:\.R([0-9]{1,4})|-RDS\.([0-9]{8}))?$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# Oracle の勧告にある行の名前から、影響を受ける版の範囲を読む型です。当たる例:
# - 「MySQL Server Version 8.4.0-8.4.12」。8.4.0 から 8.4.12 までの意味です。
# - 「MySQL Server(Server: Optimizer) Version 8.0.29 and prior」。「and prior」は「それより前も」の意味です。
#   古い文書は、製品名のすぐ後に、部品の名前を括弧で書きます。
# - 「MySQL Connectors(MySQL Connectors_Connector/J) Version 9.7.0-9.7.1」。接続部品の行です。括弧の中の、
#   最後の「_」より後が、部品の名前です。
# 2026-12-31 に調べた文書では、どの行の名前も、この型で読める形でした。
$script:CWMySqlRangePattern = [regex]::new('^MySQL (?:Server|Connectors)(?:\((.+)\))? Version ([0-9]{1,4}(?:\.[0-9]{1,4})+)(?: *- *([0-9]{1,4}(?:\.[0-9]{1,4})+)|( and prior))?$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)

# 設定の Connectors に書ける、接続部品の名前です（設計書 7.3）。
$script:CWMySqlConnectors = @('Connector/J', 'Connector/Python', 'Connector/ODBC', 'Connector/C++', 'Connector/NET', 'Connector/Node.js')
# 接続部品の版の型です。数が、3つか4つ並びます。当たる例: 「9.7.1」、「8.0.32.1」
$script:CWMySqlConnectorVersion = [regex]::new('^[0-9]{1,4}(?:\.[0-9]{1,4}){2,3}$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)

function ConvertTo-CWMySqlVersion {
    # 版の文を読んで、比べられる形にします。文字のままで比べると、「8.4.9」が「8.4.13」より後に並んでしまい、
    # 新しさが分からないためです。
    # 例: 「8.4.13.R5」は、Numbers が 8、4、13 の3つ、Extra が 5
    #
    # 返す値（表）。知っている形でなければ、値なし（$null）
    #   Text: もとの文
    #   Numbers: 始めの3つの数
    #   Extra: R の後の数か、延長サポートの版の日付。どちらも無ければ 0
    param([AllowEmptyString()][string]$Text)
    $match = $script:CWMySqlVersionPattern.Match($Text)
    if (-not $match.Success) { return $null }
    # 型で読み取った部分のうち、4つ目が R の後の数、5つ目が日付です。どちらかがあれば、数にして持ちます。
    $extra = 0
    foreach ($group in @(4, 5)) { if ($match.Groups[$group].Success) { $extra = [int]$match.Groups[$group].Value } }
    return [ordered]@{ Text = $Text; Numbers = [int[]]@($match.Groups[1].Value, $match.Groups[2].Value, $match.Groups[3].Value); Extra = $extra }
}

function Compare-CWMySqlNumbers {
    # 2つの版の数を、前から順に比べます。例: 8.4.13 と 8.4.14 なら -1（左が古い）、
    # 8.4.13 と 8.0.46 なら 4（左が新しい）
    # 短いほうにある数だけを比べます。そのため、「26.10」は、26.10 系のどの版と比べても、同じになります。
    # Oracle が系列だけを書いた「Version 26.10」は、その系列のすべての版を指すためです。接続部品の「8.0.32.1」
    # も、「8.0.32」と同じになります。
    #
    # 受け取る値
    #   Left、Right: 比べる2つの版の、数の並び
    # 返す値: 左が古ければ負の数、同じなら 0、左が新しければ正の数
    param([Parameter(Mandatory = $true)][int[]]$Left, [Parameter(Mandatory = $true)][int[]]$Right)
    for ($i = 0; $i -lt [Math]::Min($Left.Length, $Right.Length); $i++) { if ($Left[$i] -ne $Right[$i]) { return $Left[$i] - $Right[$i] } }
    return 0
}

function ConvertTo-CWMySqlRange {
    # Oracle の勧告にある行の名前から、影響を受ける版の範囲を読みます。
    #
    # 返す値（表）。読めない書き方なら、値なし（$null）
    #   Part: 括弧の中にある部品の名前を、そろえたもの。例: connector j。書いていなければ、空の文。
    #     接続部品の行でだけ使う
    #   From: 始めに書いてある版の、数の並び。例: 「8.4.0-8.4.12」なら 8、4、0
    #   To: 「-」の後に書いてある版の、数の並び。無ければ、値なし
    #   Prior: 「and prior」（それより前も）と書いてあるか
    param([AllowEmptyString()][string]$Name)
    $match = $script:CWMySqlRangePattern.Match($Name)
    if (-not $match.Success) { return $null }
    $to = $null
    if ($match.Groups[3].Success) { $to = [int[]]$match.Groups[3].Value.Split('.') }
    # 部品の名前は、括弧の中の、最後の「_」より後です。「_」で分けて、最後の1つ（[-1]）を使います。
    return [ordered]@{ Part = (ConvertTo-CWNameWords $match.Groups[1].Value.Split('_')[-1]); From = [int[]]$match.Groups[2].Value.Split('.'); To = $to; Prior = $match.Groups[4].Success }
}

function Test-CWMySqlRange {
    # 版が、Oracle の書いた範囲に入るかを調べます。
    #
    # 受け取る値
    #   Range: 範囲（ConvertTo-CWMySqlRange が返したもの）
    #   Numbers: 調べる版の、数の並び。R の後の数や日付は入れない
    #   OwnSeries: 同じ CVE の行の中に、調べる版と同じ系列の行があるか
    # 返す値: 範囲に入れば「はい」
    param([AllowNull()]$Range, [Parameter(Mandatory = $true)][int[]]$Numbers, [bool]$OwnSeries)
    # 読めない範囲には、入るものとします。見逃さないためです。
    if ($null -eq $Range) { return $true }
    # 「and prior」の行の読み方です。1つの CVE に、「5.7.44 and prior」「8.0.35 and prior」「8.2.0 and prior」
    # の3行が並ぶことがあります。このとき 8.0.36 は、8.0 系の範囲（8.0.35 まで）を過ぎているので、
    # 影響を受けません。ところが、8.2.0 より前でもあるので、そのまま比べると、3つ目の範囲に入ってしまいます。
    # そこで、調べる版と同じ系列の行があるときは、ほかの系列の「and prior」には入らないものとします。
    # 同じ系列の行が1つも無いときは、系列を問わず、書いてある版と同じか、それより前なら、入るものとします。
    # 系列は、版の初めの2つの数（[0..1]）で比べます。
    if ($Range.Prior) {
        if ($OwnSeries -and (Compare-CWMySqlNumbers $Range.From[0..1] $Numbers[0..1]) -ne 0) { return $false }
        return (Compare-CWMySqlNumbers $Numbers $Range.From) -le 0
    }
    # 版が1つだけ書いてある行では、その版と同じときに入ります。「8.4.12」なら、その版だけです。「26.10」なら、
    # 26.10 系のすべてです。
    if ($null -eq $Range.To) { return (Compare-CWMySqlNumbers $Numbers $Range.From) -eq 0 }
    # 「8.4.0-8.4.12」の形では、8.4.0 以上、8.4.12 以下なら入ります。
    return (Compare-CWMySqlNumbers $Numbers $Range.From) -ge 0 -and (Compare-CWMySqlNumbers $Numbers $Range.To) -le 0
}

function Get-CWMySqlMatch {
    # 1つの版を、ある CVE の行すべての範囲と比べます。
    #
    # 受け取る値
    #   Ranges: 行の番号から、その行の範囲（ConvertTo-CWMySqlRange が返したもの）が分かる表
    #   Numbers: 調べる版の、数の並び
    # 返す値（表）
    #   Own: 調べる版と同じ系列の行があるか
    #   In: 版が範囲に入る行の、番号の一覧
    #   Later: 範囲に入らない行の中に、始めに書いてある版（From）が、調べる版より新しい行があるか
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Ranges, [Parameter(Mandatory = $true)][int[]]$Numbers)
    # 先に、同じ系列の行があるかを調べます。これによって、「and prior」の行の読み方が変わるためです。
    $own = $false
    foreach ($range in $Ranges.Values) { if ($null -ne $range -and (Compare-CWMySqlNumbers $range.From[0..1] $Numbers[0..1]) -eq 0) { $own = $true } }
    # 行を1つずつ調べて、版が範囲に入る行の番号を集めます。入らない行では、始めに書いてある版が、
    # 調べる版より新しいかを見ます。
    $in = [Collections.Generic.List[int]]::new()
    $later = $false
    foreach ($i in $Ranges.Keys) {
        if (Test-CWMySqlRange -Range $Ranges[$i] -Numbers $Numbers -OwnSeries $own) { $in.Add($i) }
        elseif ((Compare-CWMySqlNumbers $Numbers $Ranges[$i].From) -lt 0) { $later = $true }
    }
    return @{ Own = $own; In = $in.ToArray(); Later = $later }
}

function Get-CWMySqlServerState {
    # ある CVE が、MySQL のサーバー本体の1つの版に影響するかを決めます。
    #
    # 次の順に調べて、初めに当てはまったもので決めます。
    # 1. 調べる版で、もう直っている: 関係なし
    # 2. Oracle の書いた範囲に入る: 影響あり
    # 3. Oracle が、同じ系列の行を書いているのに、その範囲に入らない: 関係なし
    # 4. Oracle は同じ系列を書いていないが、AWS が、同じ系列の、調べる版より新しい版で直した: 影響あり
    # 5. ここまでで決まらない: AWS のページを一度も読めていないときと、影響が無いと読める手がかりがあるときは、
    #    関係なし。どちらでもなければ、「確かめられない」
    #
    # 受け取る値
    #   Ranges: 本体の行の、番号と範囲の表。「影響なし」と書いてある行は入れない
    #   Text: 調べる版。設定の版か、入れ替える前の版。例: 8.4.13.R5
    #   Fixed: その CVE が、RDS で直った版の一覧（AWS のページから読んだもの）
    #   Series: その CVE を載せた勧告に書いてある、本体の系列の一覧。例: 8.4、9.7
    #   Read: AWS のページを、一度でも読めているか
    # 返す値（表）
    #   State: 答え。In（影響あり）、Unsure（影響するかは確かめられない）、None（関係なし）
    #   Rows: 答えの根拠にした、行の番号の一覧
    #   Done: 調べる版で、もう直っているか
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Ranges, [Parameter(Mandatory = $true)][string]$Text, [AllowEmptyCollection()][object[]]$Fixed, [AllowEmptyCollection()][object[]]$Series, [bool]$Read)
    # 「関係なし」の答えを、先に作っておきます。行が1つも無ければ、すぐに、これを返します。
    $none = @{ State = 'None'; Rows = [int[]]@(); Done = $false }
    if ($Ranges.Count -eq 0) { return $none }
    $version = ConvertTo-CWMySqlVersion $Text
    # AWS のページにある、直った版を調べます。使うのは、調べる版と同じ系列の版だけです。
    # - 調べる版より新しい版で直っている: 調べる版には、まだ残っています。例: 調べる版が 8.4.13、
    #   直った版が 8.4.13.R5
    # - 始めの3つの数が同じで、調べる版か、それより前の版で直っている: 調べる版では、もう直っています。
    #   例: 調べる版が 8.4.13.R6、直った版が 8.4.13.R5
    # - 始めの3つの数が、調べる版より小さい版で直っている: 使いません。例: 調べる版が 8.4.14、
    #   直った版が 8.4.13.R5。修正版に入れた修正が、次のマイナーバージョン（8.4.14）にも入っているとは、
    #   AWS のページに書いていないためです。
    $later = $false
    foreach ($name in $Fixed) {
        $fix = ConvertTo-CWMySqlVersion ([string]$name)
        if ($null -eq $fix -or (Compare-CWMySqlNumbers $fix.Numbers[0..1] $version.Numbers[0..1]) -ne 0) { continue }
        $order = Compare-CWMySqlNumbers $fix.Numbers $version.Numbers
        if ($order -gt 0 -or ($order -eq 0 -and $fix.Extra -gt $version.Extra)) { $later = $true } elseif ($order -eq 0) { $none.Done = $true }
    }
    # もう直っていれば、関係なしです。そうでなければ、Oracle の範囲と比べ、どれかに入れば、影響ありです。
    # 同じ系列の行があるのに、どの範囲にも入らないなら、影響を受けない版です。
    if ($none.Done) { return $none }
    $match = Get-CWMySqlMatch -Ranges $Ranges -Numbers $version.Numbers
    if ($match.In.Length -gt 0) { return @{ State = 'In'; Rows = $match.In; Done = $false } }
    if ($match.Own) { return $none }

    # ここからは、Oracle が、この CVE の行に、調べる版の系列を1つも書いていないときの決め方です。Oracle は、
    # サポートの終わった系列を、勧告に書かなくなります（8.0 は2026年4月21日、5.7 は2023年10月17日の勧告が
    # 最後）。そのため、書いていなくても、影響が無いとは言えません。
    # AWS が、同じ系列の、調べる版より新しい版で直していれば、調べる版には残っています。
    if ($later) { return @{ State = 'In'; Rows = [int[]]@($Ranges.Keys); Done = $false } }
    # ここに来るのは、AWS のページにも、調べる版より新しい、直った版が無いときです。AWS のページを一度も
    # 読めていなければ、直したかどうかも分かりません。このときは「確かめられない」とは決めず、
    # 関係なしとしておきます。読めないことは、運用の問題として、別に知らせます。
    if (-not $Read) { return $none }
    # この CVE を載せた勧告に、ほかの CVE の分として、この系列が書いてあれば、この CVE の影響は無いと読めます。
    # 影響があれば、この CVE の行にも書いたはずだからです。
    # この系列より新しい系列が、勧告に1つも無ければ、この系列が出る前の勧告です。これも、影響は無いと読めます。
    $newer = $false
    foreach ($name in $Series) {
        $order = Compare-CWMySqlNumbers ([int[]]([string]$name).Split('.')) $version.Numbers[0..1]
        if ($order -eq 0) { return $none }
        if ($order -gt 0) { $newer = $true }
    }
    if (-not $newer) { return $none }
    # どちらの手がかりも無ければ、影響するかは分かりません。見逃さないように、「確かめられない」として残します。
    return @{ State = 'Unsure'; Rows = [int[]]@($Ranges.Keys); Done = $false }
}

function Get-CWMySqlConnectorState {
    # ある CVE が、接続部品の1つの版に影響するかを決めます。AWS のページは使いません。接続部品は、
    # RDS には入っていないためです。
    #
    # 受け取る値
    #   Ranges: 接続部品の行の、番号と範囲の表。「影響なし」と書いてある行は入れない
    #   Key: 調べる部品の名前を、そろえたもの。例: connector j
    #   Text: 調べる版。例: 9.7.1
    # 返す値: Get-CWMySqlServerState と同じ形の表。Done は、いつも「いいえ」
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Ranges, [Parameter(Mandatory = $true)][string]$Key, [Parameter(Mandatory = $true)][string]$Text)
    $known = [string[]]@($script:CWMySqlConnectors | ForEach-Object { ConvertTo-CWNameWords $_ })
    # この部品についての行だけを選びます。ただし、次の行は、どの部品の行か分からないので、
    # どの部品にも当たるものとします。見逃さないためです。
    # - 範囲を読めない行
    # - 部品の名前が無い行。2023年1月から2024年7月の文書の「MySQL Connectors Version 8.3.0 and prior」など
    # - 名前が、設定に書ける6つの部品の、どれでもない行
    $own = @{}
    foreach ($i in $Ranges.Keys) { if ($null -eq $Ranges[$i] -or -not $Ranges[$i].Part -or $Ranges[$i].Part -ceq $Key -or $known -cnotcontains $Ranges[$i].Part) { $own[$i] = $Ranges[$i] } }
    $match = Get-CWMySqlMatch -Ranges $own -Numbers ([int[]]$Text.Split('.'))
    if ($match.In.Length -gt 0) { return @{ State = 'In'; Rows = $match.In; Done = $false } }
    # ここからは、どの範囲にも入らないときの決め方です。Oracle は、そのとき支援している版だけを書きます。
    # 使っている版と同じ系列の行が無く、それより新しい版の行があるときは、支援が終わった版なので、
    # 書かれなかっただけかもしれません。そこで、「確かめられない」とします。
    # 次のどれかなら、関係なしです。
    # - この部品についての行が、1つも無い
    # - 同じ系列の行があるのに、どの範囲にも入らない
    # - 書いてあるどの版よりも、新しい版を使っている
    if ($match.Later -and -not $match.Own) { return @{ State = 'Unsure'; Rows = [int[]]@($own.Keys); Done = $false } }
    return @{ State = 'None'; Rows = [int[]]@(); Done = $false }
}

function Select-CWMySqlRows {
    # ある CVE について Oracle が書いた行から、設定に書いた版に関係する行を選びます（設計書 7.1）。
    #
    # 受け取る値
    #   Rows: その CVE の、MySQL の行の一覧（Oracle の勧告から読んだもの）
    #   Versions: 使っているサーバー本体の版の一覧。1つは、Text（版）と Also（入れ替える前の版）を持つ
    #   Connectors: 使っている接続部品の一覧。1つは、Name（名前）、Key（そろえた名前）、Versions（版の一覧。
    #     形は本体と同じ）を持つ
    #   Fixed: その CVE が、RDS で直った版の一覧（AWS のページから読んだもの）
    #   Series: その CVE を載せた勧告に書いてある、サーバー本体の系列の一覧
    #   Read: AWS のページを、一度でも読めているか。読めていない間は、本体の行を「確かめられない」とは決めない
    # 返す値（表）
    #   Rows: 関係する行の一覧
    #   Done: 設定の版で、もう直っているか（版を変えた回は、入れ替える前の版も見る）。直っていれば、
    #     影響のある本体の行は残さない。判定は、この CVE を「更新済み」として数える
    #
    # Also は、設定の版を変えた回にだけ、値が入ります。そのときは、入れ替える前の版のどれかと答えが
    # 同じときだけ、関係ありとします。前から知らせていた CVE と、版を変えたために新しく関係ありになった CVE
    # とを、分けるためです（設計書 5.5）。
    #
    # 選んだ行のうち、接続部品の行と、影響するかを確かめられない行には、Label（知らせに書く名前と版）
    # を付けます。例: 「Connector/J 9.7.1」、「MySQL Server 8.0 系」。確かめられない行には、
    # Unsure（確かめられないという印）も付けます。
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Rows, [Parameter(Mandatory = $true)][object[]]$Versions, [AllowEmptyCollection()][object[]]$Connectors = @(),
        [AllowEmptyCollection()][object[]]$Fixed = @(), [AllowEmptyCollection()][object[]]$Series = @(), [bool]$Read = $true
    )
    # 行を、サーバー本体のものと、接続部品のものに分けて、それぞれの範囲を読みます。
    $servers = @{}
    $parts = @{}
    $list = [Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $Rows.Length; $i++) {
        # 「影響なし」と書いてある行は、比べずに、本体の分だけを、そのまま残します。「影響なしと書いてある」
        # ことと、「何も書いていない」ことを、判定が分けて知らせるためです。
        $server = [string]$Rows[$i]['Item'] -ceq 'MySQL Server'
        if ([string]$Rows[$i]['Status'] -ceq 'NotAffected') { if ($server) { $list.Add($Rows[$i]) }; continue }
        if ($server) { $servers[$i] = ConvertTo-CWMySqlRange ([string]$Rows[$i]['Name']) } else { $parts[$i] = ConvertTo-CWMySqlRange ([string]$Rows[$i]['Name']) }
    }

    # 選んだ行を、結果に加える処理です。$add という名前を付けて、下の2か所で使います。
    # 影響ありの本体の行は、もとの行を、そのまま加えます。名前が「MySQL Server」のままの行に、判定が、
    # 更新先の RDS の版を付けるためです。
    # そのほかの行は、写しを作り、写しに Label などを付けて加えます。付ける名前は版ごとに違い、
    # 同じ行が2つの版に当たることもあるので、もとの行は書き換えません。
    #
    # 受け取る値
    #   State: 版の答え（Get-CWMySqlServerState か Get-CWMySqlConnectorState が返したもの）
    #   Label: 知らせに書く名前と版
    #   Always: 影響ありの行にも Label を付けるか。接続部品では「はい」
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
    # サーバー本体の版を、1つずつ調べます。入れ替える前の版があれば、その答えも調べ、
    # 同じ答えがあったときだけ、行を加えます。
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
    # 接続部品も、使っている版ごとに、同じように調べます。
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
    # RDS で直った版のうち、設定の版からの更新先になるものを選びます。知らせに「更新できる」と書くか、
    # どの版を書くかが、これで決まります。
    # 更新先にするのは、設定の版と同じ系列で、それより新しい版です。例: 設定が 8.4.13 なら、
    # 8.4.13.R5 と 8.4.14.R1 は当たります。8.4.12.R2（設定より古い版）と 8.0.46-RDS.20261202（別の
    # 系列）は当たりません。
    # 延長サポートの版も数えます。その版が出るのは、ふつうのサポートが終わる系列だけで、直した版が、
    # ほかに無いためです。
    #
    # 受け取る値
    #   Fixed: その CVE が、RDS で直った版の一覧
    #   Versions: 設定の版。設定の版を変えた回は、入れ替える前の版も入る。そのときは、
    #     どの版から見ても更新先になるものだけを返す
    # 返す値: 更新先になる版の一覧。新しい順
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Fixed, [Parameter(Mandatory = $true)][string[]]$Versions)
    $items = [Collections.Generic.List[object]]::new()
    foreach ($name in $Fixed) {
        $fix = ConvertTo-CWMySqlVersion ([string]$name)
        if ($null -eq $fix) { continue }
        # 設定の版のどれか1つから見て、系列が違うか、新しくなければ、更新先にしません。
        $good = $true
        foreach ($text in $Versions) {
            $version = ConvertTo-CWMySqlVersion $text
            if ((Compare-CWMySqlNumbers $fix.Numbers[0..1] $version.Numbers[0..1]) -ne 0) { $good = $false }
            $order = Compare-CWMySqlNumbers $fix.Numbers $version.Numbers
            if ($order -lt 0 -or ($order -eq 0 -and $fix.Extra -le $version.Extra)) { $good = $false }
        }
        if ($good) { $items.Add([pscustomobject]@{ Text = $fix.Text; Third = $fix.Numbers[2]; Extra = $fix.Extra }) }
    }
    # 3つ目の数、R の後の数（か日付）の順に比べて、新しい版から並べます。始めの2つの数は、どれも同じです。
    return , [string[]]@($items | Sort-Object -Property Third, Extra -Descending | ForEach-Object { $_.Text })
}
