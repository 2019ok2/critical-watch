# 人が書いた設定ファイルを読み、書き間違いを見つける部品です。
#
# 設定ファイルは config\settings.json です。何を監視し、どう知らせるかを、人が1つのファイルに書きます。
# このシステムは読むだけで、書き換えません。
# 使うのは、収集（src\Collect.ps1）と、書いた設定を確かめる Test-Settings.ps1（いちばん上のフォルダー）
# などです。収集は、初めに1回だけ読みます。書き換えた設定は、次の収集から効きます。
#
# 設定ファイルに書く項目（見本は config\settings.sample.json、くわしい書き方は README）
#   Products: 監視する基本の製品の一覧。RHEL 8、Amazon Linux 2023、MySQL から選ぶ。無ければ、
#     空の一覧（[]）を書く
#   Software: 監視する、個別に入れたソフトの一覧。Apache Tomcat など。無ければ、空の一覧（[]）を書く
#   UrgentScore: すぐに知らせるスコアの下限。0.0 から 10.0 までの、0.1 刻みの数。書かなければ 9.0
#   ScoreChange: スコアが変わったときに、どう知らせるか。必ず書く
# Products と Software の、製品1つずつに書く項目
#   Name: 製品の名前。必ず書く
#   Level: 通知の範囲。Critical（重大だけ）か Important（重要まで）。書かなければ Important
#   Except: 知らせから除くものの名前。書かなくてもよい
#   Version: 使っている版。MySQL には必ず書く。個別に入れたソフトには、分かれば書く。
#     RHEL 8 と Amazon Linux 2023 には書けない
#   Connectors: 使っている MySQL の接続部品（Connector/J など）。MySQL にだけ書ける。
#     書いていないものは知らせない
#   Servers: サーバーの名前。書くと、そのサーバーに入っているものだけを知らせる。
#     RHEL 8 と Amazon Linux 2023 にだけ書ける
# どの取得元で調べるかと、製品名をどう当てるかは、設定には書きません。プログラムが持っています（下の表と
# src\Names.ps1）。取得元ごとの呼び名を知らなくても、設定を書けるようにするためです。
#
# 設定ファイルは、全体が正しいときだけ使います。1か所でも間違いがあれば、そのファイルは使いません。
# 正しい項目だけを使うと、「RHEL8」と書き間違えた製品の監視が、黙って外れるためです。間違った所を、
# 指定が無いときの値に置き換えることもしません。
# 間違いがあったときは、場所と理由を返します。その後どうするかは、呼んだ側が決めます（設計書 8章）。収集は、
# 前に通った設定で監視を続け、「設定の問題」として人に知らせます。前に通った設定がまだ無ければ、
# 調査も判定もせず、設定の問題だけを知らせます。
#
# 設定ファイルは、JSON という形（{ "名前": 値 } の並び）で書きます。PowerShell にも JSON を読む
# 命令がありますが、ここでは使わず、この部品が初めから1文字ずつ読みます。同じ項目が2回ある、余分な「,」がある、
# コメントが混じる、といった書き間違いの受け方が PowerShell の版で違い、黙って通すものがあるためです。
# 自分で読めば、間違いの場所を「3行目」のように示すこともできます。
#
# この部品は、ほかの部品も使います。src\Store.ps1（ファイルの読み取り）、src\Names.ps1（名前のそろえ方）、
# src\MySqlVersion.ps1 と src\SoftwareVersion.ps1（版の形）です。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.3 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 設定ファイルの場所です。このシステムのフォルダーの中の、config\settings.json です。
$script:CWSettingsPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'config\settings.json'
# 基本の製品の表です。Products の Name に書けるのは、この3つだけです（設計書 7.3）。1行が、1つの製品です。
#   Name: 設定に書く名前
#   Source: その製品の脆弱性を調べる取得元
#   NeedsVersion: 使っている版（Version）を、必ず書く製品か。この項目の無い製品は「いいえ」
#   Servers: サーバーの一覧で、入っているものだけに絞れる製品か（設計書 7.4）
$script:CWBasicProducts = @(
    [ordered]@{ Name = 'RHEL 8'; Source = 'RedHat'; Servers = $true }
    [ordered]@{ Name = 'Amazon Linux 2023'; Source = 'AmazonLinux2023'; Servers = $true }
    [ordered]@{ Name = 'MySQL'; Source = 'OracleMySQL'; NeedsVersion = $true; Servers = $false }
)
# 重大か重要かを決めるのに使う取得元です。調査を行う順に並べてあります（設計書 8章）。
#   NVD: 個別に入れたソフトの脆弱性。Software に1つでも書いてあるときだけ使う
#   NVDScore: 基本の製品の脆弱性について、NVD に載っているスコア（ほかの機関が付けたものも含む）。
#     Products に1つでも書いてあるときだけ使う
#   CISAKEV: 悪用が確認された脆弱性の一覧。いつも使う
#   AmazonLinux2023: Amazon Linux 2023 の、修正版が出た脆弱性（ALAS という勧告）
#   AmazonLinuxVEX: Amazon Linux 2023 の、修正版がまだ無い脆弱性（VEX という文書）
#   OracleMySQL: MySQL の脆弱性
#   RedHat: RHEL 8 の脆弱性
$script:CWSourceOrder = @('NVD', 'NVDScore', 'CISAKEV', 'AmazonLinux2023', 'AmazonLinuxVEX', 'OracleMySQL', 'RedHat')
# 調査をするすべての取得元です。調査を行う順に並べてあります。上の一覧に、重大か重要かを決めるのには使わない
# 2つを加えたものです。
#   RdsMySQL: RDS for MySQL の、どの版で直ったか。MySQL を監視するときに使う。修正版があるかと、
#     使っている版に関係があるかを決めるのに使う
#   RedHatStreams: RHEL 8 の部品（Node.js 20 など）のサポートが終わる月。RHEL 8 に Servers を書いたときに使う。
#     定期報告にだけ使う
$script:CWInvestigationOrder = @('NVD', 'NVDScore', 'CISAKEV', 'AmazonLinux2023', 'AmazonLinuxVEX', 'OracleMySQL', 'RdsMySQL', 'RedHat', 'RedHatStreams')
# 1つの製品を2つの取得元で調べるための、組み合わせの表です。右の取得元を使うときは、左の取得元も使います。
# - Amazon Linux 2023: 修正版が出た勧告（ALAS）と、修正版がまだ無い脆弱性（VEX）は、別の所に載っています。
# - MySQL: 脆弱性は Oracle の勧告に、RDS のどの版で直ったかは AWS のページに載っています。
$script:CWCompanionSources = @{ AmazonLinuxVEX = 'AmazonLinux2023'; RdsMySQL = 'OracleMySQL' }
# 通知の範囲（Level）に書ける言葉と、画面や進行ログに出す言い方です（設計書 5.1）。
#   Critical: すぐに知らせるもの（重大と、悪用を確認済みのもの）だけ
#   Important: それに加えて、重要なものも定期報告に載せる
# 書かなければ Important です。書き忘れで、知らせが減らないようにするためです（設計書 7.3）。
$script:CWSettingsLevels = [ordered]@{ Critical = '重大だけ'; Important = '重要まで' }
# すぐに知らせるスコアの下限（UrgentScore）を、書かなかったときの値です（設計書 5.1）。
# スコアがこの値以上のものは、重大として、すぐに知らせます。
$script:CWDefaultUrgentScore = [decimal]9.0
# 数を文にするときと、文を数にするときに、小数点をいつも「.」にするための指定です。
# PC の国の設定に左右されません。
$script:CWSettingsInvariant = [Globalization.CultureInfo]::InvariantCulture
# 設定ファイルに書いてある数を見つける、文字の並びの型（正規表現）です。当たる例: 9、9.0、-1、1e1（10 のこと）
# 初めの「\G」は、「いま読んでいる所から」という印です。
$script:CWSettingsNumber = [regex]::new('\G-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?', [Text.RegularExpressions.RegexOptions]::CultureInvariant)

# ここから ConvertFrom-CWSettingsJson までは、設定ファイルの文を、JSON として1文字ずつ読む関数です。
#
# いちばん下の ConvertFrom-CWSettingsJson が入口です。State という表を1つ作り、上の関数に渡します。
# State の Text には、文の全体が入っています。Index は、いま何文字目を読んでいるかです（初めの文字が 0）。
# どの関数も、読んだ分だけ Index を進めます。次の関数は、その続きから読めます。

function Get-CWSettingsPlace {
    # 設定ファイルの中の場所を、「3行目」のような文にします。間違いを知らせるときに、
    # どこを直せばよいかを示すためです。
    # 初めからその場所までに、改行がいくつあるかを数えて決めます。
    #
    # 受け取る値
    #   State: 読んでいる途中の状態（上の説明）
    #   Index: 何文字目の行を知りたいか。指定が無ければ、いま読んでいる所
    param([Parameter(Mandatory = $true)]$State, [int]$Index = -1)
    if ($Index -lt 0) { $Index = $State.Index }
    $line = 1
    $limit = [Math]::Min($Index, $State.Text.Length)
    for ($i = 0; $i -lt $limit; $i++) { if ($State.Text[$i] -eq "`n") { $line++ } }
    return ([string]$line + '行目')
}

function Skip-CWSettingsSpace {
    # 空白、タブ、改行をとばします。JSON では、これらがいくつあっても、意味は変わりません。
    param([Parameter(Mandatory = $true)]$State)
    while ($State.Index -lt $State.Text.Length -and " `t`r`n".IndexOf($State.Text[$State.Index]) -ge 0) { $State.Index++ }
}

function Assert-CWSettingsNoComment {
    # いま読んでいる所に「/」があれば、コメントとみなして、エラーとして止めます。
    # JSON にはコメントが無いので、設定ファイルに「// 説明」のようなメモは書けません。
    param([Parameter(Mandatory = $true)]$State)
    if ($State.Index -lt $State.Text.Length -and $State.Text[$State.Index] -eq '/') { throw ((Get-CWSettingsPlace $State) + ': コメントは書けません（JSON には、コメントがありません）。') }
}

function Read-CWSettingsString {
    # 「"」で囲んだ文字を読んで返します。読み終わると、閉じの「"」の次まで進みます。
    # JSON では、「\」と次の文字を合わせて、そのままでは書けない文字を表します。たとえば「\"」は「"」、「\\」
    # は「\」そのものです。
    param([Parameter(Mandatory = $true)]$State)
    # 始まりの場所を覚えておきます。閉じの「"」が無いときに、どこから始まった文字かを知らせるためです。
    $start = $State.Index
    $text = $State.Text
    $builder = [Text.StringBuilder]::new()
    $State.Index++
    # 閉じの「"」が来るまで、1文字ずつ読みます。その前に行かファイルが終わったら、「"」
    # の閉じ忘れとして止めます。
    while ($true) {
        if ($State.Index -ge $text.Length -or $text[$State.Index] -eq "`n" -or $text[$State.Index] -eq "`r") { throw ((Get-CWSettingsPlace $State $start) + ': 文字列が、「"」で閉じていません。') }
        $char = $text[$State.Index]
        $State.Index++
        # 「"」なら、読み終わりです。「\」でもない、ふつうの文字なら、そのまま加えて次へ進みます。
        if ($char -eq '"') { return $builder.ToString() }
        if ($char -ne '\') { [void]$builder.Append($char); continue }
        # ここに来るのは、「\」を読んだときだけです。次の1文字を見て、表している文字に直します。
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
            # 「\u」の後ろの4つの字は、文字の番号です。0から9とAからFで書く数（16進数）です。
            # 例: 「\u0020」は空白
            'u' {
                $hex = ''
                if ($State.Index + 4 -le $text.Length) { $hex = $text.Substring($State.Index, 4) }
                if ($hex -cnotmatch '^[0-9A-Fa-f]{4}$') { throw ((Get-CWSettingsPlace $State) + ': 文字列の中の「\u」の後ろが、4桁の16進数ではありません。') }
                [void]$builder.Append([char][Convert]::ToInt32($hex, 16))
                $State.Index += 4
            }
            # ほかの字が続く「\」は使えません。たとえば「C:\Zabbix」と書くと、ここで止まります。「C:\\Zabbix」
            # が正しい書き方です。
            default { throw ((Get-CWSettingsPlace $State) + ': 文字列の中に、使えない「\' + $escape + '」があります。「\」そのものは「\\」と書きます。') }
        }
    }
}

function Read-CWSettingsValue {
    # JSON の値を1つ読んで返します。読み方は、始めの1文字で決まります。
    # - 「{」: 項目の集まりです。名前を付けて値をしまった表にして返します。順番は、書いてあるとおりです。
    #   名前の大文字と小文字は区別します。
    # - 「[」: 一覧です。
    # - 「"」: 文字です。
    # - ほかの字: true（はい）、false（いいえ）、null（値なし）か、数です。
    # 「{ }」と「[ ]」の中にも、値があります。その1つずつを読むのにも、この関数を使います。
    # JSON の書き方に合わなければ、行の番号と理由を付けて、エラーとして止めます。
    param([Parameter(Mandatory = $true)]$State)
    # 空白と改行をとばし、始めの1文字を見ます。
    Skip-CWSettingsSpace $State
    $text = $State.Text
    if ($State.Index -ge $text.Length) { throw ((Get-CWSettingsPlace $State) + ': 値が要るところで、ファイルが終わっています。') }
    $char = $text[$State.Index]
    # 「{」なら、「"名前": 値」を1つずつ読み、表に加えていきます。
    if ($char -eq '{') {
        $start = $State.Index
        $State.Index++
        $map = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
        Skip-CWSettingsSpace $State
        # すぐに「}」が来れば、項目が1つも無い表です。「return , 」の「,」は、表や一覧を、
        # ばらさずに1つのまとまりとして返すための印です。
        if ($State.Index -lt $text.Length -and $text[$State.Index] -eq '}') { $State.Index++; return , $map }
        while ($true) {
            # 次の項目の名前を読みます。ここで「}」が来るのは、最後の項目の後ろに、余分な「,」があるときです。
            Skip-CWSettingsSpace $State
            Assert-CWSettingsNoComment $State
            if ($State.Index -ge $text.Length) { throw ((Get-CWSettingsPlace $State $start) + ': 「{」が、「}」で閉じていません。') }
            if ($text[$State.Index] -eq '}') { throw ((Get-CWSettingsPlace $State) + ': 「,」の後ろに、項目がありません。最後の項目の後ろには「,」を書きません。') }
            if ($text[$State.Index] -ne '"') { throw ((Get-CWSettingsPlace $State) + ': 項目の名前が、「"」で始まっていません（「' + $text[$State.Index] + '」がある）。') }
            # 同じ名前の項目が2回あれば、止めます。どちらの値を使えばよいかを決められないためです。
            $place = Get-CWSettingsPlace $State
            $name = Read-CWSettingsString $State
            if ($map.Contains($name)) { throw ($place + ': 同じ項目が2回あります: ' + $name) }
            # 名前の後ろの「:」を確かめてから、値を読みます。
            Skip-CWSettingsSpace $State
            if ($State.Index -ge $text.Length -or $text[$State.Index] -ne ':') { throw ((Get-CWSettingsPlace $State) + ': 項目の名前 ' + $name + ' の後ろに、「:」がありません。') }
            $State.Index++
            $map[$name] = Read-CWSettingsValue $State
            # 値の後ろを見ます。「,」なら次の項目へ進み、「}」なら終わりです。ほかの字なら、「,」
            # の書き忘れなどなので、止めます。
            Skip-CWSettingsSpace $State
            Assert-CWSettingsNoComment $State
            if ($State.Index -ge $text.Length) { throw ((Get-CWSettingsPlace $State $start) + ': 「{」が、「}」で閉じていません。') }
            if ($text[$State.Index] -eq ',') { $State.Index++; continue }
            if ($text[$State.Index] -eq '}') { $State.Index++; return , $map }
            throw ((Get-CWSettingsPlace $State) + ': 項目 ' + $name + ' の後ろに、「,」か「}」がありません（「' + $text[$State.Index] + '」がある）。')
        }
    }
    # 「[」なら、一覧です。「{」と同じように、値を1つずつ、「]」が来るまで読みます。
    # 名前が無いことだけが違います。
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
            # 値の後ろを見ます。「,」なら次の値へ進み、「]」なら終わりです。
            Skip-CWSettingsSpace $State
            Assert-CWSettingsNoComment $State
            if ($State.Index -ge $text.Length) { throw ((Get-CWSettingsPlace $State $start) + ': 「[」が、「]」で閉じていません。') }
            if ($text[$State.Index] -eq ',') { $State.Index++; continue }
            if ($text[$State.Index] -eq ']') { $State.Index++; return , $items.ToArray() }
            throw ((Get-CWSettingsPlace $State) + ': 値の後ろに、「,」か「]」がありません（「' + $text[$State.Index] + '」がある）。')
        }
    }
    # 「"」なら、文字です。
    if ($char -eq '"') { return (Read-CWSettingsString $State) }
    # true、false、null なら、それぞれ「はい」「いいえ」「値なし」を返します。小文字で書いたものだけを認めます。
    foreach ($word in @(@('true', $true), @('false', $false), @('null', $null))) {
        if ([string]::CompareOrdinal($text, $State.Index, $word[0], 0, $word[0].Length) -eq 0) { $State.Index += $word[0].Length; return $word[1] }
    }
    # 残りは、数です。小数と、1e1 の形で書いた数は、0.1 がずれない種類（decimal）にします。整数は、
    # 大きさに合わせて、ふつうの整数（int）か、大きい整数（long）にします。
    $number = $script:CWSettingsNumber.Match($text, $State.Index)
    if ($number.Success -and $number.Length -gt 0) {
        $State.Index += $number.Length
        if ($number.Groups[2].Success -or $number.Groups[3].Success) { return [decimal]::Parse($number.Value, [Globalization.NumberStyles]::Float, $script:CWSettingsInvariant) }
        $whole = [long]::Parse($number.Value, $script:CWSettingsInvariant)
        if ($whole -ge [int]::MinValue -and $whole -le [int]::MaxValue) { return [int]$whole }
        return $whole
    }
    # どれでもなければ、書き間違いです。コメントと、「'」で囲んだ文字には、直し方の分かる理由を付けます。
    Assert-CWSettingsNoComment $State
    if ($char -eq "'") { throw ((Get-CWSettingsPlace $State) + ': 文字列は、「''」ではなく「"」で囲みます。') }
    throw ((Get-CWSettingsPlace $State) + ': 値が要るところに、「' + $char + '」があります。')
}

function ConvertFrom-CWSettingsJson {
    # 設定ファイルの文を、初めから終わりまで JSON として読み、書いてある値を返します。
    # JSON の書き方に合わない所があれば、行の番号と理由を付けて、エラーとして止めます。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    # 初めに BOM（UTF-8 の印）があれば、除いてから読みます。BOM は、あっても無くてもかまいません。
    $state = [pscustomobject]@{ Text = $Text.TrimStart([char]0xFEFF); Index = 0 }
    Skip-CWSettingsSpace $state
    if ($state.Index -ge $state.Text.Length) { throw 'ファイルが空です。' }
    # 設定の全体は、「{ }」で囲んだ1つの値です。読み終わった後ろに、空白と改行のほかの文字があれば、止めます。
    $value = Read-CWSettingsValue $state
    Skip-CWSettingsSpace $state
    Assert-CWSettingsNoComment $state
    if ($state.Index -lt $state.Text.Length) { throw ((Get-CWSettingsPlace $state) + ': 設定の後ろに、余分な文字があります（「' + $state.Text[$state.Index] + '」）。') }
    return , $value
}

# ここから ConvertTo-CWSettings までは、読んだ値を確かめて、ほかの部品が使う形に直す関数です。
# 間違いを見つけたら、場所と理由を付けて、エラーとして止めます。
# いちばん下の ConvertTo-CWSettings が入口です。上の関数を使って、項目を1つずつ確かめます。
#
# 上の関数は、確かめる値のほかに、Where を受け取ります。Where は、その値が設定のどこにあるかを示す文で、
# 理由の文に入れます。
# たとえば「Products[0].Level」は、Products に書いた1つ目の製品の Level です。番号は、0 から数えます。
# 多くの関数が受け取る Item は、製品1つ分の項目です。例: { "Name": "RHEL 8", "Level": "Critical" }

function Assert-CWSettingsObject {
    # 「{ }」で囲んだ項目の集まりに、決めた名前の項目だけがあるかを確かめます。
    # 知らない名前の項目があれば、止めます。見過ごすと、書き間違いに気づけません。たとえば Except を Exept と
    # 書き間違えると、除いたつもりのものが届き続けます。名前の大文字と小文字は区別します。
    #
    # 受け取る値
    #   Value: 確かめる値
    #   Names: 必ず要る項目の名前
    #   Optional: 書かなくてもよい項目の名前
    param($Value, [Parameter(Mandatory = $true)][string[]]$Names, [string[]]$Optional = @(), [Parameter(Mandatory = $true)][string]$Where)
    if ($Value -isnot [Collections.IDictionary]) { throw ($Where + ' が、「{ }」で囲んだ項目の集まりではありません。') }
    # 書いてある項目の名前を集め、知らない名前が無いかを見ます。理由の文には、書ける項目の名前も入れます。
    $keys = [Collections.Generic.List[string]]::new()
    foreach ($key in $Value.Keys) { $keys.Add([string]$key) }
    foreach ($key in $keys) { if ($Names -cnotcontains $key -and $Optional -cnotcontains $key) { throw ($Where + ' に、知らない項目があります: ' + $key + '（書ける項目は ' + (($Names + $Optional) -join '、') + '）') } }
    # 必ず要る項目が、すべてあるかを見ます。
    foreach ($name in $Names) { if (-not $keys.Contains($name)) { throw ($Where + ' に、項目がありません: ' + $name) } }
}

function ConvertTo-CWSettingsList {
    # 「[ ]」で囲んだ一覧であることを確かめ、中身の一覧を返します。
    # 1つだけ書くときも、"Except": ["kernel"] のように「[ ]」が要ります。"Except": "kernel" は通りません。
    param($Value, [Parameter(Mandatory = $true)][string]$Where)
    if ($null -eq $Value -or $Value -is [string] -or $Value -is [Collections.IDictionary] -or $Value -isnot [Collections.IEnumerable]) { throw ($Where + ' が、「[ ]」で囲んだ一覧ではありません。') }
    $items = [Collections.Generic.List[object]]::new()
    foreach ($item in $Value) { $items.Add($item) }
    return , $items.ToArray()
}

function ConvertTo-CWSettingsName {
    # 名前を確かめ、前後の空白を除いて返します。名前には、英数字が1つ以上要ります。
    # 名前は、英数字の部分だけを見て比べます（src\Names.ps1）。英数字が無いと、どの製品にも当たらないためです。
    param($Value, [Parameter(Mandatory = $true)][string]$Where)
    if ($Value -isnot [string]) { throw ($Where + ' が、文字列ではありません。') }
    $name = $Value.Trim()
    if ((ConvertTo-CWNameWords $name).Length -eq 0) { throw ($Where + ' に、英数字が1つもありません: 「' + $Value + '」') }
    return $name
}

function ConvertTo-CWSettingsFlag {
    # true（はい）か false（いいえ）であることを確かめて、返します。「"」で囲んだ "true" は
    # 文字なので、通りません。
    param($Value, [Parameter(Mandatory = $true)][string]$Where)
    if ($Value -isnot [bool]) { throw ($Where + ' が、true か false ではありません。') }
    return $Value
}

function ConvertTo-CWSettingsExcept {
    # 知らせから除くものの名前（Except）を読みます。入れていないパッケージや、名前の似た別の製品を書く項目です。
    # 書かなくてもかまいません。
    # 除くのは、全体が同じ名前のものだけです。「kernel」と書いても、「kernel-rt」は除きません。
    # 名前を書き間違えたときは、除かれずに届くだけです（設計書 7.3）。
    #
    # 返す値（表）。Except を書いていなければ、どちらも空の一覧
    #   Names: 書いてあるとおりの名前。画面や進行ログに出すときに使う
    #   Keys: 比べるためにそろえた名前（例: 「nginx-ui」は「nginx ui」）
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Item, [Parameter(Mandatory = $true)][string]$Where)
    $names = [Collections.Generic.List[string]]::new()
    $keys = [Collections.Generic.List[string]]::new()
    # Except が書いてあるときだけ、読みます。
    # 項目の名前を一覧に取り出してから探すのは、表の種類が、いつも同じとは限らないためです。
    # 設定ファイルから読んだ表、判定の記録から読んだ表、部品が作った表では、「この名前があるか」
    # を聞く命令が違います。
    if (@($Item.Keys) -ccontains 'Except') {
        $list = ConvertTo-CWSettingsList $Item['Except'] ($Where + '.Except')
        for ($i = 0; $i -lt $list.Length; $i++) {
            $name = ConvertTo-CWSettingsName $list[$i] ($Where + '.Except[' + $i + ']')
            $key = ConvertTo-CWNameWords $name
            # 同じ名前を2回書いても、害はありません。1つとして扱います。
            if ($keys.Contains($key)) { continue }
            $names.Add($name)
            $keys.Add($key)
        }
    }
    return [ordered]@{ Names = $names.ToArray(); Keys = $keys.ToArray() }
}

function ConvertTo-CWSettingsLevel {
    # 通知の範囲（Level）を読みます。書いていなければ、広いほうの Important（重要まで）にします。
    # 書けるのは、Critical と Important だけです。「critical」や「High」は通りません。書き忘れても、
    # 書き間違えても、知らせが黙って減ることはありません（設計書 7.3）。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Item, [Parameter(Mandatory = $true)][string]$Where)
    if (@($Item.Keys) -cnotcontains 'Level') { return 'Important' }
    $level = $Item['Level']
    if ($level -isnot [string] -or @($script:CWSettingsLevels.Keys) -cnotcontains $level) { throw ($Where + '.Level が、Critical（重大だけ）でも Important（重要まで）でもありません: ' + [string]$level) }
    return $level
}

function ConvertTo-CWSettingsStep {
    # 0.1 刻みの数を読みます。スコアの下限（UrgentScore）と、スコアの差の下限（MinimumDifference）に使います。
    # 9、9.0、8.5 は通り、8.95 は通りません。
    #
    # 受け取る値
    #   Value: 確かめる値
    #   From、To: 書ける数の範囲。From 以上、To 以下
    # 返す値: 0.1 がずれない種類（decimal）にそろえた数
    param([AllowNull()]$Value, [Parameter(Mandatory = $true)][decimal]$From, [Parameter(Mandatory = $true)][decimal]$To, [Parameter(Mandatory = $true)][string]$Where)
    # 数かどうかを確かめます。数の種類が4つあるのは、読み方によって違う種類になるためです
    # （設定ファイルか、判定の記録か）。
    if (-not ($Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal])) { throw ($Where + ' が、数ではありません。') }
    # 数の種類を decimal にそろえてから、範囲と刻みを見ます。decimal は、ほかの小数の種類（double）と違い、
    # 0.1 がずれません。
    # 0.1 刻みかどうかは、10倍して小数が残るかで分かります。8.5 は 85 になるので通り、
    # 8.95 は 89.5 になるので通りません。
    $number = [decimal]$Value
    if ($number -lt $From -or $number -gt $To -or $number * 10 -ne [decimal]::Truncate($number * 10)) { throw ($Where + ' が、' + $From.ToString($script:CWSettingsInvariant) + ' から ' + $To.ToString($script:CWSettingsInvariant) + ' までの 0.1 刻みの数ではありません。') }
    return $number
}

function ConvertTo-CWSettingsVersion {
    # 基本の製品の、使っている版（Version）を読みます。
    # MySQL には、必ず1つ書きます。その版に関係する脆弱性だけを知らせるためです。書いていなければ、
    # 間違いとして止めます。代わりに使う値は、ありません。
    # RHEL 8 と Amazon Linux 2023 には、書けません。入っているパッケージの版は、サーバーの一覧（Servers）
    # で比べるためです（設計書 7.3）。
    #
    # 受け取る値
    #   Basic: 上の「基本の製品の表」のうち、その製品の行
    # 返す値: 版の一覧。MySQL では1つ、ほかの製品では空
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Item, [Parameter(Mandatory = $true)]$Basic, [Parameter(Mandatory = $true)][string]$Where)
    $written = @($Item.Keys) -ccontains 'Version'
    # 版を書かない製品なら、空の一覧を返します。Version が書いてあれば、間違いとして止めます。
    if (-not $Basic['NeedsVersion']) {
        if ($written) { throw ($Where + ' に、Version は書けません（書けるのは、MySQL と、Software に書くソフトだけ）。') }
        return , [string[]]@()
    }
    # MySQL なら、Version があることと、版の形であることを確かめます。「8.4」や「8.4.x」は、
    # 比べられないので通りません。
    if (-not $written) { throw ($Where + ' に、項目がありません: Version（使っている RDS for MySQL の版。例: "8.4.13"）') }
    $version = $Item['Version']
    if ($version -isnot [string] -or $null -eq (ConvertTo-CWMySqlVersion $version)) { throw ($Where + '.Version が、版の形ではありません: ' + [string]$version + '（"8.4.13"、"8.4.13.R5"、"8.0.46-RDS.20261202" のように書く）') }
    return , [string[]]@($version)
}

function ConvertTo-CWSettingsVersionList {
    # 個別に入れたソフトと、MySQL の接続部品の、使っている版を読みます。
    # 版は、1つなら "9.0.113"、2つ以上なら ["9.0.113", "10.1.50"] のように書きます。どちらで書いても、
    # 版の一覧にして返します。同じ版が2回あれば、1つにします。
    #
    # 受け取る値
    #   Value: 確かめる値
    #   Pattern: 版の形を表す、文字の並びの型（正規表現）
    #   Hint: 間違いを知らせる文に添える、正しい書き方
    param([AllowNull()]$Value, [Parameter(Mandatory = $true)][regex]$Pattern, [Parameter(Mandatory = $true)][string]$Hint, [Parameter(Mandatory = $true)][string]$Where)
    # 1つだけ書いた形も、一覧で書いた形も、同じ一覧にそろえます。どちらでもないか、空の一覧なら、止めます。
    $items = [object[]]@()
    if ($Value -is [string]) { $items = [object[]]@($Value) }
    elseif ($null -ne $Value -and $Value -is [Collections.IEnumerable] -and $Value -isnot [Collections.IDictionary]) { $items = [object[]]@($Value) }
    if ($items.Length -eq 0) { throw ($Where + ' が、版ではありません（' + $Hint + '）') }
    # 1つずつ、版の形かを確かめます。「最新」や「9.0.x」は、比べられないので通りません。
    $versions = [Collections.Generic.List[string]]::new()
    foreach ($item in $items) {
        if ($item -isnot [string] -or -not $Pattern.IsMatch($item)) { throw ($Where + ' が、版の形ではありません: ' + [string]$item + '（' + $Hint + '）') }
        if (-not $versions.Contains($item)) { $versions.Add($item) }
    }
    return , $versions.ToArray()
}

function ConvertTo-CWSettingsConnectors {
    # 使っている MySQL の接続部品（Connectors）を読みます。アプリケーションが MySQL につなぐのに使う部品で、
    # MySQL にだけ書けます。
    # 書いていない接続部品は、使っていないものとして、知らせません。使っているのに書き忘れると、
    # その脆弱性は届きません（設計書 7.3）。
    #
    # 受け取る値
    #   Basic: 上の「基本の製品の表」のうち、その製品の行
    # 返す値: 接続部品の一覧。書いていなければ空。1つは、次の3つを持つ
    #   Name: 決まった名前（src\MySqlVersion.ps1 の CWMySqlConnectors にあるもの）。例: Connector/J
    #   Key: 比べるためにそろえた名前。例: connector j
    #   Versions: 使っている版の一覧
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Item, [Parameter(Mandatory = $true)]$Basic, [Parameter(Mandatory = $true)][string]$Where)
    $found = [Collections.Generic.List[object]]::new()
    if (@($Item.Keys) -cnotcontains 'Connectors') { return , $found.ToArray() }
    # MySQL ではない製品に書いてあるときと、空の一覧のときは、止めます。MySQL かどうかは、
    # 版を必ず書く製品か（NeedsVersion）で見分けます。
    if (-not $Basic['NeedsVersion']) { throw ($Where + ' に、Connectors は書けません（書けるのは MySQL だけ）。') }
    $list = ConvertTo-CWSettingsList $Item['Connectors'] ($Where + '.Connectors')
    if ($list.Length -eq 0) { throw ($Where + '.Connectors が、空です。使っている接続部品が無いときは、Connectors の項目を消します。') }
    # 書いてある部品を、1つずつ確かめます。名前（Name）と版（Version）は、どちらも要ります。
    for ($i = 0; $i -lt $list.Length; $i++) {
        $place = $Where + '.Connectors[' + $i + ']'
        Assert-CWSettingsObject $list[$i] @('Name', 'Version') -Where $place
        $written = ConvertTo-CWSettingsName $list[$i]['Name'] ($place + '.Name')
        $key = ConvertTo-CWNameWords $written
        # 書ける名前の中から、同じものを探します。見つかれば、決まった書き方に直します（例: 「connector/j」
        # は「Connector/J」）。
        $name = $null
        foreach ($known in $script:CWMySqlConnectors) { if ((ConvertTo-CWNameWords $known) -ceq $key) { $name = $known } }
        if ($null -eq $name) { throw ($place + '.Name が、書ける名前ではありません: ' + $written + '（書ける名前は ' + ($script:CWMySqlConnectors -join '、') + '）') }
        # 同じ部品が2回あれば、止めます。版が2つ以上あるときは、1つの部品の Version に並べて書きます。
        foreach ($other in $found) { if ($other.Key -ceq $key) { throw ($place + '.Name が、重なっています: ' + $name + '（版が2つ以上あるときは、1つの Version に「[ ]」で並べる）') } }
        $found.Add([pscustomobject]@{ Name = $name; Key = $key; Versions = (ConvertTo-CWSettingsVersionList $list[$i]['Version'] $script:CWMySqlConnectorVersion '"9.7.1" か ["8.0.33", "9.7.1"] のように書く' ($place + '.Version')) })
    }
    return , $found.ToArray()
}

function Format-CWConnectors {
    # 接続部品の一覧を、画面と進行ログに出す文にします。1つも無ければ、空の文を返します。
    # 例: Connector/J 8.0.33、9.7.1、Connector/NET 9.7.0
    param([AllowNull()]$Connectors)
    return (@(foreach ($part in $Connectors) { [string]$part.Name + ' ' + ($part.Versions -join '、') }) -join '、')
}

function ConvertTo-CWSettingsServers {
    # サーバーの名前の一覧（Servers）を読みます。RHEL 8 と Amazon Linux 2023 にだけ書けます。
    # 書くと、そのサーバーに入っているパッケージの脆弱性だけを知らせます。書かなければ、
    # すべてのパッケージが対象です。書き忘れたサーバーにだけ入っているものは、届きません（設計書 7.3、7.4）。
    #
    # 受け取る値
    #   Allowed: Servers を書ける製品か
    # 返す値: サーバーの名前の一覧。書いていなければ空（入っているものだけに絞らない）
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Item, [Parameter(Mandatory = $true)][string]$Where, [Parameter(Mandatory = $true)][bool]$Allowed)
    $names = [Collections.Generic.List[string]]::new()
    if (@($Item.Keys) -cnotcontains 'Servers') { return , $names.ToArray() }
    # 書けない製品に書いてあるときと、空の一覧のときは、止めます。
    if (-not $Allowed) { throw ($Where + '.Servers は、この製品には書けません（書けるのは、RPM の記録で分かる RHEL 8 と Amazon Linux 2023 だけ）。') }
    $list = ConvertTo-CWSettingsList $Item['Servers'] ($Where + '.Servers')
    if ($list.Length -eq 0) { throw ($Where + '.Servers が、空です。絞らないときは、Servers の項目を消します。') }
    # 名前に使える文字は、英数字、「.」、「_」、「-」だけです（例: web01、db-01.example.com）。
    # この名前は、読みに行く一覧のファイルの名前になります（web01 なら web01.txt）。「\」などを認めると、
    # 別のフォルダーのファイルを読ませられるため、認めません。
    for ($i = 0; $i -lt $list.Length; $i++) {
        $place = $Where + '.Servers[' + $i + ']'
        $name = ConvertTo-CWSettingsName $list[$i] $place
        if ($name -cnotmatch '^[A-Za-z0-9._-]+$') { throw ($place + ' に、サーバーの名前に使えない文字があります: ' + $name + '（一覧のファイルの名前から .txt を除いて書く）') }
        # Windows のファイルの名前は、大文字と小文字を区別しません。「WEB01」と「web01」は、1つとして扱います。
        if ($names -notcontains $name) { $names.Add($name) }
    }
    return , $names.ToArray()
}

function ConvertTo-CWSettings {
    # 読んだ設定の全体を確かめ、ほかの部品が使う形に直して返します。
    # 間違いがあれば、最初に見つけた1つについて、項目の場所と理由を付けて、エラーとして止めます。
    #
    # 受け取る値
    #   Value: 設定ファイルから読んだ値（ConvertFrom-CWSettingsJson が返したもの）か、判定の記録に残してある設定
    # 返す値（表）
    #   Products: 基本の製品の一覧
    #   Software: 個別に入れたソフトの一覧
    #   Targets: 上の2つを合わせた一覧。これを「監視製品」と呼ぶ
    #   UrgentScore: すぐに知らせるスコアの下限
    #   ScoreChange: スコアの変化を、どう知らせるか
    # 監視製品の1つずつは、次の値を持つ表です。
    #   Name: 名前
    #   Key: 比べるためにそろえた名前（例: 「RHEL 8」は「rhel 8」）
    #   Kind: Product（基本の製品）か、Software（個別に入れたソフト）
    #   Source: 基本の製品の取得元。個別に入れたソフトでは、値なし
    #   Versions: 使っている版の一覧。MySQL では1つ。個別に入れたソフトで書いていないときと、RHEL 8、
    #     Amazon Linux 2023 では空
    #   Connectors: 使っている MySQL の接続部品（ConvertTo-CWSettingsConnectors が返したもの）。ほかの製品では空
    #   Level: 通知の範囲。Critical か Important
    #   Except: 除くものの名前。書いてあるとおり
    #   ExceptKeys: 除くものの名前を、比べるためにそろえたもの
    #   Servers: 入っているものだけに絞るときの、サーバーの名前。絞らなければ空
    param([AllowNull()]$Value)
    # いちばん外側の項目を確かめます。UrgentScore だけは、書かなくてもかまいません。そのときは 9.0 を使います。
    Assert-CWSettingsObject $Value @('Products', 'Software', 'ScoreChange') -Optional @('UrgentScore') -Where '設定'
    $urgent = $script:CWDefaultUrgentScore
    if (@($Value.Keys) -ccontains 'UrgentScore') { $urgent = ConvertTo-CWSettingsStep $Value['UrgentScore'] 0 10 'UrgentScore' }
    # taken に、読み終わった製品の名前をためていきます。同じ名前が2回書いてあれば、これで気づきます。
    # Products と Software に1回ずつ書いたときも、気づけます。
    $taken = [Collections.Generic.List[string]]::new()
    $products = [Collections.Generic.List[object]]::new()
    $allowed = ($script:CWBasicProducts | ForEach-Object { $_.Name }) -join '、'

    # 基本の製品（Products）を、書いてある順に確かめます。
    $list = ConvertTo-CWSettingsList $Value['Products'] 'Products'
    for ($i = 0; $i -lt $list.Length; $i++) {
        $where = 'Products[' + $i + ']'
        Assert-CWSettingsObject $list[$i] @('Name') -Optional @('Level', 'Except', 'Version', 'Connectors', 'Servers') -Where $where
        # 名前を、上の「基本の製品の表」から探します。「RHEL-8」や「rhel 8」と書いても、同じ製品とします。
        # 「RHEL8」は別の名前なので、ここで止まります。
        $name = ConvertTo-CWSettingsName $list[$i]['Name'] ($where + '.Name')
        $key = ConvertTo-CWNameWords $name
        $basic = $null
        foreach ($entry in $script:CWBasicProducts) { if ((ConvertTo-CWNameWords $entry.Name) -ceq $key) { $basic = $entry } }
        if ($null -eq $basic) { throw ($where + '.Name が、書ける名前ではありません: ' + $name + '（書ける名前は ' + $allowed + '。ほかのソフトは Software に書く）') }
        # 同じ製品が2回書いてあれば、止めます。
        if ($taken.Contains($key)) { throw ($where + '.Name が、重なっています: ' + $name) }
        $taken.Add($key)
        # 残りの項目を確かめて、監視製品の表を作ります。名前は、書き方が違っていても、
        # 表にある決まった名前（RHEL 8 など）にします。
        $except = ConvertTo-CWSettingsExcept $list[$i] $where
        $products.Add([pscustomobject]@{ Name = $basic.Name; Key = $key; Kind = 'Product'; Source = $basic.Source; Versions = (ConvertTo-CWSettingsVersion $list[$i] $basic $where); Connectors = (ConvertTo-CWSettingsConnectors $list[$i] $basic $where); Level = (ConvertTo-CWSettingsLevel $list[$i] $where); Except = $except.Names; ExceptKeys = $except.Keys; Servers = (ConvertTo-CWSettingsServers $list[$i] $where $basic.Servers) })
    }

    # 個別に入れたソフト（Software）を、書いてある順に確かめます。
    # 名前は自由に書けるので、英数字があることと、2回書いていないことだけを見ます。名前そのものを書き
    # 間違えても、ここでは止まりません。「監視の開始」の知らせに、当たった件数が0件と出るので、
    # そこで分かります（設計書 5.5、7.3）。
    $software = [Collections.Generic.List[object]]::new()
    $list = ConvertTo-CWSettingsList $Value['Software'] 'Software'
    for ($i = 0; $i -lt $list.Length; $i++) {
        $where = 'Software[' + $i + ']'
        Assert-CWSettingsObject $list[$i] @('Name') -Optional @('Level', 'Except', 'Version') -Where $where
        $name = ConvertTo-CWSettingsName $list[$i]['Name'] ($where + '.Name')
        $key = ConvertTo-CWNameWords $name
        if ($taken.Contains($key)) { throw ($where + '.Name が、重なっています: ' + $name) }
        $taken.Add($key)
        # 使っている版は、書いてあるときだけ読みます。
        $except = ConvertTo-CWSettingsExcept $list[$i] $where
        $versions = [string[]]@()
        if (@($list[$i].Keys) -ccontains 'Version') { $versions = ConvertTo-CWSettingsVersionList $list[$i]['Version'] $script:CWSoftwareVersionPattern '"9.0.113" か ["9.0.113", "10.1.50"] のように書く。「.」で区切った数の後に、読めない字（+security-01、-lts など）が付く版は、数だけを書く。分からなければ、Version の項目を消す' ($where + '.Version') }
        # Java では、版の書き方も確かめます。公開元は、Java の8を 8u471 のように書くためです。
        # 設定に「8.0.472」や「8.472.08.1」と書くと、数のまま比べることになり、どの脆弱性も「影響なし」
        # になって見逃します（設計書 7.3）。
        # 始めの数が2から8で、その後が「.」か、何も無いものを断ります。断る例: 8、8.0.472、8.472.08.1。
        # 通る例: 1.8.0_472、8u472、17.0.17
        if ((Get-CWNamePhrases $key) -ccontains 'java se') {
            foreach ($text in $versions) { if ($text -cmatch '^[2-8](?:\.|$)') { throw ($where + '.Version の Java の版が、比べられない形です: ' + $text + '（java -version が示す 1.8.0_472 か、8u472 の形で書く）') } }
        }
        # 監視製品の表を作ります。接続部品とサーバーの名前は、個別に入れたソフトには書けないので、空にします。
        $software.Add([pscustomobject]@{ Name = $name; Key = $key; Kind = 'Software'; Source = $null; Versions = $versions; Connectors = @(); Level = (ConvertTo-CWSettingsLevel $list[$i] $where); Except = $except.Names; ExceptKeys = $except.Keys; Servers = @() })
    }

    # 監視するものが1つも無い設定は、通しません。
    if ($products.Count + $software.Count -eq 0) { throw 'Products と Software が、どちらも空です。監視するものを、1つ以上書きます。' }
    # スコアが変わったときの知らせ方（ScoreChange）を確かめます（設計書 5.4）。次の4つは、すべて要ります。
    #   Notify: スコアの変化を知らせるか。true か false
    #   Direction: Both は、上がっても下がっても知らせる。Up は、上がったときだけ知らせる
    #   MinimumDifference: 差がこの値以上のときに知らせる。0.1 から 10 まで
    #   NotifyNewScorer: それまで採点していなかった機関のスコアが加わったときも、知らせるか。true か false
    $change = $Value['ScoreChange']
    Assert-CWSettingsObject $change @('Notify', 'Direction', 'MinimumDifference', 'NotifyNewScorer') -Where 'ScoreChange'
    $notify = ConvertTo-CWSettingsFlag $change['Notify'] 'ScoreChange.Notify'
    if ($change['Direction'] -isnot [string] -or @('Both', 'Up') -cnotcontains $change['Direction']) { throw 'ScoreChange.Direction が、Both か Up ではありません。' }
    $difference = ConvertTo-CWSettingsStep $change['MinimumDifference'] 0.1 10 'ScoreChange.MinimumDifference'
    $newScorer = ConvertTo-CWSettingsFlag $change['NotifyNewScorer'] 'ScoreChange.NotifyNewScorer'
    # 確かめた値を、1つの表にまとめて返します。
    return [pscustomobject]@{
        Products    = $products.ToArray()
        Software    = $software.ToArray()
        Targets     = ($products.ToArray() + $software.ToArray())
        UrgentScore = $urgent
        ScoreChange = [pscustomobject]@{ Notify = $notify; Direction = [string]$change['Direction']; MinimumDifference = $difference; NotifyNewScorer = $newScorer }
    }
}

function ConvertTo-CWSettingsData {
    # 確かめ終わった設定を、判定の記録に残す形（表と一覧だけのもの）に直します。
    # 残しておくと、その回に何を監視していたかを、後から見られます。設定ファイルに書き間違いがあった回に、
    # 前に通った設定として使うのも、これです。この形は、ConvertTo-CWSettings で、もう一度読めます。
    param([Parameter(Mandatory = $true)]$Settings)
    $data = [ordered]@{ Products = @(); Software = @() }
    foreach ($part in @('Products', 'Software')) {
        $items = [Collections.Generic.List[object]]::new()
        foreach ($item in $Settings.$part) {
            # Level は、設定ファイルに書いていなかったときも、使った値を書きます。「書かなかった」
            # と「Important と書いた」は、同じ設定だからです。
            $entry = [ordered]@{ Name = $item.Name; Level = $item.Level; Except = @($item.Except) }
            # 版、接続部品、サーバーの名前は、あるときだけ書きます。MySQL の版だけは、
            # 一覧ではなく1つの文字にします。設定ファイルの書き方に合わせるためです。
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
    # 設定の中身を、1つの長い文にします。2つの設定が同じかどうかを、この文が同じかどうかで
    # 決めます（設計書 8章）。
    # 収集は、設定が前の回から変わっていれば、取得元の情報が同じでも、判定をやり直します。
    param([Parameter(Mandatory = $true)]$Settings)
    return ConvertTo-CWJson (ConvertTo-CWSettingsData $Settings)
}

function Get-CWUsedSources {
    # この設定で調査する取得元の名前を、調査を行う順に並べて返します（設計書 7.3、8章）。
    param([Parameter(Mandatory = $true)]$Settings)
    $used = [Collections.Generic.List[string]]::new()
    foreach ($source in $script:CWInvestigationOrder) {
        # CISA KEV は、いつも使います。NVD は、個別に入れたソフトがあるときに使います。NVD のスコアは、
        # 基本の製品があるときに使います。
        $use = $source -ceq 'CISAKEV'
        if ($source -ceq 'NVD') { $use = @($Settings.Software).Count -gt 0 }
        if ($source -ceq 'NVDScore') { $use = @($Settings.Products).Count -gt 0 }
        # ほかの取得元は、監視する基本の製品で決まります。その製品の取得元と、組み合わせの取得元（上の
        # CWCompanionSources）を使います。
        foreach ($product in $Settings.Products) {
            if ($product.Source -ceq $source -or $product.Source -ceq $script:CWCompanionSources[$source]) { $use = $true }
            # RHEL 8 の部品のサポートの期限は、Servers を書いたときだけ調べます。入っている部品が
            # 分からなければ、どれを知らせればよいかを選べないためです（設計書 7.1）。
            if ($source -ceq 'RedHatStreams' -and $product.Source -ceq 'RedHat' -and @($product.Servers).Count -gt 0) { $use = $true }
        }
        if ($use) { $used.Add($source) }
    }
    return , $used.ToArray()
}

function Read-CWSettingsFile {
    # 設定ファイルを読んで、確かめた結果を返します。設定を読みたい部品は、この関数を呼びます。
    # 間違いがあっても、エラーとしては止めません。通ったかどうかと、理由を返します。その後どうするかが、
    # 呼んだ側で違うためです。収集は前の設定で続け、Test-Settings.ps1 は理由を画面に出します。
    # 読んでいる間も、ほかのソフトがこのファイルを読み書きするのを妨げません（設計書 4.2）。
    #
    # 受け取る値
    #   Path: 設定ファイルの場所
    #   WaitMilliseconds: ほかのソフトが使っていて開けないときに、待つ時間の上限。1000 で1秒。指定が無ければ60秒
    # 返す値（表）
    #   Ok: 設定が通ったか
    #   Settings: 確かめ終わった設定（ConvertTo-CWSettings が返したもの）。通らなければ、値なし
    #   Reason: 通らなかった場所と理由。通れば、値なし
    #   Path: 読んだファイルの場所
    param([string]$Path = $script:CWSettingsPath, [ValidateRange(0, 600000)][int]$WaitMilliseconds = 60000)
    $result = [pscustomobject]@{ Ok = $false; Settings = $null; Reason = $null; Path = $Path }
    # ファイルの文を読みます。ファイルが無いとき、ほかのソフトが使っていて開けないとき、読む権限が無いときは、
    # その理由を返します。
    try { $text = Read-CWText -Path $Path -WaitMilliseconds $WaitMilliseconds }
    catch [IO.FileNotFoundException] { $result.Reason = '設定ファイルがありません（見本の config\settings.sample.json を写して作る）'; return $result }
    catch [IO.DirectoryNotFoundException] { $result.Reason = '設定ファイルがありません（見本の config\settings.sample.json を写して作る）'; return $result }
    catch [IO.IOException] { $result.Reason = '設定ファイルを読めません（' + $_.Exception.Message + '）'; return $result }
    catch [UnauthorizedAccessException] { $result.Reason = '設定ファイルを読めません（' + $_.Exception.Message + '）'; return $result }
    # JSON として読み解き、項目を確かめます。どこかで止まれば、その理由を返します。
    try { $result.Settings = ConvertTo-CWSettings (ConvertFrom-CWSettingsJson -Text $text) }
    catch { $result.Reason = $_.Exception.Message; return $result }
    $result.Ok = $true
    return $result
}
