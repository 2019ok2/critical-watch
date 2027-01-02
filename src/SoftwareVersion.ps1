# 個別に入れたソフト（Apache Tomcat など）の、使っている版に脆弱性が残っているかを決め、
# 知らせるものを選ぶ部品です。
#
# 設定の Software に書いたソフトで使います。版（Version）も書いてあれば、その版を、NVD の情報に書いてある
# 「影響する版」と比べます。このファイルでは、設定に書いた版を「設定の版」と呼びます。比べた答えは、CVE ごとに、
# 次の3つのどれかです。
# - 影響あり（In）: その版に、脆弱性が残っている
# - 影響なし（Out）: その版は、影響を受けない。もう直っている版も、これに入る
# - 決められない（Unsure）: 書いてあることだけでは、どちらか分からない
# 知らせるのは、影響ありのものと、決められないもののうちの「最近のもの」です。版を書いていないソフトでは、
# 「最近のもの」だけを知らせます。「最近のもの」の意味は、下の Select-CWSoftwareRows に書いてあります。
#
# NVD の情報には、CVE ごとに、影響する製品が並んでいます。このシステムは、その1つずつを「行」と呼びます。
# 行には、次の2種類があります。
# - 届け出た組織の行: その CVE を届け出た組織（ソフトの開発元など）が書いたもの。1行の中に、
#   版の記載がいくつも並ぶ。コードでは Reporter と書く
# - NVD の CPE の行: NVD が分析して付けたもの。製品を、CPE という共通の書き方で表す。コードでは Nvd と書く
# どちらも、書き方がいろいろあり、書き間違いもあります。そのため、このファイルには、書き方ごとの読み方が
# 並んでいます。迷ったときは、影響のある版を「影響なし」と間違えないほうを選びます。見逃しを防ぐためです。
#
# 使う所は、次の3つです。この部品は、通信をせず、ファイルの読み書きもしません。
# - 判定（src\Judge.ps1）
#   - CVE ごとに、知らせる行を選ぶ（Select-CWSoftwareRows）
#   - 定期報告に載せる、ほかの開発元の製品の名前を作る（Get-CWOtherNames）
#   - 監視の開始の知らせに載せる、版と比べられた CVE の件数を数える（Get-CWSoftwareState）
# - 収集（src\Collect.ps1）: ソフトの開発元を決める（Get-CWSoftwareMakers）
# - 設定の読み取り（src\Settings.ps1）: 下の CWSoftwareVersionPattern で、設定に書いた版が、
#   比べられる形かを確かめる
#
# 比べられる版は、「.」で区切った数（9.0.113）か、その後に次のどれかが付いた形だけです。
# - 正式版の印（Final、GA、RELEASE）: 4.1.130.Final など。印の無いものと、同じ版とする
# - 正式版より前の印: 10.1.0-M1、3.0.0-rc2、Python の 3.15.0a7 と 3.15.0b1 など。正式版より古い
# - 英字1つか2つと番号: 1.1.1w、2.3.0p15、2.4.7-p3 など。付いていないものより新しい。その後ろに、
#   正式版より前の印が付くこともある（0.9.5a-beta1）
# - 「-」と番号: 7.1.2-13 など。付いていないものより新しい。前の数が3つ以上のものだけを読む。
#   2つまでのもの（8-11 や 2019-2021）は、範囲のことが多いため
# Java の 8u391 と 1.8.0_391 は、どちらも 1.8.0.391 と読みます。組み立ての番号や、性能を上げた版の印は、
# 読みとばします。例: 8u441-perf、8u511b33-perf、1.8.0_472-b08 は、8u441、8u511、8u472 と読む
# 範囲の境目の版だけは、ほかの字が付いていてもかまいません（12.3.1+security-01）。数が違えば、字を読まなくても、
# どちらが新しいかは決まるためです。
#
# このファイルは、次の順に並んでいます。
# 1. 版の形などの、決まった値
# 2. 版を、比べるための文字に直す（ConvertTo-CWSoftwareVersion まで）
# 3. 影響する版の範囲を読み、設定の版が入るかを調べる（Test-CWSoftwareRange まで）
# 4. 2つの版の近さを調べ、公開元ごとの特別な書き方を見分ける（Test-CWSoftwareStarts まで）
# 5. 行が、そのソフトのものか、ほかの開発元の製品のものかを見分ける（Get-CWOtherNames まで）
# 6. 行1つの答えを出す（Get-CWSoftwareRowState）
# 7. CVE 1件の答えを出す（Get-CWSoftwareState）
# 8. 知らせる行を選ぶ（Select-CWSoftwareRows）
#
# この部品が使う、ほかの部品は、次のとおりです。
#   src\Names.ps1: 名前のそろえ方と当て方、CPE の分け方
#   src\Judge.ps1: 表にその名前の値があるか（Test-CWKey）と、一覧の取り出し方（Get-CWItems）
#   src\sources\Nvd.ps1: CPE から、製品の部分までを取り出す型（CWNvdCpeHead）
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.1 の「個別に入れたソフト」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 版の文を、部分に分けて取り出すための、文字の並びの型（正規表現）です。設定に書いた版を確かめるのにも使います。
# 長いので、前から順に説明します。「(?<numbers> … )」のような書き方は、当たった部分に名前を付けて、
# 後で取り出すためのものです。
# 1. 初めの「v」は、あってもなくてもよい。例: 「v1.2.3」
# 2. 次に、版の数がある。形は、次の3つのどれか
#    - Java の短い書き方: 「8u391」「8u511b33-perf」。8 を java、391 を update という名前で取り出す
#    - Java の長い書き方: 「1.8.0_391」「1.8.0_472-b08」。取り出すものは、上と同じ
#    - 「.」で区切った数。1つだけでもよい: 「9.0.113」「30」。全体を numbers という名前で取り出す
# 3. その後ろは、何も無いか、次のどれか
#    - 正式版の印: 「4.1.130.Final」
#    - 正式版より前の印（stage）と番号（number）: 「10.1.0-M1」「3.0.0-rc2」「3.15.0a7」。a、b、m は、
#      すぐ後に番号があるときだけ、この印とする。「1.1.1a」の a は、いちばん下の英字として読む
#    - 「-」と番号（number）。前に数が3つ以上あるときだけ: 「7.1.2-13」
#    - 英字1つか2つ（letters）と、番号か、正式版より前の印: 「1.1.1w」「2.3.0p15」「2.4.7-p3」「0.9.5a-beta1」
# 当たらない例は、次のとおりです。
# - 「8-11」: 範囲のことが多い
# - 「9.0.x」: 系列の全体を指す。下の CWSoftwareSeriesPattern で読む
# - 「12.3.1+security-01」: 範囲の境目にだけ使う。下の CWSoftwareEdgePattern で読む
$script:CWSoftwareVersionPattern = [regex]::new('^v?(?:(?<java>[1-8])u(?<update>[0-9]{1,3})(?:b[0-9]{1,3})?(?:-perf)?|1\.(?<java>[1-8])\.0(?:_|[_-]update_?)(?<update>[0-9]{1,3})(?:[_-]?b[0-9]{1,3})?|(?<numbers>[0-9]{1,18}(?:\.[0-9]{1,18})*))(?:[._+-]?(?:final|ga|release)|[._-]?(?<stage>dev|snapshot|preview|pre|alpha|beta|milestone|rc|cr|[abm](?=[0-9]))[._-]?(?<number>[0-9]{0,9})|(?<=\.[0-9]+\.[0-9]+)-(?<number>[0-9]{1,9})|(?:-(?=s?p[0-9]))?(?<letters>[a-z]{1,2})(?:(?<number>[0-9]{1,9})|[._-](?<stage>dev|snapshot|preview|pre|alpha|beta|milestone|rc|cr)[._-]?(?<number>[0-9]{0,9}))?)?$', [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
# 正式版より前の印を、古い順の番号に直す表です。番号が小さいほど、古い版です。開発の途中のもの（dev、snapshot、
# preview、pre）、alpha、beta、milestone、rc の順に新しくなります。a、b、m は、alpha、beta、
# milestone の短い書き方です。cr は、rc と同じに扱います。
$script:CWSoftwareStages = @{ dev = 0; snapshot = 0; preview = 0; pre = 0; alpha = 1; a = 1; beta = 2; b = 2; milestone = 3; m = 3; rc = 4; cr = 4 }
# ここから3つは、NVD の CPE に書いてある、Java の版を読むためのものです。
# CPE では、版と更新の番号を、別の欄に書きます。NVD は、同じ 8u202 を、いろいろな形で書きます。
# 1.8.0 と update202、8.0 と update_202、8 と update202 などです。そこで、始めを 1.8.0 にそろえ、
# 更新の番号を続けて、1.8.0.202 と読みます（1.4.2_37 は、1.4.2.37）。
# 1つ目は、Java を表す、CPE の製品名です。
$script:CWJavaCpeProducts = @('jdk', 'jre', 'openjdk', 'java_se')
# 2つ目は、「8」や「1.6.0」など、版の始めを見つける型です。見つけた所を、「1.8.0」の形に置き換えます。
# 「(?<= … )」は、すぐ前に「 … 」があるときだけ当たる、という書き方です。「(?! … )」は、すぐ後に「 … 」
# が無いときだけ当たる、という書き方です。
# - 当たる例: 「8-update202」の「8」（「1.8.0」になる）、「<= 1.6.0-update19」の「1.6.0」
# - 当たらない例: 「11.0.29」（1 から 8 までの版ではない）、「1.4.2_37」と「8u202」（そのままで読める）
$script:CWJavaCpeNumbers = [regex]::new('(?<=^|[<>=]\s*)(?:1\.)?([1-8])(?:\.0)*(?![0-9.u])', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# 3つ目は、終わりにある更新の番号を見つける型です。見つけた所を、「.202」の形に置き換えます。
# - 当たる例: 「1.8.0-update202」の「-update202」、「1.4.2_37」の「_37」、「1.6.0-19」の「-19」
# - 当たらない例: 「1.8.0」（更新の番号が無い）
$script:CWJavaCpeUpdate = [regex]::new('(?<=[0-9])[_-](?:update_?)?([0-9]{1,3})(?:[_-]?b[0-9]{1,3})?$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# 範囲の境目の版で、数の後に、ほかの字が付いたものを読む型です。数の部分だけを取り出します。
# - 当たる例: 「12.3.1+security-01」から「12.3.1」、「7.1.2-13」から「7.1.2」を取り出す
# - 当たらない例: 「6.0.0-6.0.35」（範囲）、「9.0.x」（系列の全体）、「2.53.0.windows.3」（Windows 専用の版）
$script:CWSoftwareEdgePattern = [regex]::new('^v?([0-9]{1,18}(?:\.[0-9]{1,18})+)(?:[._+~-]?(?!x(?:[^a-z]|$)|windows)[a-z][a-z0-9._+~-]*|[_-][0-9]+[a-z]*|\+[a-z0-9][a-z0-9._+~-]*)$', [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
# 1つの文に書いた範囲を読む型です。始めの版と、終わりの版を取り出します。どちらの版も、
# 数が2つ以上のものだけです。
# - 当たる例: 「4.0.0-4.4.9」「13.0.1 to 13.0.2」
# - 当たらない例: 「8-11」（数が1つずつ）、「7.1.2-13」（「-」の後の数が1つ。番号の付いた版として読む）
$script:CWSoftwareSpanPattern = [regex]::new('^v?([0-9]{1,18}(?:\.[0-9]{1,18})+)\s*(?:[-–~]|to|through)\s*v?([0-9]{1,18}(?:\.[0-9]{1,18})+)$', [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
# 系列の全体を指す書き方の型です。系列の数を取り出します。
# - 当たる例: 「8.1.*」と「8.1.x」から「8.1」、「30.x.x」から「30」を取り出す
# - 当たらない例: 「8.1」（1つの版）
$script:CWSoftwareSeriesPattern = [regex]::new('^v?([0-9]{1,18}(?:\.[0-9]{1,18})*)(?:\.[*x])+$', [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
# すべての版を指す書き方の型です。当たる例: 「*」「all」「All versions」
$script:CWSoftwareAllPattern = [regex]::new('^(?:\*|all|all versions)$', [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
# 設定の名前の後に続いていても、そのソフトそのものの製品名とする語の型です。例: MongoDB Server、BIND 9、
# Drupal core、Confluence Data Center。製品名から設定の名前を除いた、残りの部分に当てます。
# 何も残らなくてもかまいません。
# - 当たる例: 「 server」「 9」「 data center」
# - 当たらない例: 「 enterprise」「 ui」（別の製品のことが多い）
$script:CWSoftwareOwnTail = [regex]::new('^(?: (?:server|core|oss|open source|community|edition|data center|[0-9]+))*$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# 「>= 8.0.0」のような、記号と版の組の型です。記号と版を、別々に取り出します。
# - 当たる例: 「>= 8.0.0」「< 8.1.6」
# - 当たらない例: 「8.0.0」（記号が無い）
$script:CWSoftwareConditionPattern = [regex]::new('^\s*(>=|<=|>|<|=)\s*(\S+)\s*$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# 開発元の名前を比べるときに、見ない語です。会社の形などを表す語なので、除いてから比べます。例: 「Docker, Inc.」
# は「Docker」と、「The Apache Software Foundation」は「Apache」と、同じとする
$script:CWMakerWords = @('the', 'inc', 'incorporated', 'ltd', 'limited', 'llc', 'gmbh', 'corp', 'corporation', 'co', 'company', 'software', 'foundation', 'project', 'org', 'com')
# 開発元の欄に書いてあっても、書いていないのと同じに扱う語です。「n a」は、「n/a」をそろえた形です。
$script:CWMakerNone = @('', 'n a', 'na', 'unknown', 'unspecified', 'none')
# そのソフトの CVE のうち、この割合以上で、開発元として書いてある名前を、そのソフトの開発元とします。
# 0.05 は 5% です。62のソフトで確かめて決めました。1% にすると、Red Hat が、Docker や OpenSSL の
# 開発元になってしまいます（設計書 7.1 の「ほかの開発元の製品」、実験 BM）。
$script:CWMakerShare = 0.05
# ここから4つは、計算した結果の控えです。どれも、もとの文字だけで決まり、後から変わらない値です。
# 同じ版や製品の行は、多くの CVE に何度も現れるので、一度計算したら使い回します。
# 1つ目は、版の文 -> 比べるための文字 の表です。
$script:CWSoftwareVersionKeys = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
# 2つ目は、版の文 -> 数の並び の表です。
$script:CWSoftwarePartsOf = [Collections.Generic.Dictionary[string, string[]]]::new([StringComparer]::Ordinal)
# 3つ目は、ソフトの名前と行 -> そのソフトそのものの行か の表です。
$script:CWSoftwareOwnRows = [Collections.Generic.Dictionary[string, bool]]::new([StringComparer]::Ordinal)
# 4つ目は、設定の版と CPE の行 -> その行の答え の表です。
$script:CWSoftwareCpeStates = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)

# ここから ConvertTo-CWSoftwareVersion までは、版を、比べるための文字に直す関数です（初めに書いた並びの2）。

function Get-CWSoftwareNumbersKey([string]$Numbers) {
    # 版の数の部分（Numbers）を、比べるための文字に直します。文字の順に並べると、そのまま版の順になる文字です。
    #
    # 数のまま文字として並べると、「10」が「9」より前になってしまいます。そこで、1つずつの数を、
    # 前に 0 を足して18けたにそろえてから、「.」でつなぎます。
    # 例: 「9.0.113」は、「000000000000000009.000000000000000000.000000000000000113 」になる
    # 後ろに続く 0 は、無いものと同じなので、先に除きます（9.0 は 9 と同じ）。
    # 最後に空白を1つ付けます。空白は「.」より前に並ぶので、9 が 9.1 より前になります。
    $parts = [Collections.Generic.List[string]]::new($Numbers.Split('.'))
    while ($parts.Count -gt 1 -and $parts[$parts.Count - 1].Trim('0') -ceq '') { $parts.RemoveAt($parts.Count - 1) }
    return (@(foreach ($part in $parts) { $part.PadLeft(18, '0') }) -join '.') + ' '
}

function Get-CWSoftwareNumbers([Text.RegularExpressions.Match]$Match) {
    # 版の型（上の CWSoftwareVersionPattern）に当てた結果（Match）から、数の部分を取り出して返します。
    # Java の 8u391 と 1.8.0_391 は、どちらも 1.8.0.391 にします。
    if ($Match.Groups['java'].Success) { return '1.' + $Match.Groups['java'].Value + '.0.' + $Match.Groups['update'].Value }
    return $Match.Groups['numbers'].Value
}

function ConvertTo-CWSoftwareVersion {
    # 版の文（Text）を、比べるための文字に直して返します。2つの版のこの文字を、文字の順に比べると、
    # どちらが新しいかが分かります。比べられない形の版なら、値なし（$null）を返します。
    #
    # 比べるための文字は、次の3つを、前から順につないだものです。
    # 1. 数の部分: 上の Get-CWSoftwareNumbersKey で、けたをそろえたもの
    # 2. 英字の部分: 英字の数と、その英字。無ければ 0。英字の付いた版が、付かない版より後になる
    # 3. 段階: 正式版なら 9、正式版より前なら、上の CWSoftwareStages の番号（0 から 4）。番号が付いていれば、
    #    9けたにそろえて続ける
    # 例を示します。数の部分は、どれも「…」と略します。
    # - 「10.1.0-M1」は「… 0 3000000001」、「10.1.0」は「… 0 9」。10.1.0-M1 が前になる
    # - 「1.1.1」は「… 0 9」、「1.1.1w」は「… 1w 9」。1.1.1 が前になる
    # - 「1.1.1w」は「… 1w 9」、「1.1.1za」は「… 2za 9」。英字の数を先に書くので、1.1.1w が前になる
    # - 「7.1.2-2」は「… 0 9000000002」、「7.1.2-13」は「… 0 9000000013」。7.1.2-2 が前になる
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if (-not $Text) { return $null }
    # 前に計算していれば、その結果を使います。「[ref]$key」は、見つけた値を、変数 key に入れてもらう書き方です。
    # 比べられない形だったことは、空の文字で覚えてあります。
    $key = $null
    if ($script:CWSoftwareVersionKeys.TryGetValue($Text, [ref]$key)) { if ($key) { return $key }; return $null }
    # 版の型に当てて、部分に分けます。当たれば、上の1から3をつなぎます。
    $match = $script:CWSoftwareVersionPattern.Match($Text.Trim())
    $key = ''
    if ($match.Success) {
        $letters = $match.Groups['letters'].Value.ToLowerInvariant()
        $stage = '9'
        if ($match.Groups['stage'].Success) { $stage = [string]$script:CWSoftwareStages[$match.Groups['stage'].Value.ToLowerInvariant()] }
        if ($match.Groups['number'].Success) { $stage += $match.Groups['number'].Value.PadLeft(9, '0') }
        $key = (Get-CWSoftwareNumbersKey (Get-CWSoftwareNumbers $match)) + $letters.Length + $letters + ' ' + $stage
    }
    $script:CWSoftwareVersionKeys[$Text] = $key
    if ($key) { return $key }
    return $null
}

# ここから Test-CWSoftwareRange までは、影響する版の範囲を読み、設定の版が入るかを調べる関数です（並びの3）。

function ConvertTo-CWSoftwareEdge {
    # 範囲の境目の版（Text）を、比べるための文字に直して返します。読めなければ、値なし（$null）を返します。
    #
    # 境目の版には、順の分からない字が付いていることがあります（12.3.1+security-01）。このときは、字を読まずに、
    # 数が同じ版のすべてより、前か後に置きます。影響のある版を、影響なしと間違えないように、次の向きに置きます。
    # - 影響ありの範囲では、範囲が広くなる側。例: 「12.3.1+security-01 より前」では、後に置く。
    #   12.3.1 は、範囲に入る
    # - 影響なしの範囲では、範囲が狭くなる側。例: 「12.3.1+security-01 から後」では、後に置く。
    #   12.3.1 は、範囲に入らない
    #
    # 「7.1.2-13」のように番号の付いた境目は、前に置くときだけ、番号を見ません。設定に「7.1.2」
    # とだけ書いてあると、どの番号の版かが分からないためです。例: 影響ありの「7.1.2-13 から後」には、
    # 7.1.2 も入るものとする
    #
    # 受け取る値
    #   Text: 境目の版
    #   After: 後に置くなら、付ける。付けなければ、前に置く
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text, [switch]$After)
    # ふつうに読める版なら、その文字を返します。ただし、番号の付いた境目を前に置くときは、番号を見ないので、
    # 先へ進みます。次の型は、番号の付いた境目に当たります。当たる例: 「7.1.2-13」。当たらない例: 「2.4.7-p3」
    $key = ConvertTo-CWSoftwareVersion $Text
    if ($null -ne $key -and ($After -or $Text -cnotmatch '^v?[0-9.]+-[0-9]+$')) { return $key }
    # ここからは、数の部分だけを使います。数だけの文字は、数が同じどの版よりも前に並びます。
    # 後ろに ~ を付けた文字は、どの版よりも後に並びます。
    $match = $script:CWSoftwareEdgePattern.Match($Text)
    if (-not $match.Success) { return $null }
    $key = Get-CWSoftwareNumbersKey $match.Groups[1].Value
    if ($After) { return $key + '~' }
    return $key
}

function ConvertTo-CWSoftwareSeries {
    # 「8.1.*」のように系列の全体を指す書き方（Text）から、その系列の始めを、比べるための文字で
    # 返します。Next を付けると、次の系列の始めを返します（8.1.* なら 8.2）。この書き方でなければ、
    # 値なし（$null）を返します。
    param([AllowEmptyString()][string]$Text, [switch]$Next)
    $match = $script:CWSoftwareSeriesPattern.Match($Text)
    if (-not $match.Success) { return $null }
    $parts = $match.Groups[1].Value.Split('.')
    if ($Next) { $parts[-1] = [string]([long]$parts[-1] + 1) }
    return Get-CWSoftwareNumbersKey ($parts -join '.')
}

function Test-CWSoftwareEmpty {
    # どの版も入らない範囲（Range）なら、「はい」を返します。始めが終わりより後のものと、
    # 始めと終わりが同じなのに、その版を含まないものです。
    # 影響ありの範囲がこうなっていれば、書き間違いです。影響があると書いたのに、どの版も
    # 入らないはずはないためです。例: 「4.22.0 から 4.21.5 より前」
    param([Parameter(Mandatory = $true)]$Range)
    if ($null -eq $Range.To) { return $false }
    # CompareOrdinal は、2つの文字を比べる命令です。1つ目が前なら負の数、同じなら 0、後なら正の数を返します。
    $order = [string]::CompareOrdinal([string]$Range.From, [string]$Range.To)
    return $order -gt 0 -or ($order -eq 0 -and -not ($Range.FromIn -and $Range.ToIn))
}

function ConvertTo-CWSoftwareConditions {
    # 「>= 8.0.0, < 8.1.6」の形の文（Text）を、範囲に直します。読めなければ、値なし（$null）を返します。
    # この形の文は、2つの所にあります。NVD の CPE の範囲（src\sources\Nvd.ps1 の Get-CWNvdScope が作る）と、
    # 届け出た組織が版の欄に書いた範囲です。
    #
    # 受け取る値
    #   Text: 範囲を書いた文
    #   Narrow: 影響なしの範囲なら、付ける。順の分からない字の付いた境目を、範囲が狭くなる側に置く
    # 返す値（表。このファイルで「範囲」と呼ぶのは、この形）
    #   From: 始めの版。比べるための文字。始めが無ければ、空
    #   FromIn: 始めの版そのものも、範囲に含むなら「はい」
    #   To: 終わりの版。比べるための文字。終わりが無ければ、値なし（$null）
    #   ToIn: 終わりの版そのものも、範囲に含むなら「はい」
    #   Start、End: 始めと終わりの版の、書いてあるとおりの文字。書いてあるときだけ付く。
    #     1つの版だけを指すときは、End を付けない
    #   Startless: 始めが失われた範囲の印。次の ConvertTo-CWSoftwareRange だけが付ける
    param([Parameter(Mandatory = $true)][string]$Text, [switch]$Narrow)
    $range = @{ From = ''; FromIn = $true; To = $null; ToIn = $false }
    # 条件を「,」で分けて、1つずつ読みます。読めないものが1つでもあれば、範囲の全体を、読めないものとします。
    foreach ($part in $Text.Split(',')) {
        $match = $script:CWSoftwareConditionPattern.Match($part)
        if (-not $match.Success) { return $null }
        $sign = $match.Groups[1].Value
        # 「=」は、1つの版を指します。ほかの記号に続くのは、境目の版です。順の分からない字の付いた境目は、
        # 影響ありの範囲では広くなる側、影響なしの範囲では狭くなる側に置きます。
        if ($sign -ceq '=') { $key = ConvertTo-CWSoftwareVersion $match.Groups[2].Value }
        else { $key = ConvertTo-CWSoftwareEdge $match.Groups[2].Value -After:(($sign[0] -ceq '<') -ne [bool]$Narrow) }
        if ($null -eq $key) { return $null }
        # 「>」と「>=」は始めに、「<」と「<=」は終わりに入れます。「=」は、どちらにも入れます。
        if ($sign -cne '<' -and $sign -cne '<=') { $range.From = $key; $range.FromIn = $sign -cne '>'; $range.Start = $match.Groups[2].Value }
        if ($sign -cne '>' -and $sign -cne '>=') { $range.To = $key; $range.ToIn = $sign -cne '<' }
        if ($sign[0] -ceq '<') { $range.End = $match.Groups[2].Value }
    }
    if (Test-CWSoftwareEmpty $range) { return $null }
    return $range
}

function ConvertTo-CWSoftwareRange {
    # 届け出た組織が書いた、版の記載1つ（Entry）を、範囲に直します。読めなければ、値なし（$null）を返します。
    # 範囲の形は、上の ConvertTo-CWSoftwareConditions と同じです。
    #
    # 版の記載は、CVE の仕様で決まった表です（versions の項目）。次の値を使います。
    #   version: 始めの版。1つの版だけを指すときは、その版
    #   lessThan: 終わりの版。その版は含まない（8.1.6 なら「8.1.6 より前」）
    #   lessThanOrEqual: 終わりの版。その版も含む（8.1.6 なら「8.1.6 まで」）
    #   status: 状態。affected（影響あり）、unaffected（影響なし）、unknown（不明）
    #
    # この関数は、次の順に進みます。
    # 1. 始めと終わりの版を取り出す。終わりが無ければ、version に範囲を1つの文で書いたものかを見る。
    # 2. それでも終わりが無ければ、範囲の書き方か、1つの版かを、順に当ててみる。
    # 3. 終わりがあれば、始めと終わりを、それぞれ読む。
    #
    # どの版も入らない範囲も、値なし（$null）にします。書き間違いで、どの版のことかが分からないためです。
    # 例: Samba の「4.22.0 から 4.21.5 より前」
    # ただし、影響ありの「… から … より前」で、始めと終わりに同じ文を書いたものは、終わりだけを使います。
    # 古い形の情報を、今の形に直したときに、始めが失われたものだからです。この範囲には、
    # Startless という印を付けます（設計書 7.1 の「版と比べる」）。
    # 例: Rails の「7.0.4.3 から 7.0.4.3 より前」は、「7.0.4.3 より前」と読む
    param([Parameter(Mandatory = $true)]$Entry)
    # 1. 始め（from）と終わり（end）の版を取り出します。within は、終わりの版を含むかどうかです。narrow は、
    #    影響なしの範囲かどうかで、境目の版の読み方を変えるのに使います。
    $narrow = (Test-CWKey $Entry 'status') -and [string]$Entry['status'] -ceq 'unaffected'
    $from = ''
    if (Test-CWKey $Entry 'version') { $from = ([string]$Entry['version']).Trim() }
    $end = $null
    foreach ($name in @('lessThan', 'lessThanOrEqual')) { if ($null -eq $end -and (Test-CWKey $Entry $name)) { $end = ([string]$Entry[$name]).Trim(); $within = $name -cne 'lessThan' } }
    # 終わりが無ければ、「4.0.0-4.4.9」のような、1つの文に書いた範囲かを見ます。この書き方では、
    # 終わりの版も含みます。
    if ($null -eq $end) {
        $span = $script:CWSoftwareSpanPattern.Match($from)
        if ($span.Success) { $from = $span.Groups[1].Value; $end = $span.Groups[2].Value; $within = $true }
    }
    # 2. 終わりの無い記載です。「< 8.1.6」のような条件の文、すべての版、系列の全体の順に当ててみます。
    if ($null -eq $end) {
        if ($from -cmatch '^[<>=]') { return ConvertTo-CWSoftwareConditions $from -Narrow:$narrow }
        if ($script:CWSoftwareAllPattern.IsMatch($from)) { return @{ From = ''; FromIn = $true; To = $null; ToIn = $false } }
        $start = ConvertTo-CWSoftwareSeries $from
        if ($null -ne $start) { return @{ From = $start; FromIn = $true; To = (ConvertTo-CWSoftwareSeries $from -Next); ToIn = $false; Start = $from } }
        # どれでもなければ、1つの版です。始めと終わりが同じ範囲にします。影響ありの「7.1.2-13」には、
        # 番号を書いていない 7.1.2 も入るように、始めだけを前に置きます。
        $start = ConvertTo-CWSoftwareVersion $from
        if ($null -eq $start) { return $null }
        return @{ From = (ConvertTo-CWSoftwareEdge $from -After:$narrow); FromIn = $true; To = $start; ToIn = $true; Start = $from }
    }
    # 3. 終わりのある記載です。まず、始めの版を読みます。「0」や「*」などは、始めが無いという意味です。
    $start = ''
    if (@('', '0', '*', 'unspecified', 'n/a') -cnotcontains $from) {
        $start = ConvertTo-CWSoftwareSeries $from
        if ($null -eq $start) { $start = ConvertTo-CWSoftwareEdge $from -After:$narrow }
        if ($null -eq $start) { return $null }
    }
    # 終わりの版を読みます。「*」なら、終わりは無いという意味です。「8.1.*」の形なら、終わりは、
    # 次の系列の始め（8.2）より前です。
    if ($end -ceq '*') { return @{ From = $start; FromIn = $true; To = $null; ToIn = $false; Start = $from } }
    $range = @{ From = $start; FromIn = $true; To = (ConvertTo-CWSoftwareSeries $end -Next); ToIn = $false }
    if ($start) { $range.Start = $from }
    # ほかの形なら、境目の版として読みます。
    if ($null -eq $range.To) {
        $range.To = ConvertTo-CWSoftwareEdge $end -After:(-not $narrow)
        $range.ToIn = $within
        $range.End = $end
        # 始めと終わりに同じ文を書いた、影響ありの範囲です。始めは無いものとし、印（Startless）を付けます。
        if (-not $narrow -and -not $within -and $from -ceq $end) { $range.From = ''; $range.Remove('Start'); $range.Startless = $true }
    }
    if ($null -eq $range.To -or (Test-CWSoftwareEmpty $range)) { return $null }
    return $range
}

function Test-CWSoftwareRange {
    # 設定の版（Key）が、範囲（Range）に入るなら、「はい」を返します。Key は、ConvertTo-CWSoftwareVersion で
    # 直した、比べるための文字です。
    param([Parameter(Mandatory = $true)]$Range, [Parameter(Mandatory = $true)][string]$Key)
    # 始めより前なら、入りません。始めと同じときは、始めを含む範囲にだけ入ります。終わりの無い範囲なら、
    # ここで「はい」に決まります。
    $low = [string]::CompareOrdinal($Key, [string]$Range.From)
    if ($low -lt 0 -or ($low -eq 0 -and -not $Range.FromIn)) { return $false }
    if ($null -eq $Range.To) { return $true }
    # 終わりより前なら、入ります。終わりと同じときは、終わりを含む範囲にだけ入ります。
    $high = [string]::CompareOrdinal($Key, [string]$Range.To)
    return $high -lt 0 -or ($high -eq 0 -and $Range.ToIn)
}

# ここから Test-CWSoftwareStarts までは、2つの版の近さを調べ、公開元ごとの特別な書き方を見分ける
# 関数です（並びの4）。

function Get-CWSoftwareParts([string]$Text) {
    # 版の文（Text）から、数の並びを取り出して返します。例: 「9.0.113」なら、9 と 0 と 113
    # 版として読めない文では、初めに出てくる数の並びを使います。例: 「12.3.1+security-01」なら、12 と 3 と 1
    # 前に取り出していれば、それを使います。
    $parts = $null
    if ($script:CWSoftwarePartsOf.TryGetValue($Text, [ref]$parts)) { return , $parts }
    # 版の型に当たれば、その数の部分を使います。当たらなければ、「12.3.1」のような数の並びを、
    # 文の中から探します。
    $match = $script:CWSoftwareVersionPattern.Match($Text)
    if ($match.Success) { $numbers = Get-CWSoftwareNumbers $match } else { $numbers = [regex]::Match($Text, '[0-9]+(?:\.[0-9]+)*').Value }
    $parts = $numbers.Split('.')
    $script:CWSoftwarePartsOf[$Text] = $parts
    return , $parts
}

function Get-CWSoftwareShared([string]$One, [string]$Two) {
    # 2つの版（One と Two）の近さを返します。始めから続けて同じ数が、いくつあるかです。多いほど、近い系列です。
    # 数の前に付いた 0 は、見ません（07 と 7 は同じ）。
    # 例: 27.3.4.11 と 27.3.4.12 は 3、27.3.4.11 と 26.2.5.21 は 0
    $mine = Get-CWSoftwareParts $One
    $theirs = Get-CWSoftwareParts $Two
    $count = 0
    while ($count -lt $mine.Length -and $count -lt $theirs.Length -and $mine[$count].TrimStart('0') -ceq $theirs[$count].TrimStart('0')) { $count++ }
    return $count
}

function Test-CWSoftwareSeries([string]$One, [string]$Two) {
    # 2つの版（One と Two）が同じ系列なら、「はい」を返します。系列の決め方は、数の個数で変わります。
    # - どちらの数も5つ以上: 初めの3つが同じなら、同じ系列。WebLogic Server が、14.1.1.0.0 と 14.1.2.0.0 を、
    #   別の系列として書き分けるため
    # - どちらかの数が2つまで: 初めの1つが同じなら、同じ系列。例: 8.3 と 8.2.13
    # - そのほか: 初めの2つが同じなら、同じ系列。例: 17.0.17 と 17.0.20.1
    $mine = Get-CWSoftwareParts $One
    $theirs = Get-CWSoftwareParts $Two
    $least = [Math]::Min($mine.Length, $theirs.Length)
    $same = 1
    if ($least -ge 5) { $same = 3 } elseif ($least -ge 3) { $same = 2 }
    for ($i = 0; $i -lt $same; $i++) { if ($mine[$i].TrimStart('0') -cne $theirs[$i].TrimStart('0')) { return $false } }
    return $true
}

function Test-CWSoftwareOlder {
    # 設定の版（Text）が、公開元が「影響あり」と書いた1つの版（Stated）より古く、同じ系列なら、
    # 「はい」を返します。
    # Oracle の Java のように、影響する版を、サポート中のいちばん新しい版だけで書く公開元があります。そこで、
    # 書いてある版に影響があれば、同じ系列のもっと古い版にも、影響があると読みます
    # （設計書 7.1 の「版と比べる」）。
    # 例: 「17.0.17」と書いてあれば、17.0.15 は「はい」。11.0.28 は、系列が違うので「いいえ」
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Stated)
    $key = ConvertTo-CWSoftwareVersion $Stated
    return $null -ne $key -and [string]::CompareOrdinal((ConvertTo-CWSoftwareVersion $Text), $key) -lt 0 -and (Test-CWSoftwareSeries $Text $Stated)
}

function Get-CWSoftwareEnds($Range) {
    # 範囲（Range）の終わりを、ほかの範囲の終わりと同じかを比べるための、文字の一覧に直します。
    # 2つの範囲の一覧に、同じ文字が1つでもあれば、同じ終わりです。終わりが書いていなければ、空の一覧を返します。
    #
    # 同じ終わりでも、書き方が違うことがあります。「3.4.1 より前」と「3.4.0 まで」は同じです。
    # 試しの版で書いた「3.4.1rc1 より前」も、「3.4.0 まで」と同じとします。そこで、「より前」の終わりは、
    # 書いてあるとおりの形と、1つ前の版「まで」の形の、2つで表します。
    if (-not (Test-CWKey $Range 'End')) { return , [string[]]@() }
    $ends = @([string]$Range.ToIn + $Range.To)
    # 「より前」の終わりなら、最後の数を1つ減らした版「まで」の形も加えます。最後の数が 0 なら、
    # 1つ前の版が分からないので、加えません。
    # 次の型は、終わりの版を、最後の数と、その前の部分に分けます。後ろに付いた rc1 などの印は、読みとばします。
    # - 当たる例: 「3.4.1」と「3.4.1rc1」から、「3.4.」と「1」を取り出す
    # - 当たらない例: 「3.4.1.Final」（正式版の印が付いている）
    if (-not $Range.ToIn -and $Range.End -cmatch '^v?((?:[0-9]+\.)+)([0-9]{1,15})(?:-?(?:a|b|rc|alpha|beta)\.?[0-9]*)?$' -and [long]$Matches[2] -gt 0) {
        $ends += [string]$true + (ConvertTo-CWSoftwareVersion ($Matches[1] + [string]([long]$Matches[2] - 1)))
    }
    return , [string[]]$ends
}

function Get-CWSoftwareEnded {
    # 影響ありの範囲（Ranges）のうち、設定の版（Text）の系列で、もう影響が終わっていると分かるものを選んで
    # 返します。設定の版と同じ系列の版で終わり、設定の版が、その終わりより後にある範囲です。「7.2.16 より前」
    # では、直った版の 7.2.16 も、終わりより後に数えます。
    # 例: 設定の版が 7.2.17 なら、「7.2.16 より前」を選ぶ。「8.2.9 より前」は、ほかの系列の版で
    #     終わるので、選ばない
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Ranges)
    $key = ConvertTo-CWSoftwareVersion $Text
    $ended = [Collections.Generic.List[object]]::new()
    foreach ($range in $Ranges) {
        if (-not (Test-CWKey $range 'End') -or $null -eq $range.To) { continue }
        $place = [string]::CompareOrdinal([string]$range.To, $key)
        if (($place -lt 0 -or ($place -eq 0 -and -not $range.ToIn)) -and (Test-CWSoftwareSeries $range.End $Text)) { $ended.Add($range) }
    }
    return , $ended.ToArray()
}

function Test-CWSoftwareBetween {
    # 設定の版（Text）の系列に影響するかを、公開元が書いていないなら、「はい」を返します
    # （設計書 7.1 の「書いていない系列」）。次の2つに当たれば、書いていないとします。
    # - その系列が、影響ありの範囲（Ranges）のどこにも出てこない
    # - それより古い系列にも、新しい系列にも、影響があると書いてある
    #
    # 公開元は、サポートの終わった系列を、書かないことがあります。たとえば ActiveMQ は、
    # CVE-2026-158212 を「5.19.13 より前」と「6.4.0 から 6.4.1 より前」と書きました。6.3 系は、
    # どちらにも入りませんが、影響しないとも書いてありません。こういう版を「影響なし」
    # と決めないために、見分けます。
    # ただし、古い系列のほうが設定の版に近ければ、「いいえ」です。その系列で、もう直った後の版だからです。
    # 例: Node.js の 24.24.0 は、「24.0.0 から 24.22.3 より前」と「26.0.0 から後」の間にあるが、24 系に近い
    #
    # この関数は、次の順に進みます。
    # 1. 設定の版の前にも後にも、範囲があるかを見る。片方にしか無ければ、「いいえ」を返す。
    # 2. 範囲を1つずつ見て、設定の版と同じ系列があれば、「いいえ」を返す。無ければ、古い側と新しい側の、
    #    いちばん近い系列の近さを覚える。
    # 3. 新しい側のほうが近いか、同じ近さなら、「はい」を返す。
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Ranges)
    $key = ConvertTo-CWSoftwareVersion $Text
    # 1. ほとんどの版は、どの範囲よりも後にあります。系列を1つずつ比べるのは遅いので、
    #    前にも後にも範囲があるときだけ、先へ進みます。
    $places = @{}
    foreach ($range in $Ranges) { $places[[string]::CompareOrdinal($key, [string]$range.From) -lt 0] = $true }
    if ($places.Count -lt 2) { return $false }
    # 2. before は古い側、after は新しい側の、いちばん近い系列の近さです。-1 は、まだ無いという意味です。
    $before = -1
    $after = -1
    foreach ($range in $Ranges) {
        # 設定の版が、範囲の始めより前にあれば、その範囲は新しい側です。新しい側では始めの版と、
        # 古い側では終わりの版と比べます。古い側で終わりが書いていなければ、始めの版と比べます。
        $later = [string]::CompareOrdinal($key, [string]$range.From) -lt 0
        $place = 'End'
        if ($later -or -not (Test-CWKey $range 'End')) { $place = 'Start' }
        if (-not (Test-CWKey $range $place)) { continue }
        # 数が2つまでの「8.3 から」は、8.3.0 からという意味なので、数を3つにそろえます。そろえないと、
        # 設定の版の 8.2.13 と、同じ系列になってしまいます。数が2つまでの版は、初めの1つの数だけで比べるためです
        # （上の Test-CWSoftwareSeries）。
        $edge = ((Get-CWSoftwareParts $range[$place]) + @('0', '0'))[0..([Math]::Max(3, (Get-CWSoftwareParts $range[$place]).Length) - 1)] -join '.'
        if (Test-CWSoftwareSeries $edge $Text) { return $false }
        $near = Get-CWSoftwareShared $edge $Text
        if ($later) { $after = [Math]::Max($after, $near) } else { $before = [Math]::Max($before, $near) }
    }
    # 3. 両方の側にあって、新しい側のほうが近いか、同じ近さなら、「はい」です。
    return $before -ge 0 -and $after -ge $before
}

function Select-CWSoftwareNested {
    # 1つの行に、系列ごとの範囲を並べ、どれも始めの版から書く公開元があります。たとえば Redis は、
    # 「0 から 7.2.16 より前」と「0 から 8.2.9 より前」を並べます。そのまま読むと、もう直っている 7.2.17 も、
    # 2つ目の範囲に入ってしまいます。この関数は、そういう範囲を除いて返します（設計書 7.1 の「版と比べる」）。
    #
    # 受け取る値
    #   Text: 設定の版
    #   Hits: 設定の版が入る、影響ありの範囲
    #   Ranges: その行に書いてある、影響ありの範囲のすべて
    # 返す値: Hits から、次のすべてに当たるものを除いた残り
    # - 同じ行に、設定の版の系列の、直った版が書いてある
    # - その範囲が、ほかの系列の版で終わる
    # - その範囲が、直った版より前から始まる。直った版より後から始まる範囲は、
    #   後から入った別の影響なので、除かない
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][object[]]$Hits, [Parameter(Mandatory = $true)][object[]]$Ranges)
    # 設定の版の系列の、直った版（fixes）を探します。「7.2.16 より前」のように、終わりの版を含まない
    # 範囲だけです。無ければ、何も除かずに返します。
    $fixes = [object[]]@(foreach ($range in (Get-CWSoftwareEnded $Text $Ranges)) { if (-not $range.ToIn) { $range } })
    if ($fixes.Length -eq 0) { return , $Hits }
    $left = [Collections.Generic.List[object]]::new()
    # 設定の版が入る範囲を1つずつ見て、除くものかを調べます。
    foreach ($hit in $Hits) {
        $fixed = $false
        if ((Test-CWKey $hit 'End') -and -not (Test-CWSoftwareSeries $hit.End $Text)) { foreach ($range in $fixes) { if ([string]::CompareOrdinal([string]$hit.From, [string]$range.To) -lt 0) { $fixed = $true } } }
        if (-not $fixed) { $left.Add($hit) }
    }
    return , $left.ToArray()
}

function Test-CWSoftwareFiner {
    # 影響の範囲を、片方がまとめて書き、もう一方が系列ごとに細かく書くことがあります。細かいほうで、
    # 設定の版が影響を受けないと分かれば、「はい」を返します（設計書 7.1 の「細かく書いたほう」）。
    # 片方は届け出た組織、もう一方は NVD です。どちらがまとめて書くかは、CVE によって違います。
    # 例: Redis の CVE-2025-49844 を、届け出た組織は「8.2.2 より前」とだけ書いた。NVD は「7.0 から 7.2.11 より
    #     前」などと、系列ごとに書いた。7.2.12 は、7.2 系で直った後の版なので、「はい」
    #
    # 受け取る値
    #   Text: 設定の版
    #   Coarse: まとめて書いた側の、設定の版が入る、影響ありの範囲
    #   Fine: 細かく書いた側の、影響ありの範囲。設定の版は、どれにも入らない
    #
    # 「はい」になるのは、Coarse のどの範囲も、次のどちらかに当たるときだけです。
    # - ほかの系列の版で終わり、Fine にも同じ終わりがあって、設定の版の系列の直った版が Fine にある。
    #   終わりが違えば、細かさの違いではなく、食い違いなので、「いいえ」にする
    # - 始めが失われた範囲（Startless）で、Fine に、同じ終わりで、設定の版より後から始まる範囲がある。
    #   その始めを使えば、設定の版は入らない。例: Node.js は「24.12.0 より前」とだけ書き、
    #   NVD は「24.0.0 から 24.12.0 より前」と書いた。22.21.1 は、24.0.0 より前なので、入らない
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][object[]]$Coarse, [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Fine)
    # fixed は、設定の版の系列の直った版が、Fine にあるかです。「7.2.11 より前」の終わりは、直った版です。
    # 「7.2.10 まで」は、直った版を書いていないので、数えません。
    $fixed = @(foreach ($range in (Get-CWSoftwareEnded $Text $Fine)) { if (-not $range.ToIn) { $range } }).Count -gt 0
    $key = ConvertTo-CWSoftwareVersion $Text
    # ends は、Fine のすべての範囲の終わりです。later は、そのうち、設定の版より後から始まる範囲の終わりです。
    $ends = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $later = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($range in $Fine) {
        $same = Get-CWSoftwareEnds $range
        $ends.UnionWith($same)
        if ([string]::CompareOrdinal($key, [string]$range.From) -lt 0) { $later.UnionWith($same) }
    }
    # Coarse の範囲を、1つずつ確かめます。Overlaps は、2つの一覧に、同じものが1つでもあるかを調べる命令です。
    # どちらにも当たらない範囲が1つでもあれば、「いいえ」です。
    foreach ($range in $Coarse) {
        $same = Get-CWSoftwareEnds $range
        if ((Test-CWKey $range 'Startless') -and $later.Overlaps($same)) { continue }
        if (-not $fixed -or -not $ends.Overlaps($same) -or (Test-CWSoftwareSeries $range.End $Text)) { return $false }
    }
    return $true
}

function Test-CWSoftwareNewest {
    # 公開元が、系列ごとに、影響のあるいちばん新しい版だけを書くことがあります。設定の版（Text）が、
    # それより古ければ、「はい」を返します（設計書 7.1 の「版と比べる」）。
    #
    # Node.js は、サポート中の系列ごとに、「22.23.3 から 22.23.3 まで」のように、始めと終わりに同じ版を
    # 書きます。いちばん新しい版の名前だけを書いたものなので、もっと古い版にも影響があると読みます。
    # 例: 22.20.0 は「はい」、22.23.3 は「いいえ」
    # 初めの数が同じ版が2つ以上あれば、「いいえ」です。影響のある版を1つずつ並べたもの（curl の書き方）なので、
    # 書いてある版だけに影響があると読みます。
    #
    # 受け取る値
    #   Text: 設定の版
    #   Stated: 始めと終わりに同じ版を書いた範囲の、版の一覧
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Stated)
    # 書いてある版のうち、初めの数が設定の版と同じものを集めます。
    $first = (Get-CWSoftwareNumbers $script:CWSoftwareVersionPattern.Match($Text)).Split('.')[0]
    $same = [Collections.Generic.List[string]]::new()
    foreach ($one in $Stated) {
        $match = $script:CWSoftwareVersionPattern.Match($one)
        if ($match.Success -and (Get-CWSoftwareNumbers $match).Split('.')[0] -ceq $first -and -not $same.Contains($one)) { $same.Add($one) }
    }
    # 1つだけあって、設定の版が、それより古ければ、「はい」です。
    return $same.Count -eq 1 -and [string]::CompareOrdinal((ConvertTo-CWSoftwareVersion $Text), (ConvertTo-CWSoftwareVersion $same[0])) -lt 0
}

function Test-CWSoftwareStarts {
    # 公開元が、影響の始まりの版だけを、範囲にせずに並べることがあります。設定の版（Text）が、
    # そのどれかより後にあれば、影響するかを決められません。そのときに「はい」を返します
    # （設計書 7.1 の「版と比べる」）。
    # 例: Grafana が「12.0.0」「12.3.0」「12.4.0」「13.0.0」とだけ書いた。12.3.1 に影響があるかは、
    #     これだけでは分からない
    #
    # この読み方をするのは、次のすべてに当たるときだけです。当たらなければ、影響のある版を1つずつ
    # 並べたものとして、「いいえ」を返します。
    # - 版が2つ以上ある
    # - 系列（初めの2つの数が同じもの）ごとに、1つずつである
    # - その中に、系列の始めの版（12.3.0 のように、3つ目からの数が 0 のもの）がある
    #
    # 「はい」になるのは、次のどちらかです。
    # - 設定の版の系列が並んでいて、設定の版が、その版より新しい。例: 12.3.1
    # - 設定の版の系列は並んでいないが、並んだ版の間にある。例: 12.1.4
    #
    # 受け取る値
    #   Text: 設定の版
    #   Stated: 範囲にせずに書いてある、影響ありの版の一覧
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Stated)
    if ($Stated.Length -lt 2) { return $false }
    # 並んだ版を、1つずつ見ます。later は、系列 -> 設定の版がその版より新しいか の表です。first は、
    # 系列の始めの版があったかどうかです。
    $key = ConvertTo-CWSoftwareVersion $Text
    $mine = (Get-CWSoftwareNumbers $script:CWSoftwareVersionPattern.Match($Text)).Split('.')
    $later = @{}
    $first = $false
    foreach ($one in $Stated) {
        $match = $script:CWSoftwareVersionPattern.Match($one)
        if (-not $match.Success) { continue }
        $theirs = (Get-CWSoftwareNumbers $match).Split('.')
        if ($theirs.Length -lt 2) { continue }
        # 同じ系列の版が2つあれば、版を1つずつ並べたものなので、「いいえ」です。
        $place = $theirs[0] + '.' + $theirs[1]
        if ($later.ContainsKey($place)) { return $false }
        $later[$place] = [string]::CompareOrdinal($key, (ConvertTo-CWSoftwareVersion $one)) -gt 0
        # 3つ目からの数が、すべて 0 なら、系列の始めの版です。
        $zero = $true
        for ($i = 2; $i -lt $theirs.Length; $i++) { if ($theirs[$i].Trim('0')) { $zero = $false } }
        if ($zero) { $first = $true }
    }
    if (-not $first -or $later.Count -lt 2) { return $false }
    # 設定の版の系列が並んでいれば、その版より新しいかを返します。並んでいなければ、古い版と新しい版の
    # 両方があるか（間にあるか）を返します。
    $own = ''
    if ($mine.Length -ge 2) { $own = $mine[0] + '.' + $mine[1] }
    if ($later.ContainsKey($own)) { return $later[$own] }
    return $later.ContainsValue($true) -and $later.ContainsValue($false)
}

# ここから Get-CWOtherNames までは、行の製品が、設定に書いたソフトのものか、ほかの開発元のものかを見分ける
# 関数です（並びの5）。

function Test-CWSoftwareOwn {
    # 行（Row）の製品が、設定に書いたソフトそのものなら、「はい」を返します。
    # プラグインや、ほかの製品に入っている同じ名前の部品は、版の付け方が違うので、設定の版とは比べられません。
    # それを見分けるためのものです。
    #
    # 製品の名前を、次の3通りに作ります。どれか1つでも、ソフトの名前（Phrases）のどれかと同じなら、
    # そのソフトそのものです。
    # - 製品名だけ
    # - 開発元の名前と製品名を、つないだもの
    # - 製品名の始めにある、開発元の名前を除いたもの。例: 「Apache Log4j」の「Log4j」、
    #   「grafana/grafana」の「grafana」
    # 後ろに「Server」や番号などだけが続く名前も、同じとします（上の CWSoftwareOwnTail）。
    # 例: 「MongoDB Server」「BIND 9」
    # 英字で終わるソフトの名前では、すぐ後の数字を見ません。例: 「log4j2」は、「log4j」と同じ
    #
    # 開発元の名前を除くのは、空白か「/」で区切ってあるときだけです。「-」でつないだ名前は、全体が1つの、
    # 別の製品の名前だからです。例: 「auth0-PHP」は PHP ではなく、「rust-openssl」は OpenSSL ではない
    #
    # 受け取る値
    #   Row: NVD の情報の行
    #   Phrases: ソフトの名前の一覧。設定に書いた名前と、公開元が使う別の名前。src\Names.ps1 の
    #     Get-CWNamePhrases が作る
    param([Parameter(Mandatory = $true)]$Row, [Parameter(Mandatory = $true)][string[]]$Phrases)
    # 前に調べた組み合わせなら、その答えを使います。初めに「いいえ」と覚えておき、同じ名前が見つかったときに
    # 「はい」に直します。
    $place = $Phrases[0] + "`n" + [string]$Row['Name'] + "`n" + [string]$Row['Item']
    $known = $false
    if ($script:CWSoftwareOwnRows.TryGetValue($place, [ref]$known)) { return $known }
    $script:CWSoftwareOwnRows[$place] = $false
    # 開発元と製品の名前を取り出し、比べるためにそろえます（英字を小文字にし、英数字でない文字を空白に変える）。
    # CPE の行では、CPE の中の、開発元と製品の部分を使います。
    $cpe = Get-CWCpeNames ([string]$Row['Name'])
    if ($null -ne $cpe) { $vendor = ConvertTo-CWNameWords $cpe.Vendor; $product = ConvertTo-CWNameWords $cpe.Product }
    else { $vendor = ConvertTo-CWNameWords ([string]$Row['Vendor']); $product = ConvertTo-CWNameWords ([string]$Row['Item']) }
    # 製品の名前を、3通りに作ります。3つ目は、届け出た組織の行だけで作ります。製品名を空白か「/」で分け、
    # 前から1つずつ見ます。開発元の名前の語が続いている間だけ、それを除いた残りを加えます。
    $names = [Collections.Generic.List[string]]::new()
    $names.Add($product)
    $names.Add($vendor + ' ' + $product)
    if ($null -eq $cpe) {
        $parts = ([string]$Row['Item']).Split([char[]]@(' ', '/'), [StringSplitOptions]::RemoveEmptyEntries)
        $makers = $vendor.Split(' ')
        for ($i = 1; $i -lt $parts.Length; $i++) {
            if (@((ConvertTo-CWNameWords $parts[$i - 1]).Split(' ') | Where-Object { $makers -cnotcontains $_ }).Count -gt 0) { break }
            $names.Add((ConvertTo-CWNameWords ($parts[$i..($parts.Length - 1)] -join ' ')))
        }
    }
    # 作った名前が、ソフトの名前で始まるかを見ます。始まるなら、残りの部分（rest）が、
    # 続いていてもよい語だけかを確かめます。
    foreach ($name in $names) {
        foreach ($phrase in $Phrases) {
            if (-not $name.StartsWith($phrase, [StringComparison]::Ordinal)) { continue }
            $rest = $name.Substring($phrase.Length)
            if ([char]::IsLetter($phrase[$phrase.Length - 1])) { $rest = $rest.TrimStart([char[]]'0123456789') }
            if ($script:CWSoftwareOwnTail.IsMatch($rest)) { $script:CWSoftwareOwnRows[$place] = $true; return $true }
        }
    }
    return $false
}

function Get-CWRowMaker {
    # 行（Row）に書いてある開発元の名前を、比べるための形で返します。そろえてから、会社の形などの語（上の
    # CWMakerWords）を除き、つなぎます。例: 「Docker, Inc.」は「docker」
    # 書いていないか、「n/a」などの語だけなら、空の文字を返します。語を除くと何も残らない名前は、
    # 除かずに使います。
    param([Parameter(Mandatory = $true)]$Row)
    $cpe = Get-CWCpeNames ([string]$Row['Name'])
    if ($null -ne $cpe) { $words = ConvertTo-CWNameWords $cpe.Vendor } else { $words = ConvertTo-CWNameWords ([string]$Row['Vendor']) }
    if ($script:CWMakerNone -ccontains $words) { return '' }
    $own = [string[]]@(foreach ($word in $words.Split(' ')) { if ($script:CWMakerWords -cnotcontains $word) { $word } })
    if ($own.Length -eq 0) { return $words.Replace(' ', '') }
    return $own -join ''
}

function Get-CWSoftwareMakers {
    # 個別に入れたソフトの開発元を、NVD の情報から決めます（設計書 7.1 の「ほかの開発元の製品」）。
    # 名前の一部だけが同じ、ほかの開発元の製品を見分けるのに使います（下の Test-CWSoftwareOther）。
    #
    # そのソフトそのものの行がある CVE を数え、その 5% 以上で、開発元として書いてある名前を、
    # そのソフトの開発元とします。ソフトの名前そのもの（docker など）も、開発元の名前に加えます。
    # 使うのは、NVD のすべての CVE を取った回だけです。一度決めた開発元は、後から変えません。後から変えると、
    # 知らせるものが、黙って増えたり減ったりするためです。
    #
    # この関数は、次の順に進みます。
    # 1. すべての CVE の行を、同じ製品ごとにまとめる。
    # 2. ソフトごとに、そのソフトそのものの製品を選び、開発元の名前ごとに CVE を数える。
    # 3. 5% 以上の名前と、ソフトの名前そのものを、開発元とする。
    #
    # 受け取る値
    #   Records: NVD のすべての CVE を取った回の観測。CVE の番号 -> 観測 の表
    #   Keys: 設定に書いたソフトの名前の一覧。比べるためにそろえたもの
    # 返す値: ソフトの名前 -> 開発元の名前の一覧 の表。開発元の名前は、上の Get-CWRowMaker と同じ形
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Records, [Parameter(Mandatory = $true)][string[]]$Keys)
    # 1. 同じ製品の行は、多くの CVE に現れます。1つずつ調べずに済むように、先に製品ごとにまとめます。
    #    CPE の行は、版の前まで（開発元と製品の部分）が同じなら、同じ製品です。
    #    NVD が取り下げた CVE は、数えません。
    $places = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    foreach ($id in $Records.Keys) {
        if ($Records[$id]['Rejected'] -eq $true) { continue }
        foreach ($row in $Records[$id]['Rows']) {
            $text = [string]$row['Name']
            if ($text.StartsWith($script:CWCpePrefix, [StringComparison]::OrdinalIgnoreCase)) { $text = $script:CWNvdCpeHead.Match($text).Value }
            else { $text += "`n" + [string]$row['Vendor'] + "`n" + [string]$row['Item'] }
            # 初めて見る製品なら、入れる場所を作ります。Row は行、Words は名前を当てるための文字、Ids は、
            # その製品の行がある CVE の番号です。
            $place = $null
            if (-not $places.TryGetValue($text, [ref]$place)) {
                $place = [pscustomobject]@{ Row = $row; Words = (Get-CWRowWords $row); Ids = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal) }
                $places[$text] = $place
            }
            [void]$place.Ids.Add([string]$id)
        }
    }
    # 2. ソフトごとに、そのソフトそのものの製品を選びます。all は、そのソフトの CVE のすべて、counts は、
    #    開発元の名前 -> CVE の番号 の表です。
    $makers = [ordered]@{}
    foreach ($key in $Keys) {
        $phrases = Get-CWNamePhrases $key
        $all = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $counts = @{}
        foreach ($place in $places.Values) {
            # ソフトの名前が文字として入っていない製品を、先に外します。残った製品だけを、
            # そのソフトそのものかまで確かめます。
            $near = $false
            foreach ($phrase in $phrases) { if ($place.Words.Contains($phrase)) { $near = $true; break } }
            if (-not $near -or -not (Test-CWSoftwareOwn -Row $place.Row -Phrases $phrases)) { continue }
            $all.UnionWith($place.Ids)
            $maker = Get-CWRowMaker $place.Row
            if (-not $maker) { continue }
            if (-not $counts.ContainsKey($maker)) { $counts[$maker] = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal) }
            $counts[$maker].UnionWith($place.Ids)
        }
        # 3. ソフトの名前そのものと、5% 以上の CVE に書いてある開発元の名前を、まとめて一覧にします。
        $names = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
        foreach ($phrase in $phrases) { [void]$names.Add($phrase.Replace(' ', '')) }
        foreach ($maker in $counts.Keys) { if ($counts[$maker].Count -ge $script:CWMakerShare * $all.Count) { [void]$names.Add($maker) } }
        $makers[$key] = [string[]]@($names)
    }
    return $makers
}

function Get-CWRowPackage {
    # 届け出た組織の行（Row）に書いてある、パッケージの名前を返します。行の名前（Name）は、開発元、製品、
    # パッケージの名前を、空白でつないだものです。そこから、開発元と製品の部分を除きます。
    # 例: 「Red Hat Red Hat Enterprise Linux 8 redis:6/redis」なら、「redis:6/redis」
    # パッケージの名前を書いていない行と、CPE の行では、空の文字を返します。
    param([Parameter(Mandatory = $true)]$Row)
    $name = [string]$Row['Name']
    $head = ([string]$Row['Vendor'] + ' ' + [string]$Row['Item']).Trim()
    if ($name.StartsWith($script:CWCpePrefix, [StringComparison]::OrdinalIgnoreCase) -or $name.Length -le $head.Length) { return '' }
    return $name.Substring($head.Length).Trim()
}

function Test-CWNameIn {
    # 文（Text）の中に、ソフトの名前（Phrases）のどれかが、語のまとまりとして入っているなら、
    # 「はい」を返します。
    # 例: 「NGINX Plus」には、「nginx」が入っている。「GitLab」には、「git」は入っていない（語の途中なので）
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text, [Parameter(Mandatory = $true)][string[]]$Phrases)
    $words = ConvertTo-CWNameWords $Text
    foreach ($phrase in $Phrases) { if (Test-CWNamePhrase -Words $words -Phrase $phrase) { return $true } }
    return $false
}

function Test-CWNameHead {
    # 名前（Text）が、ソフトの名前（Phrases）のどれかで始まるなら、「はい」を返します。
    # 語の途中までが同じものは、数えません。英字で終わるソフトの名前では、すぐ後の数字を見ません。
    # 例: 「netty-codec-mqtt」は「はい」、「nettyx」は「いいえ」
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text, [Parameter(Mandatory = $true)][string[]]$Phrases)
    $words = ConvertTo-CWNameWords $Text
    foreach ($phrase in $Phrases) {
        if (-not $words.StartsWith($phrase, [StringComparison]::Ordinal)) { continue }
        $rest = $words.Substring($phrase.Length)
        if ([char]::IsLetter($phrase[$phrase.Length - 1])) { $rest = $rest.TrimStart([char[]]'0123456789') }
        if ($rest.Length -eq 0 -or $rest.StartsWith(' ', [StringComparison]::Ordinal)) { return $true }
    }
    return $false
}

function Test-CWSoftwareOther {
    # 名前に当たった NVD の行（Hits）が、どれも、ほかの開発元の別の製品のものかを調べます
    # （設計書 7.1 の「ほかの開発元の製品」）。例: 別の会社が作った、Docker と名の付く製品だけの CVE
    # 答えが「はい」の CVE は、1件ずつは知らせずに、定期報告に件数と製品名を載せます。サーバーに無いものが、
    # 1件ずつ届かないようにするためです。
    #
    # 次のどれかの行が1つでもあれば、「いいえ」です。
    # 1. そのソフトそのものの行
    # 2. 開発元の分からない行。製品の記載が無く、説明の文に名前があっただけのものも、これに入る
    # 3. そのソフトの開発元（Makers）の行
    # 4. パッケージの名前が、そのソフトの名前の行。例: Red Hat が「redis:6/redis」と書いた行は、Redis そのもの
    # 5. そのソフトの部品かもしれない行。例: Red Hat が「netty-codec-mqtt」と書いた行は、Netty の部品
    #
    # 5は、OS などの配布元が、自分の製品に入っている部品を、パッケージの名前で書いたものです。
    # 行の開発元は配布元の名前なので、ほかの開発元の製品とは言えません。ただし、haproxy-rhel9 のような、
    # 関係の無い製品も、同じ形の名前です。そこで、CVE の説明の文にもソフトの名前があるときだけ、
    # 部品とみなします。
    # ソフトの開発元をまだ決めていない間（Makers が空）も、「いいえ」です。
    #
    # 受け取る値
    #   Hits: 名前に当たった NVD の行
    #   Phrases: ソフトの名前の一覧（Get-CWNamePhrases が作ったもの）
    #   Makers: ソフトの開発元の名前の一覧（Get-CWSoftwareMakers が決めたもの）
    #   Text: CVE の説明の文
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Hits, [Parameter(Mandatory = $true)][string[]]$Phrases, [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Makers, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    if ($Hits.Length -eq 0 -or $Makers.Length -eq 0) { return $false }
    # said は、説明の文に、ソフトの名前があるかどうかです。
    $said = Test-CWNameIn $Text $Phrases
    foreach ($row in $Hits) {
        # 1から3の行かを見ます。
        if (Test-CWSoftwareOwn -Row $row -Phrases $Phrases) { return $false }
        $maker = Get-CWRowMaker $row
        if (-not $maker -or $Makers -ccontains $maker) { return $false }
        # 4の行かを見ます。Red Hat は、パッケージを「redis:6/redis」のように書きます。最後の「/」より後の名前、
        # その中の「:」より前の部分、いちばん初めの名前の、3通りで比べます。
        $package = Get-CWRowPackage $row
        $last = $package.Substring($package.LastIndexOf('/') + 1)
        foreach ($part in @($last, $last.Split(':')[0], $package.Split([char[]]'/:')[0])) {
            if ($part -and (Test-CWSoftwareOwn -Row ([ordered]@{ Name = 'パッケージ ' + $part; Item = $part; Vendor = '' }) -Phrases $Phrases)) { return $false }
        }
        # 5の行かを見ます。説明の文にソフトの名前が無いときと、製品名にソフトの名前が入っているときは、
        # 部品とはみなしません。
        if (-not $said -or (Test-CWNameIn ([string]$row['Item']) $Phrases)) { continue }
        foreach ($part in $last.Split(':')) { if (Test-CWNameHead $part $Phrases) { return $false } }
    }
    return $true
}

function Get-CWOtherNames {
    # 定期報告に載せる、ほかの開発元の製品の名前を、「製品名（開発元）」の形で作ります。
    #
    # 届け出た組織の行から作ります。1つも作れなければ、NVD の CPE の、製品と開発元の部分から作ります。
    # 製品名にソフトの名前が入っていなければ、当たったのはパッケージの名前です。このときは、
    # 製品名の代わりにパッケージの名前を書きます。例: 「eap8-log4j（Red Hat）」
    # 影響なしの行と、設定の Except に書いた製品の行は、載せません。
    #
    # 受け取る値
    #   Rows: NVD の行。下の Select-CWSoftwareRows が、Other という名前で返したもの
    #   Phrases: ソフトの名前の一覧
    #   Except: 設定の Except に書いた名前の一覧。比べるためにそろえたもの
    # 返す値: 名前の一覧。同じ名前は、1つにまとめる
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Rows, [Parameter(Mandatory = $true)][string[]]$Phrases, [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Except)
    $names = [Collections.Generic.List[string]]::new()
    # 1回目は届け出た組織の行だけを、2回目は CPE の行だけを見ます。1回目で名前が作れたら、2回目は行いません。
    foreach ($isCpe in @($false, $true)) {
        foreach ($row in $Rows) {
            $cpe = Get-CWCpeNames ([string]$row['Name'])
            if (($null -ne $cpe) -ne $isCpe -or [string]$row['Status'] -ceq 'NotAffected') { continue }
            $name = [string]$row['Item']
            if ($name -and $Except -ccontains (ConvertTo-CWNameWords $name)) { continue }
            # CPE では、空白を「_」と書き、記号の前に「\」を付けます。人が読む名前にするために、元に戻します。
            # 届け出た組織の行では、製品名にソフトの名前が無ければ、パッケージの名前を使います。
            $maker = [string]$row['Vendor']
            if ($isCpe) { $name = $name.Replace('\', '').Replace('_', ' '); $maker = $cpe.Vendor.Replace('\', '').Replace('_', ' ') }
            else {
                $package = Get-CWRowPackage $row
                if ($package -and -not (Test-CWNameIn $name $Phrases)) { $name = $package }
            }
            if ($name) { $name += '（' + $maker + '）' } else { $name = $maker }
            if (-not $names.Contains($name)) { $names.Add($name) }
        }
        if ($names.Count -gt 0) { break }
    }
    return , $names.ToArray()
}

# ここから Get-CWSoftwareState までは、設定の版に影響があるかを決める関数です（並びの6と7）。初めの関数が、
# 行1つの答えを決めます。次の関数が、行の答えを合わせて、CVE 1件の答えを決めます。

function Get-CWSoftwareRowState {
    # そのソフトそのものの行1つ（Row）を読み、設定の版（Text）に影響があるかを決めます。行ごとの答えの決まりは、
    # 設計書 7.1 の「版と比べる」の表にあります。
    #
    # この関数は、次の順に進みます。
    # 1. 設定の版を、比べるための文字に直す。
    # 2. NVD の CPE の行なら、書いてある範囲か版と比べて、答えを返す。
    # 3. 届け出た組織の行なら、版の記載を1つずつ読み、設定の版に当たるものの状態を集める。
    # 4. 集めた状態から、答えを決めて返す。
    #
    # 返す値（表）
    #   State: 答え。In（影響あり）、Out（影響なし）、Unsure（決められない）、None（版を書いていない）
    #   Named: 影響なしのときの値。届け出た組織が、設定の版を、影響なしの記載に書いているなら「はい」。
    #     下では「名指し」と書く。範囲の途中で直ったと書いただけのもの（changes）は、含めない
    #   Older: 影響ありとした理由が、同じ系列の新しい版に影響があることだけなら「はい」
    #   Near: Older のときの、その新しい版と設定の版の近さ（始めから続けて同じ数が、いくつあるか）
    #   Ranges: 設定の版が入る、影響ありの範囲。範囲で書いていないものと、途中で状態が変わるものは、
    #     中身の無い表（@{}）にする。読めない記載か、「不明」と書いた記載に当たって
    #     決められないときは、値なし（$null）
    #   Written: 書いてある影響ありの範囲。設定の版の系列で、影響が終わっているかを探すのに使う。
    #     届け出た組織の行では、すべて。CPE の行では、設定の版が入らないときだけ
    #   Silent: 影響なしとした理由が、どの記載にも当たらないことだけなら「はい」
    #   Doubt: 届け出た組織が、設定の版を、影響するかは不明（unknown）と書いているなら「はい」
    param([Parameter(Mandatory = $true)]$Row, [Parameter(Mandatory = $true)][string]$Text)
    $name = [string]$Row['Name']
    # 1. 設定の版を、比べるための文字に直します。
    $key = ConvertTo-CWSoftwareVersion $Text
    # 修正の番号の付いた版（BIND の 9.9.8-P4、OpenSSH の 9.8p1）なら、番号を除いた版も用意します（plain）。
    # 「9.9.8 まで」のように、範囲の終わりに番号が書いていないときに使います。
    # 次の型は、番号の前までを取り出します。当たる例: 「9.9.8-P4」から「9.9.8」、「9.8p1」から「9.8」。
    # 当たらない例: 「1.1.1w」
    $plain = ''
    if ($Text -match '^(.*[0-9])-?s?p[0-9]+$') { $plain = ConvertTo-CWSoftwareVersion $Matches[1] }
    # 2. NVD の CPE の行です。前に調べた組み合わせなら、その答えを使います。
    if ($name.StartsWith($script:CWCpePrefix, [StringComparison]::OrdinalIgnoreCase)) {
        $place = $Text + "`n" + $name + "`n" + [string]$Row['Scope']
        $state = $null
        if ($script:CWSoftwareCpeStates.TryGetValue($place, [ref]$state)) { return $state }
        # 範囲（Scope）があれば範囲で、無ければ CPE に書いてある版で決めます。版が「*」なら、
        # すべての版に影響があります。「-」なら、版が分からないので、決められません。初めは「影響あり」
        # としておき、範囲か、「*」でない版があれば、下で決め直します。
        # parts は、CPE を「:」で分けたものです。番号は、0 から数えます。
        # 例: 「cpe:2.3:a:apache:tomcat:9.0.113:*:…」なら、parts[4] が製品名（tomcat）、
        # parts[5] が版（9.0.113）。parts[6] は、更新や修正の番号を書く、版の次の欄
        $parts = @(foreach ($part in (Split-CWCpe $name)) { $part.Replace('\', '') })
        $state = @{ State = 'In'; Named = $false; Older = $false; Near = 0; Ranges = [object[]]@(@{}); Written = [object[]]@(); Silent = $false; Doubt = $false }
        $scope = [string]$Row['Scope']
        if ($scope -or $parts[5] -cne '*') {
            # stated は、CPE に書いてある版です。範囲があるときは、空のままです。
            $stated = ''
            $series = $null
            if (-not $scope) {
                # CPE の版の欄には、範囲を書きません。Tomcat の「9.0.35-3.39.1」は、9.0.35 を詰め直した
                # パッケージの番号で、3.39.1 までという意味ではありません。そこで、「-」の前の版だけを使います。
                $stated = $script:CWSoftwareSpanPattern.Replace($parts[5], '$1')
                # 版の次の欄に、修正の番号などがあれば、「-」でつないで、版の後ろに続けます。
                # sudo や Zimbra の CPE には、patch1 や patch_1 と書いたものもあるので、p1 にそろえます。
                # 例: 「1.9.5」と「patch1」なら、「1.9.5-p1」
                if (@('*', '-') -cnotcontains $parts[6]) { $stated += '-' + ($parts[6] -creplace '^patch_?(?=[0-9])', 'p') }
            }
            # Java では、範囲も版も、1.8.0.202 の形に直します（このファイルの初めにある、
            # Java の3つの値を使う）。
            if ($script:CWJavaCpeProducts -ccontains $parts[4]) {
                # Java の範囲では、終わりの版の更新の番号が、CPE の次の欄にあります。例: 範囲が「<= 1.6.0」で、
                # 次の欄が「update19」なら、「1.6.0 の update19 まで」
                # 次の型は、更新の番号に当たります。当たる例: 「update19」「update_202」「14」。
                # 当たらない例: 「*」「rc1」
                if ($scope -and $parts[6] -cmatch '^(?:update_?)?[0-9]') { $scope += '-' + $parts[6] }
                $scope = $script:CWJavaCpeUpdate.Replace($script:CWJavaCpeNumbers.Replace($scope, '1.$1.0'), '.$1')
                $stated = $script:CWJavaCpeUpdate.Replace($script:CWJavaCpeNumbers.Replace($stated, '1.$1.0'), '.$1')
            }
            # 範囲か版を、比べられる形に直します。
            if ($scope) { $range = ConvertTo-CWSoftwareConditions $scope }
            else {
                $range = ConvertTo-CWSoftwareRange @{ version = $stated; status = 'affected' }
                if ($null -eq $range) {
                    # 次の欄の字が読めなければ、版の欄だけで比べます。例: ImageMagick の「7.0.8-50」の「q16」、
                    # vCenter Server の「7.0」の「update1」
                    # series は、その版で始まる、もっと細かい版のすべてです（「7.0」なら「7.0.*」）。
                    # すぐ下で使います。
                    $stated = $parts[5]
                    if ($script:CWJavaCpeProducts -ccontains $parts[4]) { $stated = $script:CWJavaCpeNumbers.Replace($stated, '1.$1.0') }
                    $range = ConvertTo-CWSoftwareRange @{ version = $stated; status = 'affected' }
                    $series = ConvertTo-CWSoftwareRange @{ version = $stated + '.*'; status = 'affected' }
                }
            }
            # 答えを決めます。上から順に見て、初めに当たったものにします。
            # - 範囲か版を読めない: 決められない
            # - 設定の版が入る: 影響あり
            # - 書いてある版が、同じ系列の新しい版: 影響あり（Older）
            # - 次の欄の字を読めず、設定の版が series に入る: 決められない
            # - どれでもない: 影響なし
            if ($null -eq $range) { $state.State = 'Unsure'; $state.Ranges = $null }
            # CPE では、修正の番号を、版の次の欄に書きます。範囲は、版の欄だけを比べて決めたものなので、
            # 「9.9.8 まで」は 9.9.8-P4 を含みます。版だけを書いた CPE で、次の欄が「*」のものも、同じです。
            elseif ((Test-CWSoftwareRange $range $key) -or ($plain -and ($scope -or $parts[6] -ceq '*') -and $range.ToIn -and [string]$range.To -ceq $plain)) { $state.Ranges = [object[]]@($range) }
            elseif (Test-CWSoftwareOlder $Text $stated) { $state.Older = $true; $state.Near = Get-CWSoftwareShared $Text $stated }
            elseif ($null -ne $series -and (Test-CWSoftwareRange $series $key)) { $state.State = 'Unsure'; $state.Ranges = $null }  # 「7.0」の「update3」は、7.0.3 のことなので、7.0.3 は決められない
            else { $state.State = 'Out'; $state.Silent = $true; $state.Ranges = [object[]]@(); $state.Written = [object[]]@($range) }
        }
        $script:CWSoftwareCpeStates[$place] = $state
        return $state
    }
    # 3. 届け出た組織の行です。版の記載を1つずつ読み、設定の版に当たるものの状態を集めます。読みながら、
    #    次のものを覚えておきます。
    #    found: 設定の版に当たった記載の状態
    #    listed: 影響ありの記載が1つでもあるか
    #    newest: 始めと終わりに同じ版を書いた、影響ありの範囲の版（Node.js の書き方）
    #    single: 1つの版だけを書いた、影響ありの記載の版（Oracle の Java や Grafana の書き方）
    #    older: single に、同じ系列の新しい版があるか
    #    near: newest と single のうち、設定の版にいちばん近いものとの近さ
    #    commits: 版ではなく、コミットの番号で書いた記載の数
    #    named、doubt: 返す値の Named と Doubt になるもの
    #    ranges、hits: 影響ありの範囲のすべてと、そのうち設定の版が入るもの
    #    from: 続く2つの記載をつなぐときの、始めの版
    $found = [Collections.Generic.List[string]]::new()
    $listed = $false
    $older = $false
    $near = 0
    $newest = [Collections.Generic.List[string]]::new()
    $single = [Collections.Generic.List[string]]::new()
    # entries は、この行に書いてある、版の記載の一覧です。
    $entries = Get-CWItems $Row['Versions']
    $commits = 0
    $named = $false
    $doubt = $false
    $ranges = [Collections.Generic.List[object]]::new()
    $hits = [Collections.Generic.List[object]]::new()
    $from = ''
    # 版の記載を、前から1つずつ読みます。
    for ($i = 0; $i -lt $entries.Length; $i++) {
        $entry = $entries[$i]
        # 古い形から直した情報には、1つの範囲を、続く2つの記載に分けて書いたものがあります。
        # 例: 「9.17.0 から 9.17.4 より前」を、次の2つに分けて書いたもの
        # - 「9.17.0 から」。終わりは書いていない
        # - 「9.17.4 より前」。始めは書いていない
        # 書いていない所には、「unspecified」とあります。1つ目なら、始めの版を覚えて次へ進みます。2つ目なら、
        # 覚えた版を始めに入れて、1つの記載に直します。
        if ([string]$entry['lessThan'] -ceq 'unspecified' -and $i + 1 -lt $entries.Length -and [string]$entries[$i + 1]['version'] -ceq 'unspecified' -and [string]$entries[$i + 1]['status'] -ceq [string]$entry['status']) { $from = [string]$entry['version']; continue }
        if ($from) {
            $joined = @{ version = $from }
            foreach ($item in $entry.Keys) { if ([string]$item -cne 'version') { $joined[[string]$item] = $entry[$item] } }
            $entry = $joined
            $from = ''
        }
        # 記載の状態と範囲を読みます。changes は、範囲の途中で状態が変わる版の一覧です。
        $status = [string]$entry['status']
        if ($status -ceq 'affected') { $listed = $true }
        $range = ConvertTo-CWSoftwareRange $entry
        $changes = Get-CWItems $entry['changes']
        # コミットの番号（ソースコードの変更ごとに付く、40字の番号）で書いた記載は、版ではないので、とばします。
        # Erlang/OTP や curl は、版で書いた記載や行と並べて、これも書きます。版で書いた記載と行だけで決めます。
        # 次の型は、0 から 9 と a から f の字が、ちょうど40字続く所に当たります。「27.3.4.12」や、
        # 64字の番号には当たりません。
        if ($null -eq $range -and ([string]$entry['version'] + ' ' + [string]$entry['lessThan'] + ' ' + [string]$entry['lessThanOrEqual']) -cmatch '(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])') { $commits++; continue }
        # 読めない記載は、「不明」（unknown）として数えます。影響なしの記載が読めないときは、無いものとします。
        # ただし、途中で状態が変わるなら、影響ありの部分があるかもしれないので、「不明」とします。
        if ($null -eq $range) { if ($status -cne 'unaffected' -or $changes.Length -gt 0) { $found.Add('unknown') }; continue }
        # 影響ありの範囲を、覚えておきます。
        if ($status -ceq 'affected') {
            # 途中で状態が変わる範囲の終わりは、その系列の直った版とは限りません。直った版として使わないように、
            # 終わりの版（End）を外します。
            if ($changes.Length -gt 0) { $range.Remove('End') }
            $ranges.Add($range)
        }
        # 設定の版が、この範囲に入らないときの処理です。
        if (-not (Test-CWSoftwareRange $range $key)) {
            # 「2.3.0」とだけ書いた影響ありの記載が、2.3.0p15 を含むかは、公開元によって違います。
            # Checkmk では含み、Adobe Commerce では含みません。どちらか分からないので、「不明」とします。
            if ($plain -and $status -ceq 'affected' -and $range.ToIn -and [string]$range.To -ceq $plain) { $found.Add('unknown'); continue }
            # 影響ありで、いちばん新しい版だけを書いたかもしれない記載を、覚えておきます。1つの版だけの記載と、
            # 始めと終わりに同じ版を書いた範囲です。ほかの記載は、とばします。
            if ($status -cne 'affected' -or (Test-CWKey $entry 'lessThan')) { continue }
            $stated = ([string]$entry['version']).Trim()
            if (-not (Test-CWKey $entry 'lessThanOrEqual')) { $single.Add($stated); if (Test-CWSoftwareOlder $Text $stated) { $older = $true } }
            elseif ($stated -and $stated -ceq ([string]$entry['lessThanOrEqual']).Trim()) { $newest.Add($stated) }
            else { continue }
            $near = [Math]::Max($near, (Get-CWSoftwareShared $Text $stated))
            continue
        }
        # ここからは、設定の版が、この範囲に入るときです。途中で状態が変わる範囲では、設定の版までの変化のうち、
        # いちばん後のもの（last）の状態を使います。next は、設定の版より後の変化のうち、いちばん前のものです。
        # 変化は、版の順に並んでいるとは限らないので、すべてを見て選びます。
        # 例: 2.3.1 で影響なし、2.4 で影響ありに変わると書いてあれば、2.3.1 は影響なし、2.5 は影響あり
        $last = @{ Key = ''; Text = '' }
        $next = @{ Key = ''; Text = ''; Status = 'unaffected' }
        foreach ($change in $changes) {
            # at は、状態が変わる版です。順の分からない字が付いていれば、影響ありが広くなる側に置きます。
            # 読めない版が1つでもあれば、この記載の状態は「不明」とします。
            $at = ConvertTo-CWSoftwareEdge ([string]$change['at']) -After:([string]$change['status'] -ceq 'unaffected')
            if ($null -eq $at) { $status = 'unknown'; break }
            if ([string]::CompareOrdinal($key, $at) -lt 0) { if (-not $next.Key -or [string]::CompareOrdinal($at, $next.Key) -lt 0) { $next = @{ Key = $at; Text = [string]$change['at']; Status = [string]$change['status'] } } }
            elseif ([string]::CompareOrdinal($at, $last.Key) -ge 0) { $last = @{ Key = $at; Text = [string]$change['at'] }; $status = [string]$change['status'] }
        }
        # 直った版を、系列ごとに、続けて並べる公開元があります（Erlang/OTP の 26.2.5.21、27.3.4.12、28.5.0.1。
        # Vault も）。順に読むだけだと、27.3.4.11 は、26.2.5.21 より後なので、直ったことになってしまいます。
        # そこで、前の直った版（last）より、次の直った版（next）に近い系列か、同じ近さなら、
        # まだ直っていないとします。範囲の終わりの版も、直った版の1つとして使います。終わりに版が
        # 書いていなければ（「*」や「unspecified」）、使いません。
        if ($last.Key -and $status -ceq 'unaffected' -and $next.Status -ceq 'unaffected') {
            if (-not $next.Key) { foreach ($field in @('lessThan', 'lessThanOrEqual')) { if (Test-CWKey $entry $field) { $next.Text = [string]$entry[$field] } } }
            if ($next.Text -cnotmatch '\*' -and $next.Text -cmatch '[0-9]' -and (Get-CWSoftwareShared $Text $next.Text) -ge (Get-CWSoftwareShared $Text $last.Text)) { $status = [string]$entry['status'] }
        }
        # この記載の状態が決まったので、覚えておきます。
        $found.Add($status)
        if ($status -ceq 'unaffected' -and [string]$entry['status'] -ceq 'unaffected') { $named = $true }
        if ($status -ceq 'unknown' -and [string]$entry['status'] -ceq 'unknown') { $doubt = $true }
        if ($status -ceq 'affected') { if ($changes.Length -eq 0) { $hits.Add($range) } else { $hits.Add(@{}) } }
    }
    # 4. 集めた状態から、答えを決めます。default は、どの記載にも当たらない版の状態（defaultStatus）です。
    #    届け出た組織が、行ごとに書きます。書いていなければ、「不明」と同じに扱います。
    $default = [string]$Row['Default']
    $state = @{ State = 'Unsure'; Named = $false; Older = $false; Near = $near; Ranges = [object[]]@(); Written = $ranges.ToArray(); Silent = $false; Doubt = $doubt }
    # 系列ごとの範囲を、どれも始めの版から書いた行があります。設定の版の系列がもう直っていれば、
    # ほかの系列の範囲に入っていても、数えません（上の Select-CWSoftwareNested）。inside は、
    # 除いた後に残った範囲です。「不明」の記載か、読めない記載があるときは、この見分けを使いません。
    $inside = $hits.ToArray()
    if ($hits.Count -gt 0 -and $ranges.Count -gt $hits.Count -and -not $found.Contains('unknown')) { $inside = Select-CWSoftwareNested -Text $Text -Hits $inside -Ranges $state.Written }
    # 上から順に見て、初めに当たったものを答えにします。
    # - すべてコミットの番号で書いてある: 版を書いていない（None）
    # - 影響ありの範囲に入る: 影響あり
    # - 影響ありの範囲に入ったが、上の理由で、すべて除かれた: 影響なし
    # - いちばん新しい版だけを書いた記載から、影響があると分かる: 影響あり（Older）。影響なしの記載に
    #   当たるときは、使わない。1つの版だけの記載は、default が影響なしのときも使わない
    # - 「不明」の記載に当たる: 決められない
    # - 影響なしの記載だけに当たる: 影響なし
    # - どの記載にも当たらず、default が影響なし: 影響なし。ただし、影響の始まりの版だけを並べた書き方なら、
    #   決められない（上の Test-CWSoftwareStarts）
    # - どの記載にも当たらず、default が影響あり: 影響ありの記載が1つも無ければ、影響あり
    # - どれでもない: 決められない
    if ($commits -gt 0 -and $commits -eq $entries.Length) { $state.State = 'None' }
    elseif ($inside.Length -gt 0) { $state.State = 'In'; $state.Ranges = $inside }
    elseif ($hits.Count -gt 0) { $state.State = 'Out'; $state.Named = $named }
    elseif (-not $found.Contains('unaffected') -and (($older -and $default -cne 'unaffected') -or ($newest.Count -gt 0 -and (Test-CWSoftwareNewest $Text $newest.ToArray())))) { $state.State = 'In'; $state.Older = $true; $state.Ranges = [object[]]@(@{}) }
    elseif (@($found | Where-Object { $_ -cne 'unaffected' }).Count -gt 0) { $state.Ranges = $null }
    elseif ($found.Count -gt 0) { $state.State = 'Out'; $state.Named = $named }
    elseif ($default -ceq 'unaffected' -and -not (Test-CWSoftwareStarts $Text $single.ToArray())) { $state.State = 'Out'; $state.Silent = $true }
    # 影響ありの範囲を書いたうえで、default も影響ありとするのは、書き間違いのことが多いので、
    # 使いません（実験 AW）。
    elseif ($default -ceq 'affected' -and -not $listed) { $state.State = 'In'; $state.Ranges = [object[]]@(@{}) }
    return $state
}

function Get-CWSoftwareState {
    # 1つの CVE について、設定の版（Text）に影響があるかを、すべての行を合わせて決めます。決まりは、
    # 設計書 7.1 の「版と比べる」の終わりにあります。
    # 行は、届け出た組織の側（Reporter）と、NVD の側（Nvd）に分けて数えます。食い違うときは、
    # ふつうは影響ありのほうを使います。見逃さないためです。
    #
    # この関数は、次の順に進みます。
    # 1. 行を1つずつ読み、側ごとに、影響ありと影響なしを数える。比べるのは、そのソフトそのものの行だけ。
    # 2. 「同じ系列の新しい版に影響がある」という理由だけで影響ありとした行を、見直す。
    # 3. 2つの側の答えを合わせて、影響あり、影響なし、決められない、のどれかにする。
    # 4. 影響ありになったら、もう一方の側が、もっと細かく書いていないかを見る。
    #    細かいほうで直っていれば、影響なしに直す。
    #
    # 受け取る値
    #   Rows: NVD の行のうち、ソフトの名前に当たるもの
    #   Phrases: ソフトの名前の一覧（Get-CWNamePhrases が作ったもの）
    #   Text: 設定の版
    # 返す値（表）
    #   State: 答え。In（影響あり）、Out（影響なし）、Unsure（決められない）
    #   Rows: 根拠になった行の番号。影響ありなら、影響ありの行。影響なしなら、空。決められないなら、
    #     そのソフトそのもので影響なしの行を、除いた残り。影響なしの根拠にしなかった行は、残す
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Rows, [Parameter(Mandatory = $true)][string[]]$Phrases, [Parameter(Mandatory = $true)][string]$Text)
    # 1. 数えた結果を入れる場所を用意します。
    #    in: 影響ありの行の番号
    #    older: 「同じ系列の新しい版に影響がある」という理由だけで、影響ありとした行の番号
    #    rest: 「決められない」になったときに返す行の番号
    #    count、out: 側ごとの、読んだ行の数と、影響なしの行の数
    $in = [Collections.Generic.List[int]]::new()
    $older = [Collections.Generic.List[int]]::new()
    $rest = [Collections.Generic.List[int]]::new()
    $count = @{ Nvd = 0; Reporter = 0 }
    $out = @{ Nvd = 0; Reporter = 0 }
    # 次も、結果を入れる場所です。2から4で使います。
    #   sides、nears: older の行が、どちらの側か。書いてある新しい版との近さ（Near）
    #   inside、written: 側ごとの、設定の版が入る影響ありの範囲と、書いてある影響ありの範囲
    #   unread: 側ごとの、読めない行があったか。あれば、その側を「細かく書いたほう」とはしない
    #   silent: 側ごとの、どの記載にも当たらないことだけで、影響なしとした行の番号
    #   named、stated、doubt: 届け出た組織が、影響なしと名指ししたか。影響ありと書いたか。不明と書いたか
    $sides = @{}
    $nears = @{}
    $inside = @{ Nvd = [Collections.Generic.List[object]]::new(); Reporter = [Collections.Generic.List[object]]::new() }
    $written = @{ Nvd = [Collections.Generic.List[object]]::new(); Reporter = [Collections.Generic.List[object]]::new() }
    $unread = @{ Nvd = $false; Reporter = $false }
    $silent = @{ Nvd = [Collections.Generic.List[int]]::new(); Reporter = [Collections.Generic.List[int]]::new() }
    $named = $false
    $stated = $false
    $doubt = $false
    for ($i = 0; $i -lt $Rows.Length; $i++) {
        # そのソフトそのものでない行は、版を比べません。影響なしの行のほかは、「決められない」
        # ときに返すために、残しておきます。
        if (-not (Test-CWSoftwareOwn $Rows[$i] $Phrases)) { if ([string]$Rows[$i]['Status'] -cne 'NotAffected') { $rest.Add($i) }; continue }
        # どちらの側の行かを決め、行の答えを出します。版を書いていない行は、数えません。
        $side = 'Reporter'
        if (([string]$Rows[$i]['Name']).StartsWith($script:CWCpePrefix, [StringComparison]::OrdinalIgnoreCase)) { $side = 'Nvd' }
        $state = Get-CWSoftwareRowState $Rows[$i] $Text
        if ($state.State -ceq 'None') { $rest.Add($i); continue }
        $count[$side]++
        if ($state.Doubt) { $doubt = $true }
        $written[$side].AddRange($state.Written)
        if ($null -eq $state.Ranges) { $unread[$side] = $true } elseif (-not $state.Older) { $inside[$side].AddRange($state.Ranges) }
        # 答えを数えます。影響なしの行は、ここで終わりです。影響ありの行は、理由が「新しい版に影響がある」
        # だけのもの（older）と、ほかのもの（in）に分けます。
        if ($state.State -ceq 'Out') { $out[$side]++; if ($state.Silent) { $silent[$side].Add($i) }; if ($state.Named) { $named = $true }; continue }
        $rest.Add($i)
        if ($state.State -ceq 'In' -and $state.Older) { $older.Add($i); $sides[$i] = $side; $nears[$i] = $state.Near }
        elseif ($state.State -ceq 'In') { $in.Add($i); if ($side -ceq 'Reporter') { $stated = $true } }
    }
    # 2. older の行を見直します。同じ側に、設定の版の系列の影響の終わりも書いてあり、
    #    設定の版がその後なら、もう直っているので、影響なしに数え直します。例: MariaDB の 10.6.9 で、
    #    「10.6.8 より前」と「10.9」が書いてある
    #    ただし、書いてある新しい版のほうが、設定の版に近いか、同じ近さなら、影響ありのままにします。
    #    例: BIND の 9.10.4 で、「9.10.3 まで」と「9.10.4-P2」が書いてある。9.10.4 だけが、一覧から抜けている
    foreach ($i in $older.ToArray()) {
        $side = $sides[$i]
        $ended = $false
        foreach ($range in (Get-CWSoftwareEnded $Text $written[$side].ToArray())) { if ((Get-CWSoftwareShared $Text $range.End) -gt $nears[$i]) { $ended = $true } }
        if ($ended) { [void]$older.Remove($i); [void]$rest.Remove($i); $out[$side]++ } else { $inside[$side].Add(@{}) }
    }
    # 3. 2つの側の答えを合わせます。上から順に見て、初めに当たったものにします。
    # - 届け出た組織が、影響なしと名指ししていて、影響ありとは書いていない: 影響なし。
    #   NVD が影響ありでも、こちらを使う
    # - 影響ありの行がある: 影響あり
    # - older の行がある: 影響あり。ただし、届け出た組織の行が、すべて影響なしなら、使わない
    # - どちらかの側の行が、すべて影響なし: 影響なし（例外は、すぐ下に書く）
    # - どれでもない: 決められない
    $result = 'Unsure'
    if ($in.Count -gt 0 -and ($stated -or -not $named)) { $result = 'In' }
    elseif ($named -and -not $stated) { $result = 'Out' }
    elseif ($older.Count -gt 0 -and ($count.Reporter -eq 0 -or $out.Reporter -lt $count.Reporter)) { $in = $older; $result = 'In' }
    else {
        # すべて影響なしの側があっても、その理由が、どの行も「どの記載にも当たらない」だけで、
        # 次のどちらかに当たるなら、影響なしの根拠にしません。その行を、「決められない」ときに返す行に戻します。
        # - 届け出た組織が、設定の版を「不明」と書いている
        # - 設定の版の系列が、どちらの側にも書いていない（上の Test-CWSoftwareBetween）
        foreach ($side in @('Nvd', 'Reporter')) {
            if ($count[$side] -eq 0 -or $out[$side] -lt $count[$side]) { continue }
            if ($silent[$side].Count -lt $count[$side] -or -not ($doubt -or (Test-CWSoftwareBetween -Text $Text -Ranges ($written.Nvd.ToArray() + $written.Reporter.ToArray())))) { $result = 'Out' } else { $rest.AddRange($silent[$side]) }
        }
    }
    if ($result -ceq 'In') {
        # 4. 影響ありになっても、片方の側が、いくつもの系列の範囲をまとめて書いただけのことがあります（Redis、
        #    RabbitMQ）。もう一方の側に細かく書いてあり、設定の版が影響を受けないと分かれば、
        #    影響なしに直します（上の Test-CWSoftwareFiner）。coarse は、まとめて書いた側、fine は、
        #    細かく書いた側です。どちらの側が細かいかは分からないので、両方を試します。
        #    細かいほうに、読めない行か、設定の版が入る影響ありの範囲があるときは、直しません。
        foreach ($pair in @(@('Nvd', 'Reporter'), @('Reporter', 'Nvd'))) {
            $fine, $coarse = $pair
            if ($unread[$fine] -or $inside[$fine].Count -gt 0 -or -not (Test-CWSoftwareFiner -Text $Text -Coarse $inside[$coarse].ToArray() -Fine $written[$fine].ToArray())) { continue }
            $result = 'Out'
            # 細かいほうにも、設定の版の系列が書いていなければ、影響なしとは言えないので、
            # 「決められない」にします。
            if (Test-CWSoftwareBetween -Text $Text -Ranges $written[$fine].ToArray()) { $result = 'Unsure' }
        }
    }
    # 答えと、根拠になった行の番号を返します。
    if ($result -ceq 'In') { return @{ State = 'In'; Rows = $in.ToArray() } }
    if ($result -ceq 'Out') { return @{ State = 'Out'; Rows = [int[]]@() } }
    $rest.Sort()
    return @{ State = 'Unsure'; Rows = $rest.ToArray() }
}

# ここからは、知らせる行を選ぶ関数です（並びの8）。

function Select-CWSoftwareRows {
    # 個別に入れたソフト（Target）について、1つの CVE の行のうち、知らせるものを選びます（設計書 7.1）。
    #
    # 知らせるものは、次のとおりです。
    # - 版を設定に書いていないソフト: 「最近のもの」だけ
    # - 版を設定に書いたソフト: どれかの版に影響があるもの。決められないものは、「最近のもの」だけ。
    #   どの版にも影響が無いものは、知らせない
    # 「最近のもの」は、NVD の情報が、Target の Since 以後に変わった CVE と、悪用が確認された CVE です。
    # Since は、ソフトの名前を設定に加えた回の、2か月前の時刻です。
    #
    # この関数は、次の順に進みます。
    # 1. NVD と CISA KEV の行のうち、ソフトの名前に当たるものを集める。
    # 2. 最近のものか、ほかの開発元の製品だけのものかを調べる。
    # 3. 版を書いていないソフトなら、最近のものだけを返す。
    # 4. 版を書いたソフトなら、版ごとに影響を調べて、知らせる行を選ぶ。
    #
    # 受け取る値
    #   Sources: 取得元 -> その CVE の観測 の表
    #   Target: 見張るソフト1つ分の設定。判定（src\Judge.ps1）が作る。名前（Name）、当てる名前（Phrases）、
    #     使う取得元（See）、版（Versions）、開発元（Makers）などを持つ
    #   Kev: 悪用が確認されているなら「はい」
    # 返す値（表）
    #   Rows: 取得元 -> 知らせる行の一覧 の表。版と比べた行は、写しに、Label（ソフトの名前と版）か、
    #     Unsure（影響するかを確かめられない）を付けたもの
    #   Other: 名前に当たった NVD の行が、どれも、ほかの開発元の製品のものなら、その行（上の
    #     Test-CWSoftwareOther）。違えば空。悪用が確認された CVE では、いつも空
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Sources, [Parameter(Mandatory = $true)]$Target, [bool]$Kev)
    # 1. 取得元ごとに、ソフトの名前に当たる行を集めます。modified は、NVD の情報が最後に変わった時刻です。
    $hits = [ordered]@{}
    $modified = ''
    foreach ($source in @('NVD', 'CISAKEV')) {
        if ($Target.See -cnotcontains $source -or -not (Test-CWKey $Sources $source)) { continue }
        $content = $Sources[$source]['Content']
        # NVD が取り下げた CVE では、NVD に書いてあることを、根拠にしません（設計書 5.3）。
        if ($content['Rejected'] -eq $true) { continue }
        # NVD の情報に製品の記載が無いときは、説明の文に名前を当てます。
        $text = ''
        if ($source -ceq 'NVD') { $text = [string]$content['Description']; $modified = [string]$content['Modified'] }
        $rows = Get-CWNamedRows -Rows $content['Rows'] -Description $text -Phrases $Target.Phrases
        if ($rows.Length -gt 0) { $hits[$source] = $rows }
    }
    if ($hits.Count -eq 0) { return @{ Rows = $hits; Other = [object[]]@() } }
    # 2. 最近のものか（recent）を調べます。own は、名前に当たった NVD の行です。最近のもので、
    #    悪用が確認されていなければ、ほかの開発元の製品だけのものかも調べます。
    $recent = $Kev -or (Test-CWSoftwareRecent $modified ([string]$Target.Since))
    $own = [object[]]@()
    if ($hits.Contains('NVD')) { $own = $hits['NVD'] }
    $other = [object[]]@()
    if ($recent -and -not $Kev -and $own.Length -gt 0 -and (Test-CWSoftwareOther -Hits $own -Phrases $Target.Phrases -Makers $Target.Makers -Text ([string]$Sources['NVD']['Content']['Description']))) { $other = $own }
    # 3. 版を書いていないソフトなら、ここで終わりです。最近のものなら、集めた行をすべて返します。
    if ($Target.Versions.Length -eq 0) { if (-not $recent) { $hits = [ordered]@{} }; return @{ Rows = $hits; Other = $other } }
    # 4. 版を書いたソフトです。found は、知らせる行を、取得元ごとに集める表です。
    #    add は、行を1つ加える処理です。同じ行は、ほかの製品の判定でも使います。もとの行には書き込まずに、
    #    写しを作って印を付けます。
    $found = [ordered]@{}
    $add = {
        param([string]$From, $Row, [string]$Label)
        $copy = [ordered]@{}
        foreach ($name in $Row.Keys) { $copy[[string]$name] = $Row[$name] }
        if ($Label) { $copy['Label'] = $Label } else { $copy['Unsure'] = $true }
        if (-not $found.Contains($From)) { $found[$From] = [Collections.Generic.List[object]]::new() }
        $found[$From].Add($copy)
    }
    # 版を1つずつ調べます。open は、「決められない」の行を、もう加えたかどうかです。
    $open = $false
    foreach ($version in $Target.Versions) {
        $state = Get-CWSoftwareState -Rows $own -Phrases $Target.Phrases -Text ([string]$version.Text)
        # 設定の版を入れ替えた回だけ、版に、入れ替える前の版（Also）が付いています。
        # そのどれかの版でも、答えが同じものだけを数えます。前から知らせているものと、
        # 新しい版で加わったものを分けるためです（設計書 5.5）。
        $same = @($version.Also).Count -eq 0
        foreach ($text in $version.Also) { if ((Get-CWSoftwareState -Rows $own -Phrases $Target.Phrases -Text ([string]$text)).State -ceq $state.State) { $same = $true } }
        if (-not $same -or $state.State -ceq 'Out') { continue }
        # 影響ありなら、知らせに書く名前と版を付けます。例: 「Apache Tomcat 9.0.113」。「決められない」は、
        # 最近のものだけを、1回だけ加えます。
        $label = ''
        if ($state.State -ceq 'In') { $label = [string]$Target.Name + ' ' + [string]$version.Text }
        elseif ($open -or -not $recent) { continue }
        else { $open = $true }
        # 根拠になった NVD の行と、CISA KEV の行を加えます。
        foreach ($i in $state.Rows) { & $add 'NVD' $own[$i] $label }
        if ($hits.Contains('CISAKEV')) { foreach ($row in $hits['CISAKEV']) { & $add 'CISAKEV' $row $label } }
    }
    foreach ($source in @($found.Keys)) { $found[$source] = $found[$source].ToArray() }
    return @{ Rows = $found; Other = $other }
}

function Test-CWSoftwareRecent {
    # NVD の情報が最後に変わった時刻（Modified）が、Since 以後なら、「はい」を返します。Since は、
    # 最近のものの始めの時刻です。どちらかが無ければ、「いいえ」です。Modified には時差が書いていないので、
    # UTC（世界で共通の時刻）として読みます。
    param([AllowNull()][AllowEmptyString()][string]$Modified, [AllowNull()][AllowEmptyString()][string]$Since)
    if (-not $Modified -or -not $Since) { return $false }
    $times = [DateTimeOffset[]]@(foreach ($text in @($Modified, $Since)) { [DateTimeOffset]::Parse($text, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal) })
    return $times[0] -ge $times[1]
}
