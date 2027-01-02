# RHEL と Amazon Linux のパッケージ（RPM）の版を比べて、どちらが新しいかを決める部品です。
#
# すべてのサーバーに、修正版か、それより新しい版が入っていて、再起動も済んでいれば、その修正版で直る脆弱性は
# 「更新済み」とし、知らせません（設計書 7.4 の「更新済みの判定」）。そのうち「修正版か、それより新しい版か」
# を、この部品で決めます。比べ方を間違えると、古いままのサーバーを更新済みと取り違え、
# 知らせるべきものを見逃します。使うのは、サーバーの一覧を読む部品（src\InstalledList.ps1）です。
# このシステムは Windows で動くので、rpm の命令を使えません。そこで、rpm が版を比べる決まり（rpmvercmp）
# と同じものを、ここに書いています。正しい順は、文字の順とも、小数の大きさとも違います。
#
# 比べ方の決まり
# - 版を、数、英字、「~」、「^」のまとまりに分けて、前から順に比べます。「.」や「_」などは、
#   区切りとしてだけ使います。たとえば「1.1.1k」は、1、1、1、k の4つです。
# - 数どうしは、大きさで比べます。「14.el8」は「9.el8」より新しい版です。前に付いた 0 は数えません。「1.05」
#   と「1.5」は同じです。
# - 英字どうしは、文字の順で比べます。「1.1.1k」は「1.1.1g」より新しい版です。
# - 数と英字では、数のほうが新しい版です。「553.201.1.el8_10」は「553.el8_10」より新しい版です。2つ目が、
#   201（数）と el（英字）だからです。Linux の「sort -V」は、この2つを逆に並べます。
# - 途中まで同じなら、続きがあるほうが新しい版です。「1.0.1」は「1.0」より新しい版です。
# - 「~」が付いた版は、付いていない版より古いとします。正式な版の前に出す版に付く印です。「1.0~rc1」
#   は「1.0」より古い版です。
# - 「^」が付いた版は、付いていない版より新しく、ほかの字が続く版より古いとします。「1.0^20260101」は、「1.0」
#   より新しく、「1.0.1」より古い版です。
# エポック（版より先に比べる番号）は、ここでは見ません。src\InstalledList.ps1 の Get-CWUpdateState が見ます。
#
# 本物の rpm と同じ答えになることは、tests\Test-RealUpdated.ps1 が、実際の版の組で確かめます。
# 本物の rpm の答えは、tests\Test-RealInstalledList.ps1 が取っておきます。2026-12-31 には、
# 10,678組がすべて同じでした（実験 AQ）。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.4 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 版を、比べるまとまりに分けるための、文字の並びの型（正規表現）です。数の続き、英字の続き、「~」、「^」の、
# どれかに当たります。
# 例: 「553.201.1.el8_10」は、553、201、1、el、8、10 の6つに分かれます。
$script:CWRpmParts = [regex]::new('[0-9]+|[A-Za-z]+|~|\^', [Text.RegularExpressions.RegexOptions]::CultureInvariant)

function Compare-CWRpmText {
    # 版か、リリースの、どちらか1つを比べます。決まりと例は、このファイルの初めにあります。
    #
    # 返す値: A が新しければ 1、古ければ -1、同じなら 0
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$A, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$B)
    if ($A -ceq $B) { return 0 }
    # 2つの版を、それぞれ、まとまりに分けます。
    $left = $script:CWRpmParts.Matches($A)
    $right = $script:CWRpmParts.Matches($B)
    # 前から1つずつ比べ、違いがあれば、そこで答えを決めます。片方が先に終わったときは、
    # そちらを空の文として比べます。
    for ($i = 0; $i -lt $left.Count -or $i -lt $right.Count; $i++) {
        $x = ''; $y = ''
        if ($i -lt $left.Count) { $x = $left[$i].Value }
        if ($i -lt $right.Count) { $y = $right[$i].Value }
        # 「~」が付いた版は、付いていない版より古いとします。片方だけが「~」なら、もう片方が新しい版です。
        # 両方とも「~」なら、次のまとまりへ進みます。
        if ($x -ceq '~' -or $y -ceq '~') { if ($x -cne '~') { return 1 }; if ($y -cne '~') { return -1 }; continue }
        # 片方が先に終わっていれば、続きがあるほうが新しい版です。
        if ($x -ceq '' ) { return -1 }
        if ($y -ceq '' ) { return 1 }
        # 「^」が付いた版は、ほかの字が続く版より古いとします。片方だけが「^」なら、もう片方が新しい版です。
        # 両方とも「^」なら、次のまとまりへ進みます。
        if ($x -ceq '^' -or $y -ceq '^') { if ($x -cne '^') { return 1 }; if ($y -cne '^') { return -1 }; continue }
        # 数と英字では、数のほうが新しい版です。
        $xNumber = $x[0] -le '9'
        $yNumber = $y[0] -le '9'
        if ($xNumber -ne $yNumber) { if ($xNumber) { return 1 }; return -1 }
        # 数どうしは、前に付いた 0 を除いて、けたの数を比べます。けたの多いほうが、大きい数です。「14」は2けた、
        # 「9」は1けたなので、「14」が大きいと分かります。
        if ($xNumber) {
            $x = $x.TrimStart('0'); $y = $y.TrimStart('0')
            if ($x.Length -ne $y.Length) { if ($x.Length -gt $y.Length) { return 1 }; return -1 }
        }
        # 英字どうしと、けたの数が同じ数どうしは、文字の順で比べます。けたの数が同じなら、文字の順は、
        # 数の大きさの順と同じです。
        $order = [string]::CompareOrdinal($x, $y)
        if ($order -ne 0) { return [Math]::Sign($order) }
    }
    return 0
}

function Compare-CWRpmVersion {
    # 「版-リリース」の形で書いた2つを比べます。例: 「1.1.1k-14.el8」は、版が 1.1.1k、リリースが 14.el8
    # 最後の「-」の所で、版とリリースに分けます。先に版を比べ、同じときだけ、リリースを比べます。
    #
    # 返す値: A が新しければ 1、古ければ -1、同じなら 0
    param([Parameter(Mandatory = $true)][string]$A, [Parameter(Mandatory = $true)][string]$B)
    $x = $A.LastIndexOf('-')
    $y = $B.LastIndexOf('-')
    $order = Compare-CWRpmText -A $A.Substring(0, $x) -B $B.Substring(0, $y)
    if ($order -ne 0) { return $order }
    return (Compare-CWRpmText -A $A.Substring($x + 1) -B $B.Substring($y + 1))
}
