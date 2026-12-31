# RPM の版の比べ方（docs/design.md 7.4 の「更新済みの判定」）。rpm の rpmvercmp と同じ決まりを、部品だけで書いたもの。
# 本物の rpm と同じ答えかは、tests/Test-RealInstalledList.ps1 が、実際の版の組で確かめる。

$script:CWRpmParts = [regex]::new('[0-9]+|[A-Za-z]+|~|\^', [Text.RegularExpressions.RegexOptions]::CultureInvariant)

function Compare-CWRpmText {
    # 版か、リリースの1つを比べる。A が新しければ 1、古ければ -1、同じなら 0。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$A, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$B)
    if ($A -ceq $B) { return 0 }
    $left = $script:CWRpmParts.Matches($A)
    $right = $script:CWRpmParts.Matches($B)
    for ($i = 0; $i -lt $left.Count -or $i -lt $right.Count; $i++) {
        $x = ''; $y = ''
        if ($i -lt $left.Count) { $x = $left[$i].Value }
        if ($i -lt $right.Count) { $y = $right[$i].Value }
        # 「~」は、何も無いことより古い。「^」は、何も無いことより新しく、ほかの字が続くより古い。
        if ($x -ceq '~' -or $y -ceq '~') { if ($x -cne '~') { return 1 }; if ($y -cne '~') { return -1 }; continue }
        if ($x -ceq '' ) { return -1 }
        if ($y -ceq '' ) { return 1 }
        if ($x -ceq '^' -or $y -ceq '^') { if ($x -cne '^') { return 1 }; if ($y -cne '^') { return -1 }; continue }
        # 数は、字より新しい。数どうしは、大きさで比べる。
        $xNumber = $x[0] -le '9'
        $yNumber = $y[0] -le '9'
        if ($xNumber -ne $yNumber) { if ($xNumber) { return 1 }; return -1 }
        if ($xNumber) {
            $x = $x.TrimStart('0'); $y = $y.TrimStart('0')
            if ($x.Length -ne $y.Length) { if ($x.Length -gt $y.Length) { return 1 }; return -1 }
        }
        $order = [string]::CompareOrdinal($x, $y)
        if ($order -ne 0) { return [Math]::Sign($order) }
    }
    return 0
}

function Compare-CWRpmVersion {
    # 「版-リリース」を比べる。A が新しければ 1、古ければ -1、同じなら 0。
    param([Parameter(Mandatory = $true)][string]$A, [Parameter(Mandatory = $true)][string]$B)
    $x = $A.LastIndexOf('-')
    $y = $B.LastIndexOf('-')
    $order = Compare-CWRpmText -A $A.Substring(0, $x) -B $B.Substring(0, $y)
    if ($order -ne 0) { return $order }
    return (Compare-CWRpmText -A $A.Substring($x + 1) -B $B.Substring($y + 1))
}
