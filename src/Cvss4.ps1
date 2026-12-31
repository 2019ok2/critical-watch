# CVSS 4.0 の基本値（docs/design.md 5.1、7.1 の「CVSS 4.0 の基本値」）。
# NVD と Red Hat が書く値（baseScore）は、ベクトルに悪用の状況（E）が書かれていると、それも入れた値で、基本値より低いことがある。
# 判定に使うのは基本値なので、基本の指標だけから求める。計算の仕方と表は、FIRST.Org の CVSS 4.0 の仕様書
# （https://www.first.org/cvss/v4-0/specification-document の8章）から。基本値に要る組だけを持つ。

# 基本の指標の値を、悪い順に並べたもの。並びの中の位置を、いちばん悪い値からの距離に使う。
$script:CWCvss4Levels = [ordered]@{ AV = 'NALP'; AC = 'LH'; AT = 'NP'; PR = 'NLH'; UI = 'NPA'; VC = 'HLN'; VI = 'HLN'; VA = 'HLN'; SC = 'HLN'; SI = 'HLN'; SA = 'HLN' }
# 組ごとの値。キーは、仕様書の EQ1（届きやすさ）と EQ2（条件）の段。値は、EQ3 と EQ6 の段（00、01、10、11、21）ごとに、EQ4 の段の
# 1 と 2 を並べたもの。EQ5（悪用の状況）は、いちばん悪い段（0）。
$script:CWCvss4Table = @{
    '00' = [decimal[]]@(10, 9.3, 9.6, 9, 9.3, 8.8, 9.2, 8, 7.9, 6.9)
    '01' = [decimal[]]@(9.5, 9.2, 9.1, 8.1, 9.2, 8.4, 8.2, 7, 7.1, 6.3)
    '10' = [decimal[]]@(9.4, 8.7, 8.9, 7.5, 8.6, 7.2, 7.6, 5.7, 6.5, 5.3)
    '11' = [decimal[]]@(9, 7.7, 7.7, 6.6, 7.4, 6.1, 5.9, 5.2, 5.8, 2.3)
    '20' = [decimal[]]@(8.6, 7, 7.4, 5.4, 7.2, 5.3, 5.7, 3.6, 4.7, 2.4)
    '21' = [decimal[]]@(7.3, 5.4, 5.5, 4.3, 6.1, 4.6, 5.1, 1.8, 2.4, 1)
}
# 基本でない指標のうち、値を変えるもの（悪用の状況と、使う側の環境）が書かれたベクトル。X は、書かれていないのと同じ。
$script:CWCvss4Other = [regex]::new('/(?:E|[CIA]R|M[A-Z]{2}):(?!X)', [Text.RegularExpressions.RegexOptions]::CultureInvariant)

function Get-CWCvss4Base {
    # CVSS 4.0 のベクトルの基本値。読めない指標があれば、例外を投げる。
    param([Parameter(Mandatory = $true)][string]$Vector, [Parameter(Mandatory = $true)][string]$Where)
    $far = @{}
    foreach ($part in $Vector.Split('/')) {
        $pair = $part.Split(':')
        if ($pair.Length -eq 2 -and $pair[1].Length -eq 1 -and $script:CWCvss4Levels.Contains($pair[0])) { $far[$pair[0]] = $script:CWCvss4Levels[$pair[0]].IndexOf($pair[1], [StringComparison]::Ordinal) }
    }
    foreach ($name in $script:CWCvss4Levels.Keys) {
        if (-not $far.ContainsKey($name) -or $far[$name] -lt 0) { throw ($Where + ': CVSS 4.0 のベクトルに、読めない指標があります（' + $name + '）: ' + $Vector) }
    }
    $reach = $far.AV + $far.PR + $far.UI
    $own = $far.VC + $far.VI + $far.VA
    $others = $far.SC + $far.SI + $far.SA
    if ($own + $others -eq 12) { return [decimal]0 }
    # それぞれの段。小さいほど悪い。$three は、EQ3 と EQ6 の組の、表の中の位置（0 = 00、2 = 10、4 = 21）。
    $one = 2
    if ($reach -eq 0) { $one = 0 } elseif ($far.AV -ne 3 -and ($far.AV -eq 0 -or $far.PR -eq 0 -or $far.UI -eq 0)) { $one = 1 }
    $two = [int]($far.AC + $far.AT -gt 0)
    $three = 4
    if ($far.VC + $far.VI -eq 0) { $three = 0 } elseif ($far.VC -eq 0 -or $far.VI -eq 0 -or $far.VA -eq 0) { $three = 2 }
    $four = [int]($far.SC -ne 0 -and $far.SI -ne 0 -and $far.SA -ne 0)
    $row = $script:CWCvss4Table["$one$two"]
    $at = 2 * $three + $four
    # 組の値は、その組の、いちばん悪いベクトルの値。そこから離れた割合だけ、次の段の組の値に近づける。次の段のある組で平均する。
    # EQ5 には、いつも次の段があり、離れていない（数だけを数える）。
    $count = 1
    $drop = [decimal]0
    if ($one -eq 0) { $count++ } elseif ($one -eq 1) { $count++; $drop += ($row[$at] - $script:CWCvss4Table["2$two"][$at]) * ($reach - 1) / 4 }
    if ($two -eq 0) { $count++ }
    if ($three -eq 0) { $count++; $drop += ($row[$at] - [Math]::Max($row[2 + $four], $row[4 + $four])) * $own / 7 }
    elseif ($three -eq 2) { $count++; $drop += ($row[$at] - $row[6 + $four]) * ($own - 1) / 8 }
    if ($four -eq 0) { $count++; $drop += ($row[$at] - $row[$at + 1]) * $others / 5 }
    return [Math]::Round($row[$at] - $drop / $count, 1, [MidpointRounding]::AwayFromZero)
}

function Get-CWCvss4Score {
    # 判定に使う値。Score は、公開元が書いた値。値を変えるほかの指標が書かれた、CVSS 4.0 のベクトルでは、基本値との、高いほう。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Vector, [Parameter(Mandatory = $true)][decimal]$Score, [Parameter(Mandatory = $true)][string]$Where)
    if (-not $Vector.StartsWith('CVSS:4.0/', [StringComparison]::Ordinal) -or -not $script:CWCvss4Other.IsMatch($Vector)) { return $Score }
    return [Math]::Max($Score, (Get-CWCvss4Base -Vector $Vector -Where $Where))
}
